import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { constants, createHash, createPublicKey, publicEncrypt, randomBytes, randomInt, randomUUID, timingSafeEqual } from 'node:crypto';

const { ADMIN_PASSWORD, PORT = 3000, DATA_DIR = './data' } = process.env;
if (!ADMIN_PASSWORD) {
  console.error('Defina a variável de ambiente ADMIN_PASSWORD.');
  process.exit(1);
}

// shortcut: um arquivo JSON e sessões em memória, trocar por banco se rodar mais de uma instância
const ARQUIVO = path.join(DATA_DIR, 'sorteio.json');
fs.mkdirSync(DATA_DIR, { recursive: true });
let est = fs.existsSync(ARQUIVO)
  ? JSON.parse(fs.readFileSync(ARQUIVO, 'utf8'))
  : { data: null, sorteadoEm: null, pessoas: [], resultados: {} };

function salvar(patch) {
  const novo = { ...est, ...patch };
  fs.writeFileSync(ARQUIVO + '.tmp', JSON.stringify(novo), { mode: 0o600 });
  fs.renameSync(ARQUIVO + '.tmp', ARQUIVO);
  est = novo;
}

class Erro extends Error {
  constructor(status, texto) { super(texto); this.status = status; }
}
const sha = s => createHash('sha256').update(s).digest('base64');
const igual = (a, b) => timingSafeEqual(Buffer.from(sha(a)), Buffer.from(sha(b)));
const norm = s => s.trim().toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');

function texto(v, max, campo, min = 1) {
  if (typeof v !== 'string' || v.trim().length < min || v.length > max) throw new Erro(400, `Campo inválido: ${campo}.`);
  return v.trim();
}

// shortcut: limite por conta e não por IP, então um atacante pode atrasar o login de alguém em 1 min
const tentativas = new Map();
function conferir(chave, certo, mensagem) {
  let t = tentativas.get(chave);
  if (!t || Date.now() > t.ate) t = { n: 0, ate: 0 };
  if (t.n >= 5) throw new Erro(429, 'Muitas tentativas. Espere um minuto e tente de novo.');
  if (certo) return tentativas.delete(chave);
  tentativas.set(chave, { n: t.n + 1, ate: Date.now() + 60_000 });
  throw new Erro(401, mensagem);
}

const DURACAO = 12 * 3600;
const sessoes = new Map();
function exigirAdmin(req) {
  const token = /(?:^|;\s*)sessao=([^;]+)/.exec(req.headers.cookie || '')?.[1];
  if (!(sessoes.get(token) > Date.now())) throw new Erro(401, 'Entre com a senha.');
}

function sortear() {
  if (est.pessoas.length < 3) throw new Erro(409, 'É preciso pelo menos 3 participantes.');
  const roda = [...est.pessoas];
  for (let i = roda.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [roda[i], roda[j]] = [roda[j], roda[i]];
  }
  const resultados = {};
  roda.forEach((p, i) => {
    const key = createPublicKey({ key: Buffer.from(p.pub, 'base64'), format: 'der', type: 'spki' });
    const alvo = roda[(i + 1) % roda.length].id;
    resultados[p.id] = publicEncrypt({ key, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, Buffer.from(alvo)).toString('base64');
  });
  salvar({ resultados, sorteadoEm: new Date().toISOString() });
}

const rotas = {
  'GET /api/estado': () => ({
    data: est.data,
    sorteadoEm: est.sorteadoEm,
    pessoas: est.pessoas
      .map(({ id, nome, sugestao, salt }) => ({ id, nome, sugestao, salt }))
      .sort((a, b) => a.nome.localeCompare(b.nome, 'pt-BR')),
  }),

  'POST /api/participantes': b => {
    if (est.sorteadoEm) throw new Erro(409, 'O sorteio já foi feito, as inscrições estão fechadas.');
    if (est.pessoas.length >= 200) throw new Erro(409, 'O sorteio está cheio.');
    const p = {
      id: randomUUID(),
      nome: texto(b.nome, 40, 'nome'),
      sugestao: texto(b.sugestao ?? '', 200, 'chocolate', 0),
      pub: texto(b.pub, 1000, 'pub'),
      priv: texto(b.priv, 4000, 'priv'),
      salt: texto(b.salt, 64, 'salt'),
      iv: texto(b.iv, 64, 'iv'),
      prova: sha(texto(b.prova, 100, 'prova')),
      criadoEm: new Date().toISOString(),
    };
    if (est.pessoas.some(x => norm(x.nome) === norm(p.nome))) throw new Erro(409, 'Já tem alguém com esse nome. Acrescente um sobrenome ou apelido.');
    let chave;
    try { chave = createPublicKey({ key: Buffer.from(p.pub, 'base64'), format: 'der', type: 'spki' }); } catch {}
    if (chave?.asymmetricKeyType !== 'rsa' || chave.asymmetricKeyDetails.modulusLength !== 2048) throw new Erro(400, 'Campo inválido: pub.');
    salvar({ pessoas: [...est.pessoas, p] });
  },

  'POST /api/ver': b => {
    const p = est.pessoas.find(x => x.id === b.id);
    if (!p) throw new Erro(404, 'Não encontrei esse nome.');
    conferir(p.id, igual(sha(texto(b.prova, 100, 'prova')), p.prova), 'Palavra secreta errada.');
    if (!est.resultados[p.id]) throw new Erro(409, 'O sorteio ainda não aconteceu.');
    return { priv: p.priv, iv: p.iv, resultado: est.resultados[p.id] };
  },

  'POST /api/admin/login': (b, req, res) => {
    conferir('admin', igual(texto(b.senha, 200, 'senha'), ADMIN_PASSWORD.trim()), 'Senha errada.');
    for (const [t, fim] of sessoes) if (fim < Date.now()) sessoes.delete(t);
    const token = randomBytes(32).toString('base64url');
    sessoes.set(token, Date.now() + DURACAO * 1000);
    const https = req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
    res.setHeader('Set-Cookie', `sessao=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${DURACAO}${https}`);
  },

  'GET /api/admin/sessao': () => {},

  'POST /api/admin/data': b => {
    const d = new Date(texto(b.data, 40, 'data'));
    if (isNaN(d)) throw new Erro(400, 'Data inválida.');
    salvar({ data: d.toISOString() });
  },

  'POST /api/admin/remover': b => {
    if (est.sorteadoEm) throw new Erro(409, 'Desfaça o sorteio antes de tirar alguém.');
    salvar({ pessoas: est.pessoas.filter(p => p.id !== b.id) });
  },

  'POST /api/admin/sortear': sortear,

  'POST /api/admin/desfazer': () => salvar({ sorteadoEm: null, resultados: {} }),
};

const arquivos = {
  '/': ['index.html', 'text/html'],
  '/admin': ['admin.html', 'text/html'],
  '/admin/': ['admin.html', 'text/html'],
  '/style.css': ['style.css', 'text/css'],
  '/comum.js': ['comum.js', 'text/javascript'],
};

async function corpo(req) {
  const partes = [];
  let total = 0;
  for await (const c of req) {
    total += c.length;
    if (total > 16_384) throw new Erro(413, 'Dados grandes demais.');
    partes.push(c);
  }
  try {
    const b = JSON.parse(Buffer.concat(partes).toString() || '{}');
    if (b && typeof b === 'object') return b;
  } catch {}
  throw new Erro(400, 'Dados inválidos.');
}

http.createServer(async (req, res) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  const url = req.url.split('?')[0];
  const arquivo = ['GET', 'HEAD'].includes(req.method) && Object.hasOwn(arquivos, url) && arquivos[url];
  if (arquivo) {
    res.setHeader('Content-Type', arquivo[1] + '; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache');
    return res.end(fs.readFileSync(new URL('./public/' + arquivo[0], import.meta.url)));
  }
  const responder = (status, dados) => {
    res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify(dados));
  };
  try {
    const nome = `${req.method} ${url}`;
    if (!Object.hasOwn(rotas, nome)) throw new Erro(404, 'Não encontrado.');
    if (url.startsWith('/api/admin/') && url !== '/api/admin/login') exigirAdmin(req);
    const b = req.method === 'POST' ? await corpo(req) : {};
    responder(200, rotas[nome](b, req, res) ?? {});
  } catch (e) {
    if (!(e instanceof Erro)) console.error(e);
    responder(e.status || 500, { erro: e.status ? e.message : 'Erro no servidor. Tente de novo.' });
  }
}).listen(PORT, () => console.log(`Amigo Chocolate na porta ${PORT}`));

for (const s of ['SIGTERM', 'SIGINT']) process.on(s, () => process.exit());
