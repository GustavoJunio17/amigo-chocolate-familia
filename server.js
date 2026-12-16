import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { constants, createHash, createPublicKey, publicEncrypt, randomBytes, randomInt, randomUUID, timingSafeEqual } from 'node:crypto';
import pg from 'pg';

const { ADMIN_PASSWORD, DATABASE_URL, PORT = 3000, DATA_DIR = './data' } = process.env;
if (!ADMIN_PASSWORD || !DATABASE_URL) {
  console.error('Defina as variáveis de ambiente ADMIN_PASSWORD e DATABASE_URL.');
  process.exit(1);
}

const pool = new pg.Pool({ connectionString: DATABASE_URL, connectionTimeoutMillis: 10_000 });
// Sem este ouvinte, uma conexão ociosa que cai derruba o processo.
pool.on('error', e => console.error(e));

async function transacao(fn) {
  const db = await pool.connect();
  let falha;
  try {
    await db.query('BEGIN');
    const r = await fn(db);
    await db.query('COMMIT');
    return r;
  } catch (e) {
    await db.query('ROLLBACK').catch(x => { falha = x; });
    throw e;
  } finally {
    db.release(falha);
  }
}

// Trava a linha única de sorteio: inscrição, remoção e sorteio nunca rodam ao mesmo tempo.
const alterar = fn => transacao(async db => fn(db, (await db.query('SELECT * FROM sorteio FOR UPDATE')).rows[0]));

const inserir = (db, p, resultado = null) => db.query(
  `INSERT INTO participantes (id, nome, sugestao, pub, priv, salt, iv, prova, criado_em, resultado)
   VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
  [p.id, p.nome, p.sugestao, p.pub, p.priv, p.salt, p.iv, p.prova, p.criadoEm, resultado]);

await transacao(async db => {
  await db.query(`
    CREATE TABLE IF NOT EXISTS sorteio (
      id boolean PRIMARY KEY DEFAULT true CHECK (id),
      data timestamptz,
      sorteado_em timestamptz
    );
    CREATE TABLE IF NOT EXISTS participantes (
      id text PRIMARY KEY,
      nome text NOT NULL,
      sugestao text NOT NULL,
      pub text NOT NULL,
      priv text NOT NULL,
      salt text NOT NULL,
      iv text NOT NULL,
      prova text NOT NULL,
      criado_em timestamptz NOT NULL,
      resultado text
    )`);
  // Só o primeiro boot cria a linha, então o JSON antigo é importado uma única vez.
  const { rowCount } = await db.query('INSERT INTO sorteio DEFAULT VALUES ON CONFLICT DO NOTHING');
  const arquivo = path.join(DATA_DIR, 'sorteio.json');
  if (!rowCount || !fs.existsSync(arquivo)) return;
  const antigo = JSON.parse(fs.readFileSync(arquivo, 'utf8'));
  await db.query('UPDATE sorteio SET data = $1, sorteado_em = $2', [antigo.data, antigo.sorteadoEm]);
  for (const p of antigo.pessoas) await inserir(db, p, antigo.resultados[p.id]);
  console.log(`Importados ${antigo.pessoas.length} participantes de ${arquivo}`);
});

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

// shortcut: sessões e tentativas em memória, levar ao banco se rodar mais de uma instância
const DURACAO = 12 * 3600;
const sessoes = new Map();
function exigirAdmin(req) {
  const token = /(?:^|;\s*)sessao=([^;]+)/.exec(req.headers.cookie || '')?.[1];
  if (!(sessoes.get(token) > Date.now())) throw new Erro(401, 'Entre com a senha.');
}

const sortear = () => alterar(async db => {
  const { rows: roda } = await db.query('SELECT id, pub FROM participantes');
  if (roda.length < 3) throw new Erro(409, 'É preciso pelo menos 3 participantes.');
  for (let i = roda.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [roda[i], roda[j]] = [roda[j], roda[i]];
  }
  for (const [i, p] of roda.entries()) {
    const key = createPublicKey({ key: Buffer.from(p.pub, 'base64'), format: 'der', type: 'spki' });
    const alvo = roda[(i + 1) % roda.length].id;
    const resultado = publicEncrypt({ key, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, Buffer.from(alvo)).toString('base64');
    await db.query('UPDATE participantes SET resultado = $1 WHERE id = $2', [resultado, p.id]);
  }
  await db.query('UPDATE sorteio SET sorteado_em = now()');
});

const rotas = {
  'GET /api/estado': async () => {
    const { rows: [sorteio] } = await pool.query('SELECT data, sorteado_em FROM sorteio');
    const { rows: pessoas } = await pool.query('SELECT id, nome, sugestao, salt FROM participantes');
    return {
      data: sorteio.data,
      sorteadoEm: sorteio.sorteado_em,
      pessoas: pessoas.sort((a, b) => a.nome.localeCompare(b.nome, 'pt-BR')),
    };
  },

  'POST /api/participantes': b => alterar(async (db, sorteio) => {
    if (sorteio.sorteado_em) throw new Erro(409, 'O sorteio já foi feito, as inscrições estão fechadas.');
    const { rows: pessoas } = await db.query('SELECT nome FROM participantes');
    if (pessoas.length >= 200) throw new Erro(409, 'O sorteio está cheio.');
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
    if (pessoas.some(x => norm(x.nome) === norm(p.nome))) throw new Erro(409, 'Já tem alguém com esse nome. Acrescente um sobrenome ou apelido.');
    let chave;
    try { chave = createPublicKey({ key: Buffer.from(p.pub, 'base64'), format: 'der', type: 'spki' }); } catch {}
    if (chave?.asymmetricKeyType !== 'rsa' || chave.asymmetricKeyDetails.modulusLength !== 2048) throw new Erro(400, 'Campo inválido: pub.');
    await inserir(db, p);
  }),

  'POST /api/ver': async b => {
    const { rows: [p] } = await pool.query('SELECT * FROM participantes WHERE id = $1', [b.id]);
    if (!p) throw new Erro(404, 'Não encontrei esse nome.');
    conferir(p.id, igual(sha(texto(b.prova, 100, 'prova')), p.prova), 'Palavra secreta errada.');
    if (!p.resultado) throw new Erro(409, 'O sorteio ainda não aconteceu.');
    return { priv: p.priv, iv: p.iv, resultado: p.resultado };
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

  'POST /api/admin/data': async b => {
    const d = new Date(texto(b.data, 40, 'data'));
    if (isNaN(d)) throw new Erro(400, 'Data inválida.');
    await pool.query('UPDATE sorteio SET data = $1', [d]);
  },

  'POST /api/admin/remover': b => alterar(async (db, sorteio) => {
    if (sorteio.sorteado_em) throw new Erro(409, 'Desfaça o sorteio antes de tirar alguém.');
    await db.query('DELETE FROM participantes WHERE id = $1', [b.id]);
  }),

  'POST /api/admin/sortear': sortear,

  'POST /api/admin/desfazer': () => alterar(async db => {
    await db.query('UPDATE participantes SET resultado = NULL');
    await db.query('UPDATE sorteio SET sorteado_em = NULL');
  }),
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
    responder(200, await rotas[nome](b, req, res) ?? {});
  } catch (e) {
    if (!(e instanceof Erro)) console.error(e);
    responder(e.status || 500, { erro: e.status ? e.message : 'Erro no servidor. Tente de novo.' });
  }
}).listen(PORT, () => console.log(`Amigo Chocolate na porta ${PORT}`));

for (const s of ['SIGTERM', 'SIGINT']) process.on(s, () => process.exit());
