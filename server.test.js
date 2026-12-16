import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import pg from 'pg';
import { criarCadeado, provar, abrirCadeado } from './public/comum.js';

// Cada execução usa um schema próprio e o apaga no fim.
const banco = process.env.TEST_DATABASE_URL;
if (!banco) throw new Error('Defina TEST_DATABASE_URL com um Postgres de teste.');
const schema = `teste_${randomUUID().replaceAll('-', '')}`;
const db = new pg.Client({ connectionString: banco });
await db.connect();
await db.query(`CREATE SCHEMA ${schema}`);

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'chocolate-'));
const porta = 20000 + Math.floor(Math.random() * 20000);
const env = { ...process.env, ADMIN_PASSWORD: 'Senha@#teste', PORT: porta, DATA_DIR: dir, DATABASE_URL: banco, PGOPTIONS: `-c search_path=${schema}` };
let srv;
async function ligar() {
  srv = spawn(process.execPath, ['server.js'], { env, stdio: ['ignore', 'pipe', 'inherit'] });
  await once(srv.stdout, 'data');
}
async function desligar() { srv.kill(); await once(srv, 'exit'); }
after(async () => { await desligar(); await db.query(`DROP SCHEMA ${schema} CASCADE`); await db.end(); fs.rmSync(dir, { recursive: true }); });

let cookie = '';
async function api(rota, dados) {
  const r = await fetch(`http://localhost:${porta}/api/${rota}`, { method: dados ? 'POST' : 'GET', headers: { cookie }, body: dados && JSON.stringify(dados) });
  return { status: r.status, cookie: r.headers.get('set-cookie'), ...await r.json() };
}

test('cadastro, sorteio e resultado', async () => {
  const { prova, ...eva } = await criarCadeado('segredo-Eva');
  fs.writeFileSync(path.join(dir, 'sorteio.json'), JSON.stringify({
    data: null, sorteadoEm: null, resultados: {},
    pessoas: [{ id: randomUUID(), nome: 'Eva', sugestao: '', ...eva, prova: createHash('sha256').update(prova).digest('base64'), criadoEm: '2026-12-01T00:00:00.000Z' }],
  }));
  await ligar();
  assert.deepEqual((await api('estado')).pessoas.map(p => p.nome), ['Eva']);
  for (const p of ['/', '/admin', '/style.css', '/comum.js']) assert.equal((await fetch(`http://localhost:${porta}${p}`)).status, 200);

  const nomes = ['Ana', 'Beto', 'Caio', 'Duda'];
  for (const nome of nomes) assert.equal((await api('participantes', { nome, sugestao: '', ...await criarCadeado('segredo-' + nome) })).status, 200);
  assert.equal((await api('participantes', { nome: 'aná', ...await criarCadeado('123456') })).status, 409);
  assert.equal((await api('participantes', { nome: 'X', pub: 'lixo', priv: 'a', salt: 'a', iv: 'a', prova: 'a' })).status, 400);

  const repetido = await criarCadeado('123456');
  const dupla = await Promise.all([1, 2].map(() => api('participantes', { nome: 'Gil', ...repetido })));
  assert.deepEqual(dupla.map(r => r.status).sort(), [200, 409]);

  for (const r of ['sortear', 'desfazer', 'remover', 'data']) assert.equal((await api('admin/' + r, {})).status, 401);
  assert.equal((await api('admin/login', { senha: 'errada' })).status, 401);
  const login = await api('admin/login', { senha: env.ADMIN_PASSWORD });
  assert.equal(login.status, 200);
  cookie = login.cookie.split(';')[0];
  const gil = (await api('estado')).pessoas.find(p => p.nome === 'Gil');
  assert.equal((await api('admin/remover', { id: gil.id })).status, 200);
  assert.equal((await api('admin/data', { data: 'abc' })).status, 400);
  assert.equal((await api('admin/data', { data: '2026-12-24T23:00:00Z' })).status, 200);
  assert.equal((await api('admin/sortear', {})).status, 200);

  await desligar(); await ligar();

  const est = await api('estado');
  assert.equal(est.data, '2026-12-24T23:00:00.000Z');
  assert.deepEqual(Object.keys(est.pessoas[0]).sort(), ['id', 'nome', 'salt', 'sugestao']);
  assert.equal(est.pessoas.length, 5);
  const tirados = new Set();
  for (const p of est.pessoas) {
    const s = 'segredo-' + p.nome;
    const r = await api('ver', { id: p.id, prova: await provar(s, p.salt) });
    const alvo = await abrirCadeado(s, p.salt, r);
    assert.notEqual(alvo, p.id);
    tirados.add(alvo);
  }
  assert.deepEqual(tirados, new Set(est.pessoas.map(p => p.id)));

  const id = est.pessoas[0].id;
  for (let i = 0; i < 5; i++) assert.equal((await api('ver', { id, prova: 'errada' })).status, 401);
  assert.equal((await api('ver', { id, prova: 'errada' })).status, 429);
  assert.equal((await api('participantes', { nome: 'Tarde', ...await criarCadeado('123456') })).status, 409);
});
