import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { criarCadeado, provar, abrirCadeado } from './public/comum.js';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'chocolate-'));
const porta = 20000 + Math.floor(Math.random() * 20000);
const env = { ...process.env, ADMIN_PASSWORD: 'Senha@#teste', PORT: porta, DATA_DIR: dir };
let srv;
async function ligar() {
  srv = spawn(process.execPath, ['server.js'], { env, stdio: ['ignore', 'pipe', 'inherit'] });
  await once(srv.stdout, 'data');
}
async function desligar() { srv.kill(); await once(srv, 'exit'); }
after(async () => { await desligar(); fs.rmSync(dir, { recursive: true }); });

let cookie = '';
async function api(rota, dados) {
  const r = await fetch(`http://localhost:${porta}/api/${rota}`, { method: dados ? 'POST' : 'GET', headers: { cookie }, body: dados && JSON.stringify(dados) });
  return { status: r.status, cookie: r.headers.get('set-cookie'), ...await r.json() };
}

test('cadastro, sorteio e resultado', async () => {
  await ligar();
  for (const p of ['/', '/admin', '/style.css', '/comum.js']) assert.equal((await fetch(`http://localhost:${porta}${p}`)).status, 200);

  const nomes = ['Ana', 'Beto', 'Caio', 'Duda', 'Eva'];
  for (const nome of nomes) assert.equal((await api('participantes', { nome, sugestao: '', ...await criarCadeado('segredo-' + nome) })).status, 200);
  assert.equal((await api('participantes', { nome: 'aná', ...await criarCadeado('123456') })).status, 409);
  assert.equal((await api('participantes', { nome: 'X', pub: 'lixo', priv: 'a', salt: 'a', iv: 'a', prova: 'a' })).status, 400);

  for (const r of ['sortear', 'desfazer', 'remover', 'data']) assert.equal((await api('admin/' + r, {})).status, 401);
  assert.equal((await api('admin/login', { senha: 'errada' })).status, 401);
  const login = await api('admin/login', { senha: env.ADMIN_PASSWORD });
  assert.equal(login.status, 200);
  cookie = login.cookie.split(';')[0];
  assert.equal((await api('admin/data', { data: 'abc' })).status, 400);
  assert.equal((await api('admin/data', { data: '2026-12-24T23:00:00Z' })).status, 200);
  assert.equal((await api('admin/sortear', {})).status, 200);

  await desligar(); await ligar();

  const est = await api('estado');
  assert.equal(est.data, '2026-12-24T23:00:00.000Z');
  assert.deepEqual(Object.keys(est.pessoas[0]).sort(), ['id', 'nome', 'salt', 'sugestao']);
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
