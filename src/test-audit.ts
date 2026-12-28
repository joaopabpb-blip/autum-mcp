// Parte 13.a/13.b — Testes isolados de src/core/audit.ts (sem banco, sem rede).
// Rodar: "/Users/administrador/Library/Application Support/Antigravity/bin/agy-node" src/test-audit.ts

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createKeyring, encryptSecret, SECRET_PURPOSES } from './core/crypto.ts';
import { signAccessToken } from './core/auth.ts';
import {
  InMemoryAuditStore,
  createAuditLogger,
  redactAuditPayload,
  redactAuditText,
  summarizeToolCall,
} from './core/audit.ts';
import type { AuditEntry, AuditStore } from './core/audit.ts';

const JWT = signAccessToken(
  { iss: 'https://x.test', aud: 'https://x.test/mcp', sub: 'u1', client_id: 'c', scope: 'mcp', iat: 1, exp: 9999999999, jti: 'j' },
  'segredo-de-teste-com-mais-de-32-caracteres!!',
);
const API_KEY = 'sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUV';
const REFRESH = 'rt_9f8e7d6c5b4a39281706f5e4d3c2b1a0';
const PASSWORD = 'Minha$enhaSuperSecreta';
const CIPHER = encryptSecret('segredo-em-claro', { purpose: SECRET_PURPOSES.hierarchyApiKey, ownerId: 'controller' }, createKeyring('v1', { v1: crypto.randomBytes(32).toString('hex') }));

const ALL_SECRETS = [JWT, API_KEY, REFRESH, PASSWORD, CIPHER, 'segredo-em-claro'];

function assertClean(value: unknown): void {
  const text = typeof value === 'string' ? value : JSON.stringify(value);
  for (const secret of ALL_SECRETS) assert.ok(!text.includes(secret), `vazou: ${secret.slice(0, 18)}…`);
  assert.ok(!/eyJ[A-Za-z0-9_-]{5,}\./.test(text), 'JWT inteiro ou parcial no texto');
}

class FailingStore implements AuditStore {
  async insert(): Promise<void> {
    throw new Error(`conexão recusada com Bearer ${JWT} e senha=${PASSWORD}`);
  }
  async list(): Promise<AuditEntry[]> {
    return [];
  }
}

const tests: Array<[string, () => Promise<void>]> = [
  ['texto: Bearer, JWT, chaves de API e texto cifrado são mascarados', async () => {
    const input = `Authorization: Bearer ${JWT} | jwt=${JWT} | key ${API_KEY} | enc ${CIPHER} | AKIAABCDEFGHIJKLMNOP | ghp_abcdefghijklmnopqrstuv1234`;
    const out = redactAuditText(input);
    assertClean(out);
    assert.ok(out.includes('[REDACTED'));
    assert.ok(!out.includes('AKIAABCDEFGHIJKLMNOP') && !out.includes('ghp_abcdefghij'));
  }],
  ['texto: chave=valor, "chave":"valor" e URL com usuário:senha', async () => {
    const out = redactAuditText(
      `password=${PASSWORD}; refresh_token: ${REFRESH}, {"apiKey":"${API_KEY}","password":"${PASSWORD}","nome":"Ana"} postgres://admin:${PASSWORD}@db.interno:5432/x`,
    );
    assertClean(out);
    assert.ok(out.includes('"nome":"Ana"'), 'campo comum deve ser preservado');
    assert.ok(out.includes('@db.interno:5432/x'));
  }],
  ['texto: conteúdo comum não é destruído (UUID, e-mail, nomes de tool)', async () => {
    const text = 'delegate_operation por ana@autum.test id 123e4567-e89b-12d3-a456-426614174000 status ok';
    assert.equal(redactAuditText(text), text);
  }],
  ['payload: chaves sensíveis em qualquer profundidade viram [REDACTED]', async () => {
    const out: any = redactAuditPayload({
      task: 'fazer X',
      apiKey: API_KEY,
      nested: { refresh_token: REFRESH, password: PASSWORD, headers: { Authorization: `Bearer ${JWT}`, 'x-api-key': API_KEY }, ok: 1 },
      lista: [{ client_secret: 'abc' }, { access_token: JWT }, 'texto', `Bearer ${JWT}`],
      api_key_enc: CIPHER,
    });
    assertClean(out);
    assert.equal(out.task, 'fazer X');
    assert.equal(out.apiKey, '[REDACTED]');
    assert.equal(out.nested.password, '[REDACTED]');
    assert.equal(out.nested.headers.Authorization, '[REDACTED]');
    assert.equal(out.nested.ok, 1);
    assert.equal(out.lista[0].client_secret, '[REDACTED]');
    assert.equal(out.api_key_enc, '[REDACTED]');
  }],
  ['payload: limita profundidade, tamanho de arrays e de strings; aceita ciclos sem estourar', async () => {
    const deep: any = {};
    let cursor = deep;
    for (let i = 0; i < 20; i += 1) { cursor.next = {}; cursor = cursor.next; }
    assert.ok(JSON.stringify(redactAuditPayload(deep)).includes('[TRUNCATED_DEPTH]'));
    const big: any = redactAuditPayload({ itens: Array.from({ length: 100 }, (_, i) => i), texto: 'a'.repeat(5000) });
    assert.equal(big.itens.length, 21);
    assert.ok(big.texto.length <= 201);
    const cyclic: any = { a: 1 };
    cyclic.self = cyclic;
    assert.doesNotThrow(() => redactAuditPayload(cyclic));
  }],
  ['summarizeToolCall: argumentos e resultado redigidos e limitados a 500 caracteres', async () => {
    const summary = summarizeToolCall('configure_hierarchy', { role: 'controller', apiKey: API_KEY, nota: `usa Bearer ${JWT}` }, `falhou com ${API_KEY}`);
    assertClean(summary);
    assert.ok(summary.startsWith('configure_hierarchy {"role":"controller"'));
    assert.ok(summarizeToolCall('x', { texto: 'b'.repeat(900) }).length <= 500);
  }],
  ['logger: grava os 7 campos do audit_logs com status válido', async () => {
    const store = new InMemoryAuditStore();
    const logger = createAuditLogger(store, { now: () => new Date('2026-12-06T12:00:00.000Z'), newId: () => 'id-1' });
    const entry = await logger.record({ user: { id: 'u-1', email: 'ana@autum.test', role: 'member' }, toolName: 'delegate_operation', status: 'ok', summary: 'delegate_operation executada.' });
    assert.deepEqual(entry, {
      id: 'id-1', userId: 'u-1', userEmail: 'ana@autum.test', role: 'member',
      toolName: 'delegate_operation', status: 'ok', summary: 'delegate_operation executada.', createdAt: '2026-12-06T12:00:00.000Z',
    });
    assert.deepEqual(await store.list(), [entry]);
  }],
  ['logger: usuário ausente grava campos nulos; status inválido não grava e é contado', async () => {
    const errors: string[] = [];
    const store = new InMemoryAuditStore();
    const logger = createAuditLogger(store, { onError: (m) => errors.push(m) });
    const anon = await logger.record({ toolName: 'get_hierarchy', status: 'denied', summary: 'Não autenticado.' });
    assert.deepEqual([anon?.userId, anon?.userEmail, anon?.role], [null, null, null]);
    assert.equal(await logger.record({ toolName: 'x', status: 'quebrado' as any, summary: 's' }), null);
    assert.equal(await logger.record({ toolName: '', status: 'ok', summary: 's' }), null);
    assert.equal(logger.failedWrites, 2);
    assert.equal(errors.length, 2);
    assert.equal((await store.list()).length, 1);
  }],
  ['logger: summary, toolName e usuário saem redigidos e truncados', async () => {
    const store = new InMemoryAuditStore();
    const logger = createAuditLogger(store);
    await logger.record({
      user: { id: 'u-1', email: 'ana@autum.test', role: 'admin' },
      toolName: 'configure_hierarchy',
      status: 'error',
      summary: `Falha: apiKey=${API_KEY} token Bearer ${JWT} senha=${PASSWORD} ${'x '.repeat(600)}`,
    });
    const [entry] = await store.list();
    assertClean(entry);
    assert.ok(entry.summary.length <= 500);
    assert.equal(entry.status, 'error');
  }],
  ['logger: falha do store não lança, é contada e a mensagem de erro sai sem segredos', async () => {
    const errors: string[] = [];
    const logger = createAuditLogger(new FailingStore(), { onError: (m) => errors.push(m) });
    assert.equal(await logger.record({ toolName: 'x', status: 'ok', summary: 's' }), null);
    assert.equal(logger.failedWrites, 1);
    assertClean(errors.join('\n'));
    assert.ok(errors[0].startsWith('Falha ao gravar audit_logs'));
  }],
  ['onAuditToolCall: assinatura do roteador (Parte 2) funciona e nunca lança', async () => {
    const { createMcpRouter } = await import('./core/mcp-router.ts');
    const store = new InMemoryAuditStore();
    const logger = createAuditLogger(store);
    const router = createMcpRouter({
      serverName: 't',
      serverVersion: '1',
      coreTools: () => [{ name: 'get_hierarchy', description: 'x', inputSchema: { type: 'object' } }],
      handleCoreToolCall: async () => ({ content: [{ type: 'text', text: 'ok' }] }),
      onAuditToolCall: logger.onAuditToolCall,
    });
    const user = { id: 'u-9', email: 'bia@autum.test', role: 'viewer' as const, status: 'active' as const, scopes: ['mcp'] };
    await router.dispatch({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'get_hierarchy', arguments: {} } }, { authUser: user });
    const [entry] = await store.list();
    assert.deepEqual([entry.userId, entry.userEmail, entry.role, entry.toolName, entry.status], ['u-9', 'bia@autum.test', 'viewer', 'get_hierarchy', 'ok']);
    const broken = createAuditLogger(new FailingStore());
    await assert.doesNotReject(broken.onAuditToolCall({ toolName: 'x', status: 'ok', summary: 's' }));
  }],
  ['store em memória: filtros, ordem (mais recentes primeiro), limite e capacidade', async () => {
    let n = 0;
    const store = new InMemoryAuditStore(5);
    const logger = createAuditLogger(store, { now: () => new Date(Date.UTC(2026, 11, 6, 12, 0, n++)), newId: () => `id-${n}` });
    for (let i = 0; i < 8; i += 1) {
      await logger.record({ user: { id: i % 2 ? 'a' : 'b', email: null, role: null }, toolName: i % 2 ? 'x' : 'y', status: i === 7 ? 'denied' : 'ok', summary: `n${i}` });
    }
    const all = await store.list({ limit: 100 });
    assert.equal(all.length, 5, 'capacidade 5');
    assert.deepEqual(all.map((e) => e.summary), ['n7', 'n6', 'n5', 'n4', 'n3']);
    assert.deepEqual((await store.list({ status: 'denied' })).map((e) => e.summary), ['n7']);
    assert.deepEqual((await store.list({ userId: 'b', toolName: 'y' })).map((e) => e.summary), ['n6', 'n4']);
    assert.equal((await store.list({ limit: 2 })).length, 2);
    assert.equal((await store.list({ limit: -5 })).length, 1);
    assert.equal((await store.list({ since: all[0].createdAt })).length, 1);
  }],
];

let failed = 0;
for (const [name, run] of tests) {
  try {
    await run();
    console.log(`ok   - ${name}`);
  } catch (error) {
    failed += 1;
    console.log(`FAIL - ${name}\n       ${(error as Error).message}`);
  }
}
console.log(`\ntest-audit: ${tests.length - failed}/${tests.length} passaram`);
if (failed > 0) process.exit(1);
