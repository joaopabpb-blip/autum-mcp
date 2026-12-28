// Parte 14 — Testes de src/core/well-known.ts e do fluxo completo
// DCR → authorize (PKCE) → token → POST /mcp, em memória (sem rede, sem banco, sem Google, sem editar server.ts).
// Rodar: "/Users/administrador/Library/Application Support/Antigravity/bin/agy-node" src/test-well-known.ts

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { InMemoryAuthStore, authorizeToolCall, createAuthConfig, createAuthServer, hashPassword, signAccessToken } from './core/auth.ts';
import type { AuthHttpRequest, AuthHttpResponse } from './core/auth.ts';
import { InMemoryAuditStore, createAuditLogger } from './core/audit.ts';
import { createMcpRouter } from './core/mcp-router.ts';
import {
  buildAuthorizationServerMetadata, buildProtectedResourceMetadata, buildWwwAuthenticate, createRemoteMcpHttp,
} from './core/well-known.ts';

const ISSUER = 'https://mcp.autum.test';
const SECRET = 'segredo-de-teste-com-mais-de-32-caracteres!!';
const REDIRECT = 'https://claude.ai/api/mcp/auth_callback';
const PASSWORD = 'senha-correta-123';
const cfg = createAuthConfig({ issuer: ISSUER, jwtSigningSecret: SECRET, nodeEnv: 'production' });

function setup() {
  let clock = Date.parse('2026-12-06T12:00:00.000Z');
  const store = new InMemoryAuthStore();
  const passwordHash = hashPassword(PASSWORD);
  for (const [name, role, status] of [['member', 'member', 'active'], ['viewer', 'viewer', 'active'], ['suspensa', 'member', 'suspended']] as const) {
    store.addUser({ id: `u-${name}`, email: `${name}@autum.test`, name, role, status, passwordHash });
  }
  const auth = createAuthServer(cfg, store, { now: () => clock });
  const audit = new InMemoryAuditStore();
  const logger = createAuditLogger(audit);
  const router = createMcpRouter({
    serverName: 'autum-mcp', serverVersion: '1.0.0',
    coreTools: () => [
      { name: 'get_hierarchy', description: 'x', inputSchema: { type: 'object' } },
      { name: 'delegate_operation', description: 'x', inputSchema: { type: 'object' } },
    ],
    handleCoreToolCall: async (name) => ({ content: [{ type: 'text', text: `executou ${name}` }] }),
    authorizeToolCall,
    onAuditToolCall: logger.onAuditToolCall,
  });
  return { store, auth, http: createRemoteMcpHttp({ auth, router }), audit, advance: (ms: number) => { clock += ms; }, now: () => clock };
}

function req(method: string, path: string, o: { query?: Record<string, string>; json?: unknown; form?: Record<string, string>; headers?: Record<string, string>; rawBody?: string } = {}): AuthHttpRequest {
  const headers: Record<string, string> = { ...(o.headers ?? {}) };
  let body = o.rawBody ?? '';
  if (o.json !== undefined) { headers['content-type'] = 'application/json'; body = JSON.stringify(o.json); }
  else if (o.form) { headers['content-type'] = 'application/x-www-form-urlencoded'; body = new URLSearchParams(o.form).toString(); }
  return { method, path, query: new URLSearchParams(o.query ?? {}), headers, body };
}

const rpc = (method: string, params?: unknown, id: number | null = 1) => ({ jsonrpc: '2.0', ...(id === null ? {} : { id }), method, ...(params ? { params } : {}) });
const bearer = (t: string) => ({ authorization: `Bearer ${t}` });

async function obtainToken(s: ReturnType<typeof setup>, user = 'member') {
  const reg = await s.http.handle(req('POST', '/oauth/register', { json: { client_name: 'Claude', redirect_uris: [REDIRECT], token_endpoint_auth_method: 'none' } }));
  assert.equal(reg?.status, 201, reg?.body);
  const client = JSON.parse(reg!.body);
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const page = await s.http.handle(req('GET', '/oauth/authorize', { query: { response_type: 'code', client_id: client.client_id, redirect_uri: REDIRECT, code_challenge: challenge, code_challenge_method: 'S256', state: 'st', resource: `${ISSUER}/mcp` } }));
  assert.equal(page?.status, 200);
  const rt = /name="request_token" value="([^"]+)"/.exec(page!.body)![1].replace(/&amp;/g, '&');
  const done = await s.http.handle(req('POST', '/oauth/authorize', { form: { request_token: rt, email: `${user}@autum.test`, password: PASSWORD, action: 'approve' } }));
  assert.equal(done?.status, 303);
  const code = new URL(done!.headers.location).searchParams.get('code')!;
  const tok = await s.http.handle(req('POST', '/oauth/token', { form: { grant_type: 'authorization_code', code, redirect_uri: REDIRECT, code_verifier: verifier, client_id: client.client_id } }));
  assert.equal(tok?.status, 200, tok?.body);
  return { client, tokens: JSON.parse(tok!.body) as { access_token: string; refresh_token: string } };
}

const tests: Array<[string, () => Promise<void>]> = [
  ['RFC 9728: protected-resource aponta recurso /mcp e o servidor de autorização', async () => {
    const s = setup();
    for (const path of ['/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp']) {
      const res = await s.http.handle(req('GET', path));
      assert.equal(res?.status, 200);
      assert.match(res!.headers['content-type'], /application\/json/);
      const doc = JSON.parse(res!.body);
      assert.equal(doc.resource, `${ISSUER}/mcp`);
      assert.deepEqual(doc.authorization_servers, [ISSUER]);
      assert.deepEqual(doc.bearer_methods_supported, ['header']);
      assert.deepEqual(doc, buildProtectedResourceMetadata(cfg));
    }
  }],
  ['RFC 8414: authorization-server com registration_endpoint, S256 e métodos de auth', async () => {
    const s = setup();
    const doc = JSON.parse((await s.http.handle(req('GET', '/.well-known/oauth-authorization-server')))!.body);
    assert.equal(doc.issuer, ISSUER);
    assert.equal(doc.authorization_endpoint, `${ISSUER}/oauth/authorize`);
    assert.equal(doc.token_endpoint, `${ISSUER}/oauth/token`);
    assert.equal(doc.registration_endpoint, `${ISSUER}/oauth/register`);
    assert.deepEqual(doc.code_challenge_methods_supported, ['S256']);
    assert.deepEqual(doc.response_types_supported, ['code']);
    assert.deepEqual(doc.grant_types_supported, ['authorization_code', 'refresh_token']);
    assert.deepEqual(doc.token_endpoint_auth_methods_supported, ['none', 'client_secret_post', 'client_secret_basic']);
    assert.deepEqual(doc, buildAuthorizationServerMetadata(cfg));
    assert.ok(!JSON.stringify(doc).includes('google'), 'zero Google Auth');
  }],
  ['well-known: só GET/HEAD; barra final tolerada; caminho desconhecido = null', async () => {
    const s = setup();
    const post = await s.http.handle(req('POST', '/.well-known/oauth-authorization-server'));
    assert.equal(post?.status, 405);
    assert.equal((await s.http.handle(req('GET', '/.well-known/oauth-authorization-server/')))?.status, 200);
    assert.equal(await s.http.handle(req('GET', '/healthz')), null);
  }],
  ['WWW-Authenticate: formato RFC 6750/9728, error só quando seguro', async () => {
    assert.equal(buildWwwAuthenticate(cfg), `Bearer realm="autum-mcp", resource_metadata="${ISSUER}/.well-known/oauth-protected-resource"`);
    assert.match(buildWwwAuthenticate(cfg, 'invalid_token'), /error="invalid_token", resource_metadata=/);
    assert.ok(!buildWwwAuthenticate(cfg, 'x", evil="1').includes('evil'));
  }],
  ['POST /mcp sem token: 401 + WWW-Authenticate com resource_metadata (sem error=)', async () => {
    const s = setup();
    const res = await s.http.handle(req('POST', '/mcp', { json: rpc('initialize', {}) }));
    assert.equal(res?.status, 401);
    assert.equal(res!.headers['www-authenticate'], buildWwwAuthenticate(cfg));
    assert.ok(!res!.headers['www-authenticate'].includes('error='));
    assert.equal(JSON.parse(res!.body).error.code, -32001);
  }],
  ['POST /mcp com token inválido/expirado/assinatura errada: 401 com error="invalid_token"', async () => {
    const s = setup();
    const { tokens } = await obtainToken(s);
    const forged = signAccessToken({ iss: ISSUER, aud: `${ISSUER}/mcp`, sub: 'u-member', client_id: 'c', scope: 'mcp', iat: 1, exp: 9999999999, jti: 'j' }, 'outro-segredo-qualquer-com-32-caracteres!!');
    const wrongAud = signAccessToken({ iss: ISSUER, aud: 'https://outro.test/mcp', sub: 'u-member', client_id: 'c', scope: 'mcp', iat: 1, exp: 9999999999, jti: 'j' }, SECRET);
    for (const t of ['lixo', forged, wrongAud]) {
      const res = await s.http.handle(req('POST', '/mcp', { headers: bearer(t), json: rpc('tools/list') }));
      assert.equal(res?.status, 401, t.slice(0, 12));
      assert.match(res!.headers['www-authenticate'], /error="invalid_token"/);
      assert.ok(!res!.body.includes(t) && !res!.headers['www-authenticate'].includes(t));
    }
    s.advance(2 * 60 * 60 * 1000);
    const expired = await s.http.handle(req('POST', '/mcp', { headers: bearer(tokens.access_token), json: rpc('tools/list') }));
    assert.equal(expired?.status, 401);
    assert.match(expired!.headers['www-authenticate'], /error="invalid_token"/);
  }],
  ['fluxo completo: DCR → authorize PKCE → token → initialize → tools/list → tools/call (membro)', async () => {
    const s = setup();
    const { tokens } = await obtainToken(s, 'member');
    const h = bearer(tokens.access_token);
    const init = await s.http.handle(req('POST', '/mcp', { headers: h, json: rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'claude', version: '1' } }) }));
    assert.equal(init?.status, 200, init?.body);
    assert.equal(JSON.parse(init!.body).result.serverInfo.name, 'autum-mcp');
    const list = JSON.parse((await s.http.handle(req('POST', '/mcp', { headers: h, json: rpc('tools/list', undefined, 2) })))!.body);
    assert.deepEqual(list.result.tools.map((t: any) => t.name).sort(), ['delegate_operation', 'get_hierarchy']);
    const call = JSON.parse((await s.http.handle(req('POST', '/mcp', { headers: h, json: rpc('tools/call', { name: 'delegate_operation', arguments: {} }, 3) })))!.body);
    assert.equal(call.result.content[0].text, 'executou delegate_operation');
    const entries = await s.audit.list();
    assert.ok(entries.some((e) => e.toolName === 'delegate_operation' && e.status === 'ok' && e.userEmail === 'member@autum.test'));
  }],
  ['RBAC ponta a ponta: viewer lê mas não delega (erro JSON-RPC -32003 e auditoria denied)', async () => {
    const s = setup();
    const { tokens } = await obtainToken(s, 'viewer');
    const h = bearer(tokens.access_token);
    const read = JSON.parse((await s.http.handle(req('POST', '/mcp', { headers: h, json: rpc('tools/call', { name: 'get_hierarchy', arguments: {} }) })))!.body);
    assert.equal(read.result.content[0].text, 'executou get_hierarchy');
    const write = await s.http.handle(req('POST', '/mcp', { headers: h, json: rpc('tools/call', { name: 'delegate_operation', arguments: {} }, 2) }));
    assert.equal(write?.status, 200);
    assert.equal(JSON.parse(write!.body).error.code, -32003);
    assert.ok((await s.audit.list({ status: 'denied' })).some((e) => e.toolName === 'delegate_operation' && e.role === 'viewer'));
  }],
  ['conta suspensa depois de emitir o token: 403 (papel/status são lidos do banco a cada chamada)', async () => {
    const s = setup();
    const { tokens } = await obtainToken(s, 'member');
    const record = await s.store.getUserById('u-member');
    s.store.addUser({ ...record!, status: 'suspended' });
    const res = await s.http.handle(req('POST', '/mcp', { headers: bearer(tokens.access_token), json: rpc('tools/list') }));
    assert.equal(res?.status, 403);
  }],
  ['/mcp: método errado = 405, JSON inválido = 400 (-32700), corpo gigante = 413, notificação = 202', async () => {
    const s = setup();
    const { tokens } = await obtainToken(s);
    const h = bearer(tokens.access_token);
    assert.equal((await s.http.handle(req('GET', '/mcp', { headers: h })))?.status, 405);
    const bad = await s.http.handle(req('POST', '/mcp', { headers: h, rawBody: '{nao-json' }));
    assert.equal(bad?.status, 400);
    assert.equal(JSON.parse(bad!.body).error.code, -32700);
    assert.equal((await s.http.handle(req('POST', '/mcp', { headers: h, rawBody: 'x'.repeat(1024 * 1024 + 1) })))?.status, 413);
    const note = await s.http.handle(req('POST', '/mcp', { headers: h, json: rpc('notifications/initialized', undefined, null) }));
    assert.equal(note?.status, 202);
    assert.equal(note?.body, '');
  }],
  ['refresh pelo mesmo servidor HTTP gira o token e o novo access funciona em /mcp', async () => {
    const s = setup();
    const { client, tokens } = await obtainToken(s);
    const res = await s.http.handle(req('POST', '/oauth/token', { form: { grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: client.client_id } }));
    assert.equal(res?.status, 200, res?.body);
    const next = JSON.parse(res!.body);
    assert.notEqual(next.refresh_token, tokens.refresh_token);
    const ok = await s.http.handle(req('POST', '/mcp', { headers: bearer(next.access_token), json: rpc('tools/list') }));
    assert.equal(ok?.status, 200);
    const reuse = await s.http.handle(req('POST', '/oauth/token', { form: { grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: client.client_id } }));
    assert.equal(reuse?.status, 400, 'reuso do refresh antigo é rejeitado');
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
console.log(`\ntest-well-known: ${tests.length - failed}/${tests.length} passaram`);
if (failed > 0) process.exit(1);
