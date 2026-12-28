// Parte 12 — Testes isolados de src/core/auth.ts (OAuth 2.1 próprio + DCR + JWT + RBAC).
// Sem rede, sem banco, sem Google. Rodar:
//   "/Users/administrador/Library/Application Support/Antigravity/bin/agy-node" src/test-auth.ts

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  AuthConfigError,
  AuthError,
  InMemoryAuthStore,
  ROLE_ACCESS,
  TOOL_ACCESS,
  authorizeToolCall,
  canCallTool,
  createAuthConfig,
  createAuthServer,
  createToolCallGuard,
  hashPassword,
  signAccessToken,
  toolAccessLevel,
  verifyAccessToken,
  verifyPassword,
} from './core/auth.ts';
import type { AuthHttpRequest, AuthHttpResponse } from './core/auth.ts';
import { JSON_RPC_ERRORS, McpRpcException } from './core/types.ts';
import type { AuthUserContext, UserRoleName } from './core/types.ts';

const ISSUER = 'https://mcp.autum.test';
const SECRET = 'segredo-de-teste-com-mais-de-32-caracteres!!';
const REDIRECT = 'https://claude.ai/api/mcp/auth_callback';
const PASSWORD = 'senha-correta-123';

const cfg = createAuthConfig({ issuer: ISSUER, jwtSigningSecret: SECRET, nodeEnv: 'production' });

function setup() {
  let clock = Date.parse('2026-12-06T12:00:00.000Z');
  const store = new InMemoryAuthStore();
  const passwordHash = hashPassword(PASSWORD);
  const users: Array<[string, UserRoleName, 'active' | 'suspended' | 'pending']> = [
    ['admin', 'admin', 'active'],
    ['manager', 'manager', 'active'],
    ['member', 'member', 'active'],
    ['viewer', 'viewer', 'active'],
    ['suspensa', 'member', 'suspended'],
    ['pendente', 'member', 'pending'],
  ];
  for (const [name, role, status] of users) {
    store.addUser({ id: `u-${name}`, email: `${name}@autum.test`, name, role, status, passwordHash });
  }
  const server = createAuthServer(cfg, store, { now: () => clock });
  return { store, server, advance: (ms: number) => { clock += ms; }, now: () => clock };
}

function req(method: string, path: string, opts: { query?: Record<string, string>; json?: unknown; form?: Record<string, string>; headers?: Record<string, string>; rawBody?: string } = {}): AuthHttpRequest {
  const headers: Record<string, string> = { ...(opts.headers ?? {}) };
  let body = opts.rawBody ?? '';
  if (opts.json !== undefined) {
    headers['content-type'] = 'application/json';
    body = JSON.stringify(opts.json);
  } else if (opts.form) {
    headers['content-type'] = 'application/x-www-form-urlencoded';
    body = new URLSearchParams(opts.form).toString();
  }
  return { method, path, query: new URLSearchParams(opts.query ?? {}), headers, body };
}

function parse(res: AuthHttpResponse | null): any {
  assert.ok(res, 'resposta nula');
  return JSON.parse(res.body);
}

function pkce() {
  const verifier = crypto.randomBytes(32).toString('base64url');
  return { verifier, challenge: crypto.createHash('sha256').update(verifier).digest('base64url') };
}

async function registerClient(s: ReturnType<typeof setup>, extra: Record<string, unknown> = {}) {
  const res = await s.server.handle(req('POST', '/oauth/register', { json: { client_name: 'Claude', redirect_uris: [REDIRECT], ...extra } }));
  assert.equal(res?.status, 201, res?.body);
  return parse(res);
}

function authorizeQuery(clientId: string, challenge: string, extra: Record<string, string> = {}): Record<string, string> {
  return { response_type: 'code', client_id: clientId, redirect_uri: REDIRECT, code_challenge: challenge, code_challenge_method: 'S256', state: 'estado-xyz', resource: `${ISSUER}/mcp`, ...extra };
}

function requestTokenFrom(page: AuthHttpResponse): string {
  const match = /name="request_token" value="([^"]+)"/.exec(page.body);
  assert.ok(match, 'formulário sem request_token');
  return match[1].replace(/&amp;/g, '&');
}

async function login(s: ReturnType<typeof setup>, clientId: string, challenge: string, user = 'member', password = PASSWORD, action = 'approve') {
  const page = await s.server.handle(req('GET', '/oauth/authorize', { query: authorizeQuery(clientId, challenge) }));
  assert.equal(page?.status, 200);
  const res = await s.server.handle(req('POST', '/oauth/authorize', { form: { request_token: requestTokenFrom(page!), email: `${user}@autum.test`, password, action } }));
  assert.ok(res);
  return res;
}

async function fullFlow(s: ReturnType<typeof setup>, user = 'member', client?: any) {
  const c = client ?? (await registerClient(s));
  const { verifier, challenge } = pkce();
  const res = await login(s, c.client_id, challenge, user);
  assert.equal(res.status, 303);
  const location = new URL(res.headers.location);
  const code = location.searchParams.get('code')!;
  assert.ok(code);
  assert.equal(location.searchParams.get('state'), 'estado-xyz');
  assert.equal(location.searchParams.get('iss'), ISSUER);
  const tokenRes = await s.server.handle(req('POST', '/oauth/token', { form: { grant_type: 'authorization_code', code, redirect_uri: REDIRECT, code_verifier: verifier, client_id: c.client_id } }));
  return { c, verifier, challenge, code, tokenRes: tokenRes!, tokens: tokenRes!.status === 200 ? JSON.parse(tokenRes!.body) : null };
}

const ctx = (role: UserRoleName, status: 'active' | 'suspended' | 'pending' = 'active'): AuthUserContext => ({ id: 'x', email: 'x@y.test', role, status, scopes: ['mcp'] });

const tests: Array<[string, () => Promise<void>]> = [
  ['config: exige segredo >= 32, https em produção e emissor sem query', async () => {
    assert.throws(() => createAuthConfig({ issuer: ISSUER, jwtSigningSecret: 'curto' }), AuthConfigError);
    assert.throws(() => createAuthConfig({ issuer: 'http://mcp.autum.test', jwtSigningSecret: SECRET, nodeEnv: 'production' }), AuthConfigError);
    assert.throws(() => createAuthConfig({ issuer: `${ISSUER}?x=1`, jwtSigningSecret: SECRET }), AuthConfigError);
    assert.equal(createAuthConfig({ issuer: `${ISSUER}/`, jwtSigningSecret: SECRET }).resource, `${ISSUER}/mcp`);
    assert.equal(createAuthConfig({ issuer: 'http://127.0.0.1:18492', jwtSigningSecret: SECRET }).issuer, 'http://127.0.0.1:18492');
  }],
  ['senha: scrypt com sal, verifica certo/errado e rejeita senha curta', async () => {
    const h1 = hashPassword(PASSWORD);
    assert.ok(h1.startsWith('scrypt$'));
    assert.notEqual(h1, hashPassword(PASSWORD));
    assert.ok(verifyPassword(PASSWORD, h1));
    assert.ok(!verifyPassword('outra-senha-123', h1));
    assert.ok(!verifyPassword(PASSWORD, null));
    assert.ok(!verifyPassword(PASSWORD, 'lixo'));
    assert.throws(() => hashPassword('curta'), TypeError);
  }],
  ['DCR: 201 com client_id público (PKCE) e metadados RFC 7591', async () => {
    const s = setup();
    const c = await registerClient(s);
    assert.match(c.client_id, /^mcp_/);
    assert.equal(c.client_secret, undefined);
    assert.equal(c.token_endpoint_auth_method, 'none');
    assert.deepEqual(c.redirect_uris, [REDIRECT]);
    assert.deepEqual(c.grant_types, ['authorization_code', 'refresh_token']);
    assert.deepEqual(c.response_types, ['code']);
    assert.equal(typeof c.client_id_issued_at, 'number');
    const confidential = await registerClient(s, { token_endpoint_auth_method: 'client_secret_post' });
    assert.ok(confidential.client_secret.length >= 32);
    assert.equal(confidential.client_secret_expires_at, 0);
    const stored = await s.store.getClient(confidential.client_id);
    assert.ok(stored && !JSON.stringify(stored).includes(confidential.client_secret), 'segredo do cliente guardado em texto puro');
  }],
  ['DCR: rejeita metadados inválidos com os códigos da RFC 7591', async () => {
    const s = setup();
    const post = async (json: unknown) => s.server.handle(req('POST', '/oauth/register', { json }));
    for (const redirect_uris of [undefined, [], ['http://evil.test/cb'], ['https://a.test/cb#frag'], ['javascript:alert(1)'], [123], ['https://u:p@a.test/cb']]) {
      const res = await post({ client_name: 'x', redirect_uris });
      assert.equal(res?.status, 400);
      assert.equal(parse(res).error, 'invalid_redirect_uri');
    }
    assert.equal(parse(await post({ redirect_uris: [REDIRECT], grant_types: ['password'] })).error, 'invalid_client_metadata');
    assert.equal(parse(await post({ redirect_uris: [REDIRECT], grant_types: ['implicit'] })).error, 'invalid_client_metadata');
    assert.equal(parse(await post({ redirect_uris: [REDIRECT], response_types: ['token'] })).error, 'invalid_client_metadata');
    assert.equal(parse(await post({ redirect_uris: [REDIRECT], token_endpoint_auth_method: 'private_key_jwt' })).error, 'invalid_client_metadata');
    const notJson = await s.server.handle(req('POST', '/oauth/register', { rawBody: 'x=1', headers: { 'content-type': 'text/plain' } }));
    assert.equal(notJson?.status, 400);
    assert.equal((await post({ redirect_uris: ['http://127.0.0.1:33418/cb'] }))?.status, 201, 'loopback http é permitido (RFC 8252)');
    assert.equal((await s.server.handle(req('GET', '/oauth/register')))?.status, 405);
  }],
  ['authorize GET: página de login; erros de client/redirect não redirecionam', async () => {
    const s = setup();
    const c = await registerClient(s);
    const { challenge } = pkce();
    const page = await s.server.handle(req('GET', '/oauth/authorize', { query: authorizeQuery(c.client_id, challenge) }));
    assert.equal(page?.status, 200);
    assert.ok(page!.body.includes('Autorizar Claude'));
    assert.ok(page!.headers['content-security-policy'].includes("frame-ancestors 'none'"));
    assert.ok(page!.headers['content-security-policy'].includes('https://claude.ai'));
    assert.equal(page!.headers['x-frame-options'], 'DENY');
    const unknown = await s.server.handle(req('GET', '/oauth/authorize', { query: authorizeQuery('mcp_nao_existe', challenge) }));
    assert.equal(unknown?.status, 400);
    assert.ok(!unknown!.headers.location);
    const badRedirect = await s.server.handle(req('GET', '/oauth/authorize', { query: authorizeQuery(c.client_id, challenge, { redirect_uri: 'https://evil.test/cb' }) }));
    assert.equal(badRedirect?.status, 400);
    assert.ok(!badRedirect!.headers.location, 'nunca redirecionar para redirect_uri não registrado');
  }],
  ['authorize GET: PKCE ausente ou plain, response_type e resource errados voltam por redirect', async () => {
    const s = setup();
    const c = await registerClient(s);
    const { challenge } = pkce();
    const cases: Array<[Record<string, string>, string]> = [
      [{ code_challenge: '' }, 'invalid_request'],
      [{ code_challenge_method: 'plain' }, 'invalid_request'],
      [{ code_challenge: 'curto' }, 'invalid_request'],
      [{ response_type: 'token' }, 'unsupported_response_type'],
      [{ resource: 'https://outro.test/mcp' }, 'invalid_target'],
    ];
    for (const [override, error] of cases) {
      const res = await s.server.handle(req('GET', '/oauth/authorize', { query: authorizeQuery(c.client_id, challenge, override) }));
      assert.equal(res?.status, 302, JSON.stringify(override));
      const url = new URL(res!.headers.location);
      assert.equal(url.origin + url.pathname, REDIRECT);
      assert.equal(url.searchParams.get('error'), error);
      assert.equal(url.searchParams.get('state'), 'estado-xyz');
    }
  }],
  ['fluxo completo: DCR → authorize (login próprio) → token com PKCE → JWT válido', async () => {
    const s = setup();
    const { tokens, c } = await fullFlow(s, 'member');
    assert.equal(tokens.token_type, 'Bearer');
    assert.equal(tokens.expires_in, 3600);
    assert.equal(tokens.scope, 'mcp');
    assert.ok(tokens.refresh_token);
    const claims = verifyAccessToken(tokens.access_token, cfg, s.now());
    assert.equal(claims.iss, ISSUER);
    assert.equal(claims.aud, `${ISSUER}/mcp`);
    assert.equal(claims.sub, 'u-member');
    assert.equal(claims.client_id, c.client_id);
    const user = await s.server.authenticateBearer(`Bearer ${tokens.access_token}`);
    assert.deepEqual([user.id, user.email, user.role, user.status, user.scopes], ['u-member', 'member@autum.test', 'member', 'active', ['mcp']]);
    assert.ok(!tokens.access_token.includes('Google') && !JSON.stringify(tokens).includes('google'));
  }],
  ['login: senha errada, usuário inexistente e negar não geram code', async () => {
    const s = setup();
    const c = await registerClient(s);
    const { challenge } = pkce();
    const wrong = await login(s, c.client_id, challenge, 'member', 'senha-errada-123');
    assert.equal(wrong.status, 401);
    assert.ok(wrong.body.includes('E-mail ou senha inválidos'));
    assert.ok(!wrong.headers.location);
    const ghost = await login(s, c.client_id, challenge, 'fantasma');
    assert.equal(ghost.status, 401);
    const denied = await login(s, c.client_id, challenge, 'member', PASSWORD, 'deny');
    assert.equal(denied.status, 303);
    assert.equal(new URL(denied.headers.location).searchParams.get('error'), 'access_denied');
    assert.equal(new URL(denied.headers.location).searchParams.get('code'), null);
  }],
  ['login: contas suspended/pending não recebem code; 5 falhas bloqueiam por 15 min', async () => {
    const s = setup();
    const c = await registerClient(s);
    const { challenge } = pkce();
    for (const user of ['suspensa', 'pendente']) {
      const res = await login(s, c.client_id, challenge, user);
      assert.equal(res.status, 303);
      assert.equal(new URL(res.headers.location).searchParams.get('error'), 'access_denied');
    }
    for (let i = 0; i < 5; i += 1) await login(s, c.client_id, challenge, 'manager', 'errada-errada-1');
    const locked = await login(s, c.client_id, challenge, 'manager', PASSWORD);
    assert.equal(locked.status, 401);
    assert.ok(locked.body.includes('Muitas tentativas'));
    s.advance(16 * 60 * 1000);
    assert.equal((await login(s, c.client_id, challenge, 'manager', PASSWORD)).status, 303);
  }],
  ['request_token adulterado ou expirado é recusado no POST /oauth/authorize', async () => {
    const s = setup();
    const c = await registerClient(s);
    const { challenge } = pkce();
    const page = await s.server.handle(req('GET', '/oauth/authorize', { query: authorizeQuery(c.client_id, challenge) }));
    const token = requestTokenFrom(page!);
    const [payload, mac] = token.split('.');
    const forgedPayload = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(payload, 'base64url').toString()), redirectUri: 'https://evil.test/cb' })).toString('base64url');
    const post = (rt: string) => s.server.handle(req('POST', '/oauth/authorize', { form: { request_token: rt, email: 'member@autum.test', password: PASSWORD, action: 'approve' } }));
    assert.equal((await post(`${forgedPayload}.${mac}`))?.status, 400);
    assert.equal((await post('lixo'))?.status, 400);
    s.advance(11 * 60 * 1000);
    assert.equal((await post(token))?.status, 400);
  }],
  ['token: PKCE errado, redirect_uri errado, code expirado e cliente trocado → invalid_grant', async () => {
    const s = setup();
    const c = await registerClient(s);
    const other = await registerClient(s);
    const issue = async () => {
      const { verifier, challenge } = pkce();
      const res = await login(s, c.client_id, challenge);
      return { verifier, code: new URL(res.headers.location).searchParams.get('code')! };
    };
    const exchange = async (form: Record<string, string>) => s.server.handle(req('POST', '/oauth/token', { form: { grant_type: 'authorization_code', client_id: c.client_id, redirect_uri: REDIRECT, ...form } }));

    let a = await issue();
    assert.equal(parse(await exchange({ code: a.code, code_verifier: pkce().verifier })).error, 'invalid_grant');
    a = await issue();
    assert.equal(parse(await exchange({ code: a.code, code_verifier: a.verifier, redirect_uri: 'https://evil.test/cb' })).error, 'invalid_grant');
    a = await issue();
    s.advance(6 * 60 * 1000);
    assert.equal(parse(await exchange({ code: a.code, code_verifier: a.verifier })).error, 'invalid_grant');
    a = await issue();
    const stolen = await s.server.handle(req('POST', '/oauth/token', { form: { grant_type: 'authorization_code', client_id: other.client_id, redirect_uri: REDIRECT, code: a.code, code_verifier: a.verifier } }));
    assert.equal(parse(stolen).error, 'invalid_grant');
    assert.equal(parse(await exchange({ code: a.code, code_verifier: 'curto' })).error, 'invalid_grant');
  }],
  ['token: code de uso único; reuso revoga os refresh tokens gerados por ele', async () => {
    const s = setup();
    const { c, code, verifier, tokens } = await fullFlow(s, 'member');
    const again = await s.server.handle(req('POST', '/oauth/token', { form: { grant_type: 'authorization_code', client_id: c.client_id, redirect_uri: REDIRECT, code, code_verifier: verifier } }));
    assert.equal(again?.status, 400);
    assert.equal(parse(again).error, 'invalid_grant');
    const refresh = await s.server.handle(req('POST', '/oauth/token', { form: { grant_type: 'refresh_token', client_id: c.client_id, refresh_token: tokens.refresh_token } }));
    assert.equal(parse(refresh).error, 'invalid_grant', 'refresh da família do code reutilizado deve estar revogado');
  }],
  ['refresh rotativo: novo par a cada uso; reuso do antigo revoga a família inteira', async () => {
    const s = setup();
    const { c, tokens } = await fullFlow(s, 'member');
    const refresh = async (rt: string) => s.server.handle(req('POST', '/oauth/token', { form: { grant_type: 'refresh_token', client_id: c.client_id, refresh_token: rt } }));
    const second = await refresh(tokens.refresh_token);
    assert.equal(second?.status, 200);
    const t2 = parse(second);
    assert.notEqual(t2.refresh_token, tokens.refresh_token);
    assert.notEqual(t2.access_token, tokens.access_token);
    verifyAccessToken(t2.access_token, cfg, s.now());
    const replay = await refresh(tokens.refresh_token);
    assert.equal(parse(replay).error, 'invalid_grant');
    assert.equal(parse(await refresh(t2.refresh_token)).error, 'invalid_grant', 'família revogada após reuso');
  }],
  ['refresh: expirado, usuário suspenso depois e cliente diferente são recusados', async () => {
    const s = setup();
    const a = await fullFlow(s, 'manager');
    s.advance(31 * 24 * 3600 * 1000);
    const expired = await s.server.handle(req('POST', '/oauth/token', { form: { grant_type: 'refresh_token', client_id: a.c.client_id, refresh_token: a.tokens.refresh_token } }));
    assert.equal(parse(expired).error, 'invalid_grant');

    const b = await fullFlow(s, 'member');
    const user = (await s.store.getUserById('u-member'))!;
    s.store.addUser({ ...user, status: 'suspended' });
    const suspended = await s.server.handle(req('POST', '/oauth/token', { form: { grant_type: 'refresh_token', client_id: b.c.client_id, refresh_token: b.tokens.refresh_token } }));
    assert.equal(parse(suspended).error, 'invalid_grant');

    const c1 = await fullFlow(s, 'viewer');
    const other = await registerClient(s);
    const wrongClient = await s.server.handle(req('POST', '/oauth/token', { form: { grant_type: 'refresh_token', client_id: other.client_id, refresh_token: c1.tokens.refresh_token } }));
    assert.equal(parse(wrongClient).error, 'invalid_grant');
  }],
  ['cliente confidencial: client_secret_post e client_secret_basic exigem o segredo certo', async () => {
    const s = setup();
    const post = await registerClient(s, { token_endpoint_auth_method: 'client_secret_post' });
    const basic = await registerClient(s, { token_endpoint_auth_method: 'client_secret_basic' });
    const exchange = async (client: any, extraForm: Record<string, string>, headers: Record<string, string> = {}) => {
      const { verifier, challenge } = pkce();
      const res = await login(s, client.client_id, challenge);
      const code = new URL(res.headers.location).searchParams.get('code')!;
      return s.server.handle(req('POST', '/oauth/token', { form: { grant_type: 'authorization_code', redirect_uri: REDIRECT, code, code_verifier: verifier, ...extraForm }, headers }));
    };
    assert.equal((await exchange(post, { client_id: post.client_id, client_secret: post.client_secret }))?.status, 200);
    assert.equal(parse(await exchange(post, { client_id: post.client_id, client_secret: 'errado' })).error, 'invalid_client');
    assert.equal(parse(await exchange(post, { client_id: post.client_id })).error, 'invalid_client');
    const good = `Basic ${Buffer.from(`${basic.client_id}:${basic.client_secret}`).toString('base64')}`;
    assert.equal((await exchange(basic, {}, { authorization: good }))?.status, 200);
    const bad = `Basic ${Buffer.from(`${basic.client_id}:errado`).toString('base64')}`;
    const rejected = await exchange(basic, {}, { authorization: bad });
    assert.equal(rejected?.status, 401);
    assert.ok(rejected!.headers['www-authenticate']?.startsWith('Basic'));
    const publicClient = await registerClient(s);
    const withSecret = await s.server.handle(req('POST', '/oauth/token', { form: { grant_type: 'refresh_token', client_id: publicClient.client_id, client_secret: 'x', refresh_token: 'y' } }));
    assert.equal(parse(withSecret).error, 'invalid_client');
  }],
  ['token: content-type, grant_type e resource inválidos', async () => {
    const s = setup();
    const c = await registerClient(s);
    const json = await s.server.handle(req('POST', '/oauth/token', { json: { grant_type: 'authorization_code' } }));
    assert.equal(parse(json).error, 'invalid_request');
    const password = await s.server.handle(req('POST', '/oauth/token', { form: { grant_type: 'password', client_id: c.client_id, username: 'a', password: 'b' } }));
    assert.equal(parse(password).error, 'unsupported_grant_type');
    const resource = await s.server.handle(req('POST', '/oauth/token', { form: { grant_type: 'refresh_token', client_id: c.client_id, refresh_token: 'x', resource: 'https://outro.test/mcp' } }));
    assert.equal(parse(resource).error, 'invalid_target');
    const big = await s.server.handle(req('POST', '/oauth/register', { rawBody: 'x'.repeat(20_000), headers: { 'content-type': 'application/json' } }));
    assert.equal(big?.status, 413);
    assert.equal(await s.server.handle(req('GET', '/qualquer/outra')), null);
  }],
  ['respostas de token têm cache-control no-store', async () => {
    const s = setup();
    const { tokenRes } = await fullFlow(s, 'member');
    assert.equal(tokenRes.headers['cache-control'], 'no-store');
    assert.equal(tokenRes.headers.pragma, 'no-cache');
  }],
  ['JWT: assinatura, expiração, emissor, audiência e algoritmo são verificados', async () => {
    const t = Date.parse('2026-12-06T12:00:00.000Z');
    const iat = Math.floor(t / 1000);
    const base = { iss: ISSUER, aud: `${ISSUER}/mcp`, sub: 'u-admin', client_id: 'c', scope: 'mcp', iat, exp: iat + 600, jti: 'j' };
    const good = signAccessToken(base, SECRET);
    assert.equal(verifyAccessToken(good, cfg, t).sub, 'u-admin');
    const bad = (token: string, now = t) => assert.throws(() => verifyAccessToken(token, cfg, now), AuthError);
    bad(signAccessToken(base, 'outro-segredo-com-mais-de-32-caracteres!!'));
    bad(signAccessToken({ ...base, exp: iat - 1 }, SECRET));
    bad(signAccessToken({ ...base, iss: 'https://outro.test' }, SECRET));
    bad(signAccessToken({ ...base, aud: 'https://outro.test/mcp' }, SECRET));
    bad(signAccessToken({ ...base, iat: iat + 3600, exp: iat + 7200 }, SECRET));
    bad(good, t + 601_000);
    bad('a.b');
    bad(`${Buffer.from('{"alg":"none","typ":"at+jwt"}').toString('base64url')}.${good.split('.')[1]}.`);
    const swapped = good.split('.');
    swapped[1] = Buffer.from(JSON.stringify({ ...base, sub: 'u-admin', scope: 'mcp admin' })).toString('base64url');
    bad(swapped.join('.'));
  }],
  ['authenticateBearer: header ausente, token inválido e usuário removido', async () => {
    const s = setup();
    await assert.rejects(s.server.authenticateBearer(undefined), (e: unknown) => e instanceof AuthError && e.oauthError === 'invalid_request');
    await assert.rejects(s.server.authenticateBearer('Basic abc'), AuthError);
    await assert.rejects(s.server.authenticateBearer('Bearer lixo.lixo.lixo'), (e: unknown) => e instanceof AuthError && e.oauthError === 'invalid_token');
    const iat = Math.floor(s.now() / 1000);
    const ghost = signAccessToken({ iss: ISSUER, aud: `${ISSUER}/mcp`, sub: 'u-fantasma', client_id: 'c', scope: 'mcp', iat, exp: iat + 60, jti: 'j' }, SECRET);
    await assert.rejects(s.server.authenticateBearer(`Bearer ${ghost}`), AuthError);
  }],
  ['authenticateBearer reflete mudança de papel/status feita depois da emissão do token', async () => {
    const s = setup();
    const { tokens } = await fullFlow(s, 'member');
    const user = (await s.store.getUserById('u-member'))!;
    s.store.addUser({ ...user, role: 'viewer', status: 'suspended' });
    const fresh = await s.server.authenticateBearer(`Bearer ${tokens.access_token}`);
    assert.deepEqual([fresh.role, fresh.status], ['viewer', 'suspended']);
  }],
  ['RBAC: matriz completa papel × tool (admin/manager/member/viewer)', async () => {
    const expectations: Record<string, Record<UserRoleName, boolean>> = {
      get_hierarchy: { admin: true, manager: true, member: true, viewer: true },
      app_get_state: { admin: true, manager: true, member: true, viewer: true },
      open_oauth_user_manager: { admin: true, manager: true, member: true, viewer: true },
      app_start_oauth: { admin: true, manager: false, member: false, viewer: false },
      app_save_oauth_config: { admin: true, manager: false, member: false, viewer: false },
      manage_postgres_users: { admin: true, manager: false, member: false, viewer: false },
      autum_list_emails: { admin: true, manager: true, member: true, viewer: true },
      autum_ingest_email: { admin: true, manager: true, member: true, viewer: false },
      autum_query_clients_licenses: { admin: true, manager: true, member: true, viewer: true },
      autum_convert_to_resource: { admin: true, manager: true, member: true, viewer: false },
      autum_upsert_client_license: { admin: true, manager: true, member: true, viewer: false },
      delegate_operation: { admin: true, manager: true, member: true, viewer: false },
      configure_hierarchy: { admin: true, manager: false, member: false, viewer: false },
      app_configure_postgres: { admin: true, manager: false, member: false, viewer: false },
      app_create_user: { admin: true, manager: false, member: false, viewer: false },
      app_delete_user: { admin: true, manager: false, member: false, viewer: false },
    };
    for (const [tool, byRole] of Object.entries(expectations)) {
      for (const [role, allowed] of Object.entries(byRole)) {
        assert.equal(canCallTool(role as UserRoleName, tool), allowed, `${role} × ${tool}`);
      }
    }
    assert.deepEqual(Object.keys(ROLE_ACCESS).sort(), ['admin', 'manager', 'member', 'viewer']);
    for (const tool of Object.keys(TOOL_ACCESS)) assert.ok(['read', 'write', 'admin'].includes(TOOL_ACCESS[tool]));
  }],
  ['RBAC: tool desconhecida cai em admin (falha fechada); extras por módulo são respeitados', async () => {
    assert.equal(toolAccessLevel('tool_nova_sem_regra'), 'admin');
    assert.equal(canCallTool('member', 'tool_nova_sem_regra'), false);
    assert.equal(canCallTool('admin', 'tool_nova_sem_regra'), true);
    assert.equal(canCallTool('viewer', 'tool_nova', { tool_nova: 'read' }), true);
    assert.equal(canCallTool('viewer', 'delegate_operation', { delegate_operation: 'read' }), true, 'extra do módulo prevalece');
  }],
  ['guard 12.d: sem usuário → -32001; suspended/pending → -32003 antes de qualquer tool; papel insuficiente → -32003', async () => {
    const code = (fn: () => void): number => {
      try {
        fn();
      } catch (error) {
        assert.ok(error instanceof McpRpcException);
        return error.code;
      }
      return 0;
    };
    assert.equal(code(() => authorizeToolCall('get_hierarchy', null)), JSON_RPC_ERRORS.UNAUTHORIZED_ERROR);
    assert.equal(code(() => authorizeToolCall('get_hierarchy', undefined)), JSON_RPC_ERRORS.UNAUTHORIZED_ERROR);
    for (const status of ['suspended', 'pending'] as const) {
      for (const tool of ['get_hierarchy', 'delegate_operation', 'configure_hierarchy']) {
        assert.equal(code(() => authorizeToolCall(tool, ctx('admin', status))), JSON_RPC_ERRORS.FORBIDDEN_ERROR, `${status} × ${tool}`);
      }
    }
    assert.equal(code(() => authorizeToolCall('configure_hierarchy', ctx('manager'))), JSON_RPC_ERRORS.FORBIDDEN_ERROR);
    assert.equal(code(() => authorizeToolCall('delegate_operation', ctx('viewer'))), JSON_RPC_ERRORS.FORBIDDEN_ERROR);
    assert.equal(code(() => authorizeToolCall('delegate_operation', ctx('member'))), 0);
    assert.equal(code(() => authorizeToolCall('configure_hierarchy', ctx('admin'))), 0);
    assert.equal(code(() => createToolCallGuard({ x_tool: 'read' })('x_tool', ctx('viewer'))), 0);
  }],
  ['guard encaixa em McpRouterOptions.authorizeToolCall (assinatura aceita pelo roteador da Parte 2)', async () => {
    const { createMcpRouter } = await import('./core/mcp-router.ts');
    const audits: Array<{ toolName: string; status: string }> = [];
    const router = createMcpRouter({
      serverName: 't',
      serverVersion: '1',
      coreTools: () => [{ name: 'delegate_operation', description: 'x', inputSchema: { type: 'object' } }],
      handleCoreToolCall: async () => ({ content: [{ type: 'text', text: 'ok' }] }),
      authorizeToolCall,
      onAuditToolCall: (entry) => { audits.push({ toolName: entry.toolName, status: entry.status }); },
    });
    const call = (user: AuthUserContext | null) =>
      router.dispatch({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'delegate_operation', arguments: {} } }, { authUser: user });
    const okOutcome: any = await call(ctx('member'));
    assert.equal(okOutcome.body.result.content[0].text, 'ok');
    // O roteador converte a exceção do guard em resposta JSON-RPC de erro (HTTP 200 com `error`).
    for (const blocked of [ctx('member', 'suspended'), ctx('member', 'pending'), ctx('viewer')]) {
      const outcome: any = await call(blocked);
      assert.equal(outcome.body.error.code, JSON_RPC_ERRORS.FORBIDDEN_ERROR);
      assert.equal(outcome.body.result, undefined, 'tool não pode ter executado');
    }
    assert.deepEqual(audits.map((a) => a.status), ['ok', 'denied', 'denied', 'denied']);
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
console.log(`\ntest-auth: ${tests.length - failed}/${tests.length} passaram`);
if (failed > 0) process.exit(1);
