// Parte 11 — Testes isolados de oauth-refresh.ts + modules/autum/email-client.ts.
// fetch e relógio mockados; nenhuma chamada de rede real. Rodar:
//   "/Users/administrador/Library/Application Support/Antigravity/bin/agy-node" src/test-email-oauth.ts

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createKeyring } from './core/crypto.ts';
import {
  InMemoryOAuthTokenStore,
  OAuthConfigError,
  REFRESH_MARGIN_MS,
  ReauthRequiredError,
  TokenRefreshError,
  createTokenManager,
  loadEmailOAuthConfig,
} from './core/oauth-refresh.ts';
import type { OAuthClientConfig } from './core/oauth-refresh.ts';
import { createEmailClient } from './modules/autum/email-client.ts';

const TOKEN_URL = 'https://login.exemplo.test/oauth2/token';
const GRAPH = 'https://graph.exemplo.test/v1.0';
const ACCOUNT = 'conta-jujuba';
const ACCESS_OLD = 'access-antigo-AAAAAAAAAAAA';
const REFRESH_OLD = 'refresh-antigo-RRRRRRRRRRRR';
const CLIENT_SECRET = 'segredo-do-cliente-SSSSSSSS';
const T0 = Date.parse('2026-12-06T12:00:00.000Z');

const postConfig: OAuthClientConfig = { tokenUrl: TOKEN_URL, clientId: 'app-autum', clientSecret: CLIENT_SECRET, clientAuth: 'client_secret_post', scope: null };

interface Call {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string | null;
}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

function harness(handler: (call: Call) => Response | Promise<Response>, config: OAuthClientConfig = postConfig) {
  const calls: Call[] = [];
  let clock = T0;
  const fetchImpl = async (url: string, init?: RequestInit): Promise<Response> => {
    const call: Call = {
      url,
      method: init?.method ?? 'GET',
      headers: Object.fromEntries(Object.entries((init?.headers ?? {}) as Record<string, string>).map(([k, v]) => [k.toLowerCase(), v])),
      body: typeof init?.body === 'string' ? init.body : null,
    };
    calls.push(call);
    return handler(call);
  };
  const store = new InMemoryOAuthTokenStore();
  const tokens = createTokenManager({
    store,
    config,
    keyring: createKeyring('v1', { v1: crypto.randomBytes(32).toString('hex') }),
    fetchImpl,
    now: () => clock,
  });
  return {
    calls,
    store,
    tokens,
    fetchImpl,
    advance(ms: number) {
      clock += ms;
    },
    tokenCalls: () => calls.filter((c) => c.url === TOKEN_URL),
  };
}

const refreshOk = (accessToken: string, refreshToken?: string) => () =>
  json(200, { access_token: accessToken, token_type: 'Bearer', expires_in: 3600, ...(refreshToken ? { refresh_token: refreshToken } : {}) });

function assertNoSecrets(value: unknown): void {
  const text = typeof value === 'string' ? value : JSON.stringify(value);
  for (const secret of [ACCESS_OLD, REFRESH_OLD, CLIENT_SECRET]) assert.ok(!text.includes(secret), 'segredo apareceu em texto exposto');
}

const tests: Array<[string, () => Promise<void>]> = [
  ['config EMAIL_OAUTH_*: ausente, parcial, http e segredo faltando', async () => {
    assert.equal(loadEmailOAuthConfig({}), null);
    assert.throws(() => loadEmailOAuthConfig({ EMAIL_OAUTH_TOKEN_URL: TOKEN_URL }), OAuthConfigError);
    assert.throws(() => loadEmailOAuthConfig({ EMAIL_OAUTH_TOKEN_URL: 'http://login.exemplo.test/t', EMAIL_OAUTH_CLIENT_ID: 'x', EMAIL_OAUTH_CLIENT_SECRET: 'y' }), OAuthConfigError);
    assert.throws(() => loadEmailOAuthConfig({ EMAIL_OAUTH_TOKEN_URL: TOKEN_URL, EMAIL_OAUTH_CLIENT_ID: 'x' }), OAuthConfigError);
    assert.throws(() => loadEmailOAuthConfig({ EMAIL_OAUTH_TOKEN_URL: TOKEN_URL, EMAIL_OAUTH_CLIENT_ID: 'x', EMAIL_OAUTH_CLIENT_AUTH: 'magica', EMAIL_OAUTH_CLIENT_SECRET: 'y' }), OAuthConfigError);
    const ok = loadEmailOAuthConfig({ EMAIL_OAUTH_TOKEN_URL: TOKEN_URL, EMAIL_OAUTH_CLIENT_ID: 'x', EMAIL_OAUTH_CLIENT_AUTH: 'none' });
    assert.equal(ok?.clientAuth, 'none');
    assert.equal(ok?.clientSecret, null);
  }],
  ['11.a tokens gravados cifrados; leitura sem renovação quando faltam > 5 min', async () => {
    const h = harness(refreshOk('novo'));
    await h.tokens.saveTokens(ACCOUNT, 'graph', { accessToken: ACCESS_OLD, refreshToken: REFRESH_OLD, expiresIn: 3600 });
    const stored = await h.store.get(ACCOUNT);
    assert.ok(stored?.accessTokenEnc.startsWith('v1:') && stored.refreshTokenEnc?.startsWith('v1:'));
    assertNoSecrets(stored);
    assert.equal(stored?.expiresAt, T0 + 3600_000);
    h.advance(3600_000 - REFRESH_MARGIN_MS - 1);
    assert.equal(await h.tokens.getValidAccessToken(ACCOUNT), ACCESS_OLD);
    assert.equal(h.calls.length, 0);
  }],
  ['11.b faltando < 5 min: renova via refresh_token (client_secret_post) e rotaciona o refresh', async () => {
    const h = harness(refreshOk('access-novo', 'refresh-novo'));
    await h.tokens.saveTokens(ACCOUNT, 'graph', { accessToken: ACCESS_OLD, refreshToken: REFRESH_OLD, expiresIn: 3600 });
    h.advance(3600_000 - REFRESH_MARGIN_MS + 1);
    assert.equal(await h.tokens.getValidAccessToken(ACCOUNT), 'access-novo');
    const [call] = h.tokenCalls();
    const form = new URLSearchParams(call.body ?? '');
    assert.equal(call.method, 'POST');
    assert.equal(call.headers['content-type'], 'application/x-www-form-urlencoded');
    assert.equal(form.get('grant_type'), 'refresh_token');
    assert.equal(form.get('refresh_token'), REFRESH_OLD);
    assert.equal(form.get('client_id'), 'app-autum');
    assert.equal(form.get('client_secret'), CLIENT_SECRET);
    const stored = await h.store.get(ACCOUNT);
    assertNoSecrets(stored);
    assert.ok(!JSON.stringify(stored).includes('refresh-novo'));
    // próxima renovação usa o refresh rotacionado
    h.advance(3600_000);
    await h.tokens.getValidAccessToken(ACCOUNT);
    assert.equal(new URLSearchParams(h.tokenCalls()[1].body ?? '').get('refresh_token'), 'refresh-novo');
  }],
  ['client_secret_basic: segredo no header Authorization, fora do corpo', async () => {
    const h = harness(refreshOk('access-novo'), { ...postConfig, clientAuth: 'client_secret_basic' });
    await h.tokens.saveTokens(ACCOUNT, 'graph', { accessToken: ACCESS_OLD, refreshToken: REFRESH_OLD, expiresIn: 60 });
    await h.tokens.getValidAccessToken(ACCOUNT);
    const [call] = h.tokenCalls();
    assert.equal(call.headers.authorization, `Basic ${Buffer.from(`app-autum:${CLIENT_SECRET}`).toString('base64')}`);
    const form = new URLSearchParams(call.body ?? '');
    assert.equal(form.get('client_secret'), null);
    assert.equal(form.get('client_id'), null);
  }],
  ['refresh sem novo refresh_token mantém o anterior', async () => {
    const h = harness(refreshOk('access-novo'));
    await h.tokens.saveTokens(ACCOUNT, 'graph', { accessToken: ACCESS_OLD, refreshToken: REFRESH_OLD, expiresIn: 60 });
    await h.tokens.getValidAccessToken(ACCOUNT);
    h.advance(3600_000);
    await h.tokens.getValidAccessToken(ACCOUNT);
    assert.equal(new URLSearchParams(h.tokenCalls()[1].body ?? '').get('refresh_token'), REFRESH_OLD);
  }],
  ['chamadas simultâneas renovam uma vez só (single-flight)', async () => {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => { release = resolve; });
    const h = harness(async () => {
      await gate;
      return refreshOk('access-novo', 'refresh-novo')();
    });
    await h.tokens.saveTokens(ACCOUNT, 'graph', { accessToken: ACCESS_OLD, refreshToken: REFRESH_OLD, expiresIn: 60 });
    const pending = [h.tokens.getValidAccessToken(ACCOUNT), h.tokens.getValidAccessToken(ACCOUNT), h.tokens.getValidAccessToken(ACCOUNT)];
    await new Promise((resolve) => setTimeout(resolve, 10));
    release();
    assert.deepEqual(await Promise.all(pending), ['access-novo', 'access-novo', 'access-novo']);
    assert.equal(h.tokenCalls().length, 1);
  }],
  ['11.d invalid_grant: marca reauth_required, lança ReauthRequiredError e não tenta de novo', async () => {
    const h = harness(() => json(400, { error: 'invalid_grant', error_description: `token ${REFRESH_OLD} revoked` }));
    await h.tokens.saveTokens(ACCOUNT, 'graph', { accessToken: ACCESS_OLD, refreshToken: REFRESH_OLD, expiresIn: 60 });
    await assert.rejects(h.tokens.getValidAccessToken(ACCOUNT), (e: unknown) => e instanceof ReauthRequiredError && !e.message.includes(REFRESH_OLD));
    const status = await h.tokens.getStatus(ACCOUNT);
    assert.equal(status.status, 'reauth_required');
    assert.equal(status.lastError, 'invalid_grant');
    await assert.rejects(h.tokens.getValidAccessToken(ACCOUNT), ReauthRequiredError);
    assert.equal(h.tokenCalls().length, 1);
    // reconectar (novo saveTokens) volta a ativo
    await h.tokens.saveTokens(ACCOUNT, 'graph', { accessToken: 'reconectado', refreshToken: 'r2', expiresIn: 3600 });
    assert.equal(await h.tokens.getValidAccessToken(ACCOUNT), 'reconectado');
  }],
  ['falha transitória: usa o token atual se ainda válido; se expirado, erro transitório sem reauth', async () => {
    const h = harness(() => json(503, { error: 'temporarily_unavailable' }));
    await h.tokens.saveTokens(ACCOUNT, 'graph', { accessToken: ACCESS_OLD, refreshToken: REFRESH_OLD, expiresIn: 120 });
    assert.equal(await h.tokens.getValidAccessToken(ACCOUNT), ACCESS_OLD);
    h.advance(121_000);
    await assert.rejects(h.tokens.getValidAccessToken(ACCOUNT), (e: unknown) => e instanceof TokenRefreshError && e.transient);
    assert.equal((await h.tokens.getStatus(ACCOUNT)).status, 'active');
  }],
  ['erro não transitório (invalid_client) não vaza segredo nem marca reauth', async () => {
    const h = harness(() => json(401, { error: 'invalid_client', error_description: `secret ${CLIENT_SECRET} errado` }));
    await h.tokens.saveTokens(ACCOUNT, 'graph', { accessToken: ACCESS_OLD, refreshToken: REFRESH_OLD, expiresIn: 1 });
    h.advance(2_000);
    await assert.rejects(h.tokens.getValidAccessToken(ACCOUNT), (e: unknown) => {
      assert.ok(e instanceof TokenRefreshError && !e.transient);
      assertNoSecrets(e.message);
      return true;
    });
    assert.equal((await h.tokens.getStatus(ACCOUNT)).status, 'active');
  }],
  ['sem refresh_token e expirado: reauth_required; conta inexistente: reauth', async () => {
    const h = harness(refreshOk('x'));
    await h.tokens.saveTokens(ACCOUNT, 'graph', { accessToken: ACCESS_OLD, expiresIn: 60 });
    await assert.rejects(h.tokens.getValidAccessToken(ACCOUNT), (e: unknown) => e instanceof ReauthRequiredError && e.reason === 'refresh_token_ausente');
    await assert.rejects(h.tokens.getValidAccessToken('outra'), (e: unknown) => e instanceof ReauthRequiredError && e.reason === 'conta_nao_conectada');
    assert.equal(h.calls.length, 0);
  }],
  ['sandbox: padrão em dev, lista/lê/envia/marca/move sem rede', async () => {
    const client = createEmailClient({ accountId: ACCOUNT, env: {} });
    assert.equal(client.transportKind, 'sandbox');
    const list = await client.listMessages({ unreadOnly: true });
    assert.ok(list.ok);
    assert.deepEqual(list.ok && list.data.map((m) => m.id), ['sbx-1']);
    const full = await client.getMessage('sbx-1');
    assert.ok(full.ok && full.data.body.includes('renovar'));
    assert.deepEqual(await client.markRead('sbx-1'), { ok: true, data: { id: 'sbx-1', isRead: true } });
    assert.ok((await client.moveMessage('sbx-2', 'archive')).ok);
    const inbox = await client.listMessages();
    assert.deepEqual(inbox.ok && inbox.data.map((m) => m.id), ['sbx-1']);
    assert.deepEqual(await client.sendMessage({ to: ['a@b.test'], subject: 'Oi', body: 'corpo' }), { ok: true, data: { sent: true } });
    const sent = await client.listMessages({ folder: 'sentitems' });
    assert.equal(sent.ok && sent.data.length, 1);
    assert.equal((await client.getMessage('nao-existe')).ok, false);
  }],
  ['produção: sem provedor ou com sandbox → not_configured (sem exceção)', async () => {
    for (const env of [{ NODE_ENV: 'production' }, { NODE_ENV: 'production', EMAIL_PROVIDER: 'sandbox' }, { EMAIL_PROVIDER: 'graph' }, { EMAIL_PROVIDER: 'pombo' }]) {
      const client = createEmailClient({ accountId: ACCOUNT, env });
      assert.equal(client.transportKind, null);
      const result = await client.listMessages();
      assert.equal(!result.ok && result.status, 'not_configured');
    }
  }],
  ['entrada inválida → invalid_input sem chamada de rede', async () => {
    const h = harness(refreshOk('x'));
    const client = createEmailClient({ accountId: ACCOUNT, env: { EMAIL_PROVIDER: 'graph', EMAIL_API_BASE_URL: GRAPH }, tokens: h.tokens, fetchImpl: h.fetchImpl });
    const bad = [
      await client.sendMessage({ to: ['sem-arroba'], subject: 's', body: 'b' }),
      await client.sendMessage({ to: [], subject: 's', body: 'b' }),
      await client.sendMessage({ to: ['a@b.test'], subject: 'linha1\r\nBcc: x@y.test', body: 'b' }),
      await client.getMessage('../../me/drive'),
      await client.listMessages({ top: 500 }),
      await client.moveMessage('ok-id', 'pasta com espaço'),
    ];
    for (const result of bad) assert.equal(!result.ok && result.status, 'invalid_input');
    assert.equal(h.calls.length, 0);
  }],
  ['graph: Bearer com token renovado, query de listagem e corpo de envio corretos', async () => {
    const h = harness((call) => {
      if (call.url === TOKEN_URL) return refreshOk('access-novo')();
      if (call.method === 'GET' && call.url.startsWith(`${GRAPH}/me/mailFolders/inbox/messages?`)) {
        return json(200, { value: [{ id: 'AAMk1', subject: 'Pedido', from: { emailAddress: { address: 'c@x.test' } }, toRecipients: [{ emailAddress: { address: 'j@x.test' } }], receivedDateTime: '2026-12-05T09:00:00Z', isRead: false, bodyPreview: 'Oi' }] });
      }
      if (call.method === 'POST' && call.url === `${GRAPH}/me/sendMail`) return new Response(null, { status: 202 });
      return json(404, { error: { code: 'ErrorItemNotFound' } });
    });
    await h.tokens.saveTokens(ACCOUNT, 'graph', { accessToken: ACCESS_OLD, refreshToken: REFRESH_OLD, expiresIn: 60 });
    const client = createEmailClient({ accountId: ACCOUNT, env: { EMAIL_PROVIDER: 'graph', EMAIL_API_BASE_URL: GRAPH }, tokens: h.tokens, fetchImpl: h.fetchImpl });
    const list = await client.listMessages({ top: 5, unreadOnly: true });
    assert.deepEqual(list, { ok: true, data: [{ id: 'AAMk1', from: 'c@x.test', to: ['j@x.test'], subject: 'Pedido', receivedAt: '2026-12-05T09:00:00Z', isRead: false, preview: 'Oi' }] });
    const listCall = h.calls.find((c) => c.url.includes('/mailFolders/'))!;
    assert.equal(listCall.headers.authorization, 'Bearer access-novo');
    const query = new URL(listCall.url).searchParams;
    assert.equal(query.get('$top'), '5');
    assert.equal(query.get('$filter'), 'isRead eq false');
    assert.ok((await client.sendMessage({ to: ['d@x.test'], subject: 'Re: Pedido', body: '<b>ok</b>', bodyType: 'html' })).ok);
    const sendCall = h.calls.find((c) => c.url.endsWith('/me/sendMail'))!;
    assert.deepEqual(JSON.parse(sendCall.body ?? '{}'), {
      message: { subject: 'Re: Pedido', body: { contentType: 'HTML', content: '<b>ok</b>' }, toRecipients: [{ emailAddress: { address: 'd@x.test' } }] },
      saveToSentItems: true,
    });
    const missing = await client.getMessage('AAMk-nao-existe');
    assert.deepEqual(missing, { ok: false, status: 'error', message: 'API de e-mail respondeu HTTP 404 (ErrorItemNotFound).' });
  }],
  ['graph: 401 força uma renovação e repete a chamada uma vez', async () => {
    let mailCalls = 0;
    const h = harness((call) => {
      if (call.url === TOKEN_URL) return refreshOk('access-renovado')();
      mailCalls += 1;
      return call.headers.authorization === 'Bearer access-renovado' ? json(200, { value: [] }) : json(401, { error: { code: 'InvalidAuthenticationToken' } });
    });
    await h.tokens.saveTokens(ACCOUNT, 'graph', { accessToken: ACCESS_OLD, refreshToken: REFRESH_OLD, expiresIn: 3600 });
    const client = createEmailClient({ accountId: ACCOUNT, env: { EMAIL_PROVIDER: 'graph', EMAIL_API_BASE_URL: GRAPH }, tokens: h.tokens, fetchImpl: h.fetchImpl });
    assert.deepEqual(await client.listMessages(), { ok: true, data: [] });
    assert.equal(mailCalls, 2);
    assert.equal(h.tokenCalls().length, 1);
  }],
  ['graph com autorização revogada: resultado reauth_required, nada lançado, processo segue', async () => {
    const h = harness((call) => (call.url === TOKEN_URL ? json(400, { error: 'invalid_grant' }) : json(500, {})));
    await h.tokens.saveTokens(ACCOUNT, 'graph', { accessToken: ACCESS_OLD, refreshToken: REFRESH_OLD, expiresIn: 30 });
    const client = createEmailClient({ accountId: ACCOUNT, env: { EMAIL_PROVIDER: 'graph', EMAIL_API_BASE_URL: GRAPH }, tokens: h.tokens, fetchImpl: h.fetchImpl });
    const first = await client.listMessages();
    assert.equal(!first.ok && first.status, 'reauth_required');
    assertNoSecrets(first);
    const second = await client.sendMessage({ to: ['a@b.test'], subject: 's', body: 'b' });
    assert.equal(!second.ok && second.status, 'reauth_required');
    assert.equal(h.calls.filter((c) => c.url.startsWith(GRAPH)).length, 0, 'API de e-mail não deve ser chamada sem token válido');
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
console.log(`\ntest-email-oauth: ${tests.length - failed}/${tests.length} passaram`);
if (failed > 0) process.exit(1);
