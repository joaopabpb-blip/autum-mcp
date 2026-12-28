import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { hashPassword, toolAccessLevel } from './core/auth.ts';
import { JSON_RPC_ERRORS } from './core/types.ts';

function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (addr && typeof addr === 'object') {
        const port = addr.port;
        srv.close(() => resolve(port));
      } else {
        srv.close(() => reject(new Error('Falha ao alocar porta livre.')));
      }
    });
    srv.on('error', reject);
  });
}

async function waitForHealth(baseUrl: string, timeoutMs = 8000): Promise<void> {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    try {
      const resp = await fetch(`${baseUrl}/health`);
      if (resp.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Servidor integrado não respondeu em ${baseUrl}/health após ${timeoutMs}ms`);
}

async function completeOAuth21PkceLogin(opts: {
  baseUrl: string;
  email: string;
  password: string;
  redirectUri: string;
  clientId: string;
}): Promise<{ accessToken: string; refreshToken: string }> {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const state = crypto.randomBytes(12).toString('base64url');

  const authUrl = new URL(`${opts.baseUrl}/oauth/authorize`);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('client_id', opts.clientId);
  authUrl.searchParams.set('redirect_uri', opts.redirectUri);
  authUrl.searchParams.set('code_challenge', challenge);
  authUrl.searchParams.set('code_challenge_method', 'S256');
  authUrl.searchParams.set('state', state);
  authUrl.searchParams.set('scope', 'mcp');

  const getResp = await fetch(authUrl.toString());
  assert.equal(getResp.status, 200, 'GET /oauth/authorize deve renderizar tela de login');
  const html = await getResp.text();
  const reqTokenMatch = /name="request_token"\s+value="([^"]+)"/.exec(html);
  assert.ok(reqTokenMatch?.[1], 'request_token ausente no formulário de /oauth/authorize');

  const form = new URLSearchParams({
    request_token: reqTokenMatch[1],
    email: opts.email,
    password: opts.password,
    action: 'approve',
  });
  const postResp = await fetch(`${opts.baseUrl}/oauth/authorize`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: form.toString(),
    redirect: 'manual',
  });
  assert.equal(postResp.status, 303, 'POST /oauth/authorize deve redirecionar com código');
  const loc = postResp.headers.get('location') || '';
  const locUrl = new URL(loc);
  const code = locUrl.searchParams.get('code');
  assert.ok(code, 'Authorization code ausente no redirect');
  assert.equal(locUrl.searchParams.get('state'), state);

  const tokenForm = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: opts.redirectUri,
    client_id: opts.clientId,
    code_verifier: verifier,
  });
  const tokenResp = await fetch(`${opts.baseUrl}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: tokenForm.toString(),
  });
  assert.equal(tokenResp.status, 200, 'POST /oauth/token deve emitir access_token JWT');
  const tokenJson = (await tokenResp.json()) as Record<string, unknown>;
  assert.equal(tokenJson.token_type, 'Bearer');
  assert.ok(typeof tokenJson.access_token === 'string' && tokenJson.access_token.includes('.'));
  assert.ok(typeof tokenJson.refresh_token === 'string' && tokenJson.refresh_token.length > 10);

  return {
    accessToken: tokenJson.access_token,
    refreshToken: tokenJson.refresh_token,
  };
}

async function rpc(
  baseUrl: string,
  token: string,
  id: number,
  method: string,
  params?: Record<string, unknown>,
  sessionId?: string,
) {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${token}`,
  };
  if (sessionId) headers['Mcp-Session-Id'] = sessionId;

  const resp = await fetch(`${baseUrl}/mcp`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
  });
  assert.equal(resp.status, 200, `Esperado HTTP 200 em ${method}, recebeu ${resp.status}`);
  const nextSession = resp.headers.get('mcp-session-id') || undefined;
  const payload = (await resp.json()) as {
    jsonrpc: string;
    id: number;
    result?: Record<string, unknown>;
    error?: { code: number; message: string };
  };
  return { payload, sessionId: nextSession };
}

async function testIntegratedDevFlow(): Promise<void> {
  const tmpData = fs.mkdtempSync(path.join(os.tmpdir(), 'autum-integrated-dev-'));
  const port = await getFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const serverPath = path.resolve(import.meta.dirname, 'server.ts');

  const child = spawn(process.execPath, [serverPath, `--data_dir=${tmpData}`, '--http-only'], {
    env: {
      ...process.env,
      NODE_ENV: 'development',
      HOST: '127.0.0.1',
      PORT: String(port),
      MCP_DEV_PASSWORD: 'autum-dev-admin-2026',
      JWT_SIGNING_SECRET: 'test-integrated-jwt-signing-secret-32chars!',
      ENCRYPTION_KEY: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  let stderrLog = '';
  child.stderr.on('data', (c) => {
    stderrLog += c.toString();
  });

  try {
    await waitForHealth(baseUrl);

    // 1. POST /mcp sem token -> 401 + WWW-Authenticate com resource_metadata
    const unauth = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' }),
    });
    assert.equal(unauth.status, 401);
    const wwwAuth = unauth.headers.get('www-authenticate') || '';
    assert.ok(
      wwwAuth.includes(`resource_metadata="${baseUrl}/.well-known/oauth-protected-resource"`),
      `WWW-Authenticate inesperado: ${wwwAuth}`,
    );
    console.log('✓ 401 + WWW-Authenticate com resource_metadata ok');

    // 2. Discovery RFC 9728 e RFC 8414
    const prResp = await fetch(`${baseUrl}/.well-known/oauth-protected-resource`);
    assert.equal(prResp.status, 200);
    const prJson = (await prResp.json()) as Record<string, unknown>;
    assert.equal(prJson.resource, `${baseUrl}/mcp`);

    const asResp = await fetch(`${baseUrl}/.well-known/oauth-authorization-server`);
    assert.equal(asResp.status, 200);
    const asJson = (await asResp.json()) as Record<string, unknown>;
    assert.equal(asJson.registration_endpoint, `${baseUrl}/oauth/register`);
    assert.deepEqual(asJson.code_challenge_methods_supported, ['S256']);
    console.log('✓ .well-known RFC 9728 e RFC 8414 ok');

    // 3. Dynamic Client Registration (DCR RFC 7591) + Login OAuth 2.1 admin (ana.silva@empresa.dev)
    const redirectUri = 'http://127.0.0.1:49999/claude/callback';
    const dcrResp = await fetch(`${baseUrl}/oauth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: 'Claude Remote Test Client',
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: 'none',
      }),
    });
    assert.equal(dcrResp.status, 201);
    const dcrJson = (await dcrResp.json()) as { client_id: string };
    assert.ok(dcrJson.client_id.startsWith('mcp_'));

    const adminTokens = await completeOAuth21PkceLogin({
      baseUrl,
      email: 'ana.silva@empresa.dev',
      password: 'autum-dev-admin-2026',
      redirectUri,
      clientId: dcrJson.client_id,
    });
    console.log('✓ DCR + OAuth 2.1 PKCE S256 (zero Google Auth) ok');

    // 4. Initialize + Mcp-Session-Id + tools/list + ConvertedResource hierárquico + UI mascarada
    const initCall = await rpc(baseUrl, adminTokens.accessToken, 1, 'initialize', {
      protocolVersion: '2025-03-26',
    });
    assert.ok(initCall.sessionId, 'Esperado Mcp-Session-Id no initialize');
    const sessionId = initCall.sessionId;

    const toolsCall = await rpc(baseUrl, adminTokens.accessToken, 2, 'tools/list', {}, sessionId);
    const toolNames = ((toolsCall.payload.result?.tools as Array<{ name: string }>) || []).map(
      (t) => t.name,
    );
    for (const expected of [
      'autum_list_emails',
      'autum_ingest_email',
      'autum_convert_to_resource',
      'autum_query_clients_licenses',
      'autum_upsert_client_license',
      'get_hierarchy',
      'configure_hierarchy',
      'delegate_operation',
    ]) {
      assert.ok(toolNames.includes(expected), `Tool ausente em tools/list: ${expected}`);
    }

    const convertCall = await rpc(
      baseUrl,
      adminTokens.accessToken,
      3,
      'tools/call',
      {
        name: 'autum_convert_to_resource',
        arguments: {
          resource_uri: 'autum://resource/contrato-jujuba',
          text: [
            '# Contrato Jujuba Sensei',
            'Cliente: Jujuba Sensei',
            'Cidade: Belo Horizonte',
            'Produto: Autum Enterprise',
            'Licenca_ativa: sim',
            'Valor_brl: R$ 2.490,50',
            'Tags: vip, cloud',
            '',
            'Contrato operacional na Hostinger.',
            '',
            '## Entregaveis',
            '- Endpoint /mcp com OAuth 2.1',
            '- Backup diario cifrado',
          ].join('\n'),
        },
      },
      sessionId,
    );
    assert.equal(Boolean(convertCall.payload.result?.isError), false);
    const sc = convertCall.payload.result?.structuredContent as {
      hierarchicalResource: {
        title: string;
        sections: Array<{
          level: number;
          items: string[];
          paragraphs: string[];
          attributes?: Record<string, unknown>;
        }>;
      };
      schema: { title: string; $schema: string };
    };
    assert.equal(sc.hierarchicalResource.sections.length, 2);
    assert.equal(sc.hierarchicalResource.sections[0].level, 1);
    assert.equal(sc.hierarchicalResource.sections[0].attributes?.cliente, 'Jujuba Sensei');
    assert.equal(sc.hierarchicalResource.sections[0].attributes?.valor_brl, 2490.5);
    assert.equal(sc.hierarchicalResource.sections[1].level, 2);
    assert.equal(sc.hierarchicalResource.sections[1].items.length, 2);
    assert.equal(sc.schema.title, 'ConvertedResource');

    // Leitura direta via resources/read
    const readRes = await rpc(
      baseUrl,
      adminTokens.accessToken,
      4,
      'resources/read',
      { uri: 'autum://resource/contrato-jujuba' },
      sessionId,
    );
    const contents = readRes.payload.result?.contents as Array<{ text: string }>;
    assert.ok(contents?.[0]?.text.includes('Jujuba Sensei'));

    // Verificar mascaramento de tokens na lista de usuários
    const mgrCall = await rpc(
      baseUrl,
      adminTokens.accessToken,
      5,
      'tools/call',
      { name: 'open_oauth_user_manager', arguments: {} },
      sessionId,
    );
    const users = (mgrCall.payload.result?.structuredContent as { users: Array<Record<string, unknown>> })
      .users;
    for (const u of users) {
      assert.equal('access_token_preview' in u, false, 'coluna crua do token não sai do servidor');
      const preview = String(u.tokenStatus ?? '');
      assert.ok(
        ['Token ativo', 'Expirado', 'Sem token'].includes(preview),
        `Preview de token não mascarado: ${preview}`,
      );
      assert.equal(preview.includes('eyJ'), false);
      assert.equal(preview.includes('ya29'), false);
      assert.equal(preview.includes('gho_'), false);
    }
    console.log('✓ ConvertedResource hierárquico, resources/read e mascaramento JWT ok');

    // 5. Teste RBAC real com usuário viewer
    const viewerEmail = 'viewer.rbac@autum.com.br';
    const viewerPass = 'viewer-rbac-senha-2026';
    await rpc(
      baseUrl,
      adminTokens.accessToken,
      6,
      'tools/call',
      {
        name: 'app_create_user',
        arguments: {
          email: viewerEmail,
          name: 'Viewer RBAC',
          role: 'viewer',
          status: 'active',
        },
      },
      sessionId,
    );
    const sqliteFile = path.join(tmpData, 'pg_sandbox.sqlite');
    const sqlite = new DatabaseSync(sqliteFile);
    sqlite
      .prepare('UPDATE oauth_users SET password_hash = ? WHERE LOWER(email) = ?')
      .run(hashPassword(viewerPass), viewerEmail);

    const viewerTokens = await completeOAuth21PkceLogin({
      baseUrl,
      email: viewerEmail,
      password: viewerPass,
      redirectUri,
      clientId: dcrJson.client_id,
    });

    const viewerAllowed = await rpc(baseUrl, viewerTokens.accessToken, 7, 'tools/call', {
      name: 'get_hierarchy',
      arguments: {},
    });
    assert.equal(Boolean(viewerAllowed.payload.error), false);

    const viewerBlockedSql = await rpc(baseUrl, viewerTokens.accessToken, 8, 'tools/call', {
      name: 'app_configure_postgres',
      arguments: { useSandbox: true },
    });
    assert.equal(viewerBlockedSql.payload.error?.code, JSON_RPC_ERRORS.FORBIDDEN_ERROR);

    const viewerBlockedWrite = await rpc(baseUrl, viewerTokens.accessToken, 9, 'tools/call', {
      name: 'autum_upsert_client_license',
      arguments: { cliente: 'X', produto: 'Y' },
    });
    assert.equal(viewerBlockedWrite.payload.error?.code, JSON_RPC_ERRORS.FORBIDDEN_ERROR);

    // F3 — ingestão de e-mail é escrita: viewer lista, mas não grava; admin grava.
    const ingestArgs = { id: 'mail_rbac_001', sender: 'contato@cliente.test', subject: 'Teste RBAC', body: 'Cliente: X' };
    const viewerIngest = await rpc(baseUrl, viewerTokens.accessToken, 90, 'tools/call', {
      name: 'autum_ingest_email',
      arguments: ingestArgs,
    });
    assert.equal(viewerIngest.payload.error?.code, JSON_RPC_ERRORS.FORBIDDEN_ERROR, 'viewer não pode ingerir e-mail');
    const viewerList = await rpc(baseUrl, viewerTokens.accessToken, 91, 'tools/call', {
      name: 'autum_list_emails',
      arguments: {},
    });
    assert.equal(Boolean(viewerList.payload.error), false, 'viewer pode listar e-mails');
    const adminIngest = await rpc(baseUrl, adminTokens.accessToken, 92, 'tools/call', {
      name: 'autum_ingest_email',
      arguments: ingestArgs,
    });
    assert.equal(Boolean(adminIngest.payload.error), false, 'admin ingere e-mail');
    console.log('✓ RBAC bloqueando viewer em escrita/SQL admin e ingestão de e-mail (-32003) ok');

    // Parte 5 — painel: viewer não recebe dados de SQL; A > B sem apiKey; recibo OAuth sem pedaço de code/token
    const viewerState = await rpc(baseUrl, viewerTokens.accessToken, 10, 'tools/call', {
      name: 'app_get_state',
      arguments: {},
    });
    const vs = viewerState.payload.result?.structuredContent as Record<string, any>;
    assert.equal(vs.publicServiceState.sqlAdminAllowed, false);
    for (const k of ['schemaDdl', 'sqlHistory', 'maskedConnectionString', 'lastError']) {
      assert.equal(k in vs.dbStatus, false, `viewer recebeu dbStatus.${k}`);
    }
    assert.ok('hierarchyStatus' in vs);
    // apiKeyConfigured (booleano do .env em publicServiceState) é permitido; campo apiKey não.
    assert.equal(/"apiKey"\s*:/.test(JSON.stringify(vs)), false);
    // Parte 6.b — sessão OAuth global e config do provedor só para quem opera o painel; usuário por lista fechada.
    assert.equal(vs.oauthSession, null, 'viewer não recebe a sessão OAuth global do painel');
    assert.equal(vs.oauthConfig, null, 'viewer não recebe a config do provedor OAuth');
    const publicUserKeys = ['createdAt', 'email', 'id', 'lastLoginAt', 'name', 'provider', 'role', 'scopes', 'status', 'tokenStatus'];
    for (const u of vs.users) assert.deepEqual(Object.keys(u).sort(), publicUserKeys);

    const inline = await rpc(baseUrl, adminTokens.accessToken, 11, 'tools/call', {
      name: 'app_complete_inline_oauth',
      arguments: { email: 'parte5@autum.com.br', name: 'Parte Cinco', role: 'member' },
    });
    const inlineText = JSON.stringify(inline.payload.result?.structuredContent ?? {});
    const receipt = (inline.payload.result?.structuredContent as any)?.oauthSession?.receipt;
    assert.equal(receipt?.tokenStatus, 'Token ativo');
    assert.equal(receipt?.storageLabel, 'SQLite local (sandbox de desenvolvimento)');
    assert.equal(/mcp_oauth_|ac_[A-Za-z0-9_-]{6}|tokenPreview|authorizationCode/.test(inlineText), false, 'recibo vazou code/token');
    const inlineNotice = String((inline.payload.result?.structuredContent as any)?.notice ?? '');
    assert.ok(inlineNotice.endsWith(`salvo no ${receipt.storageLabel}.`), `aviso do painel e recibo divergem: ${inlineNotice}`);
    assert.deepEqual(Object.keys(receipt.user).sort(), publicUserKeys, 'usuário do recibo também por lista fechada');

    // Parte 6.a — viewer abre o painel (leitura), mas a aba OAuth pedida vira users.
    const viewerOpen = await rpc(baseUrl, viewerTokens.accessToken, 13, 'tools/call', {
      name: 'open_oauth_user_manager',
      arguments: { tab: 'oauth' },
    });
    assert.equal(Boolean(viewerOpen.payload.error), false, 'viewer abre o painel em modo leitura');
    assert.equal((viewerOpen.payload.result?.structuredContent as any)?.activeTab, 'users');

    // Parte 6.a — toda tool registrada que a tabela RBAC marca admin recusa viewer antes de executar.
    const listed = await rpc(baseUrl, adminTokens.accessToken, 14, 'tools/list', {});
    const adminOnly = ((listed.payload.result?.tools ?? []) as Array<{ name: string }>)
      .map((t) => t.name)
      .filter((n) => toolAccessLevel(n) === 'admin');
    for (const must of ['app_configure_postgres', 'app_save_oauth_config', 'app_delete_user', 'app_complete_inline_oauth', 'configure_hierarchy', 'manage_postgres_users']) {
      assert.ok(adminOnly.includes(must), `${must} deveria estar listada como admin`);
    }
    let rpcId = 100;
    for (const name of adminOnly) {
      const denied = await rpc(baseUrl, viewerTokens.accessToken, rpcId++, 'tools/call', { name, arguments: {} });
      assert.equal(denied.payload.error?.code, JSON_RPC_ERRORS.FORBIDDEN_ERROR, `viewer executou ${name}`);
    }
    console.log(`✓ Parte 6: ${adminOnly.length} tools admin recusam viewer; sessão/config OAuth e campos extras fora do payload`);
    const adminState = await rpc(baseUrl, adminTokens.accessToken, 12, 'tools/call', { name: 'app_get_state', arguments: {} });
    assert.equal((adminState.payload.result?.structuredContent as any).publicServiceState.sqlAdminAllowed, true);
    console.log('✓ Parte 5: painel sem SQL para viewer, A > B sem apiKey, recibo OAuth só com status');

    // 6. Verificar tabela audit_logs no SQLite real (ok + denied, zero JWT/senha)
    const auditRows = sqlite
      .prepare('SELECT tool_name, status, summary, user_email FROM audit_logs')
      .all() as Array<Record<string, unknown>>;
    sqlite.close();
    assert.ok(
      auditRows.some((r) => r.tool_name === 'autum_convert_to_resource' && r.status === 'ok'),
      'audit_logs deve registrar execução ok',
    );
    assert.ok(
      auditRows.some(
        (r) =>
          r.tool_name === 'app_configure_postgres' &&
          r.status === 'denied' &&
          r.user_email === viewerEmail,
      ),
      'audit_logs deve registrar bloqueio denied',
    );
    assert.ok(
      auditRows.some((r) => r.tool_name === 'autum_ingest_email' && r.status === 'denied' && r.user_email === viewerEmail),
      'audit_logs deve registrar ingestão negada ao viewer',
    );
    assert.ok(
      auditRows.some((r) => r.tool_name === 'autum_ingest_email' && r.status === 'ok'),
      'audit_logs deve registrar ingestão ok',
    );
    for (const row of auditRows) {
      const s = JSON.stringify(row);
      assert.equal(s.includes(adminTokens.accessToken), false);
      assert.equal(s.includes(viewerPass), false);
    }
    console.log(`✓ audit_logs reais gravados e sanitizados (${auditRows.length} entradas)`);
  } catch (err) {
    console.error('Server stderr (dev):\n', stderrLog);
    throw err;
  } finally {
    child.kill('SIGTERM');
    fs.rmSync(tmpData, { recursive: true, force: true });
  }
}

async function testProductionRejectsStaticBearer(): Promise<void> {
  const tmpData = fs.mkdtempSync(path.join(os.tmpdir(), 'autum-integrated-prod-'));
  const port = await getFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const serverPath = path.resolve(import.meta.dirname, 'server.ts');

  const child = spawn(process.execPath, [serverPath, `--data_dir=${tmpData}`, '--http-only'], {
    env: {
      ...process.env,
      NODE_ENV: 'production',
      HOST: '127.0.0.1',
      PORT: String(port),
      DATABASE_URL: 'postgres://127.0.0.1:59999/db_autum',
      // Sem Postgres no Mac: libera o fallback só neste teste (produção real sai com erro).
      DATABASE_SANDBOX_FALLBACK: 'allow',
      MCP_PUBLIC_BASE_URL: 'https://mcp.autum.com.br',
      OAUTH_REDIRECT_URI: 'https://mcp.autum.com.br/oauth/callback',
      ENCRYPTION_KEY: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      JWT_SIGNING_SECRET: 'prod-jwt-signing-secret-with-more-than-32-chars!',
      MCP_BEARER_TOKEN: 'static-token-must-be-rejected-in-prod',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  let stderrLog = '';
  child.stderr.on('data', (c) => {
    stderrLog += c.toString();
  });

  try {
    await waitForHealth(baseUrl);

    const staticResp = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer static-token-must-be-rejected-in-prod',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    });
    assert.equal(staticResp.status, 401, 'MCP_BEARER_TOKEN estático deve ser rejeitado em produção');

    const demoStartResp = await fetch(`${baseUrl}/oauth/start`);
    assert.equal(demoStartResp.status, 404, '/oauth/start demo deve ficar desabilitado em produção');
    console.log('✓ Produção rejeita MCP_BEARER_TOKEN estático (401) e desativa demo (404)');
  } catch (err) {
    console.error('Server stderr (prod):\n', stderrLog);
    throw err;
  } finally {
    child.kill('SIGTERM');
    fs.rmSync(tmpData, { recursive: true, force: true });
  }
}

async function main(): Promise<void> {
  await testIntegratedDevFlow();
  await testProductionRejectsStaticBearer();
  console.log('\nALL INTEGRATED SERVER TESTS PASSED!');
}

void main();
