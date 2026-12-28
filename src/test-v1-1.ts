// Suíte completa da v1.1:
//   1. Controlador seguro de banco externo (ext_db_*): anti-auto-conexão, cifra AES-256-GCM, lexer SQL read-only,
//      SET LOCAL TRANSACTION READ ONLY + statement_timeout no Postgres, mutações estruturadas com WHERE obrigatório,
//      bloqueio de sandbox externo em produção e isolamento de tabelas internas.
//   2. Multi-usuário OAuth 2.1: criação de usuário com senha, login PKCE real de segundo usuário (member),
//      troca de senha (set_password / app_set_user_password) com revogação imediata de refresh_token antigo.
//   3. Conector real de e-mail OAuth 2.0: autum_connect_email_account (tokens cifrados em oauth_provider_tokens),
//      autum_email_account_status, autum_sync_inbox_emails (ingestão automática) e autum_send_email.
//   4. Hardens v1.1: trava de app_configure_postgres / sandbox interno em produção, clearClientSecret,
//      rotas /docs e /configure (HTML + JSON), docker-compose.phase2.yml e migrate-to-vps.sh ("passo 2").

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { redactAuditPayload, summarizeToolCall } from './core/audit.ts';
import { createKeyring } from './core/crypto.ts';
import {
  InMemoryExternalDbStore,
  assertNotInternalDatabase,
  createExternalDbManager,
  validateReadOnlySql,
} from './core/external-db.ts';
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
      const resp = await fetch(`${baseUrl}/healthz`);
      if (resp.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Servidor v1.1 não respondeu em ${baseUrl}/healthz após ${timeoutMs}ms`);
}

async function completePkceLogin(opts: {
  baseUrl: string;
  email: string;
  password: string;
  redirectUri: string;
  clientId: string;
}): Promise<{ status: number; accessToken?: string; refreshToken?: string }> {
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
  assert.equal(getResp.status, 200);
  const html = await getResp.text();
  const reqTokenMatch = /name="request_token"\s+value="([^"]+)"/.exec(html);
  assert.ok(reqTokenMatch?.[1], 'request_token ausente');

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
  if (postResp.status !== 303) {
    return { status: postResp.status };
  }
  const code = new URL(postResp.headers.get('location') || '').searchParams.get('code') || '';
  const tokenResp = await fetch(`${opts.baseUrl}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: opts.redirectUri,
      client_id: opts.clientId,
      code_verifier: verifier,
    }).toString(),
  });
  const tokenJson = (await tokenResp.json()) as Record<string, string>;
  return {
    status: tokenResp.status,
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
  assert.equal(resp.status, 200);
  const payload = (await resp.json()) as {
    result?: Record<string, any>;
    error?: { code: number; message: string };
  };
  return { payload, sessionId: resp.headers.get('mcp-session-id') || undefined };
}

async function testExternalDbUnitAndGuards(): Promise<void> {
  // 1. Lexer SQL somente-leitura: aceita SELECT/WITH/EXPLAIN seguros e literais contendo palavras proibidas;
  //    rejeita multi-statement, DML, DDL, funções administrativas e tabelas internas.
  assert.equal(
    validateReadOnlySql("  -- comentário com DROP TABLE x\nSELECT id, 'DELETE FROM y; DROP TABLE z' AS txt FROM clientes WHERE ativo = $1; "),
    "-- comentário com DROP TABLE x\nSELECT id, 'DELETE FROM y; DROP TABLE z' AS txt FROM clientes WHERE ativo = $1",
  );
  assert.ok(validateReadOnlySql('WITH ativos AS (SELECT id FROM clientes) SELECT * FROM ativos'));
  assert.ok(validateReadOnlySql('EXPLAIN SELECT * FROM pedidos WHERE id = $1'));

  for (const forbidden of [
    '',
    'SELECT 1; SELECT 2',
    'SELECT 1; DROP TABLE clientes',
    'INSERT INTO clientes (id) VALUES (1)',
    'UPDATE clientes SET nome = $1',
    'DELETE FROM clientes',
    'DROP TABLE clientes',
    'TRUNCATE clientes',
    'WITH x AS (DELETE FROM clientes RETURNING *) SELECT * FROM x',
    'EXPLAIN ANALYZE SELECT * FROM clientes',
    'SELECT pg_sleep(10)',
    "SELECT pg_read_file('/etc/passwd')",
    'SELECT * FROM oauth_users',
    'SELECT * FROM "audit_logs"',
    'SELECT * FROM pg_catalog.pg_authid',
    'SELECT $$bloco$$',
    "SELECT 'literal sem fechar",
    "SELECT E'foo\\'', pg_read_file('/etc/passwd') --'",
    "SELECT U&'\\0044ROP'",
  ]) {
    assert.throws(() => validateReadOnlySql(forbidden), `Deveria bloquear SQL: ${forbidden}`);
  }

  // 2. Bloqueio anti-auto-conexão (mesmo host/porta/database, inclusive localhost <-> 127.0.0.1)
  assert.throws(
    () =>
      assertNotInternalDatabase('postgresql://outro:123@127.0.0.1:5432/autum_mcp', [
        'postgres://autum:segredo@localhost:5432/autum_mcp',
      ]),
    /próprio banco interno/,
  );
  assert.doesNotThrow(() =>
    assertNotInternalDatabase('postgresql://cliente:123@127.0.0.1:5432/erp_cliente', [
      'postgres://autum:segredo@localhost:5432/autum_mcp',
    ]),
  );

  // 3. Motor PostgreSQL externo (driver falso) + produção bloqueando sandbox e exigindo TLS próprio
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ext-db-unit-'));
  try {
    const store = new InMemoryExternalDbStore();
    const keyring = createKeyring('v1', {
      v1: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
    });
    const pgCalls: Array<{ text: string; params: unknown[]; inTx: boolean }> = [];

    const fakePgFactory = () => ({
      unsafe: async (text: string, params: unknown[] = []) => {
        pgCalls.push({ text, params, inTx: false });
        if (text.includes('SELECT 1 AS ok')) return [{ ok: 1 }];
        if (text.includes('FROM information_schema.tables')) {
          return [
            { table_schema: 'public', table_name: 'pedidos', table_type: 'BASE TABLE' },
            { table_schema: 'public', table_name: 'oauth_users', table_type: 'BASE TABLE' }, // deve ser filtrada
          ];
        }
        if (text.includes('FROM information_schema.columns')) {
          return [
            { column_name: 'id', data_type: 'integer', is_nullable: 'NO', column_default: null },
            { column_name: 'valor', data_type: 'numeric', is_nullable: 'YES', column_default: '0' },
          ];
        }
        if (text.includes('FROM information_schema.table_constraints')) return [{ column_name: 'id' }];
        if (text.includes('FROM pg_indexes')) return [];
        return [];
      },
      begin: async (fn: (tx: any) => Promise<unknown>) =>
        fn({
          unsafe: async (text: string, params: unknown[] = []) => {
            pgCalls.push({ text, params, inTx: true });
            if (text.startsWith('SELECT')) {
              return [{ id: 1 }, { id: 2 }, { id: 3 }];
            }
            if (text.startsWith('UPDATE') || text.startsWith('DELETE') || text.startsWith('INSERT')) {
              return [{ id: 1 }];
            }
            return [];
          },
        }),
      end: async () => {},
    });

    const prodMgr = createExternalDbManager({
      store,
      dataDir: tmpDir,
      keyring,
      pgFactory: fakePgFactory,
      env: {
        NODE_ENV: 'production',
        DATABASE_URL: 'postgresql://autum:intpass@postgres:5432/autum_mcp?sslmode=disable',
        // Mesmo com DATABASE_ALLOW_PLAINTEXT=true no banco interno Docker, o externo remoto sem TLS DEVE falhar!
        DATABASE_ALLOW_PLAINTEXT: 'true',
      },
      getInternalDatabaseUrls: () => ['postgresql://autum:intpass@postgres:5432/autum_mcp'],
    });

    const adminUser = {
      id: 'u1',
      email: 'admin@autum.test',
      role: 'admin' as const,
      status: 'active' as const,
      scopes: ['mcp'],
    };

    await assert.rejects(
      () => prodMgr.handleToolCall('ext_db_configure', { action: 'connect_sandbox' }, adminUser),
      /connect_sandbox não é permitido em produção/,
    );
    await assert.rejects(
      () =>
        prodMgr.handleToolCall(
          'ext_db_configure',
          {
            action: 'connect_postgres',
            connectionUrl: 'postgresql://cli:SenhaExtSecreta@erp.cliente.com.br:5432/erp?sslmode=disable',
          },
          adminUser,
        ),
      /exige TLS/,
    );
    await assert.rejects(
      () =>
        prodMgr.handleToolCall(
          'ext_db_configure',
          {
            action: 'connect_postgres',
            connectionUrl: 'postgresql://autum:outra@postgres:5432/autum_mcp?sslmode=require',
          },
          adminUser,
        ),
      /próprio banco interno/,
    );

    assert.throws(() => validateReadOnlySql("SELECT query_to_xml('SELECT * FROM oauth_users', true, false, '')"));
    assert.throws(() => validateReadOnlySql('SELECT * FROM outro_schema.clientes', ['public']), /não está liberado/);

    const cfgRes = await prodMgr.handleToolCall(
      'ext_db_configure',
      {
        action: 'connect_postgres',
        targetId: 'erp',
        connectionUrl: 'postgresql://cli:SenhaExtSecreta@erp.cliente.com.br:5432/erp?sslmode=require',
        maxRows: 2,
        statementTimeoutMs: 3500,
      },
      adminUser,
    );
    assert.equal((cfgRes?.structuredContent as any)?.connected, true);
    assert.equal((cfgRes?.structuredContent as any)?.readOnly, true, 'readOnly deve nascer true por padrao');
    assert.equal(JSON.stringify(cfgRes).includes('SenhaExtSecreta'), false);

    // Verifica que no store a URL está cifrada em AES-256-GCM
    const storedCfg = await store.get('erp');
    assert.ok(storedCfg?.connectionUrlEnc?.startsWith('v1:'));
    assert.equal(storedCfg?.connectionUrlEnc?.includes('SenhaExtSecreta'), false);
    assert.equal(storedCfg?.connectionUrlEnc?.includes('erp.cliente.com.br'), false);

    // Status para viewer não revela URL mascarada; para admin revela só mascarada
    const viewerStatus = await prodMgr.handleToolCall(
      'ext_db_status',
      { targetId: 'erp', ping: true },
      { ...adminUser, role: 'viewer' },
    );
    const viewerTarget = (viewerStatus?.structuredContent as any).targets[0];
    assert.equal('maskedConnectionUrl' in viewerTarget, false);
    assert.equal(viewerTarget.reachable, true);

    const tablesRes = await prodMgr.handleToolCall('ext_db_list_tables', { targetId: 'erp' }, adminUser);
    assert.deepEqual((tablesRes?.structuredContent as any).tables, [
      { schema: 'public', name: 'pedidos', type: 'BASE TABLE' },
    ]);

    const descRes = await prodMgr.handleToolCall(
      'ext_db_describe_table',
      { targetId: 'erp', table: 'pedidos' },
      adminUser,
    );
    assert.deepEqual((descRes?.structuredContent as any).primaryKey, ['id']);

    pgCalls.length = 0;
    const queryRes = await prodMgr.handleToolCall(
      'ext_db_query',
      { targetId: 'erp', sql: 'SELECT id FROM pedidos WHERE status = $1', params: ['pago'] },
      adminUser,
    );
    const qData = queryRes?.structuredContent as any;
    assert.equal(qData.rowCount, 2, 'respeita maxRows=2 configurado no target');
    assert.equal(qData.truncated, true);
    assert.equal(pgCalls[0].text, 'SET LOCAL TRANSACTION READ ONLY');
    assert.equal(pgCalls[0].inTx, true);
    assert.equal(pgCalls[1].text, 'SET LOCAL statement_timeout = 3500');
    assert.equal(pgCalls[2].text, 'SET LOCAL search_path = "public"');
    assert.deepEqual(pgCalls[3].params, ['pago']);

    // Por padrão, conexão nasce readOnly=true e bloqueia ext_db_execute até ser liberada explicitamente
    await assert.rejects(
      () =>
        prodMgr.handleToolCall(
          'ext_db_execute',
          { targetId: 'erp', operation: 'delete', table: 'pedidos', where: { id: 1 } },
          adminUser,
        ),
      /somente-leitura/,
    );

    // Libera escrita explicitamente (readOnly: false) para validar guardas de mutação
    await prodMgr.handleToolCall(
      'ext_db_configure',
      {
        action: 'connect_postgres',
        targetId: 'erp',
        connectionUrl: 'postgresql://cli:SenhaExtSecreta@erp.cliente.com.br:5432/erp?sslmode=require',
        readOnly: false,
        maxRows: 2,
        statementTimeoutMs: 3500,
      },
      adminUser,
    );

    // UPDATE e DELETE sem WHERE são recusados
    await assert.rejects(
      () =>
        prodMgr.handleToolCall(
          'ext_db_execute',
          { targetId: 'erp', operation: 'delete', table: 'pedidos' },
          adminUser,
        ),
      /sem filtro "where"/,
    );
    await assert.rejects(
      () =>
        prodMgr.handleToolCall(
          'ext_db_execute',
          { targetId: 'erp', operation: 'update', table: 'pedidos', values: { valor: 10 }, where: {} },
          adminUser,
        ),
      /sem filtro "where"/,
    );
    // update com where contendo valor undefined é rejeitado
    await assert.rejects(
      () =>
        prodMgr.handleToolCall(
          'ext_db_execute',
          { targetId: 'erp', operation: 'update', table: 'pedidos', values: { valor: 10 }, where: { id: undefined } },
          adminUser,
        ),
      /undefined/,
    );
    await assert.rejects(
      () =>
        prodMgr.handleToolCall(
          'ext_db_execute',
          { targetId: 'erp', operation: 'delete', table: 'oauth_users', where: { id: '1' } },
          adminUser,
        ),
      /Tabela reservada/,
    );

    pgCalls.length = 0;
    const updRes = await prodMgr.handleToolCall(
      'ext_db_execute',
      {
        targetId: 'erp',
        operation: 'update',
        table: 'pedidos',
        values: { valor: 199.9 },
        where: { id: 1 },
        returning: ['id'],
      },
      adminUser,
    );
    assert.equal((updRes?.structuredContent as any).affectedRows, 1);
    assert.equal(pgCalls[0].text, 'SET LOCAL statement_timeout = 3500');
    assert.match(pgCalls[1].text, /^UPDATE "public"\."pedidos" SET "valor" = \$1 WHERE "id" = \$2 RETURNING "id"$/);
    assert.deepEqual(pgCalls[1].params, [199.9, 1]);

    // Trava readOnly bloqueia ext_db_execute até para admin
    await prodMgr.handleToolCall(
      'ext_db_configure',
      {
        action: 'connect_postgres',
        targetId: 'erp',
        connectionUrl: 'postgresql://cli:SenhaExtSecreta@erp.cliente.com.br:5432/erp?sslmode=require',
        readOnly: true,
      },
      adminUser,
    );
    await assert.rejects(
      () =>
        prodMgr.handleToolCall(
          'ext_db_execute',
          { targetId: 'erp', operation: 'insert', table: 'pedidos', values: { id: 2 } },
          adminUser,
        ),
      /somente-leitura/,
    );

    await prodMgr.closeAll();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
  console.log('✓ Controlador de banco externo (lexer SQL, READ ONLY tx, cifra AES-256-GCM e guardas) ok');
}

async function testIntegratedV11Server(): Promise<void> {
  const tmpData = fs.mkdtempSync(path.join(os.tmpdir(), 'autum-v11-dev-'));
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
      JWT_SIGNING_SECRET: 'v11-integrated-jwt-signing-secret-32chars!!',
      ENCRYPTION_KEY: 'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  let stderrLog = '';
  child.stderr.on('data', (c) => {
    stderrLog += c.toString();
  });

  try {
    await waitForHealth(baseUrl);

    // 1. Rotas públicas /docs e /configure (HTML autocontido + JSON, zero segredo)
    const docsHtmlResp = await fetch(`${baseUrl}/docs`);
    assert.equal(docsHtmlResp.status, 200);
    const docsHtml = await docsHtmlResp.text();
    assert.ok(docsHtml.includes('ext_db_query'));
    assert.ok(docsHtml.includes('autum_sync_inbox_emails'));
    assert.equal(/<(script|link)\b[^>]*https?:/i.test(docsHtml), false);

    const docsJsonResp = await fetch(`${baseUrl}/docs?format=json`);
    assert.equal(docsJsonResp.status, 200);
    const docsJson = (await docsJsonResp.json()) as { version: string; modelVisibleTools: number };
    assert.equal(docsJson.version, '1.1.1');
    assert.ok(docsJson.modelVisibleTools >= 20, `Esperado >= 20 tools para o modelo, veio ${docsJson.modelVisibleTools}`);

    const cfgResp = await fetch(`${baseUrl}/configure?format=json`);
    assert.equal(cfgResp.status, 200);
    const cfgJson = (await cfgResp.json()) as { features: Record<string, boolean> };
    assert.equal(cfgJson.features.externalDatabaseControl, true);
    assert.equal(cfgJson.features.multiUserPasswords, true);
    assert.equal(cfgJson.features.realEmailOAuthConnector, true);
    console.log('✓ Rotas /docs e /configure (HTML + JSON) ok');

    // 2. DCR + Login Admin
    const redirectUri = 'http://127.0.0.1:49998/claude/cb';
    const dcrResp = await fetch(`${baseUrl}/oauth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: 'Claude V1.1 Client',
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: 'none',
      }),
    });
    const { client_id: clientId } = (await dcrResp.json()) as { client_id: string };

    const adminLogin = await completePkceLogin({
      baseUrl,
      email: 'ana.silva@empresa.dev',
      password: 'autum-dev-admin-2026',
      redirectUri,
      clientId,
    });
    assert.equal(adminLogin.status, 200);
    const adminToken = adminLogin.accessToken!;

    // 3. Multi-usuário real: criar member já com senha, logar via PKCE, trocar senha e provar revogação do refresh_token
    const memberEmail = 'equipe.jujuba@empresa.dev';
    const passV1 = 'SenhaEquipeJujuba#2026';
    const passV2 = 'NovaSenhaEquipe#2027!';

    const createMember = await rpc(baseUrl, adminToken, 1, 'tools/call', {
      name: 'manage_postgres_users',
      arguments: {
        action: 'create',
        email: memberEmail,
        name: 'Equipe Jujuba',
        role: 'member',
        password: passV1,
      },
    });
    assert.equal(Boolean(createMember.payload.error), false);

    const memberLogin1 = await completePkceLogin({
      baseUrl,
      email: memberEmail,
      password: passV1,
      redirectUri,
      clientId,
    });
    assert.equal(memberLogin1.status, 200, 'member criado com senha faz login OAuth 2.1 PKCE');
    const memberToken1 = memberLogin1.accessToken!;
    const memberRefresh1 = memberLogin1.refreshToken!;

    // Troca de senha via set_password revoga o refresh_token anterior
    const changePw = await rpc(baseUrl, adminToken, 2, 'tools/call', {
      name: 'manage_postgres_users',
      arguments: {
        action: 'set_password',
        email: memberEmail,
        password: passV2,
      },
    });
    assert.equal(Boolean(changePw.payload.error), false);

    const oldPassLogin = await completePkceLogin({
      baseUrl,
      email: memberEmail,
      password: passV1,
      redirectUri,
      clientId,
    });
    assert.equal(oldPassLogin.status, 401, 'senha antiga recusada após set_password');

    const refreshOldResp = await fetch(`${baseUrl}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: memberRefresh1,
        client_id: clientId,
      }).toString(),
    });
    assert.equal(refreshOldResp.status, 400, 'refresh_token antigo revogado ao trocar senha');

    const memberLogin2 = await completePkceLogin({
      baseUrl,
      email: memberEmail,
      password: passV2,
      redirectUri,
      clientId,
    });
    assert.equal(memberLogin2.status, 200, 'senha nova aceita');
    const memberToken2 = memberLogin2.accessToken!;
    console.log('✓ Multi-usuário OAuth 2.1 (criação com senha + troca de senha + revogação de refresh) ok');

    // 4. Fluxo ponta a ponta do Banco Externo via HTTP /mcp (admin configura e grava; member consulta e é barrado em escrita)
    const cfgExt = await rpc(baseUrl, adminToken, 3, 'tools/call', {
      name: 'ext_db_configure',
      arguments: {
        action: 'connect_sandbox',
        targetId: 'catalogo',
        readOnly: false,
        maxRows: 50,
      },
    });
    assert.equal(Boolean(cfgExt.payload.error), false);

    const createTbl = await rpc(baseUrl, adminToken, 4, 'tools/call', {
      name: 'ext_db_execute',
      arguments: {
        targetId: 'catalogo',
        operation: 'create_table',
        table: 'produtos_externos',
        columns: [
          { name: 'codigo', type: 'TEXT', primaryKey: true },
          { name: 'titulo', type: 'TEXT', notNull: true },
          { name: 'preco', type: 'NUMERIC', notNull: true },
        ],
      },
    });
    assert.equal(Boolean(createTbl.payload.error), false);

    const insRow = await rpc(baseUrl, adminToken, 5, 'tools/call', {
      name: 'ext_db_execute',
      arguments: {
        targetId: 'catalogo',
        operation: 'insert',
        table: 'produtos_externos',
        values: { codigo: 'SKU-01', titulo: 'Plano Autum Cloud', preco: 499.9 },
        returning: ['codigo', 'titulo'],
      },
    });
    assert.equal(insRow.payload.result?.structuredContent?.affectedRows, 1);

    // Member consulta estrutura e dados com sucesso, mas é bloqueado em ext_db_execute e ext_db_configure
    const memberTables = await rpc(baseUrl, memberToken2, 6, 'tools/call', {
      name: 'ext_db_list_tables',
      arguments: { targetId: 'catalogo' },
    });
    assert.equal(memberTables.payload.result?.structuredContent?.total, 1);

    const memberQuery = await rpc(baseUrl, memberToken2, 7, 'tools/call', {
      name: 'ext_db_query',
      arguments: {
        targetId: 'catalogo',
        sql: "SELECT codigo, titulo, preco, '$100' AS tag_moeda FROM produtos_externos WHERE codigo = $1",
        params: ['SKU-01'],
      },
    });
    assert.equal(memberQuery.payload.result?.structuredContent?.rowCount, 1);
    assert.equal(memberQuery.payload.result?.structuredContent?.rows[0]?.titulo, 'Plano Autum Cloud');
    assert.equal(memberQuery.payload.result?.structuredContent?.rows[0]?.tag_moeda, '$100');

    // Teto de linhas aplicado no banco (LIMIT n+1), com comentário de linha no fim da consulta.
    const boundedQuery = await rpc(baseUrl, memberToken2, 71, 'tools/call', {
      name: 'ext_db_query',
      arguments: {
        targetId: 'catalogo',
        sql: 'WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < 100000) SELECT x FROM n -- fim',
        limit: 3,
      },
    });
    assert.equal(boundedQuery.payload.result?.structuredContent?.rowCount, 3);
    assert.equal(boundedQuery.payload.result?.structuredContent?.truncated, true);

    // Senha contendo apenas espaços é recusada
    const spacesPw = await rpc(baseUrl, adminToken, 70, 'tools/call', {
      name: 'manage_postgres_users',
      arguments: {
        action: 'set_password',
        email: memberEmail,
        password: '            ',
      },
    });
    assert.ok(spacesPw.payload.error, 'senha só de espaços deve falhar');

    const memberDeniedExec = await rpc(baseUrl, memberToken2, 8, 'tools/call', {
      name: 'ext_db_execute',
      arguments: {
        targetId: 'catalogo',
        operation: 'delete',
        table: 'produtos_externos',
        where: { codigo: 'SKU-01' },
      },
    });
    assert.equal(memberDeniedExec.payload.error?.code, JSON_RPC_ERRORS.FORBIDDEN_ERROR);
    console.log('✓ Controle de banco externo via /mcp (create_table, insert, list, query, RBAC) ok');

    // 5. Conector de E-mail OAuth 2.0 Real: conectar conta cifrada, checar status, sincronizar inbox e enviar e-mail
    const rawEmailAccess = 'graph_access_secret_token_v11_xyz';
    const rawEmailRefresh = 'graph_refresh_secret_token_v11_abc';
    const connMail = await rpc(baseUrl, adminToken, 9, 'tools/call', {
      name: 'autum_connect_email_account',
      arguments: {
        accountId: 'contato@empresa.dev',
        provider: 'microsoft_graph',
        accessToken: rawEmailAccess,
        refreshToken: rawEmailRefresh,
        expiresIn: 3600,
      },
    });
    assert.equal(connMail.payload.result?.structuredContent?.connected, true);
    assert.equal(JSON.stringify(connMail).includes(rawEmailAccess), false);

    const mailStatus = await rpc(baseUrl, memberToken2, 10, 'tools/call', {
      name: 'autum_email_account_status',
      arguments: { accountId: 'contato@empresa.dev' },
    });
    assert.equal(mailStatus.payload.result?.structuredContent?.connected, true);
    assert.equal(mailStatus.payload.result?.structuredContent?.hasRefreshToken, true);

    const syncMail = await rpc(baseUrl, memberToken2, 11, 'tools/call', {
      name: 'autum_sync_inbox_emails',
      arguments: { accountId: 'contato@empresa.dev', unreadOnly: true, markAsRead: true },
    });
    assert.equal(syncMail.payload.result?.structuredContent?.ok, true);
    assert.equal(syncMail.payload.result?.structuredContent?.ingestedCount, 1);

    const listedEmails = await rpc(baseUrl, memberToken2, 12, 'tools/call', {
      name: 'autum_list_emails',
      arguments: { search: 'Renovação de licença' },
    });
    assert.equal(listedEmails.payload.result?.structuredContent?.total, 1);

    const sendArgs = {
      accountId: 'contato@empresa.dev',
      to: ['cliente@empresa.dev'],
      subject: 'Confirmação Autum v1.1',
      body: 'Sua licença está ativa.',
    };
    // Envio é só admin: membro (write) é negado.
    const memberDeniedSend = await rpc(baseUrl, memberToken2, 13, 'tools/call', {
      name: 'autum_send_email',
      arguments: sendArgs,
    });
    assert.equal(memberDeniedSend.payload.error?.code, JSON_RPC_ERRORS.FORBIDDEN_ERROR);
    const sendMail = await rpc(baseUrl, adminToken, 13, 'tools/call', {
      name: 'autum_send_email',
      arguments: sendArgs,
    });
    assert.equal(sendMail.payload.result?.structuredContent?.ok, true);
    console.log('✓ Conector de e-mail OAuth 2.0 (cifra em repouso, sync inbox + ingestão e envio) ok');

    // 6. clearClientSecret no painel OAuth
    await rpc(baseUrl, adminToken, 14, 'tools/call', {
      name: 'app_save_oauth_config',
      arguments: { clientSecret: 'segredo-para-apagar' },
    });
    const configPath = path.join(tmpData, 'config.json');
    assert.equal(JSON.parse(fs.readFileSync(configPath, 'utf8')).oauthConfig.clientSecret, 'segredo-para-apagar');
    await rpc(baseUrl, adminToken, 15, 'tools/call', {
      name: 'app_save_oauth_config',
      arguments: { clearClientSecret: true },
    });
    assert.equal(JSON.parse(fs.readFileSync(configPath, 'utf8')).oauthConfig.clientSecret, '');

    // 7. Conferir no SQLite em disco: tokens OAuth cifrados e zero vazamento em audit_logs
    const rawSqlite = new DatabaseSync(path.join(tmpData, 'pg_sandbox.sqlite'));
    const tokenRow = rawSqlite
      .prepare('SELECT access_token_enc, refresh_token_enc FROM oauth_provider_tokens WHERE account_id = ?')
      .get('contato@empresa.dev') as { access_token_enc: string; refresh_token_enc: string };
    assert.ok(tokenRow.access_token_enc.startsWith('v1:'));
    assert.ok(tokenRow.refresh_token_enc.startsWith('v1:'));
    assert.equal(tokenRow.access_token_enc.includes(rawEmailAccess), false);
    assert.equal(tokenRow.refresh_token_enc.includes(rawEmailRefresh), false);

    const audits = JSON.stringify(rawSqlite.prepare('SELECT * FROM audit_logs').all());
    rawSqlite.close();
    for (const secret of [passV1, passV2, rawEmailAccess, rawEmailRefresh, adminToken, memberToken1, memberToken2]) {
      assert.equal(audits.includes(secret), false, 'Segredo vazou em audit_logs');
    }
    assert.ok(fs.existsSync(path.join(tmpData, 'ext_db_catalogo.sqlite')), 'banco externo fica em arquivo próprio');
    console.log('✓ Persistência SQLite unificada, clearClientSecret e higiene de audit_logs ok');
  } catch (err) {
    console.error('Server stderr (v1.1 dev):\n', stderrLog);
    throw err;
  } finally {
    child.kill('SIGTERM');
    fs.rmSync(tmpData, { recursive: true, force: true });
  }
}

async function testProductionLocksInternalDbConfig(): Promise<void> {
  const tmpData = fs.mkdtempSync(path.join(os.tmpdir(), 'autum-v11-prod-'));
  const port = await getFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const serverPath = path.resolve(import.meta.dirname, 'server.ts');
  const adminEmail = 'admin@seu-dominio.com.br';
  const adminPass = 'AdminProdLock#2026!';

  const child = spawn(process.execPath, [serverPath, `--data_dir=${tmpData}`, '--http-only'], {
    env: {
      ...process.env,
      NODE_ENV: 'production',
      HOST: '127.0.0.1',
      PORT: String(port),
      DATABASE_URL: 'postgres://127.0.0.1:59999/db_autum',
      DATABASE_SANDBOX_FALLBACK: 'allow',
      MCP_PUBLIC_BASE_URL: `https://127.0.0.1:${port}`,
      OAUTH_REDIRECT_URI: `https://127.0.0.1:${port}/oauth/callback`,
      ENCRYPTION_KEY: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      JWT_SIGNING_SECRET: 'prod-lock-jwt-signing-secret-more-than-32-chars!',
      MCP_ADMIN_EMAIL: adminEmail,
      MCP_ADMIN_PASSWORD: adminPass,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  try {
    await waitForHealth(baseUrl);
    const redirectUri = 'https://claude.ai/api/mcp/auth_callback';
    const dcrResp = await fetch(`${baseUrl}/oauth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: 'Claude Prod Check',
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: 'none',
      }),
    });
    const { client_id: clientId } = (await dcrResp.json()) as { client_id: string };
    const login = await completePkceLogin({
      baseUrl,
      email: adminEmail,
      password: adminPass,
      redirectUri,
      clientId,
    });
    assert.equal(login.status, 200);

    // Em produção, até o admin é impedido de trocar o DATABASE_URL interno ou cair em sandbox pelo painel
    const swapAttempt = await rpc(baseUrl, login.accessToken!, 1, 'tools/call', {
      name: 'app_configure_postgres',
      arguments: { useSandbox: true },
    });
    assert.equal(swapAttempt.payload.result?.isError, true);
    assert.match(String(swapAttempt.payload.result?.content?.[0]?.text), /Bloqueado em produção/);
    console.log('✓ Produção bloqueia app_configure_postgres / troca para SQLite sandbox interno ok');
  } finally {
    child.kill('SIGTERM');
    fs.rmSync(tmpData, { recursive: true, force: true });
  }
}

function testPhase2AndMigrateArtifacts(): void {
  const root = path.resolve(import.meta.dirname, '..');
  const phase2 = fs.readFileSync(path.join(root, 'docker-compose.phase2.yml'), 'utf8');
  const phase2Env = fs.readFileSync(path.join(root, 'deploy/phase2.env.example'), 'utf8');
  const migrate = fs.readFileSync(path.join(root, 'deploy/migrate-to-vps.sh'), 'utf8');

  assert.equal(/5432:5432/.test(phase2), false, 'phase2 nunca publica porta 5432');
  assert.match(phase2, /sslmode=\$\{PG_REMOTE_SSLMODE:-require\}/);
  const requiredVars = new Set(
    [...phase2.matchAll(/\$\{([A-Z_][A-Z0-9_]*)(:?-|:?\?|\})/g)]
      .filter((m) => !m[2].endsWith('-'))
      .map((m) => m[1]),
  );
  const declaredVars = new Set([...phase2Env.matchAll(/^([A-Z_][A-Z0-9_]*)=/gm)].map((m) => m[1]));
  for (const req of requiredVars) {
    assert.ok(declaredVars.has(req), `Variável obrigatória ${req} ausente em deploy/phase2.env.example`);
  }
  assert.ok(migrate.includes('RUNBOOK_HOSTINGER.md, passo 2'), 'migrate-to-vps.sh deve apontar para o passo 2');
  assert.equal(migrate.includes('passo 4'), false);
  const redacted = redactAuditPayload({ subject: 'Oi', body: 'Conteudo privado do email', htmlBody: '<p>Sigilo</p>' }) as Record<string, unknown>;
  assert.equal(redacted.subject, 'Oi');
  assert.equal(redacted.body, '[REDACTED]');
  assert.equal(redacted.htmlBody, '[REDACTED]');
  assert.equal(summarizeToolCall('autum_send_email', { to: 'a@b.com', body: 'segredo' }).includes('segredo'), false);
  console.log('✓ docker-compose.phase2.yml, deploy/phase2.env.example, migrate-to-vps.sh e redação de body ok');
}

async function main(): Promise<void> {
  await testExternalDbUnitAndGuards();
  await testIntegratedV11Server();
  await testProductionLocksInternalDbConfig();
  testPhase2AndMigrateArtifacts();
  console.log('\nALL V1.1 TESTS PASSED!');
}

void main();
