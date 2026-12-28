import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SERVER_ENTRY = path.join(ROOT, 'src', 'server.ts');
const HTML_PATH = path.join(ROOT, 'dist', 'app.html');

async function runTests(): Promise<void> {
  const tempDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'oauth-pg-test-'));
  console.error(`Using temp data dir: ${tempDataDir}`);
  // config.json legado, legível por todos (0644): o boot precisa apertar para 0600 (6.a).
  fs.writeFileSync(path.join(tempDataDir, 'config.json'), '{}', { mode: 0o644 });
  fs.chmodSync(path.join(tempDataDir, 'config.json'), 0o644);

  const proc = spawn(process.execPath, ['--no-warnings', SERVER_ENTRY, `--data_dir=${tempDataDir}`], {
    env: {
      ...process.env,
      OAUTH_PG_APP_HTML: HTML_PATH,
    },
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  const stderrLines: string[] = [];
  proc.stderr.on('data', (chunk) => {
    const txt = chunk.toString('utf8');
    stderrLines.push(txt);
  });

  const pending = new Map<number, { resolve: (v: any) => void; reject: (e: Error) => void }>();
  let nextId = 1;

  const rl = readline.createInterface({ input: proc.stdout });
  rl.on('line', (line) => {
    const msg = JSON.parse(line);
    if (msg.id !== undefined && pending.has(msg.id)) {
      const p = pending.get(msg.id)!;
      pending.delete(msg.id);
      if (msg.error) {
        p.reject(new Error(`RPC error ${msg.error.code}: ${msg.error.message}`));
      } else {
        p.resolve(msg.result);
      }
    }
  });

  function rpc(method: string, params: Record<string, unknown> = {}): Promise<any> {
    const id = nextId++;
    return new Promise((resolve, reject) => {
      pending.set(id, { resolve, reject });
      proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
      setTimeout(() => {
        if (pending.has(id)) {
          pending.delete(id);
          reject(new Error(`Timeout waiting for ${method}`));
        }
      }, 8000);
    });
  }

  function notify(method: string, params: Record<string, unknown> = {}): void {
    proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n');
  }

  try {
    // 1. Initialize
    const initRes = await rpc('initialize', {
      protocolVersion: '2025-03-26',
      capabilities: {},
      clientInfo: { name: 'test-harness', version: '1.0.0' },
    });
    assert.equal(initRes.serverInfo.name, 'oauth-pg-users');
    assert.ok(initRes.capabilities.tools);
    assert.ok(initRes.capabilities.resources);
    notify('notifications/initialized');
    assert.equal(fs.statSync(path.join(tempDataDir, 'config.json')).mode & 0o777, 0o600, 'boot aperta config.json legado');
    console.log('✓ initialize & capabilities ok');

    // 2. Resources list & read
    const resList = await rpc('resources/list');
    assert.equal(resList.resources.length, 1);
    assert.equal(resList.resources[0].uri, 'ui://oauth-pg-users/app.html');
    assert.equal(resList.resources[0].mimeType, 'text/html;profile=mcp-app');

    const resRead = await rpc('resources/read', { uri: 'ui://oauth-pg-users/app.html' });
    assert.equal(resRead.contents[0].mimeType, 'text/html;profile=mcp-app');
    const html = resRead.contents[0].text as string;
    assert.ok(html.length > 50_000 && html.length < 10 * 1024 * 1024);
    assert.ok(html.includes('OAuth & Postgres Users'));
    assert.ok(html.includes('OAuth 2.0 &amp; PostgreSQL User Manager'));
    // 6.c: bundle autocontido — nada de script/link/img/iframe, import ou url() vindo de fora.
    assert.equal(/<(script|link|img|iframe)\b[^>]*\b(src|href)\s*=\s*["']?(https?:)?\/\//i.test(html), false, 'recurso externo no app.html');
    assert.equal(/\bimport\s*\(\s*["']https?:|\bfrom\s+["']https?:/i.test(html), false, 'import externo no app.html');
    // url() de CSS (minúsculo). O `new URL("https://...")` do SDK é só base para resolver $id, não baixa nada.
    assert.equal(/(^|[^\w.])url\(\s*["']?https?:/.test(html), false, 'url() externo no CSS do app.html');
    console.log(`✓ resources/read ok (${(html.length / 1024).toFixed(1)} KiB)`);

    // 3. Tools list metadata check
    const toolsRes = await rpc('tools/list');
    const byName = new Map<string, any>(toolsRes.tools.map((t: any) => [t.name, t]));
    const openTool = byName.get('open_oauth_user_manager');
    assert.ok(openTool);
    assert.equal(openTool._meta.ui.resourceUri, 'ui://oauth-pg-users/app.html');
    assert.deepEqual(
      openTool._meta['com.google.antigravity/ui'].entrypoints.map((e: any) => e.type),
      ['aux_pane', 'global'],
    );
    assert.deepEqual(byName.get('app_get_state')._meta.ui.visibility, ['app']);
    console.log(`✓ tools/list ok (${toolsRes.tools.length} tools verified)`);

    // 4. Empty argument entrypoint call
    const openCall = await rpc('tools/call', { name: 'open_oauth_user_manager', arguments: {} });
    assert.ok(!openCall.isError);
    assert.equal(openCall.structuredContent.users.length, 4);
    console.log('✓ open_oauth_user_manager({}) ok (4 seed users loaded)');

    // 5. Real HTTP OAuth 2.0 Redirect flow (/oauth/start -> /oauth/authorize -> /oauth/authorize-approve -> /oauth/callback)
    const startRes = await rpc('tools/call', { name: 'app_start_oauth', arguments: {} });
    const startUrl = startRes.structuredContent.oauthSession.authorizeStartUrl as string;
    const expectedRedirectUri = startRes.structuredContent.oauthSession.redirectUri as string;
    assert.ok(startUrl.includes('/oauth/start?session_id='));
    assert.ok(expectedRedirectUri.endsWith('/oauth/callback'));

    const step1 = await fetch(startUrl, { redirect: 'manual' });
    assert.equal(step1.status, 302);
    const authorizeLoc = step1.headers.get('location')!;
    assert.ok(authorizeLoc.includes('/oauth/authorize'));

    const step2 = await fetch(authorizeLoc);
    assert.equal(step2.status, 200);
    const authorizeHtml = await step2.text();
    // 5.d: título vem de APP_TITLE (padrão do config), não mais fixo.
    assert.ok(/<h1>Conceder acesso ao app [^<]+<\/h1>/.test(authorizeHtml));
    assert.equal(authorizeHtml.includes('PostgreSQL Users'), false);

    const stateParam = new URL(authorizeLoc).searchParams.get('state')!;
    const approveUrl = new URL('/oauth/authorize-approve', expectedRedirectUri);
    approveUrl.searchParams.set('state', stateParam);
    approveUrl.searchParams.set('name', 'Mariana Redirecionada');
    approveUrl.searchParams.set('email', 'mariana.redirect@empresa.dev');
    approveUrl.searchParams.set('role', 'admin');
    approveUrl.searchParams.set('provider', 'google');

    const step3 = await fetch(approveUrl.toString(), { redirect: 'manual' });
    assert.equal(step3.status, 302);
    const callbackLoc = step3.headers.get('location')!;
    assert.ok(callbackLoc.startsWith(expectedRedirectUri));

    const step4 = await fetch(callbackLoc);
    assert.equal(step4.status, 200);
    const callbackHtml = await step4.text();
    assert.ok(callbackHtml.includes('OAuth 2.0 Redirect Callback Concluído'));
    assert.ok(callbackHtml.includes('mariana.redirect@empresa.dev'));
    assert.ok(callbackHtml.includes('INSERT INTO oauth_users'));
    // Parte 5: a página diz onde gravou e nunca exibe o authorization code (nem pedaço dele).
    assert.ok(callbackHtml.includes('<h1>Autenticação confirmada e salva no SQLite local (sandbox de desenvolvimento)</h1>'));
    const issuedCode = new URL(callbackLoc).searchParams.get('code') ?? '';
    assert.ok(issuedCode.length > 8, 'code emitido no redirect');
    assert.equal(callbackHtml.includes(issuedCode.slice(0, 12)), false, 'callback não exibe o authorization code');
    console.log('✓ HTTP OAuth 2.0 full redirect flow (/oauth/callback) ok');

    // 6. Poll session & verify DB upsert
    const pollRes = await rpc('tools/call', {
      name: 'app_poll_oauth',
      arguments: { sessionId: startRes.structuredContent.oauthSession.sessionId },
    });
    assert.equal(pollRes.structuredContent.oauthSession.status, 'authenticated');
    assert.equal(pollRes.structuredContent.oauthSession.user.email, 'mariana.redirect@empresa.dev');
    assert.equal(pollRes.structuredContent.users.length, 5);
    console.log('✓ app_poll_oauth & PostgreSQL upsert verified (5 users)');

    // 7. Inline OAuth completion + CRUD + error handling on invalid Postgres URL
    const inlineRes = await rpc('tools/call', {
      name: 'app_complete_inline_oauth',
      arguments: {
        email: 'inline.oauth@empresa.dev',
        name: 'Inline OAuth Dev',
        role: 'manager',
        provider: 'github',
      },
    });
    assert.equal(inlineRes.structuredContent.oauthSession.receipt.pkceVerified, true);
    assert.equal(inlineRes.structuredContent.users.length, 6);

    const createdRes = await rpc('tools/call', {
      name: 'app_create_user',
      arguments: {
        email: 'manual.user@empresa.dev',
        name: 'Manual User',
        role: 'viewer',
        provider: 'oauth2',
      },
    });
    const manualUser = createdRes.structuredContent.users.find(
      (u: any) => u.email === 'manual.user@empresa.dev',
    );
    assert.ok(manualUser);

    const updatedRes = await rpc('tools/call', {
      name: 'app_update_user',
      arguments: { id: manualUser.id, role: 'admin', status: 'suspended' },
    });
    const updatedUser = updatedRes.structuredContent.users.find((u: any) => u.id === manualUser.id);
    assert.equal(updatedUser.role, 'admin');
    assert.equal(updatedUser.status, 'suspended');

    const deletedRes = await rpc('tools/call', {
      name: 'app_delete_user',
      arguments: { id: manualUser.id },
    });
    assert.equal(
      deletedRes.structuredContent.users.some((u: any) => u.id === manualUser.id),
      false,
    );

    // 6.a: login não reabre conta que o admin suspendeu (nem muda o papel dela).
    const suspCreated = await rpc('tools/call', {
      name: 'app_create_user',
      arguments: { email: 'suspensa.e2e@empresa.dev', name: 'Suspensa E2E', role: 'viewer', provider: 'oauth2' },
    });
    const susp = suspCreated.structuredContent.users.find((u: any) => u.email === 'suspensa.e2e@empresa.dev');
    await rpc('tools/call', { name: 'app_update_user', arguments: { id: susp.id, status: 'suspended' } });
    const blocked = await rpc('tools/call', {
      name: 'app_complete_inline_oauth',
      arguments: { email: 'suspensa.e2e@empresa.dev', name: 'Suspensa E2E', role: 'admin', provider: 'github' },
    }).then(
      (r: any) => ({ failed: Boolean(r.isError), text: JSON.stringify(r) }),
      (e: Error) => ({ failed: true, text: e.message }),
    );
    assert.equal(blocked.failed, true, 'login de conta suspensa precisa falhar');
    assert.match(blocked.text, /suspensa/);
    const stateAfterBlock = (await rpc('tools/call', { name: 'app_get_state', arguments: {} })).structuredContent;
    // Fluxo recusado termina em erro: o painel não fica "aguardando redirect" de um fluxo que não volta.
    assert.equal(stateAfterBlock.oauthSession.status, 'error');
    assert.match(stateAfterBlock.oauthSession.error, /suspensa/);
    const afterBlock = stateAfterBlock.users.find((u: any) => u.email === 'suspensa.e2e@empresa.dev');
    assert.deepEqual([afterBlock.status, afterBlock.role], ['suspended', 'viewer']);

    // 6.b: payload por lista fechada de campos (sem provider_user_id/avatar_url/coluna crua do token).
    assert.deepEqual(Object.keys(afterBlock).sort(), [
      'createdAt', 'email', 'id', 'lastLoginAt', 'name', 'provider', 'role', 'scopes', 'status', 'tokenStatus',
    ]);

    // 6.a: client secret é só-escrita — salvar o formulário com o campo vazio não apaga o atual;
    // config.json (secret + connection string) fica só para o dono.
    await rpc('tools/call', { name: 'app_save_oauth_config', arguments: { clientSecret: 'segredo-e2e-123456' } });
    const savedBlank = await rpc('tools/call', {
      name: 'app_save_oauth_config',
      arguments: { clientSecret: '', scopes: 'openid profile email' },
    });
    assert.equal(JSON.stringify(savedBlank).includes('segredo-e2e-123456'), false, 'segredo voltou no payload');
    const configPath = path.join(tempDataDir, 'config.json');
    assert.equal(JSON.parse(fs.readFileSync(configPath, 'utf8')).oauthConfig.clientSecret, 'segredo-e2e-123456');
    assert.equal(fs.statSync(configPath).mode & 0o777, 0o600, 'config.json precisa ser 0600');
    console.log('✓ Parte 6: conta suspensa segue bloqueada, usuário por lista fechada, secret só-escrita, config 0600');

    const badPgRes = await rpc('tools/call', {
      name: 'app_configure_postgres',
      arguments: {
        connectionString: 'postgres://invalid:invalid@127.0.0.1:59999/nonexistent',
        useSandbox: false,
      },
    });
    assert.equal(badPgRes.isError, true);
    console.log('✓ Inline OAuth, CRUD operations, and graceful PostgreSQL error handling ok');

    console.log('\nALL E2E TESTS PASSED!');
  } finally {
    proc.stdin.end();
    await new Promise((resolve) => {
      proc.once('exit', resolve);
      setTimeout(() => {
        proc.kill();
        resolve(undefined);
      }, 1000);
    });
    fs.rmSync(tempDataDir, { recursive: true, force: true });
    if (stderrLines.some((l) => l.includes('Unhandled error'))) {
      console.error('Server stderr had unhandled errors:\n', stderrLines.join(''));
      process.exitCode = 1;
    }
  }
}

void runTests().catch((err) => {
  console.error('E2E test failed:', err);
  process.exit(1);
});
