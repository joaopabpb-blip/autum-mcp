import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { spawn } from 'node:child_process';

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
  throw new Error(`Servidor HTTP não respondeu em ${baseUrl}/health após ${timeoutMs}ms`);
}

async function rpc(
  baseUrl: string,
  token: string,
  id: number,
  method: string,
  params?: Record<string, unknown>,
) {
  const resp = await fetch(`${baseUrl}/mcp`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
  });
  assert.equal(resp.status, 200, `Esperado HTTP 200 em ${method}, recebeu ${resp.status}`);
  return (await resp.json()) as {
    jsonrpc: string;
    id: number;
    result?: Record<string, unknown>;
    error?: { code: number; message: string };
  };
}

async function main(): Promise<void> {
  const tmpData = fs.mkdtempSync(path.join(os.tmpdir(), 'autum-mcp-http-test-'));
  const port = await getFreePort();
  const token = 'autum-test-bearer-token-2026';
  const baseUrl = `http://127.0.0.1:${port}`;
  const serverPath = path.resolve(import.meta.dirname, 'server.ts');

  const child = spawn(
    process.execPath,
    [serverPath, `--data_dir=${tmpData}`, '--http-only'],
    {
      env: {
        ...process.env,
        HOST: '127.0.0.1',
        PORT: String(port),
        MCP_BEARER_TOKEN: token,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  );

  let stderrLog = '';
  child.stderr.on('data', (chunk) => {
    stderrLog += chunk.toString();
  });

  try {
    await waitForHealth(baseUrl);

    // 1. Healthcheck
    const healthResp = await fetch(`${baseUrl}/health`);
    assert.equal(healthResp.status, 200);
    const healthJson = (await healthResp.json()) as Record<string, unknown>;
    assert.equal(healthJson.ok, true);
    assert.equal(healthJson.service, 'autum-mcp');

    // 2. Bloqueio 401 sem Bearer token
    const unauthResp = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    });
    assert.equal(unauthResp.status, 401, 'POST /mcp sem token deve retornar 401');

    // 3. Initialize + tools/list com Bearer
    const initRes = await rpc(baseUrl, token, 1, 'initialize', { protocolVersion: '2025-03-26' });
    assert.equal((initRes.result?.serverInfo as { name?: string })?.name, 'autum-mcp');

    const toolsRes = await rpc(baseUrl, token, 2, 'tools/list');
    const toolNames = ((toolsRes.result?.tools as Array<{ name: string }>) || []).map((t) => t.name);
    for (const expected of [
      'autum_list_emails',
      'autum_ingest_email',
      'autum_convert_to_resource',
      'autum_query_clients_licenses',
      'autum_upsert_client_license',
    ]) {
      assert.ok(toolNames.includes(expected), `Tool ausente: ${expected}`);
    }

    // 4. Fluxo E2E: Ingerir email -> Converter ConvertedResource -> Consultar PostgreSQL/Sandbox
    const ingestRes = await rpc(baseUrl, token, 3, 'tools/call', {
      name: 'autum_ingest_email',
      arguments: {
        id: 'mail_e2e_001',
        sender: 'contato@jujubasensei.com.br',
        subject: 'Ativação Licença Jujuba Sensei',
        body: [
          'Cliente: Jujuba Sensei',
          'Cidade: Belo Horizonte',
          'Produto: Autum MCP Pro',
          'Licenca_ativa: true',
          'Valor_brl: 499.90',
        ].join('\n'),
      },
    });
    assert.equal(Boolean(ingestRes.result?.isError), false);

    const convertRes = await rpc(baseUrl, token, 4, 'tools/call', {
      name: 'autum_convert_to_resource',
      arguments: {
        email_id: 'mail_e2e_001',
        resource_uri: 'autum://cliente/jujuba-sensei',
      },
    });
    assert.equal(Boolean(convertRes.result?.isError), false);

    const queryRes = await rpc(baseUrl, token, 5, 'tools/call', {
      name: 'autum_query_clients_licenses',
      arguments: {
        cliente: 'Jujuba Sensei',
        licenca_ativa: true,
      },
    });
    const records = (queryRes.result?.structuredContent as { records?: Array<Record<string, unknown>> })
      ?.records || [];
    assert.equal(records.length, 1);
    assert.equal(records[0].cliente, 'Jujuba Sensei');
    assert.equal(records[0].cidade, 'Belo Horizonte');
    assert.equal(records[0].produto, 'Autum MCP Pro');
    assert.equal(records[0].licenca_ativa, true);
    assert.equal(records[0].valor_brl, 499.9);

    // 5. Upsert direto de cliente/licença
    const upsertRes = await rpc(baseUrl, token, 6, 'tools/call', {
      name: 'autum_upsert_client_license',
      arguments: {
        cliente: 'Autum Labs',
        cidade: 'Nova Lima',
        produto: 'Autum Enterprise',
        licenca_ativa: true,
        valor_brl: 1200,
        tags: ['vip', 'bh'],
      },
    });
    assert.equal(Boolean(upsertRes.result?.isError), false);

    const checkUpsert = await rpc(baseUrl, token, 7, 'tools/call', {
      name: 'autum_query_clients_licenses',
      arguments: { cidade: 'Nova Lima' },
    });
    const nlRecords =
      (checkUpsert.result?.structuredContent as { records?: Array<Record<string, unknown>> })
        ?.records || [];
    assert.equal(nlRecords.length, 1);
    assert.equal(nlRecords[0].cliente, 'Autum Labs');

    console.log('✓ Autum MCP HTTP + OAuth + E2E test passed (7/7 assertions ok)');
  } catch (err) {
    console.error('Server stderr:\n', stderrLog);
    throw err;
  } finally {
    child.kill('SIGTERM');
    fs.rmSync(tmpData, { recursive: true, force: true });
  }
}

void main();
