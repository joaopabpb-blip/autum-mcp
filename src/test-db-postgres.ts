// Parte 13.c/13.d — Testes de src/core/db-postgres.ts com cliente FALSO (sem PostgreSQL real).
// Rodar: "/Users/administrador/Library/Application Support/Antigravity/bin/agy-node" src/test-db-postgres.ts

import assert from 'node:assert/strict';
import {
  PgAuditStore, PgAuthStore, PgHierarchyStore, PgOAuthTokenStore, SCHEMA_STATEMENTS,
  buildPostgresOptions, connectPostgres, ensureSchema, maskDatabaseUrl,
} from './core/db-postgres.ts';
import type { PgClient, PgQuery, PgRow } from './core/db-postgres.ts';

interface Call { text: string; params: readonly unknown[] }

/** Cliente falso: grava SQL+params e responde com linhas roteirizadas. */
function fakeDb(respond: (call: Call) => PgRow[] = () => []) {
  const calls: Call[] = [];
  const events: string[] = [];
  const query: PgQuery['query'] = async (text, params = []) => {
    calls.push({ text, params });
    return respond({ text, params });
  };
  const db: PgClient = {
    query,
    async transaction(fn) {
      events.push('BEGIN');
      try {
        const out = await fn({ query });
        events.push('COMMIT');
        return out;
      } catch (e) {
        events.push('ROLLBACK');
        throw e;
      }
    },
    async ping() { return true; },
    async close() {},
  };
  return { db, calls, events };
}

/** Todo $n presente no texto existe em params, e todo param é usado. */
function assertParameterized(call: Call, secrets: string[] = []) {
  const used = new Set([...call.text.matchAll(/\$(\d+)/g)].map((m) => Number(m[1])));
  for (const n of used) assert.ok(n >= 1 && n <= call.params.length, `$${n} sem parâmetro em: ${call.text.slice(0, 60)}`);
  for (let i = 1; i <= call.params.length; i += 1) assert.ok(used.has(i), `param $${i} não usado`);
  for (const s of secrets) assert.ok(!call.text.includes(s), 'valor interpolado no SQL');
}

const tests: Array<[string, () => Promise<void>]> = [
  ['SSL: require cifra sem validar; verify-full valida; disable sem TLS', async () => {
    const req = buildPostgresOptions('postgres://u:p@db.exemplo.com:5432/app?sslmode=require', {});
    assert.deepEqual(req.ssl, { rejectUnauthorized: false });
    const full = buildPostgresOptions('postgresql://u:p@db.exemplo.com/app?sslmode=verify-full', { DATABASE_SSL_CA: 'CA-PEM' });
    assert.deepEqual(full.ssl, { rejectUnauthorized: true, ca: 'CA-PEM' });
    assert.equal(buildPostgresOptions('postgres://u:p@localhost/app', {}).ssl, false);
  }],
  ['SSL: produção em host remoto sem TLS é bloqueada; opt-out explícito libera; loopback livre', async () => {
    const env = { NODE_ENV: 'production' };
    assert.throws(() => buildPostgresOptions('postgres://u:p@db.interno/app?sslmode=disable', env), /exige TLS/);
    assert.throws(() => buildPostgresOptions('postgres://u:p@db.interno/app?sslmode=prefer', env), /exige TLS/);
    assert.equal(buildPostgresOptions('postgres://u:p@db.interno/app', env).sslmode, 'require', 'padrão em produção é require');
    assert.equal(buildPostgresOptions('postgres://u:p@db.interno/app?sslmode=disable', { ...env, DATABASE_ALLOW_PLAINTEXT: 'true' }).ssl, false);
    assert.equal(buildPostgresOptions('postgres://u:p@127.0.0.1/app', env).ssl, false);
  }],
  ['config: URL/esquema/sslmode inválidos, defaults de pool e timeouts, decodificação de credenciais', async () => {
    assert.throws(() => buildPostgresOptions('não-é-url', {}), /inválida/);
    assert.throws(() => buildPostgresOptions('mysql://u:p@h/x', {}), /postgres:\/\//);
    assert.throws(() => buildPostgresOptions('postgres://u:p@h/x?sslmode=talvez', {}), /sslmode inválido/);
    assert.throws(() => buildPostgresOptions('postgres://u:p@h', {}), /sem nome de banco/);
    const o = buildPostgresOptions('postgres://us%40er:p%23w@h.com:6543/meu%20db?sslmode=require', { DATABASE_POOL_MAX: '999' });
    assert.deepEqual([o.username, o.password, o.database, o.port], ['us@er', 'p#w', 'meu db', 6543]);
    assert.equal(o.max, 5, 'valor fora da faixa cai no padrão');
    assert.deepEqual([o.connect_timeout, o.max_lifetime, o.connection.statement_timeout], [10, 1800, 15000]);
  }],
  ['maskDatabaseUrl esconde a senha', async () => {
    assert.equal(maskDatabaseUrl('postgres://admin:S3gredo!@db:5432/x'), 'postgres://admin:***@db:5432/x');
  }],
  ['connectPostgres: query via unsafe com params, transação via begin, close idempotente', async () => {
    const log: string[] = [];
    let opts: any;
    const client = connectPostgres('postgres://u:senhaSecreta@h.com/app?sslmode=require', {
      env: {},
      factory: (o) => {
        opts = o;
        return {
          unsafe: async (text: string, params: unknown[]) => { log.push(`unsafe:${text}:${JSON.stringify(params)}`); return [{ ok: 1 }]; },
          begin: async (fn: any) => { log.push('begin'); return fn({ unsafe: async (t: string) => { log.push(`tx:${t}`); return []; } }); },
          end: async () => { log.push('end'); },
        };
      },
    });
    assert.equal(opts.password, 'senhaSecreta');
    assert.deepEqual(await client.query('SELECT $1', [7]), [{ ok: 1 }]);
    assert.equal(await client.ping(), true);
    await client.transaction((tx) => tx.query('SELECT 2'));
    await client.close();
    await client.close();
    assert.equal(log.filter((l) => l === 'end').length, 1);
    assert.ok(log.includes('begin') && log.includes('tx:SELECT 2'));
  }],
  ['connectPostgres: erro do driver sai sem senha da URL; ping falso em falha', async () => {
    const client = connectPostgres('postgres://u:p@h.com/app?sslmode=require', {
      env: {},
      factory: () => ({
        unsafe: async () => { throw Object.assign(new Error('connect falhou postgres://admin:SenhaVazada@h.com/app'), { code: 'ECONNREFUSED' }); },
        begin: async () => { throw new Error('x'); },
        end: async () => {},
      }),
    });
    await assert.rejects(client.query('SELECT 1'), (e: Error) => !e.message.includes('SenhaVazada') && e.message.includes('ECONNREFUSED'));
    assert.equal(await client.ping(), false);
  }],
  ['ensureSchema: transação única, só DDL aditivo e idempotente, base DDL antes dos ALTER', async () => {
    const { db, calls, events } = fakeDb();
    await ensureSchema(db, { baseDdl: 'CREATE TABLE IF NOT EXISTS oauth_users (id TEXT);' });
    assert.deepEqual(events, ['BEGIN', 'COMMIT']);
    assert.equal(calls.length, SCHEMA_STATEMENTS.length + 1);
    assert.ok(calls[0].text.includes('oauth_users'));
    for (const s of SCHEMA_STATEMENTS) {
      assert.ok(/IF NOT EXISTS|IF EXISTS/.test(s), `não idempotente: ${s.slice(0, 50)}`);
      assert.ok(!/\b(DROP|TRUNCATE|DELETE)\b/i.test(s), 'DDL destrutivo');
    }
    const joined = SCHEMA_STATEMENTS.join('\n');
    for (const t of ['audit_logs', 'oauth_provider_tokens', 'model_hierarchy_configs', 'oauth_clients', 'oauth_authorization_codes', 'oauth_refresh_tokens', 'password_hash', 'items_json', 'paragraphs_json']) {
      assert.ok(joined.includes(t), `faltou ${t}`);
    }
  }],
  ['ensureSchema: falha no meio faz ROLLBACK e propaga', async () => {
    let n = 0;
    const { db, events } = fakeDb(() => { if (++n === 3) throw new Error('boom'); return []; });
    await assert.rejects(ensureSchema(db), /boom/);
    assert.deepEqual(events, ['BEGIN', 'ROLLBACK']);
  }],
  ['PgAuditStore.insert: 8 colunas parametrizadas, nada interpolado', async () => {
    const { db, calls } = fakeDb();
    await new PgAuditStore(db).insert({
      id: 'i1', userId: 'u1', userEmail: "a'; DROP TABLE x;--@t.com", role: 'admin', toolName: 'get_hierarchy',
      status: 'ok', summary: 's', createdAt: '2026-12-06T12:00:00.000Z',
    });
    assert.equal(calls[0].params.length, 8);
    assertParameterized(calls[0], ["DROP TABLE", 'a@t']);
  }],
  ['PgAuditStore.list: filtros viram $n em ordem; limite clampado; linhas mapeadas; status desconhecido vira error', async () => {
    const { db, calls } = fakeDb(() => [
      { id: 'a', user_id: 'u', user_email: null, role: null, tool_name: 't', status: 'ok', summary: 's', created_at: new Date('2026-12-06T12:00:00Z') },
      { id: 'b', user_id: null, user_email: null, role: null, tool_name: 't', status: 'lixo', summary: '', created_at: '2026-12-06T13:00:00Z' },
    ]);
    const out = await new PgAuditStore(db).list({ userId: 'u', status: 'denied', since: '2026-01-01T00:00:00Z', limit: 9999 });
    assertParameterized(calls[0], ['denied']);
    assert.deepEqual(calls[0].params, ['u', 'denied', '2026-01-01T00:00:00Z', 500]);
    assert.ok(/WHERE user_id = \$1 AND status = \$2 AND created_at >= \$3/.test(calls[0].text));
    assert.ok(/ORDER BY created_at DESC/.test(calls[0].text) && /LIMIT \$4/.test(calls[0].text));
    assert.equal(out[0].createdAt, '2026-12-06T12:00:00.000Z');
    assert.equal(out[1].status, 'error');
    await new PgAuditStore(db).list();
    assert.ok(!/WHERE/.test(calls[1].text));
    assert.deepEqual(calls[1].params, [50]);
  }],
  ['PgHierarchyStore: upsert por papel e leitura mapeada; texto cifrado só em parâmetro', async () => {
    const enc = 'v1:AAAAAAAAAAAAAAAA:BBBBBBBBBBBBBBBB:CCCC';
    const { db, calls } = fakeDb(({ text }) =>
      text.startsWith('SELECT')
        ? [{ role: 'controller', provider: 'anthropic', base_url: 'https://api.anthropic.com', model: 'm', api_key_enc: enc, updated_at: new Date('2026-12-06T00:00:00Z'), updated_by: 'u1' }]
        : [],
    );
    const store = new PgHierarchyStore(db);
    await store.put({ role: 'controller', provider: 'anthropic', baseUrl: 'https://api.anthropic.com', model: 'm', apiKeyEnc: enc, updatedAt: '2026-12-06T00:00:00.000Z', updatedBy: 'u1' });
    assertParameterized(calls[0], [enc]);
    assert.ok(/ON CONFLICT \(role\) DO UPDATE/.test(calls[0].text));
    const got = await store.get('controller');
    assert.equal(got?.apiKeyEnc, enc);
    assert.equal(got?.updatedAt, '2026-12-06T00:00:00.000Z');
    const empty = new PgHierarchyStore(fakeDb().db);
    assert.equal(await empty.get('executor'), null);
  }],
  ['PgOAuthTokenStore: BIGINT (string) vira número; status desconhecido falha fechado em reauth_required', async () => {
    const { db, calls } = fakeDb(({ text }) =>
      text.startsWith('SELECT')
        ? [{ account_id: 'a', provider: 'graph', access_token_enc: 'v1:x', refresh_token_enc: null, expires_at: '1790000000000', scope: null, status: 'estranho', last_error: null, updated_at: '2026-12-06T00:00:00Z' }]
        : [],
    );
    const store = new PgOAuthTokenStore(db);
    const got = await store.get('a');
    assert.equal(got?.expiresAt, 1790000000000);
    assert.equal(got?.status, 'reauth_required');
    await store.put({ accountId: 'a', provider: 'graph', accessTokenEnc: 'v1:x', refreshTokenEnc: null, expiresAt: 1, scope: null, status: 'active', lastError: null, updatedAt: '2026-12-06T00:00:00.000Z' });
    assertParameterized(calls[1]);
    assert.equal(calls[1].params.length, 9);
  }],
  ['PgAuthStore usuários: case-insensitive por e-mail; papel/status desconhecidos falham fechado', async () => {
    const { db, calls } = fakeDb(() => [{ id: 'u1', email: 'ANA@Autum.test', name: 'Ana', role: 'superuser', status: 'ativo', password_hash: 'scrypt$x' }]);
    const user = await new PgAuthStore(db).getUserByEmail('Ana@autum.test');
    assert.deepEqual([user?.email, user?.role, user?.status], ['ana@autum.test', 'viewer', 'suspended']);
    assertParameterized(calls[0]);
    assert.ok(/LOWER\(email\) = LOWER\(\$1\)/.test(calls[0].text));
    assert.equal(await new PgAuthStore(fakeDb().db).getUserById('x'), null);
  }],
  ['PgAuthStore cliente: arrays em JSON, ida e volta, ON CONFLICT DO NOTHING (cliente não é sobrescrito)', async () => {
    let saved: readonly unknown[] = [];
    const { db, calls } = fakeDb(({ text, params }) => {
      if (text.startsWith('INSERT')) { saved = params; return []; }
      return [{
        client_id: saved[0], client_secret_hash: saved[1], client_name: saved[2], redirect_uris_json: saved[3], grant_types_json: saved[4],
        response_types_json: saved[5], token_endpoint_auth_method: saved[6], scope: saved[7], created_at: String(saved[8]),
      }];
    });
    const store = new PgAuthStore(db);
    const rec = {
      clientId: 'c1', clientSecretHash: null, clientName: 'Claude', redirectUris: ['https://claude.ai/api/mcp/auth_callback'],
      grantTypes: ['authorization_code', 'refresh_token'], responseTypes: ['code'], tokenEndpointAuthMethod: 'none' as const,
      scope: 'mcp', createdAt: 1790000000000,
    };
    await store.saveClient(rec);
    assert.ok(/ON CONFLICT \(client_id\) DO NOTHING/.test(calls[0].text));
    assertParameterized(calls[0]);
    assert.deepEqual(await store.getClient('c1'), rec);
  }],
  ['PgAuthStore.consumeCode: UPDATE condicional atômico; code já usado devolve registro com usedAt; inexistente = null', async () => {
    const row = { code_hash: 'h', client_id: 'c', user_id: 'u', redirect_uri: 'r', code_challenge: 'ch', scope: 's', resource: 'res', family_id: 'f', expires_at: '99', used_at: null };
    const fresh = fakeDb(({ text }) => (text.startsWith('UPDATE') ? [{ ...row, used_at: '50' }] : []));
    const first = await new PgAuthStore(fresh.db).consumeCode('h', 50);
    assert.equal(first?.usedAt, null, 'devolve o estado ANTERIOR ao consumo');
    assert.ok(/WHERE code_hash = \$1 AND used_at IS NULL RETURNING/.test(fresh.calls[0].text));
    assert.equal(fresh.calls.length, 1);
    const reused = fakeDb(({ text }) => (text.startsWith('UPDATE') ? [] : [{ ...row, used_at: '50' }]));
    const second = await new PgAuthStore(reused.db).consumeCode('h', 60);
    assert.equal(second?.usedAt, 50);
    assert.equal(await new PgAuthStore(fakeDb().db).consumeCode('nada', 1), null);
  }],
  ['PgAuthStore refresh: marcar usado só vence uma vez; revogar família é parametrizado', async () => {
    let used = false;
    const { db, calls } = fakeDb(({ text }) => {
      if (/SET used_at/.test(text)) { if (used) return []; used = true; return [{ token_hash: 'h' }]; }
      return [];
    });
    const store = new PgAuthStore(db);
    assert.equal(await store.markRefreshTokenUsed('h', 1), true);
    assert.equal(await store.markRefreshTokenUsed('h', 2), false);
    assert.ok(/used_at IS NULL AND revoked_at IS NULL RETURNING/.test(calls[0].text));
    await store.revokeRefreshFamily('fam', 3);
    assertParameterized(calls[2]);
    assert.ok(/SET revoked_at = \$2 WHERE family_id = \$1 AND revoked_at IS NULL/.test(calls[2].text));
    await store.saveRefreshToken({ tokenHash: 'h', familyId: 'f', clientId: 'c', userId: 'u', scope: 's', resource: 'r', expiresAt: 5, usedAt: null, revokedAt: null });
    assert.equal(calls[3].params.length, 9);
  }],
  ['injeção: nenhum store interpola valores — todo SQL emitido usa só $n', async () => {
    const evil = "x'; DROP TABLE oauth_users; --";
    const { db, calls } = fakeDb();
    const auth = new PgAuthStore(db);
    await auth.getUserByEmail(evil);
    await auth.getUserById(evil);
    await auth.getClient(evil);
    await auth.getRefreshToken(evil);
    await auth.markRefreshTokenUsed(evil, 1);
    await auth.revokeRefreshFamily(evil, 1);
    await auth.consumeCode(evil, 1);
    await new PgAuditStore(db).list({ userId: evil, toolName: evil });
    await new PgHierarchyStore(db).get(evil as any);
    await new PgOAuthTokenStore(db).get(evil);
    assert.ok(calls.length >= 10);
    for (const c of calls) assertParameterized(c, ['DROP TABLE']);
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
console.log(`\ntest-db-postgres: ${tests.length - failed}/${tests.length} passaram (cliente falso; sem PostgreSQL real)`);
if (failed > 0) process.exit(1);
