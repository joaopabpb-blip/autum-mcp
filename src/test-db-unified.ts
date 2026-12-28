// Parte 13.c — src/db.ts unificado com src/core/db-postgres.ts.
// - sandbox (SQLite real em diretório temporário): hierarquia em colunas próprias, nomes reservados
//   __level/__items/__paragraphs descartados na escrita, linha legada ainda lida.
// - postgres_live (driver FALSO, sem PostgreSQL real): ensureSchema em transação, e code/refresh_token
//   do OAuth vão para o Postgres via PgAuthStore, não para memória.
// Rodar: "/Users/administrador/Library/Application Support/Antigravity/bin/agy-node" src/test-db-unified.ts

import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

delete process.env.DATABASE_URL;
process.env.NODE_ENV = 'test';

const db = await import('./db.ts');
const { SCHEMA_STATEMENTS } = await import('./core/db-postgres.ts');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'db-unified-'));

// Banco de versão antiga já em disco (fixture congelada de propósito): oauth_users sem password_hash
// e com prefixo de token gravado em access_token_preview, como antes da Parte 5.
const legacyDb = new DatabaseSync(path.join(dir, 'pg_sandbox.sqlite'));
legacyDb.exec(`CREATE TABLE oauth_users (
  id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT NOT NULL, avatar_url TEXT,
  provider TEXT NOT NULL DEFAULT 'oauth2', provider_user_id TEXT, role TEXT NOT NULL DEFAULT 'member',
  status TEXT NOT NULL DEFAULT 'active', access_token_preview TEXT,
  scopes TEXT NOT NULL DEFAULT 'openid profile email', last_login_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')))`);
const insertLegacy = legacyDb.prepare('INSERT INTO oauth_users (id, email, name, access_token_preview) VALUES (?, ?, ?, ?)');
for (const [id, preview] of [
  ['u_prefixo', 'ya29.a0AfH6SMBlegado'],
  ['u_jwt', 'eyJhbGciOiJIUzI1NiJ9.legado'],
  ['u_ativo', 'Token ativo'],
  ['u_expirado', 'Expirado'],
  ['u_sem', 'Sem token'],
  ['u_nulo', null],
] as const) {
  insertLegacy.run(id, `${id}@legado.dev`, id, preview);
}
legacyDb.close();

await db.initDatabase(dir);

type Case = [string, () => Promise<void>];
const tests: Case[] = [
  ['sandbox: prefixo de token legado em oauth_users é limpo em repouso ao abrir o banco', async () => {
    const raw = new DatabaseSync(path.join(dir, 'pg_sandbox.sqlite'));
    const rows = raw
      .prepare("SELECT id, access_token_preview AS p FROM oauth_users WHERE email LIKE '%@legado.dev'")
      .all() as { id: string; p: string | null }[];
    raw.close();
    assert.deepEqual(Object.fromEntries(rows.map((r) => [r.id, r.p])), {
      u_prefixo: 'Token ativo',
      u_jwt: 'Token ativo',
      u_ativo: 'Token ativo',
      u_expirado: 'Expirado',
      u_sem: 'Sem token',
      u_nulo: null,
    });
  }],

  ['sandbox: login (upsert) não reativa conta suspensa nem troca papel definido pelo admin', async () => {
    await db.createUser({ email: 'suspensa@teste.dev', name: 'Suspensa', role: 'viewer', status: 'suspended' });
    const { user } = await db.upsertOAuthUser({
      email: 'suspensa@teste.dev', name: 'Outro Nome', provider: 'google', providerUserId: 'g_1',
      scopes: 'openid', accessTokenPreview: 'Token ativo', role: 'admin',
    });
    assert.equal(user.status, 'suspended');
    assert.equal(user.role, 'viewer');
    const nova = await db.upsertOAuthUser({
      email: 'nova@teste.dev', name: 'Nova', provider: 'github', providerUserId: 'gh_1',
      scopes: 'openid', accessTokenPreview: 'Token ativo', role: 'member',
    });
    assert.deepEqual([nova.user.status, nova.user.role], ['active', 'member'], 'conta nova nasce ativa com o papel pedido');
  }],

  ['sandbox: level/items/paragraphs em colunas; nomes reservados não viram atributo', async () => {
    await db.upsertConvertedResource({
      resource_uri: 'autum://res/hier',
      title: 'Hierarquia',
      sections: [
        { level: 1, heading: 'Raiz', content: 'c1', paragraphs: ['p1', 'p2'] },
        {
          level: 3, heading: 'Filho', content: 'c2', items: ['i1', 'i2'],
          attributes: { cliente: 'ACME', __items: ['injetado'], __level: 9, extra: 'ok' },
        },
      ],
    });
    const res = await db.getConvertedResourceByUri('autum://res/hier');
    assert.ok(res);
    const [a, b] = res.sections;
    assert.equal(a.level, 1);
    assert.deepEqual(a.paragraphs, ['p1', 'p2']);
    assert.equal(b.level, 3, 'atributo __level não pode sobrescrever o level real');
    assert.deepEqual(b.items, ['i1', 'i2'], 'atributo __items não pode sobrescrever items');
    assert.equal(b.cliente, 'ACME');
    assert.deepEqual(b.attributes, { cliente: 'ACME', extra: 'ok' });

    const raw = new DatabaseSync(path.join(dir, 'pg_sandbox.sqlite'));
    const row = raw.prepare("SELECT level, items_json, attributes_json FROM resource_sections WHERE heading = 'Filho'").get() as any;
    raw.close();
    assert.equal(row.level, 3);
    assert.equal(row.items_json, JSON.stringify(['i1', 'i2']));
    assert.ok(!String(row.attributes_json).includes('__'), 'attributes_json sem chaves reservadas');
  }],

  ['sandbox: linha legada (__level/__items em attributes_json) continua legível', async () => {
    await db.upsertConvertedResource({ resource_uri: 'autum://res/legado', title: 'Legado', sections: [] });
    const raw = new DatabaseSync(path.join(dir, 'pg_sandbox.sqlite'));
    raw.prepare(
      `INSERT INTO resource_sections (id, resource_uri, section_index, heading, content, tags_json, attributes_json)
       VALUES ('sec_legado', 'autum://res/legado', 0, 'Antiga', 'texto', '[]', ?)`,
    ).run(JSON.stringify({ cidade: 'Recife', __level: 2, __items: ['x'], __paragraphs: ['y'] }));
    raw.close();
    const res = await db.getConvertedResourceByUri('autum://res/legado');
    const s = res!.sections[0];
    assert.equal(s.level, 2);
    assert.deepEqual(s.items, ['x']);
    assert.deepEqual(s.paragraphs, ['y']);
    assert.deepEqual(s.attributes, { cidade: 'Recife' });
  }],

  ['sandbox: auth store mantém code em memória e consome uma vez', async () => {
    const store = db.createDbAuthStore();
    const code = {
      codeHash: 'h1', clientId: 'c', userId: 'u', redirectUri: 'https://x/cb', codeChallenge: 'x'.repeat(43),
      scope: 'mcp', resource: 'https://x/mcp', familyId: 'f', expiresAt: Date.now() + 60_000, usedAt: null,
    };
    await store.saveCode(code);
    assert.equal((await store.consumeCode('h1', 1))?.usedAt, null);
    assert.equal((await store.consumeCode('h1', 2))?.usedAt, 1);
  }],

  ['postgres_live (driver falso): ensureSchema em transação e code/refresh no Postgres', async () => {
    const calls: { text: string; params: unknown[]; tx: boolean }[] = [];
    let ended = false;
    const respond = (text: string, params: unknown[]): unknown[] => {
      if (/UPDATE oauth_authorization_codes/.test(text)) {
        return [{ code_hash: params[0], client_id: 'c', user_id: 'u', redirect_uri: 'r', code_challenge: 'cc',
          scope: 'mcp', resource: 'res', family_id: 'f', expires_at: '999', used_at: null }];
      }
      if (/UPDATE oauth_refresh_tokens SET used_at/.test(text)) return [{ token_hash: params[0] }];
      return [];
    };
    const runner = (tx: boolean) => ({
      async unsafe(text: string, params: unknown[] = []) {
        calls.push({ text, params, tx });
        return respond(text, params);
      },
    });
    const fakeDriver: any = Object.assign(
      async (strings: TemplateStringsArray, ...values: unknown[]) => {
        calls.push({ text: strings.join('?'), params: values, tx: false });
        return [{ total: 0 }];
      },
      {
        ...runner(false),
        async begin(fn: (tx: any) => Promise<unknown>) {
          return fn(runner(true));
        },
        async end() {
          ended = true;
        },
      },
    );
    let seenSsl: unknown;
    const result = await db.configurePostgres('postgres://u:segredo@db.interno:5432/app?sslmode=require', false, {
      factory: (o) => {
        seenSsl = o.ssl;
        return fakeDriver;
      },
    });
    assert.equal(result.ok, true, result.error);
    assert.equal(result.status.mode, 'postgres_live');
    assert.deepEqual(seenSsl, { rejectUnauthorized: false }, 'sslmode=require passa pela política de buildPostgresOptions');

    const ddl = calls.filter((c) => c.tx).map((c) => c.text);
    assert.match(ddl[0], /CREATE TABLE IF NOT EXISTS oauth_users/, 'base DDL do db.ts primeiro');
    assert.equal(ddl.length, 1 + SCHEMA_STATEMENTS.length, 'depois todo SCHEMA_STATEMENTS, na mesma transação');
    assert.ok(!/audit_logs|oauth_dcr_clients|model_hierarchy_configs/.test(ddl[0]), 'base DDL não redefine tabelas do db-postgres');
    const cleanup = calls.find((c) => /^UPDATE oauth_users SET access_token_preview/.test(c.text));
    assert.ok(cleanup, 'limpeza em repouso do prefixo legado também roda no Postgres');
    assert.match(cleanup!.text, /NOT IN \('Token ativo', 'Expirado', 'Sem token'\)/);

    calls.length = 0;
    const store = db.createDbAuthStore();
    await store.saveCode({
      codeHash: 'h2', clientId: 'c', userId: 'u', redirectUri: 'r', codeChallenge: 'cc', scope: 'mcp',
      resource: 'res', familyId: 'f', expiresAt: 999, usedAt: null,
    });
    const consumed = await store.consumeCode('h2', 5);
    assert.equal(consumed?.codeHash, 'h2');
    assert.equal(await store.markRefreshTokenUsed('t1', 6), true);
    await store.revokeRefreshFamily('f', 7);
    const texts = calls.map((c) => c.text).join('\n');
    assert.match(texts, /INSERT INTO oauth_authorization_codes/);
    assert.match(texts, /UPDATE oauth_authorization_codes SET used_at = \$2 WHERE code_hash = \$1 AND used_at IS NULL/);
    assert.match(texts, /UPDATE oauth_refresh_tokens SET revoked_at/);
    assert.ok(calls.every((c) => !c.text.includes('h2') && !c.text.includes('segredo')), 'valores só por parâmetro');

    calls.length = 0;
    await db.createDbAuditStore().insert({
      id: 'a1', userId: null, userEmail: null, role: null, toolName: 't', status: 'ok', summary: '', createdAt: new Date().toISOString(),
    });
    await db.createDbHierarchyStore().get('controller');
    assert.match(calls[0].text, /INSERT INTO audit_logs/);
    assert.match(calls[1].text, /FROM model_hierarchy_configs WHERE role = \$1/);

    const back = await db.configurePostgres('', true);
    assert.equal(back.status.mode, 'postgres_sandbox');
    assert.equal(ended, true, 'troca para sandbox encerra o pool');
  }],

  ['postgres_live: erro de conexão sai sem senha e cai em sandbox', async () => {
    const res = await db.configurePostgres('postgres://u:segredo@db.interno:5432/app', false, {
      factory: () => {
        throw new Error('connect ECONNREFUSED postgres://u:segredo@db.interno:5432/app');
      },
    });
    assert.equal(res.ok, false);
    assert.ok(!String(res.error).includes('segredo'));
    assert.equal(res.status.mode, 'postgres_sandbox');
  }],
];

let failed = 0;
for (const [name, fn] of tests) {
  try {
    await fn();
    console.log(`ok   - ${name}`);
  } catch (error) {
    failed += 1;
    console.log(`FAIL - ${name}\n       ${(error as Error)?.stack ?? error}`);
  }
}
fs.rmSync(dir, { recursive: true, force: true });
console.log(`\ntest-db-unified: ${tests.length - failed}/${tests.length} passaram (SQLite real; Postgres com driver falso)`);
process.exit(failed ? 1 : 0);
