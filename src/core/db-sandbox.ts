// Camada SQLite Sandbox local (v1.1 — extraída de src/db.ts).
//
// Mantém paridade completa de schema e contratos com src/core/db-postgres.ts para desenvolvimento
// e suíte E2E no MacBook Air de 4 GB (sem Docker local), persistindo em disco:
//   - audit_logs (SqliteAuditStore)
//   - model_hierarchy_configs (SqliteHierarchyStore)
//   - oauth_provider_tokens (SqliteOAuthTokenStore)
//   - external_db_configs (SqliteExternalDbStore)
//   - oauth_dcr_clients, oauth_authorization_codes e oauth_refresh_tokens (SqliteAuthStore)

import type { DatabaseSync } from 'node:sqlite';
import { AUDIT_STATUSES, clampLimit, type AuditEntry, type AuditFilter, type AuditStatus, type AuditStore } from './audit.ts';
import type {
  AuthCodeRecord,
  AuthStore,
  AuthUserRecord,
  OAuthClientRecord,
  RefreshTokenRecord,
} from './auth.ts';
import type { ExternalDbEngine, ExternalDbStore, StoredExternalDbConfig } from './external-db.ts';
import type { HierarchyRole, HierarchyStore, StoredConnector } from './hierarchy.ts';
import type { OAuthTokenStore, StoredOAuthTokens, TokenStatus } from './oauth-refresh.ts';

export const SQLITE_SANDBOX_SCHEMA_DDL = `CREATE TABLE IF NOT EXISTS oauth_users (
  id TEXT PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  avatar_url TEXT,
  provider TEXT NOT NULL DEFAULT 'oauth2',
  provider_user_id TEXT,
  role TEXT NOT NULL DEFAULT 'member',
  status TEXT NOT NULL DEFAULT 'active',
  access_token_preview TEXT,
  password_hash TEXT,
  scopes TEXT NOT NULL DEFAULT 'openid profile email',
  last_login_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS email_messages (
  id TEXT PRIMARY KEY,
  sender TEXT NOT NULL,
  recipient TEXT NOT NULL,
  subject TEXT NOT NULL,
  body TEXT NOT NULL,
  received_at TEXT NOT NULL,
  converted_resource_uri TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS converted_resources (
  resource_uri TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  source_type TEXT NOT NULL DEFAULT 'email',
  summary TEXT,
  raw_json TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS resource_sections (
  id TEXT PRIMARY KEY,
  resource_uri TEXT NOT NULL,
  section_index INTEGER NOT NULL,
  heading TEXT,
  content TEXT NOT NULL,
  cliente TEXT,
  cidade TEXT,
  produto TEXT,
  licenca_ativa INTEGER,
  valor_brl REAL,
  tags_json TEXT,
  attributes_json TEXT,
  level INTEGER NOT NULL DEFAULT 1,
  items_json TEXT,
  paragraphs_json TEXT
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  user_id TEXT,
  user_email TEXT,
  role TEXT,
  tool_name TEXT NOT NULL,
  status TEXT NOT NULL,
  summary TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_dcr_clients (
  client_id TEXT PRIMARY KEY,
  payload_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_authorization_codes (
  code_hash TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  scope TEXT NOT NULL,
  resource TEXT NOT NULL,
  family_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER
);

CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
  token_hash TEXT PRIMARY KEY,
  family_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  scope TEXT NOT NULL,
  resource TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  revoked_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_sqlite_oauth_refresh_family ON oauth_refresh_tokens (family_id);

CREATE TABLE IF NOT EXISTS oauth_provider_tokens (
  account_id TEXT PRIMARY KEY,
  provider TEXT NOT NULL,
  access_token_enc TEXT NOT NULL,
  refresh_token_enc TEXT,
  expires_at INTEGER NOT NULL,
  scope TEXT,
  status TEXT NOT NULL DEFAULT 'active',
  last_error TEXT,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS model_hierarchy_configs (
  role TEXT PRIMARY KEY,
  provider TEXT NOT NULL,
  base_url TEXT NOT NULL,
  model TEXT NOT NULL,
  api_key_enc TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  updated_by TEXT
);

CREATE TABLE IF NOT EXISTS external_db_configs (
  target_id TEXT PRIMARY KEY,
  engine TEXT NOT NULL,
  connection_url_enc TEXT,
  read_only INTEGER NOT NULL DEFAULT 0,
  allowed_schemas_json TEXT NOT NULL DEFAULT '["public"]',
  max_rows INTEGER NOT NULL DEFAULT 200,
  statement_timeout_ms INTEGER NOT NULL DEFAULT 5000,
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL
);`;

export const SQLITE_ADDITIVE_ALTERS: readonly string[] = [
  'ALTER TABLE oauth_users ADD COLUMN password_hash TEXT',
  'ALTER TABLE resource_sections ADD COLUMN level INTEGER NOT NULL DEFAULT 1',
  'ALTER TABLE resource_sections ADD COLUMN items_json TEXT',
  'ALTER TABLE resource_sections ADD COLUMN paragraphs_json TEXT',
];

export function applySqliteSandboxSchema(sqlite: DatabaseSync, cleanupSql: string): void {
  sqlite.exec(SQLITE_SANDBOX_SCHEMA_DDL);
  for (const alter of SQLITE_ADDITIVE_ALTERS) {
    try {
      sqlite.exec(alter);
    } catch {
      // coluna já existente em banco anterior
    }
  }
  sqlite.exec(cleanupSql);
}

function parseJsonSafe<T>(raw: unknown, fallback: T): T {
  if (typeof raw !== 'string' || !raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export class SqliteAuditStore implements AuditStore {
  #getDb: () => DatabaseSync;
  constructor(getDb: () => DatabaseSync) {
    this.#getDb = getDb;
  }

  async insert(entry: AuditEntry): Promise<void> {
    this.#getDb()
      .prepare(
        'INSERT INTO audit_logs (id, user_id, user_email, role, tool_name, status, summary, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      )
      .run(
        entry.id,
        entry.userId,
        entry.userEmail,
        entry.role,
        entry.toolName,
        entry.status,
        entry.summary,
        entry.createdAt,
      );
  }

  async list(filter?: AuditFilter): Promise<AuditEntry[]> {
    const limit = clampLimit(filter?.limit);
    const clauses: string[] = [];
    const params: (string | number)[] = [];
    if (filter?.userId?.trim()) {
      clauses.push('user_id = ?');
      params.push(filter.userId.trim());
    }
    if (filter?.toolName?.trim()) {
      clauses.push('tool_name = ?');
      params.push(filter.toolName.trim());
    }
    if (filter?.status?.trim()) {
      clauses.push('status = ?');
      params.push(filter.status.trim());
    }
    if (filter?.since?.trim()) {
      clauses.push('created_at >= ?');
      params.push(filter.since.trim());
    }
    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    params.push(limit);
    const rows = this.#getDb()
      .prepare(
        `SELECT id, user_id, user_email, role, tool_name, status, summary, created_at FROM audit_logs ${whereSql} ORDER BY created_at DESC LIMIT ?`,
      )
      .all(...params) as Record<string, unknown>[];
    return rows.map((r) => ({
      id: String(r.id),
      userId: r.user_id ? String(r.user_id) : null,
      userEmail: r.user_email ? String(r.user_email) : null,
      role: r.role ? String(r.role) : null,
      toolName: String(r.tool_name),
      status: (AUDIT_STATUSES.includes(r.status as AuditStatus) ? r.status : 'error') as AuditStatus,
      summary: String(r.summary),
      createdAt: r.created_at ? String(r.created_at) : new Date().toISOString(),
    }));
  }
}

export class SqliteHierarchyStore implements HierarchyStore {
  #getDb: () => DatabaseSync;
  constructor(getDb: () => DatabaseSync) {
    this.#getDb = getDb;
  }

  async get(role: HierarchyRole): Promise<StoredConnector | null> {
    const row = this.#getDb()
      .prepare(
        'SELECT role, provider, base_url, model, api_key_enc, updated_at, updated_by FROM model_hierarchy_configs WHERE role = ? LIMIT 1',
      )
      .get(role) as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      role: String(row.role) as HierarchyRole,
      provider: String(row.provider) as StoredConnector['provider'],
      baseUrl: String(row.base_url),
      model: String(row.model),
      apiKeyEnc: String(row.api_key_enc),
      updatedAt: String(row.updated_at),
      updatedBy: String(row.updated_by ?? ''),
    };
  }

  async put(record: StoredConnector): Promise<void> {
    this.#getDb()
      .prepare(
        `INSERT INTO model_hierarchy_configs (role, provider, base_url, model, api_key_enc, updated_at, updated_by)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (role) DO UPDATE SET
           provider = excluded.provider,
           base_url = excluded.base_url,
           model = excluded.model,
           api_key_enc = excluded.api_key_enc,
           updated_at = excluded.updated_at,
           updated_by = excluded.updated_by`,
      )
      .run(
        record.role,
        record.provider,
        record.baseUrl,
        record.model,
        record.apiKeyEnc,
        record.updatedAt,
        record.updatedBy,
      );
  }
}

export class SqliteOAuthTokenStore implements OAuthTokenStore {
  #getDb: () => DatabaseSync;
  constructor(getDb: () => DatabaseSync) {
    this.#getDb = getDb;
  }

  async get(accountId: string): Promise<StoredOAuthTokens | null> {
    const row = this.#getDb()
      .prepare(
        `SELECT account_id, provider, access_token_enc, refresh_token_enc, expires_at, scope, status, last_error, updated_at
         FROM oauth_provider_tokens WHERE account_id = ? LIMIT 1`,
      )
      .get(accountId) as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      accountId: String(row.account_id),
      provider: String(row.provider),
      accessTokenEnc: String(row.access_token_enc),
      refreshTokenEnc: row.refresh_token_enc == null ? null : String(row.refresh_token_enc),
      expiresAt: Number(row.expires_at),
      scope: row.scope == null ? null : String(row.scope),
      status: (row.status === 'active' ? 'active' : 'reauth_required') as TokenStatus,
      lastError: row.last_error == null ? null : String(row.last_error),
      updatedAt: String(row.updated_at),
    };
  }

  async put(record: StoredOAuthTokens): Promise<void> {
    this.#getDb()
      .prepare(
        `INSERT INTO oauth_provider_tokens
           (account_id, provider, access_token_enc, refresh_token_enc, expires_at, scope, status, last_error, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (account_id) DO UPDATE SET
           provider = excluded.provider,
           access_token_enc = excluded.access_token_enc,
           refresh_token_enc = excluded.refresh_token_enc,
           expires_at = excluded.expires_at,
           scope = excluded.scope,
           status = excluded.status,
           last_error = excluded.last_error,
           updated_at = excluded.updated_at`,
      )
      .run(
        record.accountId,
        record.provider,
        record.accessTokenEnc,
        record.refreshTokenEnc,
        record.expiresAt,
        record.scope,
        record.status,
        record.lastError,
        record.updatedAt,
      );
  }
}

export class SqliteExternalDbStore implements ExternalDbStore {
  #getDb: () => DatabaseSync;
  constructor(getDb: () => DatabaseSync) {
    this.#getDb = getDb;
  }

  #map(row: Record<string, unknown>): StoredExternalDbConfig {
    return {
      targetId: String(row.target_id),
      engine: (row.engine === 'sqlite_sandbox' ? 'sqlite_sandbox' : 'postgres') as ExternalDbEngine,
      connectionUrlEnc: row.connection_url_enc == null ? null : String(row.connection_url_enc),
      readOnly: Number(row.read_only ?? 0) === 1,
      allowedSchemas: parseJsonSafe<string[]>(row.allowed_schemas_json, ['public']),
      maxRows: Number(row.max_rows ?? 200),
      statementTimeoutMs: Number(row.statement_timeout_ms ?? 5000),
      updatedAt: String(row.updated_at),
      updatedBy: String(row.updated_by ?? ''),
    };
  }

  async get(targetId: string): Promise<StoredExternalDbConfig | null> {
    const row = this.#getDb()
      .prepare(
        `SELECT target_id, engine, connection_url_enc, read_only, allowed_schemas_json, max_rows, statement_timeout_ms, updated_at, updated_by
         FROM external_db_configs WHERE target_id = ? LIMIT 1`,
      )
      .get(targetId) as Record<string, unknown> | undefined;
    return row ? this.#map(row) : null;
  }

  async list(): Promise<StoredExternalDbConfig[]> {
    const rows = this.#getDb()
      .prepare(
        `SELECT target_id, engine, connection_url_enc, read_only, allowed_schemas_json, max_rows, statement_timeout_ms, updated_at, updated_by
         FROM external_db_configs ORDER BY target_id ASC`,
      )
      .all() as Record<string, unknown>[];
    return rows.map((r) => this.#map(r));
  }

  async put(record: StoredExternalDbConfig): Promise<void> {
    this.#getDb()
      .prepare(
        `INSERT INTO external_db_configs
           (target_id, engine, connection_url_enc, read_only, allowed_schemas_json, max_rows, statement_timeout_ms, updated_at, updated_by)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (target_id) DO UPDATE SET
           engine = excluded.engine,
           connection_url_enc = excluded.connection_url_enc,
           read_only = excluded.read_only,
           allowed_schemas_json = excluded.allowed_schemas_json,
           max_rows = excluded.max_rows,
           statement_timeout_ms = excluded.statement_timeout_ms,
           updated_at = excluded.updated_at,
           updated_by = excluded.updated_by`,
      )
      .run(
        record.targetId,
        record.engine,
        record.connectionUrlEnc,
        record.readOnly ? 1 : 0,
        JSON.stringify(record.allowedSchemas),
        record.maxRows,
        record.statementTimeoutMs,
        record.updatedAt,
        record.updatedBy,
      );
  }

  async remove(targetId: string): Promise<boolean> {
    const res = this.#getDb()
      .prepare('DELETE FROM external_db_configs WHERE target_id = ?')
      .run(targetId);
    return Number(res.changes ?? 0) > 0;
  }
}

export class SqliteAuthStore implements AuthStore {
  #getDb: () => DatabaseSync;
  #userOps: {
    getUserByEmail(email: string): Promise<AuthUserRecord | null>;
    getUserById(id: string): Promise<AuthUserRecord | null>;
  };

  constructor(
    getDb: () => DatabaseSync,
    userOps: {
      getUserByEmail(email: string): Promise<AuthUserRecord | null>;
      getUserById(id: string): Promise<AuthUserRecord | null>;
    },
  ) {
    this.#getDb = getDb;
    this.#userOps = userOps;
  }

  getUserByEmail(email: string): Promise<AuthUserRecord | null> {
    return this.#userOps.getUserByEmail(email);
  }

  getUserById(id: string): Promise<AuthUserRecord | null> {
    return this.#userOps.getUserById(id);
  }

  async saveClient(record: OAuthClientRecord): Promise<void> {
    const payload = JSON.stringify(record);
    const createdAt = new Date(record.createdAt).toISOString();
    this.#getDb()
      .prepare(
        `INSERT INTO oauth_dcr_clients (client_id, payload_json, created_at)
         VALUES (?, ?, ?)
         ON CONFLICT (client_id) DO UPDATE SET payload_json = excluded.payload_json`,
      )
      .run(record.clientId, payload, createdAt);
  }

  async getClient(clientId: string): Promise<OAuthClientRecord | null> {
    const row = this.#getDb()
      .prepare('SELECT payload_json FROM oauth_dcr_clients WHERE client_id = ? LIMIT 1')
      .get(clientId) as { payload_json?: string } | undefined;
    return row?.payload_json ? parseJsonSafe<OAuthClientRecord | null>(row.payload_json, null) : null;
  }

  async saveCode(c: AuthCodeRecord): Promise<void> {
    this.#getDb()
      .prepare(
        `INSERT INTO oauth_authorization_codes
           (code_hash, client_id, user_id, redirect_uri, code_challenge, scope, resource, family_id, expires_at, used_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (code_hash) DO UPDATE SET
           used_at = excluded.used_at`,
      )
      .run(
        c.codeHash,
        c.clientId,
        c.userId,
        c.redirectUri,
        c.codeChallenge,
        c.scope,
        c.resource,
        c.familyId,
        c.expiresAt,
        c.usedAt,
      );
  }

  async consumeCode(codeHash: string, nowMs: number): Promise<AuthCodeRecord | null> {
    const db = this.#getDb();
    const row = db
      .prepare(
        `SELECT code_hash, client_id, user_id, redirect_uri, code_challenge, scope, resource, family_id, expires_at, used_at
         FROM oauth_authorization_codes WHERE code_hash = ? LIMIT 1`,
      )
      .get(codeHash) as Record<string, unknown> | undefined;
    if (!row) return null;
    const before: AuthCodeRecord = {
      codeHash: String(row.code_hash),
      clientId: String(row.client_id),
      userId: String(row.user_id),
      redirectUri: String(row.redirect_uri),
      codeChallenge: String(row.code_challenge),
      scope: String(row.scope),
      resource: String(row.resource),
      familyId: String(row.family_id),
      expiresAt: Number(row.expires_at),
      usedAt: row.used_at == null ? null : Number(row.used_at),
    };
    if (before.usedAt === null) {
      db.prepare('UPDATE oauth_authorization_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL').run(
        nowMs,
        codeHash,
      );
    }
    return before;
  }

  async saveRefreshToken(r: RefreshTokenRecord): Promise<void> {
    this.#getDb()
      .prepare(
        `INSERT INTO oauth_refresh_tokens
           (token_hash, family_id, client_id, user_id, scope, resource, expires_at, used_at, revoked_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        r.tokenHash,
        r.familyId,
        r.clientId,
        r.userId,
        r.scope,
        r.resource,
        r.expiresAt,
        r.usedAt,
        r.revokedAt,
      );
  }

  async getRefreshToken(tokenHash: string): Promise<RefreshTokenRecord | null> {
    const row = this.#getDb()
      .prepare(
        `SELECT token_hash, family_id, client_id, user_id, scope, resource, expires_at, used_at, revoked_at
         FROM oauth_refresh_tokens WHERE token_hash = ? LIMIT 1`,
      )
      .get(tokenHash) as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      tokenHash: String(row.token_hash),
      familyId: String(row.family_id),
      clientId: String(row.client_id),
      userId: String(row.user_id),
      scope: String(row.scope),
      resource: String(row.resource),
      expiresAt: Number(row.expires_at),
      usedAt: row.used_at == null ? null : Number(row.used_at),
      revokedAt: row.revoked_at == null ? null : Number(row.revoked_at),
    };
  }

  async markRefreshTokenUsed(tokenHash: string, nowMs: number): Promise<boolean> {
    const res = this.#getDb()
      .prepare(
        'UPDATE oauth_refresh_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND revoked_at IS NULL',
      )
      .run(nowMs, tokenHash);
    return Number(res.changes ?? 0) === 1;
  }

  async revokeRefreshFamily(familyId: string, nowMs: number): Promise<void> {
    this.#getDb()
      .prepare('UPDATE oauth_refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL')
      .run(nowMs, familyId);
  }

  async revokeUserRefreshTokens(userId: string, nowMs: number): Promise<void> {
    this.#getDb()
      .prepare('UPDATE oauth_refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL')
      .run(nowMs, userId);
  }
}
