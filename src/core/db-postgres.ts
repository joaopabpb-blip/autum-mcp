// Parte 13.c / 13.d — Driver PostgreSQL (postgres_live) com SSL, schema aditivo e stores persistentes.
//
// - buildPostgresOptions(): política de SSL por sslmode; em produção, host não-loopback exige TLS
//   (require/verify-*), salvo opt-out explícito DATABASE_ALLOW_PLAINTEXT=true (rede docker interna).
// - connectPostgres(): cliente mínimo { query, transaction, ping, close } sobre o fork vendor/postgres.
//   Todo valor vai por parâmetro ($1..$n); nunca interpolado no SQL.
// - ensureSchema(): DDL idempotente e SOMENTE aditivo (CREATE ... IF NOT EXISTS / ADD COLUMN IF NOT EXISTS).
// - Pg*Store: implementam AuditStore, HierarchyStore, OAuthTokenStore e AuthStore.
// - Dono único, em postgres_live, do schema e do SQL de audit_logs, model_hierarchy_configs,
//   oauth_clients, oauth_authorization_codes, oauth_refresh_tokens e oauth_provider_tokens:
//   src/db.ts (createDb*Store) só despacha para cá quando o modo é postgres_live.
//
// Testado apenas contra um cliente falso (src/test-db-postgres.ts); não há PostgreSQL real neste ambiente.

import postgres from '../../vendor/postgres/src/index.js';
import type { AuditEntry, AuditFilter, AuditStatus, AuditStore } from './audit.ts';
import { AUDIT_STATUSES, clampLimit } from './audit.ts';
import type { HierarchyRole, HierarchyStore, StoredConnector } from './hierarchy.ts';
import type { ExternalDbEngine, ExternalDbStore, StoredExternalDbConfig } from './external-db.ts';
import type { OAuthTokenStore, StoredOAuthTokens, TokenStatus } from './oauth-refresh.ts';
import type {
  AuthCodeRecord,
  AuthStore,
  AuthUserRecord,
  OAuthClientRecord,
  RefreshTokenRecord,
  TokenEndpointAuthMethod,
} from './auth.ts';
import type { UserAccountStatus, UserRoleName } from './types.ts';
import type { ProviderKind } from './providers.ts';

// ------------------------------------------------------------------ cliente

export type PgRow = Record<string, unknown>;

export interface PgQuery {
  query(text: string, params?: readonly unknown[]): Promise<PgRow[]>;
}

export interface PgClient extends PgQuery {
  transaction<T>(fn: (tx: PgQuery) => Promise<T>): Promise<T>;
  ping(): Promise<boolean>;
  close(): Promise<void>;
}

export type SslMode = 'disable' | 'allow' | 'prefer' | 'require' | 'verify-ca' | 'verify-full';
const SSL_MODES: readonly SslMode[] = ['disable', 'allow', 'prefer', 'require', 'verify-ca', 'verify-full'];

export interface PostgresOptions {
  host: string;
  port: number;
  database: string;
  username: string;
  password: string;
  ssl: false | { rejectUnauthorized: boolean; ca?: string };
  sslmode: SslMode;
  max: number;
  connect_timeout: number;
  idle_timeout: number;
  max_lifetime: number;
  connection: Record<string, string | number>;
}

export class PostgresConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PostgresConfigError';
  }
}

type Env = Record<string, string | undefined>;

const LOOPBACK = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

/** postgres://user:***@host/db — para logs e /healthz. */
export function maskDatabaseUrl(url: string): string {
  return String(url).replace(/(:\/\/[^:/@\s]*):[^@\s]*@/, '$1:***@');
}

function intFrom(value: string | undefined, fallback: number, min: number, max: number): number {
  const n = Number(value);
  return Number.isFinite(n) && n >= min && n <= max ? Math.floor(n) : fallback;
}

export function buildPostgresOptions(databaseUrl: string, env: Env = process.env): PostgresOptions {
  let url: URL;
  try {
    url = new URL(databaseUrl);
  } catch {
    throw new PostgresConfigError('DATABASE_URL inválida (esperado postgres://usuario:senha@host:5432/banco).');
  }
  if (url.protocol !== 'postgres:' && url.protocol !== 'postgresql:') {
    throw new PostgresConfigError('DATABASE_URL deve usar o esquema postgres:// ou postgresql://.');
  }
  const host = url.hostname.replace(/^\[|\]$/g, '') || 'localhost';
  const database = decodeURIComponent(url.pathname.replace(/^\//, ''));
  if (!database) throw new PostgresConfigError('DATABASE_URL sem nome de banco.');

  const production = env.NODE_ENV === 'production';
  const isLoopback = LOOPBACK.has(host);
  const allowPlaintext = env.DATABASE_ALLOW_PLAINTEXT === 'true';

  const fromUrl = url.searchParams.get('sslmode') ?? env.PGSSLMODE ?? undefined;
  if (fromUrl && !SSL_MODES.includes(fromUrl as SslMode)) {
    throw new PostgresConfigError(`sslmode inválido: ${fromUrl}`);
  }
  const sslmode: SslMode = (fromUrl as SslMode | undefined) ?? (production && !isLoopback ? 'require' : isLoopback ? 'disable' : 'prefer');

  const encrypted = sslmode === 'require' || sslmode === 'verify-ca' || sslmode === 'verify-full';
  if (production && !isLoopback && !encrypted && !allowPlaintext) {
    throw new PostgresConfigError(
      `Produção exige TLS para ${host}: use sslmode=require (ou verify-full). Para rede interna sem TLS, defina DATABASE_ALLOW_PLAINTEXT=true explicitamente.`,
    );
  }

  // 'require' cifra sem validar o certificado (semântica libpq); verify-* valida a cadeia.
  const verify = sslmode === 'verify-ca' || sslmode === 'verify-full';
  const ca = env.DATABASE_SSL_CA?.trim();
  const ssl: PostgresOptions['ssl'] =
    sslmode === 'disable' ? false : { rejectUnauthorized: verify, ...(ca ? { ca } : {}) };

  return {
    host,
    port: url.port ? intFrom(url.port, 5432, 1, 65535) : 5432,
    database,
    username: decodeURIComponent(url.username || 'postgres'),
    password: decodeURIComponent(url.password || ''),
    ssl,
    sslmode,
    max: intFrom(env.DATABASE_POOL_MAX, 5, 1, 50),
    connect_timeout: intFrom(env.DATABASE_CONNECT_TIMEOUT_S, 10, 1, 120),
    idle_timeout: intFrom(env.DATABASE_IDLE_TIMEOUT_S, 30, 1, 3600),
    max_lifetime: intFrom(env.DATABASE_MAX_LIFETIME_S, 1800, 60, 86400),
    connection: {
      application_name: env.DATABASE_APP_NAME?.trim() || 'autum-mcp',
      statement_timeout: intFrom(env.DATABASE_STATEMENT_TIMEOUT_MS, 15000, 100, 600000),
      idle_in_transaction_session_timeout: 30000,
    },
  };
}

export type PostgresDriverFactory = (options: PostgresOptions) => any;
type Factory = PostgresDriverFactory;

const defaultFactory: Factory = (o) =>
  (postgres as any)({
    host: o.host,
    port: o.port,
    database: o.database,
    username: o.username,
    password: o.password,
    ssl: o.ssl,
    max: o.max,
    connect_timeout: o.connect_timeout,
    idle_timeout: o.idle_timeout,
    max_lifetime: o.max_lifetime,
    connection: o.connection,
    onnotice: () => {},
  });

/** Nunca devolve a mensagem crua do driver: remove URL com senha. */
function safeError(error: unknown, label: string): Error {
  const message = (error as Error)?.message ?? 'erro desconhecido';
  const code = (error as { code?: string })?.code;
  return new Error(`${label}: ${maskDatabaseUrl(message)}${code ? ` [${code}]` : ''}`);
}

/**
 * Driver cru (tagged template do vendor/postgres) já com a política de SSL e timeouts de
 * buildPostgresOptions. Usado por src/db.ts, que também roda SQL próprio no mesmo pool.
 */
export function createPostgresDriver(
  databaseUrl: string,
  deps: { env?: Env; factory?: Factory } = {},
): any {
  return (deps.factory ?? defaultFactory)(buildPostgresOptions(databaseUrl, deps.env ?? process.env));
}

export function connectPostgres(
  databaseUrl: string,
  deps: { env?: Env; factory?: Factory } = {},
): PgClient {
  return wrapPgDriver(createPostgresDriver(databaseUrl, deps));
}

/** Expõe um driver cru como PgClient: parâmetros $n, erros sem senha, transação via begin. */
export function wrapPgDriver(sql: any): PgClient {
  let closed = false;

  const wrap = (runner: any): PgQuery => ({
    async query(text, params = []) {
      try {
        return Array.from(await runner.unsafe(text, params as unknown[])) as PgRow[];
      } catch (error) {
        throw safeError(error, 'Falha na consulta PostgreSQL');
      }
    },
  });
  const root = wrap(sql);

  return {
    query: root.query,
    async transaction(fn) {
      try {
        return await sql.begin(async (tx: any) => fn(wrap(tx)));
      } catch (error) {
        if ((error as Error)?.message?.startsWith('Falha na consulta')) throw error;
        throw safeError(error, 'Falha na transação PostgreSQL');
      }
    },
    async ping() {
      try {
        const rows = await root.query('SELECT 1 AS ok');
        return Number(rows[0]?.ok) === 1;
      } catch {
        return false;
      }
    },
    async close() {
      if (closed) return;
      closed = true;
      try {
        await sql.end({ timeout: 5 });
      } catch {
        // encerramento best-effort
      }
    },
  };
}

// ------------------------------------------------------------------ schema aditivo

export const SCHEMA_STATEMENTS: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
    user_id TEXT,
    user_email TEXT,
    role TEXT,
    tool_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('ok','denied','error')),
    summary TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`,
  `CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs (created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_audit_logs_user ON audit_logs (user_id, created_at DESC)`,
  `CREATE TABLE IF NOT EXISTS oauth_provider_tokens (
    account_id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    access_token_enc TEXT NOT NULL,
    refresh_token_enc TEXT,
    expires_at BIGINT NOT NULL,
    scope TEXT,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','reauth_required')),
    last_error TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`,
  `CREATE TABLE IF NOT EXISTS model_hierarchy_configs (
    role TEXT PRIMARY KEY CHECK (role IN ('controller','executor')),
    provider TEXT NOT NULL,
    base_url TEXT NOT NULL,
    model TEXT NOT NULL,
    api_key_enc TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_by TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id TEXT PRIMARY KEY,
    client_secret_hash TEXT,
    client_name TEXT NOT NULL,
    redirect_uris_json TEXT NOT NULL,
    grant_types_json TEXT NOT NULL,
    response_types_json TEXT NOT NULL,
    token_endpoint_auth_method TEXT NOT NULL,
    scope TEXT NOT NULL,
    created_at BIGINT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS oauth_authorization_codes (
    code_hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    scope TEXT NOT NULL,
    resource TEXT NOT NULL,
    family_id TEXT NOT NULL,
    expires_at BIGINT NOT NULL,
    used_at BIGINT
  )`,
  `CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
    token_hash TEXT PRIMARY KEY,
    family_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    resource TEXT NOT NULL,
    expires_at BIGINT NOT NULL,
    used_at BIGINT,
    revoked_at BIGINT
  )`,
  `CREATE INDEX IF NOT EXISTS idx_oauth_refresh_family ON oauth_refresh_tokens (family_id)`,
  `ALTER TABLE IF EXISTS oauth_users ADD COLUMN IF NOT EXISTS password_hash TEXT`,
  `ALTER TABLE IF EXISTS resource_sections ADD COLUMN IF NOT EXISTS level INTEGER NOT NULL DEFAULT 1`,
  `ALTER TABLE IF EXISTS resource_sections ADD COLUMN IF NOT EXISTS items_json TEXT`,
  `ALTER TABLE IF EXISTS resource_sections ADD COLUMN IF NOT EXISTS paragraphs_json TEXT`,
  `CREATE TABLE IF NOT EXISTS external_db_configs (
    target_id TEXT PRIMARY KEY,
    engine TEXT NOT NULL CHECK (engine IN ('postgres','sqlite_sandbox')),
    connection_url_enc TEXT,
    read_only BOOLEAN NOT NULL DEFAULT FALSE,
    allowed_schemas_json TEXT NOT NULL DEFAULT '["public"]',
    max_rows INTEGER NOT NULL DEFAULT 200,
    statement_timeout_ms INTEGER NOT NULL DEFAULT 5000,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_by TEXT NOT NULL
  )`,
];

/**
 * Cria/atualiza o schema de forma idempotente, em uma transação. `baseDdl` (opcional) é o
 * POSTGRES_SCHEMA_DDL de src/db.ts, executado antes para que os ALTER encontrem as tabelas.
 */
export async function ensureSchema(client: PgClient, options: { baseDdl?: string } = {}): Promise<void> {
  await client.transaction(async (tx) => {
    if (options.baseDdl) await tx.query(options.baseDdl);
    for (const statement of SCHEMA_STATEMENTS) await tx.query(statement);
  });
}

// ------------------------------------------------------------------ helpers de linha

const str = (v: unknown): string => (v === null || v === undefined ? '' : String(v));
const strOrNull = (v: unknown): string | null => (v === null || v === undefined ? null : String(v));
const num = (v: unknown): number => Number(v);
const numOrNull = (v: unknown): number | null => (v === null || v === undefined ? null : Number(v));
const iso = (v: unknown): string => (v instanceof Date ? v.toISOString() : new Date(String(v)).toISOString());

function jsonArray(v: unknown): string[] {
  try {
    const parsed = JSON.parse(str(v));
    return Array.isArray(parsed) ? parsed.map(String) : [];
  } catch {
    return [];
  }
}

// ------------------------------------------------------------------ PgAuditStore

export class PgAuditStore implements AuditStore {
  #db: PgQuery;
  constructor(db: PgQuery) {
    this.#db = db;
  }

  async insert(entry: AuditEntry): Promise<void> {
    await this.#db.query(
      `INSERT INTO audit_logs (id, user_id, user_email, role, tool_name, status, summary, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
      [entry.id, entry.userId, entry.userEmail, entry.role, entry.toolName, entry.status, entry.summary, entry.createdAt],
    );
  }

  async list(filter: AuditFilter = {}): Promise<AuditEntry[]> {
    const where: string[] = [];
    const params: unknown[] = [];
    const add = (clause: string, value: unknown) => {
      params.push(value);
      where.push(clause.replace('?', `$${params.length}`));
    };
    if (filter.userId) add('user_id = ?', filter.userId);
    if (filter.toolName) add('tool_name = ?', filter.toolName);
    if (filter.status) add('status = ?', filter.status);
    if (filter.since) add('created_at >= ?', filter.since);
    params.push(clampLimit(filter.limit));
    const rows = await this.#db.query(
      `SELECT id, user_id, user_email, role, tool_name, status, summary, created_at
       FROM audit_logs ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
       ORDER BY created_at DESC, id DESC LIMIT $${params.length}`,
      params,
    );
    return rows.map((r) => ({
      id: str(r.id),
      userId: strOrNull(r.user_id),
      userEmail: strOrNull(r.user_email),
      role: strOrNull(r.role),
      toolName: str(r.tool_name),
      status: (AUDIT_STATUSES.includes(r.status as AuditStatus) ? r.status : 'error') as AuditStatus,
      summary: str(r.summary),
      createdAt: iso(r.created_at),
    }));
  }
}

// ------------------------------------------------------------------ PgHierarchyStore

export class PgHierarchyStore implements HierarchyStore {
  #db: PgQuery;
  constructor(db: PgQuery) {
    this.#db = db;
  }

  async get(role: HierarchyRole): Promise<StoredConnector | null> {
    const rows = await this.#db.query(
      `SELECT role, provider, base_url, model, api_key_enc, updated_at, updated_by
       FROM model_hierarchy_configs WHERE role = $1`,
      [role],
    );
    const r = rows[0];
    if (!r) return null;
    return {
      role: str(r.role) as HierarchyRole,
      provider: str(r.provider) as ProviderKind,
      baseUrl: str(r.base_url),
      model: str(r.model),
      apiKeyEnc: str(r.api_key_enc),
      updatedAt: iso(r.updated_at),
      updatedBy: str(r.updated_by),
    };
  }

  async put(record: StoredConnector): Promise<void> {
    await this.#db.query(
      `INSERT INTO model_hierarchy_configs (role, provider, base_url, model, api_key_enc, updated_at, updated_by)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       ON CONFLICT (role) DO UPDATE SET
         provider = EXCLUDED.provider, base_url = EXCLUDED.base_url, model = EXCLUDED.model,
         api_key_enc = EXCLUDED.api_key_enc, updated_at = EXCLUDED.updated_at, updated_by = EXCLUDED.updated_by`,
      [record.role, record.provider, record.baseUrl, record.model, record.apiKeyEnc, record.updatedAt, record.updatedBy],
    );
  }
}

// ------------------------------------------------------------------ PgOAuthTokenStore

export class PgOAuthTokenStore implements OAuthTokenStore {
  #db: PgQuery;
  constructor(db: PgQuery) {
    this.#db = db;
  }

  async get(accountId: string): Promise<StoredOAuthTokens | null> {
    const rows = await this.#db.query(
      `SELECT account_id, provider, access_token_enc, refresh_token_enc, expires_at, scope, status, last_error, updated_at
       FROM oauth_provider_tokens WHERE account_id = $1`,
      [accountId],
    );
    const r = rows[0];
    if (!r) return null;
    return {
      accountId: str(r.account_id),
      provider: str(r.provider),
      accessTokenEnc: str(r.access_token_enc),
      refreshTokenEnc: strOrNull(r.refresh_token_enc),
      expiresAt: num(r.expires_at),
      scope: strOrNull(r.scope),
      status: (r.status === 'active' ? 'active' : 'reauth_required') as TokenStatus,
      lastError: strOrNull(r.last_error),
      updatedAt: iso(r.updated_at),
    };
  }

  async put(record: StoredOAuthTokens): Promise<void> {
    await this.#db.query(
      `INSERT INTO oauth_provider_tokens
         (account_id, provider, access_token_enc, refresh_token_enc, expires_at, scope, status, last_error, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
       ON CONFLICT (account_id) DO UPDATE SET
         provider = EXCLUDED.provider, access_token_enc = EXCLUDED.access_token_enc,
         refresh_token_enc = EXCLUDED.refresh_token_enc, expires_at = EXCLUDED.expires_at,
         scope = EXCLUDED.scope, status = EXCLUDED.status, last_error = EXCLUDED.last_error,
         updated_at = EXCLUDED.updated_at`,
      [
        record.accountId, record.provider, record.accessTokenEnc, record.refreshTokenEnc, record.expiresAt,
        record.scope, record.status, record.lastError, record.updatedAt,
      ],
    );
  }
}

// ------------------------------------------------------------------ PgAuthStore

const ROLES: readonly UserRoleName[] = ['admin', 'manager', 'member', 'viewer'];
const USER_STATUSES: readonly UserAccountStatus[] = ['active', 'suspended', 'pending'];
const AUTH_METHODS: readonly TokenEndpointAuthMethod[] = ['none', 'client_secret_post', 'client_secret_basic'];

function toUser(r: PgRow): AuthUserRecord {
  return {
    id: str(r.id),
    email: str(r.email).toLowerCase(),
    name: str(r.name),
    // Falha fechada: valor desconhecido nunca eleva privilégio nem ativa conta.
    role: ROLES.includes(r.role as UserRoleName) ? (r.role as UserRoleName) : 'viewer',
    status: USER_STATUSES.includes(r.status as UserAccountStatus) ? (r.status as UserAccountStatus) : 'suspended',
    passwordHash: strOrNull(r.password_hash),
  };
}

const CODE_COLUMNS = 'code_hash, client_id, user_id, redirect_uri, code_challenge, scope, resource, family_id, expires_at, used_at';
const REFRESH_COLUMNS = 'token_hash, family_id, client_id, user_id, scope, resource, expires_at, used_at, revoked_at';

function toCode(r: PgRow): AuthCodeRecord {
  return {
    codeHash: str(r.code_hash), clientId: str(r.client_id), userId: str(r.user_id), redirectUri: str(r.redirect_uri),
    codeChallenge: str(r.code_challenge), scope: str(r.scope), resource: str(r.resource), familyId: str(r.family_id),
    expiresAt: num(r.expires_at), usedAt: numOrNull(r.used_at),
  };
}

function toRefresh(r: PgRow): RefreshTokenRecord {
  return {
    tokenHash: str(r.token_hash), familyId: str(r.family_id), clientId: str(r.client_id), userId: str(r.user_id),
    scope: str(r.scope), resource: str(r.resource), expiresAt: num(r.expires_at),
    usedAt: numOrNull(r.used_at), revokedAt: numOrNull(r.revoked_at),
  };
}

export class PgAuthStore implements AuthStore {
  #db: PgQuery;
  constructor(db: PgQuery) {
    this.#db = db;
  }

  async getUserByEmail(email: string): Promise<AuthUserRecord | null> {
    const rows = await this.#db.query(
      `SELECT id, email, name, role, status, password_hash FROM oauth_users WHERE LOWER(email) = LOWER($1) LIMIT 1`,
      [email],
    );
    return rows[0] ? toUser(rows[0]) : null;
  }

  async getUserById(id: string): Promise<AuthUserRecord | null> {
    const rows = await this.#db.query(
      `SELECT id, email, name, role, status, password_hash FROM oauth_users WHERE id = $1`,
      [id],
    );
    return rows[0] ? toUser(rows[0]) : null;
  }

  async saveClient(c: OAuthClientRecord): Promise<void> {
    await this.#db.query(
      `INSERT INTO oauth_clients (client_id, client_secret_hash, client_name, redirect_uris_json, grant_types_json,
         response_types_json, token_endpoint_auth_method, scope, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
       ON CONFLICT (client_id) DO NOTHING`,
      [
        c.clientId, c.clientSecretHash, c.clientName, JSON.stringify(c.redirectUris), JSON.stringify(c.grantTypes),
        JSON.stringify(c.responseTypes), c.tokenEndpointAuthMethod, c.scope, c.createdAt,
      ],
    );
  }

  async getClient(clientId: string): Promise<OAuthClientRecord | null> {
    const rows = await this.#db.query(
      `SELECT client_id, client_secret_hash, client_name, redirect_uris_json, grant_types_json, response_types_json,
         token_endpoint_auth_method, scope, created_at FROM oauth_clients WHERE client_id = $1`,
      [clientId],
    );
    const r = rows[0];
    if (!r) return null;
    return {
      clientId: str(r.client_id),
      clientSecretHash: strOrNull(r.client_secret_hash),
      clientName: str(r.client_name),
      redirectUris: jsonArray(r.redirect_uris_json),
      grantTypes: jsonArray(r.grant_types_json),
      responseTypes: jsonArray(r.response_types_json),
      tokenEndpointAuthMethod: AUTH_METHODS.includes(r.token_endpoint_auth_method as TokenEndpointAuthMethod)
        ? (r.token_endpoint_auth_method as TokenEndpointAuthMethod)
        : 'client_secret_post',
      scope: str(r.scope),
      createdAt: num(r.created_at),
    };
  }

  async saveCode(c: AuthCodeRecord): Promise<void> {
    await this.#db.query(
      `INSERT INTO oauth_authorization_codes (${CODE_COLUMNS}) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
      [c.codeHash, c.clientId, c.userId, c.redirectUri, c.codeChallenge, c.scope, c.resource, c.familyId, c.expiresAt, c.usedAt],
    );
  }

  /** Atômico: o UPDATE condicional decide quem consome; sem corrida entre duas trocas do mesmo code. */
  async consumeCode(codeHash: string, nowMs: number): Promise<AuthCodeRecord | null> {
    const claimed = await this.#db.query(
      `UPDATE oauth_authorization_codes SET used_at = $2 WHERE code_hash = $1 AND used_at IS NULL RETURNING ${CODE_COLUMNS}`,
      [codeHash, nowMs],
    );
    if (claimed[0]) return { ...toCode(claimed[0]), usedAt: null };
    const rows = await this.#db.query(`SELECT ${CODE_COLUMNS} FROM oauth_authorization_codes WHERE code_hash = $1`, [codeHash]);
    return rows[0] ? toCode(rows[0]) : null;
  }

  async saveRefreshToken(r: RefreshTokenRecord): Promise<void> {
    await this.#db.query(
      `INSERT INTO oauth_refresh_tokens (${REFRESH_COLUMNS}) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [r.tokenHash, r.familyId, r.clientId, r.userId, r.scope, r.resource, r.expiresAt, r.usedAt, r.revokedAt],
    );
  }

  async getRefreshToken(tokenHash: string): Promise<RefreshTokenRecord | null> {
    const rows = await this.#db.query(`SELECT ${REFRESH_COLUMNS} FROM oauth_refresh_tokens WHERE token_hash = $1`, [tokenHash]);
    return rows[0] ? toRefresh(rows[0]) : null;
  }

  async markRefreshTokenUsed(tokenHash: string, nowMs: number): Promise<boolean> {
    const rows = await this.#db.query(
      `UPDATE oauth_refresh_tokens SET used_at = $2 WHERE token_hash = $1 AND used_at IS NULL AND revoked_at IS NULL RETURNING token_hash`,
      [tokenHash, nowMs],
    );
    return rows.length === 1;
  }

  async revokeRefreshFamily(familyId: string, nowMs: number): Promise<void> {
    await this.#db.query(
      `UPDATE oauth_refresh_tokens SET revoked_at = $2 WHERE family_id = $1 AND revoked_at IS NULL`,
      [familyId, nowMs],
    );
  }

  async revokeUserRefreshTokens(userId: string, nowMs: number): Promise<void> {
    await this.#db.query(
      `UPDATE oauth_refresh_tokens SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL`,
      [userId, nowMs],
    );
  }
}

// ------------------------------------------------------------------ PgExternalDbStore

export class PgExternalDbStore implements ExternalDbStore {
  #db: PgQuery;
  constructor(db: PgQuery) {
    this.#db = db;
  }

  #map(r: PgRow): StoredExternalDbConfig {
    return {
      targetId: str(r.target_id),
      engine: (r.engine === 'sqlite_sandbox' ? 'sqlite_sandbox' : 'postgres') as ExternalDbEngine,
      connectionUrlEnc: strOrNull(r.connection_url_enc),
      readOnly: Boolean(r.read_only === true || r.read_only === 1 || r.read_only === 't'),
      allowedSchemas: jsonArray(r.allowed_schemas_json).length > 0 ? jsonArray(r.allowed_schemas_json) : ['public'],
      maxRows: num(r.max_rows ?? 200) || 200,
      statementTimeoutMs: num(r.statement_timeout_ms ?? 5000) || 5000,
      updatedAt: iso(r.updated_at),
      updatedBy: str(r.updated_by),
    };
  }

  async get(targetId: string): Promise<StoredExternalDbConfig | null> {
    const rows = await this.#db.query(
      `SELECT target_id, engine, connection_url_enc, read_only, allowed_schemas_json, max_rows, statement_timeout_ms, updated_at, updated_by
       FROM external_db_configs WHERE target_id = $1`,
      [targetId],
    );
    return rows[0] ? this.#map(rows[0]) : null;
  }

  async list(): Promise<StoredExternalDbConfig[]> {
    const rows = await this.#db.query(
      `SELECT target_id, engine, connection_url_enc, read_only, allowed_schemas_json, max_rows, statement_timeout_ms, updated_at, updated_by
       FROM external_db_configs ORDER BY target_id ASC`,
    );
    return rows.map((r) => this.#map(r));
  }

  async put(record: StoredExternalDbConfig): Promise<void> {
    await this.#db.query(
      `INSERT INTO external_db_configs
         (target_id, engine, connection_url_enc, read_only, allowed_schemas_json, max_rows, statement_timeout_ms, updated_at, updated_by)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
       ON CONFLICT (target_id) DO UPDATE SET
         engine = EXCLUDED.engine, connection_url_enc = EXCLUDED.connection_url_enc,
         read_only = EXCLUDED.read_only, allowed_schemas_json = EXCLUDED.allowed_schemas_json,
         max_rows = EXCLUDED.max_rows, statement_timeout_ms = EXCLUDED.statement_timeout_ms,
         updated_at = EXCLUDED.updated_at, updated_by = EXCLUDED.updated_by`,
      [
        record.targetId,
        record.engine,
        record.connectionUrlEnc,
        record.readOnly,
        JSON.stringify(record.allowedSchemas),
        record.maxRows,
        record.statementTimeoutMs,
        record.updatedAt,
        record.updatedBy,
      ],
    );
  }

  async remove(targetId: string): Promise<boolean> {
    const rows = await this.#db.query(
      `DELETE FROM external_db_configs WHERE target_id = $1 RETURNING target_id`,
      [targetId],
    );
    return rows.length > 0;
  }
}
