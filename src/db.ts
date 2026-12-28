import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import postgres from '../vendor/postgres/src/index.js';
import type {
  AuthCodeRecord,
  AuthStore,
  AuthUserRecord,
  OAuthClientRecord,
  RefreshTokenRecord,
} from './core/auth.ts';
import { hashPassword } from './core/auth.ts';
import type { AuditEntry, AuditFilter, AuditStore } from './core/audit.ts';
import type { ExternalDbStore, StoredExternalDbConfig } from './core/external-db.ts';
import type { OAuthTokenStore, StoredOAuthTokens } from './core/oauth-refresh.ts';
import { TOKEN_VISUAL_STATUSES } from './core/state.ts';
import type { TokenVisualStatus } from './core/state.ts';
import type { HierarchyRole, HierarchyStore, StoredConnector } from './core/hierarchy.ts';
import {
  PgAuditStore,
  PgAuthStore,
  PgExternalDbStore,
  PgHierarchyStore,
  PgOAuthTokenStore,
  SCHEMA_STATEMENTS,
  createPostgresDriver,
  ensureSchema,
  maskDatabaseUrl,
  wrapPgDriver,
} from './core/db-postgres.ts';
import type { PgClient, PostgresDriverFactory } from './core/db-postgres.ts';
import {
  SqliteAuditStore,
  SqliteAuthStore,
  SqliteExternalDbStore,
  SqliteHierarchyStore,
  SqliteOAuthTokenStore,
  applySqliteSandboxSchema,
} from './core/db-sandbox.ts';

export type UserRole = 'admin' | 'manager' | 'member' | 'viewer';
export type UserStatus = 'active' | 'suspended' | 'pending';

export interface OAuthUser {
  id: string;
  email: string;
  name: string;
  avatar_url: string | null;
  provider: string;
  provider_user_id: string | null;
  role: UserRole;
  status: UserStatus;
  access_token_preview: string | null;
  scopes: string;
  last_login_at: string | null;
  created_at: string;
}

export interface SqlLogEntry {
  id: string;
  query: string;
  paramsPreview: string;
  durationMs: number;
  mode: 'postgres_live' | 'postgres_sandbox';
  timestamp: string;
  rowCount: number;
  error?: string;
}

export interface DbStatus {
  mode: 'postgres_live' | 'postgres_sandbox';
  connected: boolean;
  maskedConnectionString: string;
  rawConnectionConfigured: boolean;
  userCount: number;
  lastError: string | null;
  schemaDdl: string;
  sqlHistory: SqlLogEntry[];
}

export interface PersistedConfig {
  connectionString?: string;
  useSandbox?: boolean;
  oauthConfig?: {
    mode: 'builtin_idp' | 'external';
    providerName: string;
    authorizeUrl: string;
    tokenUrl: string;
    userInfoUrl: string;
    clientId: string;
    clientSecret: string;
    scopes: string;
  };
}

export interface EmailMessage {
  id: string;
  sender: string;
  recipient: string;
  subject: string;
  body: string;
  received_at: string;
  converted_resource_uri: string | null;
  created_at: string;
}

export interface ResourceAttributes {
  cliente?: string;
  cidade?: string;
  produto?: string;
  licenca_ativa?: boolean;
  valor_brl?: number;
  tags?: string[];
  [key: string]: unknown;
}

export interface ResourceSectionInput {
  level?: number;
  heading?: string;
  content: string;
  items?: string[];
  paragraphs?: string[];
  attributes?: ResourceAttributes;
}

export interface ResourceSection {
  id: string;
  resource_uri: string;
  section_index: number;
  level: number;
  heading: string | null;
  content: string;
  items: string[];
  paragraphs: string[];
  cliente: string | null;
  cidade: string | null;
  produto: string | null;
  licenca_ativa: boolean | null;
  valor_brl: number | null;
  tags: string[];
  attributes: ResourceAttributes;
}

export interface ConvertedResource {
  resource_uri: string;
  title: string;
  source_type: string;
  summary: string | null;
  sections: ResourceSection[];
  created_at: string;
  updated_at: string;
}

export interface ClientLicenseRecord {
  resource_uri: string;
  title: string;
  section_id: string;
  heading: string | null;
  content: string;
  cliente: string | null;
  cidade: string | null;
  produto: string | null;
  licenca_ativa: boolean | null;
  valor_brl: number | null;
  tags: string[];
  updated_at: string;
}

export const POSTGRES_SCHEMA_DDL = `CREATE TABLE IF NOT EXISTS oauth_users (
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
  last_login_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS email_messages (
  id TEXT PRIMARY KEY,
  sender TEXT NOT NULL,
  recipient TEXT NOT NULL,
  subject TEXT NOT NULL,
  body TEXT NOT NULL,
  received_at TEXT NOT NULL,
  converted_resource_uri TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS converted_resources (
  resource_uri TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  source_type TEXT NOT NULL DEFAULT 'email',
  summary TEXT,
  raw_json TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS resource_sections (
  id TEXT PRIMARY KEY,
  resource_uri TEXT NOT NULL REFERENCES converted_resources(resource_uri) ON DELETE CASCADE,
  section_index INTEGER NOT NULL,
  heading TEXT,
  content TEXT NOT NULL,
  cliente TEXT,
  cidade TEXT,
  produto TEXT,
  licenca_ativa INTEGER,
  valor_brl DOUBLE PRECISION,
  tags_json TEXT,
  attributes_json TEXT
);`;
// audit_logs, model_hierarchy_configs, oauth_clients, oauth_authorization_codes, oauth_refresh_tokens,
// oauth_provider_tokens, external_db_configs e as colunas level/items_json/paragraphs_json de resource_sections:
// dono único em src/core/db-postgres.ts (SCHEMA_STATEMENTS), aplicado depois deste DDL por ensureSchema.
// O DDL equivalente do SQLite Sandbox vive em src/core/db-sandbox.ts (SQLITE_SANDBOX_SCHEMA_DDL).

let dataDir = process.cwd();
let pgClient: ReturnType<typeof postgres> | null = null;
/** Mesmo pool de pgClient, exposto como PgClient para os Pg*Store de src/core/db-postgres.ts. */
let pgStoreClient: PgClient | null = null;
let sqliteDb: DatabaseSync | null = null;
let currentMode: 'postgres_live' | 'postgres_sandbox' = 'postgres_sandbox';
let activeConnectionString = '';
let lastDbError: string | null = null;
const sqlHistory: SqlLogEntry[] = [];

export function initDataDir(dir: string): void {
  dataDir = dir;
  fs.mkdirSync(dataDir, { recursive: true });
}

export function getDataDir(): string {
  return dataDir;
}

export function getActiveConnectionString(): string {
  return activeConnectionString;
}

function getConfigPath(): string {
  return path.join(dataDir, 'config.json');
}

export function loadPersistedConfig(): PersistedConfig {
  try {
    const p = getConfigPath();
    if (!fs.existsSync(p)) return {};
    const raw = fs.readFileSync(p, 'utf8');
    return JSON.parse(raw) as PersistedConfig;
  } catch {
    return {};
  }
}

export function savePersistedConfig(patch: Partial<PersistedConfig>): PersistedConfig {
  const existing = loadPersistedConfig();
  const next: PersistedConfig = {
    ...existing,
    ...patch,
    oauthConfig: patch.oauthConfig
      ? { ...(existing.oauthConfig || {}), ...patch.oauthConfig }
      : existing.oauthConfig,
  };
  fs.mkdirSync(dataDir, { recursive: true });
  // Aperta antes de gravar: se não der para restringir, falha aqui, sem segredo novo num arquivo
  // legível por outros. Arquivo novo já nasce 0600 (mode só vale na criação).
  const configPath = getConfigPath();
  restrictConfigFile(configPath);
  fs.writeFileSync(configPath, JSON.stringify(next, null, 2), { encoding: 'utf8', mode: 0o600 });
  return next;
}

/** config.json guarda connection string do Postgres e client secret OAuth: só o dono do processo lê (0600). */
function restrictConfigFile(configPath: string): void {
  if (fs.existsSync(configPath)) fs.chmodSync(configPath, 0o600);
}

export function maskConnectionString(connStr: string): string {
  if (!connStr) return 'sandbox://local/pg_sandbox.sqlite (Modo PostgreSQL Sandbox)';
  try {
    const url = new URL(connStr);
    if (url.password) {
      url.password = '****';
    }
    return url.toString();
  } catch {
    return connStr.replace(/:([^:@/]+)@/, ':****@');
  }
}

function recordSql(
  query: string,
  params: unknown[],
  durationMs: number,
  rowCount: number,
  error?: string,
): void {
  sqlHistory.unshift({
    id: crypto.randomUUID(),
    query: query.replace(/\s+/g, ' ').trim(),
    paramsPreview: JSON.stringify(params).slice(0, 180),
    durationMs: Number(durationMs.toFixed(2)),
    mode: currentMode,
    timestamp: new Date().toISOString(),
    rowCount,
    error,
  });
  if (sqlHistory.length > 40) {
    sqlHistory.length = 40;
  }
}

function ensureSqlite(): DatabaseSync {
  if (sqliteDb) return sqliteDb;
  fs.mkdirSync(dataDir, { recursive: true });
  const dbPath = path.join(dataDir, 'pg_sandbox.sqlite');
  sqliteDb = new DatabaseSync(dbPath);
  applySqliteSandboxSchema(sqliteDb, LEGACY_TOKEN_PREVIEW_CLEANUP_SQL);

  const row = sqliteDb.prepare('SELECT COUNT(*) as total FROM oauth_users').get() as {
    total: number;
  };
  if (row.total === 0) {
    const seedStmt = sqliteDb.prepare(`
      INSERT INTO oauth_users (
        id, email, name, avatar_url, provider, provider_user_id, role, status,
        access_token_preview, scopes, last_login_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    const now = Date.now();
    const seeds = [
      {
        id: 'usr_seed_01',
        email: 'ana.silva@empresa.dev',
        name: 'Ana Silva',
        provider: 'google',
        provider_user_id: 'goog_10492817',
        role: 'admin',
        status: 'active',
        access_token_preview: 'Token ativo',
        scopes: 'openid profile email admin:users',
        last_login_at: new Date(now - 3600_000).toISOString(),
        created_at: new Date(now - 86400_000 * 7).toISOString(),
      },
      {
        id: 'usr_seed_02',
        email: 'carlos.mendes@empresa.dev',
        name: 'Carlos Mendes',
        provider: 'github',
        provider_user_id: 'gh_8829104',
        role: 'manager',
        status: 'active',
        access_token_preview: 'Token ativo',
        scopes: 'read:user user:email',
        last_login_at: new Date(now - 7200_000 * 3).toISOString(),
        created_at: new Date(now - 86400_000 * 5).toISOString(),
      },
      {
        id: 'usr_seed_03',
        email: 'mariana.costa@empresa.dev',
        name: 'Mariana Costa',
        provider: 'oauth2',
        provider_user_id: 'idp_5540192',
        role: 'member',
        status: 'active',
        access_token_preview: 'Expirado',
        scopes: 'openid profile email',
        last_login_at: new Date(now - 86400_000).toISOString(),
        created_at: new Date(now - 86400_000 * 3).toISOString(),
      },
      {
        id: 'usr_seed_04',
        email: 'lucas.oliveira@empresa.dev',
        name: 'Lucas Oliveira',
        provider: 'google',
        provider_user_id: 'goog_44109211',
        role: 'viewer',
        status: 'pending',
        access_token_preview: null,
        scopes: 'openid email',
        last_login_at: null,
        created_at: new Date(now - 86400_000).toISOString(),
      },
    ];
    for (const s of seeds) {
      seedStmt.run(
        s.id,
        s.email,
        s.name,
        null,
        s.provider,
        s.provider_user_id,
        s.role,
        s.status,
        s.access_token_preview,
        s.scopes,
        s.last_login_at,
        s.created_at,
      );
    }
  }
  return sqliteDb;
}

/**
 * Versões antigas gravavam prefixo do token (ex.: "ya29.a0Af...", "eyJhbG...") em access_token_preview.
 * Esse valor legado vira este status na leitura (toTokenStatus) e em repouso (SQL abaixo): um só dono.
 */
const LEGACY_TOKEN_STATUS: TokenVisualStatus = 'Token ativo';

/**
 * Limpa em repouso ao abrir o banco (SQLite e PostgreSQL); idempotente.
 * A lista de status válidos deriva de TOKEN_VISUAL_STATUSES: status novo nunca é sobrescrito.
 */
const LEGACY_TOKEN_PREVIEW_CLEANUP_SQL = `UPDATE oauth_users SET access_token_preview = '${LEGACY_TOKEN_STATUS}'
  WHERE access_token_preview IS NOT NULL AND access_token_preview <> ''
    AND access_token_preview NOT IN (${TOKEN_VISUAL_STATUSES.map((s) => `'${s}'`).join(', ')})`;

/** Linhas antigas guardavam prefixo de token; na leitura viram só status. */
function toTokenStatus(value: unknown): TokenVisualStatus | null {
  if (value === null || value === undefined || value === '') return null;
  const text = String(value);
  return (TOKEN_VISUAL_STATUSES as readonly string[]).includes(text)
    ? (text as TokenVisualStatus)
    : LEGACY_TOKEN_STATUS;
}

function normalizeUserRow(row: Record<string, unknown>): OAuthUser {
  const toIso = (v: unknown): string | null => {
    if (v == null) return null;
    if (v instanceof Date) return v.toISOString();
    return String(v);
  };
  return {
    id: String(row.id),
    email: String(row.email),
    name: String(row.name),
    avatar_url: row.avatar_url ? String(row.avatar_url) : null,
    provider: String(row.provider ?? 'oauth2'),
    provider_user_id: row.provider_user_id ? String(row.provider_user_id) : null,
    role: (String(row.role ?? 'member') as UserRole),
    status: (String(row.status ?? 'active') as UserStatus),
    access_token_preview: toTokenStatus(row.access_token_preview),
    scopes: String(row.scopes ?? 'openid profile email'),
    last_login_at: toIso(row.last_login_at),
    created_at: toIso(row.created_at) ?? new Date().toISOString(),
  };
}

export async function initDatabase(dir: string): Promise<void> {
  initDataDir(dir);
  // config.json gravado por versões antigas pode estar 0644 (legível por outros usuários): aperta no boot.
  // Melhor esforço: falha aqui (arquivo de outro dono, disco só leitura) vira aviso e não derruba o servidor;
  // a próxima gravação é que recusa, antes de escrever segredo.
  try {
    restrictConfigFile(getConfigPath());
  } catch (err) {
    console.error(`[db] Aviso: não foi possível restringir config.json a 0600: ${err instanceof Error ? err.message : String(err)}`);
  }
  ensureSqlite();

  const saved = loadPersistedConfig();
  const envUrl = process.env.DATABASE_URL?.trim() || '';
  const connStr = envUrl || (saved.useSandbox === false && saved.connectionString ? saved.connectionString : '');

  if (connStr) {
    const res = await configurePostgres(connStr, false);
    if (!res.ok) {
      // Produção nunca cai para o SQLite: após um reboot da VPS o app pode subir antes do Postgres, e o
      // fallback gravaria logins e dados num banco local vazio. Sair deixa o restart do Docker tentar de novo.
      // DATABASE_SANDBOX_FALLBACK=allow existe só para testes de produção sem Postgres (nunca no compose).
      if (process.env.NODE_ENV === 'production' && process.env.DATABASE_SANDBOX_FALLBACK !== 'allow') {
        throw new Error(`PostgreSQL indisponível em produção; sem fallback para SQLite: ${res.error}`);
      }
      console.error(`[db] Fallback to sandbox SQL after PostgreSQL init error: ${res.error}`);
    }
  } else {
    currentMode = 'postgres_sandbox';
    activeConnectionString = saved.connectionString || '';
  }

  await seedInitialAdminAndDevPasswords();
}

export async function configurePostgres(
  connectionString: string,
  useSandbox: boolean,
  deps: { factory?: PostgresDriverFactory } = {},
): Promise<{ ok: boolean; status: DbStatus; error?: string }> {
  const trimmed = (connectionString || '').trim();
  if (useSandbox || !trimmed) {
    if (process.env.NODE_ENV === 'production' && process.env.DATABASE_SANDBOX_FALLBACK !== 'allow') {
      const msg = 'Modo SQLite sandbox interno está bloqueado em produção.';
      lastDbError = msg;
      return { ok: false, status: await getDbStatus(), error: msg };
    }
    if (pgClient) {
      try {
        await pgClient.end({ timeout: 2 });
      } catch {
        // ignore close error
      }
      pgClient = null;
    }
    pgStoreClient = null;
    currentMode = 'postgres_sandbox';
    activeConnectionString = trimmed;
    lastDbError = null;
    savePersistedConfig({ connectionString: trimmed, useSandbox: true });
    ensureSqlite();
    return { ok: true, status: await getDbStatus() };
  }

  let testClient: ReturnType<typeof postgres> | null = null;
  const t0 = performance.now();
  try {
    // SSL por sslmode (produção fora de loopback exige TLS) e timeouts: buildPostgresOptions.
    testClient = createPostgresDriver(trimmed, deps) as ReturnType<typeof postgres>;
    const testStore = wrapPgDriver(testClient);
    await ensureSchema(testStore, { baseDdl: POSTGRES_SCHEMA_DDL });
    await testStore.query(LEGACY_TOKEN_PREVIEW_CLEANUP_SQL);
    const dt = performance.now() - t0;

    if (pgClient) {
      try {
        await pgClient.end({ timeout: 2 });
      } catch {
        // ignore
      }
    }
    pgClient = testClient;
    pgStoreClient = testStore;
    currentMode = 'postgres_live';
    activeConnectionString = trimmed;
    lastDbError = null;
    savePersistedConfig({ connectionString: trimmed, useSandbox: false });
    recordSql(POSTGRES_SCHEMA_DDL, [], dt, 0);
    return { ok: true, status: await getDbStatus() };
  } catch (err) {
    const msg = maskDatabaseUrl(err instanceof Error ? err.message : String(err));
    lastDbError = msg;
    recordSql(POSTGRES_SCHEMA_DDL, [], performance.now() - t0, 0, msg);
    if (testClient) {
      try {
        await testClient.end({ timeout: 1 });
      } catch {
        // ignore
      }
    }
    return { ok: false, status: await getDbStatus(), error: msg };
  }
}

/** Onde os dados estão sendo gravados agora, em texto para pessoas. Dono único: callback, recibo e avisos do painel. */
export function getStorageLabel(): string {
  return currentMode === 'postgres_live' ? 'PostgreSQL' : 'SQLite local (sandbox de desenvolvimento)';
}

export async function getDbStatus(): Promise<DbStatus> {
  let userCount = 0;
  try {
    if (currentMode === 'postgres_live' && pgClient) {
      const rows = await pgClient`SELECT COUNT(*)::int AS total FROM oauth_users`;
      userCount = Number(rows[0]?.total ?? 0);
    } else {
      const db = ensureSqlite();
      const row = db.prepare('SELECT COUNT(*) AS total FROM oauth_users').get() as { total: number };
      userCount = Number(row.total ?? 0);
    }
  } catch (err) {
    lastDbError = err instanceof Error ? err.message : String(err);
  }

  return {
    mode: currentMode,
    connected: true,
    maskedConnectionString:
      currentMode === 'postgres_live'
        ? maskConnectionString(activeConnectionString)
        : 'sandbox://local/pg_sandbox.sqlite (PostgreSQL Sandbox SQL)',
    rawConnectionConfigured: Boolean(activeConnectionString),
    userCount,
    lastError: lastDbError,
    schemaDdl: [POSTGRES_SCHEMA_DDL, ...SCHEMA_STATEMENTS.map((s) => `${s};`)].join('\n\n'),
    sqlHistory: sqlHistory.slice(0, 15),
  };
}

export async function listUsers(filter?: {
  search?: string;
  role?: string;
  status?: string;
}): Promise<OAuthUser[]> {
  const search = filter?.search?.trim() || '';
  const role = filter?.role?.trim() || '';
  const status = filter?.status?.trim() || '';
  const t0 = performance.now();

  if (currentMode === 'postgres_live' && pgClient) {
    const likePattern = search ? `%${search}%` : '';
    const rows = await pgClient`
      SELECT id, email, name, avatar_url, provider, provider_user_id, role, status,
             access_token_preview, scopes, last_login_at, created_at
      FROM oauth_users
      WHERE (${likePattern} = '' OR email ILIKE ${likePattern} OR name ILIKE ${likePattern})
        AND (${role} = '' OR role = ${role})
        AND (${status} = '' OR status = ${status})
      ORDER BY created_at DESC
    `;
    recordSql(
      'SELECT * FROM oauth_users WHERE ($1 = \'\' OR email ILIKE $1 OR name ILIKE $1) AND ($2 = \'\' OR role = $2) AND ($3 = \'\' OR status = $3) ORDER BY created_at DESC',
      [likePattern, role, status],
      performance.now() - t0,
      rows.length,
    );
    return rows.map((r) => normalizeUserRow(r as Record<string, unknown>));
  }

  const db = ensureSqlite();
  const clauses: string[] = [];
  const params: string[] = [];
  if (search) {
    clauses.push('(LOWER(email) LIKE LOWER(?) OR LOWER(name) LIKE LOWER(?))');
    params.push(`%${search}%`, `%${search}%`);
  }
  if (role) {
    clauses.push('role = ?');
    params.push(role);
  }
  if (status) {
    clauses.push('status = ?');
    params.push(status);
  }
  const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
  const sqlText = `SELECT id, email, name, avatar_url, provider, provider_user_id, role, status, access_token_preview, scopes, last_login_at, created_at FROM oauth_users ${whereSql} ORDER BY created_at DESC`;
  const rows = db.prepare(sqlText).all(...params) as Record<string, unknown>[];
  recordSql(
    `SELECT * FROM oauth_users ${whereSql} ORDER BY created_at DESC`,
    params,
    performance.now() - t0,
    rows.length,
  );
  return rows.map(normalizeUserRow);
}

export async function upsertOAuthUser(profile: {
  email: string;
  name: string;
  provider: string;
  providerUserId: string;
  scopes: string;
  accessTokenPreview: TokenVisualStatus;
  role?: UserRole;
  avatarUrl?: string | null;
}): Promise<{ user: OAuthUser; sqlExecuted: string }> {
  // access_token_preview guarda só o status visual; qualquer outro valor vira status aqui.
  const tokenStatus = toTokenStatus(profile.accessTokenPreview) ?? 'Sem token';
  const id = `usr_${crypto.randomBytes(6).toString('hex')}`;
  const now = new Date().toISOString();
  const email = profile.email.trim().toLowerCase();
  const name = profile.name.trim() || email.split('@')[0];
  const role: UserRole = profile.role ?? 'member';
  const avatarUrl = profile.avatarUrl ?? null;

  // No conflito (usuário já existe), role e status ficam como estão: papel, suspensão e aprovação são
  // decisão de admin, e um login nunca as desfaz. Só conta nova nasce 'active' com o papel pedido.
  const pgDisplaySql = `INSERT INTO oauth_users (id, email, name, avatar_url, provider, provider_user_id, role, status, access_token_preview, scopes, last_login_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, 'active', $8, $9, NOW())
ON CONFLICT (email) DO UPDATE SET
  name = EXCLUDED.name,
  provider = EXCLUDED.provider,
  provider_user_id = EXCLUDED.provider_user_id,
  access_token_preview = EXCLUDED.access_token_preview,
  scopes = EXCLUDED.scopes,
  last_login_at = NOW()
RETURNING *;`;

  const t0 = performance.now();
  if (currentMode === 'postgres_live' && pgClient) {
    const rows = await pgClient`
      INSERT INTO oauth_users (
        id, email, name, avatar_url, provider, provider_user_id, role, status,
        access_token_preview, scopes, last_login_at, created_at
      ) VALUES (
        ${id}, ${email}, ${name}, ${avatarUrl}, ${profile.provider}, ${profile.providerUserId},
        ${role}, 'active', ${tokenStatus}, ${profile.scopes}, NOW(), NOW()
      )
      ON CONFLICT (email) DO UPDATE SET
        name = EXCLUDED.name,
        avatar_url = COALESCE(EXCLUDED.avatar_url, oauth_users.avatar_url),
        provider = EXCLUDED.provider,
        provider_user_id = EXCLUDED.provider_user_id,
        access_token_preview = EXCLUDED.access_token_preview,
        scopes = EXCLUDED.scopes,
        last_login_at = NOW()
      RETURNING *
    `;
    recordSql(
      pgDisplaySql,
      [id, email, name, profile.provider, role],
      performance.now() - t0,
      rows.length,
    );
    return {
      user: normalizeUserRow(rows[0] as Record<string, unknown>),
      sqlExecuted: pgDisplaySql,
    };
  }

  const db = ensureSqlite();
  db.prepare(`
    INSERT INTO oauth_users (
      id, email, name, avatar_url, provider, provider_user_id, role, status,
      access_token_preview, scopes, last_login_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)
    ON CONFLICT (email) DO UPDATE SET
      name = excluded.name,
      avatar_url = COALESCE(excluded.avatar_url, oauth_users.avatar_url),
      provider = excluded.provider,
      provider_user_id = excluded.provider_user_id,
      access_token_preview = excluded.access_token_preview,
      scopes = excluded.scopes,
      last_login_at = excluded.last_login_at
  `).run(
    id,
    email,
    name,
    avatarUrl,
    profile.provider,
    profile.providerUserId,
    role,
    tokenStatus,
    profile.scopes,
    now,
    now,
  );
  const row = db.prepare('SELECT * FROM oauth_users WHERE email = ?').get(email) as Record<
    string,
    unknown
  >;
  recordSql(
    pgDisplaySql,
    [id, email, name, profile.provider, role],
    performance.now() - t0,
    1,
  );
  return {
    user: normalizeUserRow(row),
    sqlExecuted: pgDisplaySql,
  };
}

export async function createUser(input: {
  email: string;
  name: string;
  role?: UserRole;
  status?: UserStatus;
  provider?: string;
  password?: string;
}): Promise<OAuthUser> {
  const id = `usr_${crypto.randomBytes(6).toString('hex')}`;
  const email = input.email.trim().toLowerCase();
  const name = input.name.trim();
  if (!email || !email.includes('@')) {
    throw new Error('E-mail inválido.');
  }
  if (!name) {
    throw new Error('Nome é obrigatório.');
  }
  const passwordHash =
    typeof input.password === 'string' && input.password.length > 0
      ? (() => {
          if (!input.password.trim()) throw new TypeError('A senha não pode conter apenas espaços.');
          return hashPassword(input.password);
        })()
      : null;
  const role: UserRole = input.role ?? 'member';
  const status: UserStatus = input.status ?? 'active';
  const provider = input.provider?.trim() || 'oauth2';
  const now = new Date().toISOString();
  const pgSql =
    'INSERT INTO oauth_users (id, email, name, provider, role, status, password_hash, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW()) RETURNING *';

  const t0 = performance.now();
  if (currentMode === 'postgres_live' && pgClient) {
    const rows = await pgClient`
      INSERT INTO oauth_users (id, email, name, provider, role, status, password_hash, created_at)
      VALUES (${id}, ${email}, ${name}, ${provider}, ${role}, ${status}, ${passwordHash}, NOW())
      RETURNING *
    `;
    recordSql(pgSql, [id, email, name, provider, role, status, passwordHash ? '[HASH]' : null], performance.now() - t0, rows.length);
    return normalizeUserRow(rows[0] as Record<string, unknown>);
  }

  const db = ensureSqlite();
  db.prepare(
    'INSERT INTO oauth_users (id, email, name, provider, role, status, password_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
  ).run(id, email, name, provider, role, status, passwordHash, now);
  const row = db.prepare('SELECT * FROM oauth_users WHERE id = ?').get(id) as Record<string, unknown>;
  recordSql(pgSql, [id, email, name, provider, role, status, passwordHash ? '[HASH]' : null], performance.now() - t0, 1);
  return normalizeUserRow(row);
}

export async function updateUser(
  id: string,
  patch: { name?: string; role?: UserRole; status?: UserStatus },
): Promise<OAuthUser> {
  const t0 = performance.now();
  const pgSql =
    'UPDATE oauth_users SET name = COALESCE($2, name), role = COALESCE($3, role), status = COALESCE($4, status) WHERE id = $1 RETURNING *';

  if (currentMode === 'postgres_live' && pgClient) {
    const rows = await pgClient`
      UPDATE oauth_users
      SET
        name = COALESCE(${patch.name ?? null}, name),
        role = COALESCE(${patch.role ?? null}, role),
        status = COALESCE(${patch.status ?? null}, status)
      WHERE id = ${id}
      RETURNING *
    `;
    recordSql(pgSql, [id, patch.name ?? null, patch.role ?? null, patch.status ?? null], performance.now() - t0, rows.length);
    if (rows.length === 0) throw new Error(`Usuário ${id} não encontrado.`);
    if (patch.status === 'suspended') {
      await revokeActiveUserTokens(id);
    }
    return normalizeUserRow(rows[0] as Record<string, unknown>);
  }

  const db = ensureSqlite();
  const existing = db.prepare('SELECT * FROM oauth_users WHERE id = ?').get(id) as
    | Record<string, unknown>
    | undefined;
  if (!existing) throw new Error(`Usuário ${id} não encontrado.`);

  const nextName = patch.name !== undefined ? patch.name.trim() : String(existing.name);
  const nextRole = patch.role ?? (String(existing.role) as UserRole);
  const nextStatus = patch.status ?? (String(existing.status) as UserStatus);

  db.prepare('UPDATE oauth_users SET name = ?, role = ?, status = ? WHERE id = ?').run(
    nextName,
    nextRole,
    nextStatus,
    id,
  );
  if (nextStatus === 'suspended') {
    await revokeActiveUserTokens(id);
  }
  const updated = db.prepare('SELECT * FROM oauth_users WHERE id = ?').get(id) as Record<string, unknown>;
  recordSql(pgSql, [id, nextName, nextRole, nextStatus], performance.now() - t0, 1);
  return normalizeUserRow(updated);
}

export async function deleteUser(id: string): Promise<{ deletedId: string }> {
  const t0 = performance.now();
  const pgSql = 'DELETE FROM oauth_users WHERE id = $1 RETURNING id';

  if (currentMode === 'postgres_live' && pgClient) {
    const rows = await pgClient`DELETE FROM oauth_users WHERE id = ${id} RETURNING id`;
    recordSql(pgSql, [id], performance.now() - t0, rows.length);
    if (rows.length === 0) throw new Error(`Usuário ${id} não encontrado.`);
    return { deletedId: String(rows[0].id) };
  }

  const db = ensureSqlite();
  const res = db.prepare('DELETE FROM oauth_users WHERE id = ?').run(id);
  recordSql(pgSql, [id], performance.now() - t0, Number(res.changes ?? 0));
  if (Number(res.changes ?? 0) === 0) {
    throw new Error(`Usuário ${id} não encontrado.`);
  }
  return { deletedId: id };
}

function toIsoStringOrNull(v: unknown): string | null {
  if (v == null) return null;
  if (v instanceof Date) return v.toISOString();
  return String(v);
}

function normalizeEmailRow(row: Record<string, unknown>): EmailMessage {
  return {
    id: String(row.id),
    sender: String(row.sender),
    recipient: String(row.recipient),
    subject: String(row.subject),
    body: String(row.body),
    received_at: String(row.received_at),
    converted_resource_uri: row.converted_resource_uri ? String(row.converted_resource_uri) : null,
    created_at: toIsoStringOrNull(row.created_at) ?? new Date().toISOString(),
  };
}

function parseJsonSafe<T>(raw: unknown, fallback: T): T {
  if (typeof raw !== 'string' || !raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

/**
 * Estrutura hierárquica da seção (level/items/paragraphs) vive em colunas próprias.
 * Linhas antigas guardavam isso dentro de attributes_json como __level/__items/__paragraphs;
 * esses nomes são reservados: descartados na escrita e lidos só como legado.
 */
const LEGACY_STRUCT_KEYS = new Set(['__level', '__items', '__paragraphs']);

function sectionStructColumns(s: ResourceSectionInput): {
  level: number;
  itemsJson: string | null;
  paragraphsJson: string | null;
  attrsJson: string;
} {
  const attrs: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(s.attributes || {})) {
    if (!LEGACY_STRUCT_KEYS.has(k)) attrs[k] = v;
  }
  return {
    level: typeof s.level === 'number' && Number.isInteger(s.level) && s.level >= 1 ? s.level : 1,
    itemsJson: Array.isArray(s.items) ? JSON.stringify(s.items.map(String)) : null,
    paragraphsJson: Array.isArray(s.paragraphs) ? JSON.stringify(s.paragraphs.map(String)) : null,
    attrsJson: JSON.stringify(attrs),
  };
}

function normalizeSectionRow(row: Record<string, unknown>): ResourceSection {
  const lic = row.licenca_ativa;
  const parsedAttrs = parseJsonSafe<Record<string, unknown>>(row.attributes_json, {});
  const legacyItems = Array.isArray(parsedAttrs.__items) ? parsedAttrs.__items.map(String) : null;
  const legacyParagraphs = Array.isArray(parsedAttrs.__paragraphs) ? parsedAttrs.__paragraphs.map(String) : null;
  const columnItems = row.items_json == null ? null : parseJsonSafe<unknown[]>(row.items_json, []).map(String);
  const columnParagraphs =
    row.paragraphs_json == null ? null : parseJsonSafe<unknown[]>(row.paragraphs_json, []).map(String);
  // Linha legada: a coluna level tem DEFAULT 1, então __level (se existir) é a fonte certa.
  const level =
    typeof parsedAttrs.__level === 'number' ? parsedAttrs.__level : Number(row.level ?? 1) || 1;
  const items = columnItems ?? legacyItems ?? [];
  const content = String(row.content ?? '');
  const paragraphs = columnParagraphs ?? legacyParagraphs ?? (content ? [content] : []);
  const cleanAttrs: ResourceAttributes = {};
  for (const [k, v] of Object.entries(parsedAttrs)) {
    if (LEGACY_STRUCT_KEYS.has(k)) continue;
    cleanAttrs[k] = v;
  }
  return {
    id: String(row.id),
    resource_uri: String(row.resource_uri),
    section_index: Number(row.section_index ?? 0),
    level,
    heading: row.heading ? String(row.heading) : null,
    content,
    items,
    paragraphs,
    cliente: row.cliente ? String(row.cliente) : null,
    cidade: row.cidade ? String(row.cidade) : null,
    produto: row.produto ? String(row.produto) : null,
    licenca_ativa: lic === null || lic === undefined ? null : Number(lic) === 1,
    valor_brl: row.valor_brl === null || row.valor_brl === undefined ? null : Number(row.valor_brl),
    tags: parseJsonSafe<string[]>(row.tags_json, []),
    attributes: cleanAttrs,
  };
}

export async function ingestEmailMessage(input: {
  id?: string;
  sender: string;
  recipient?: string;
  subject: string;
  body: string;
  received_at?: string;
  converted_resource_uri?: string | null;
}): Promise<EmailMessage> {
  const id = input.id?.trim() || `mail_${crypto.randomBytes(6).toString('hex')}`;
  const sender = input.sender.trim();
  const recipient = (input.recipient || 'contato@autum.com.br').trim();
  const subject = input.subject.trim();
  const body = input.body.trim();
  if (!sender || !subject || !body) {
    throw new Error('Campos sender, subject e body são obrigatórios para registrar e-mail.');
  }
  const receivedAt = input.received_at?.trim() || new Date().toISOString();
  const convertedUri = input.converted_resource_uri ?? null;
  const now = new Date().toISOString();
  const t0 = performance.now();
  const pgSql = 'INSERT INTO email_messages (...) ON CONFLICT (id) DO UPDATE ... RETURNING *';

  if (currentMode === 'postgres_live' && pgClient) {
    const rows = await pgClient`
      INSERT INTO email_messages (
        id, sender, recipient, subject, body, received_at, converted_resource_uri, created_at
      ) VALUES (
        ${id}, ${sender}, ${recipient}, ${subject}, ${body}, ${receivedAt}, ${convertedUri}, NOW()
      )
      ON CONFLICT (id) DO UPDATE SET
        sender = EXCLUDED.sender,
        recipient = EXCLUDED.recipient,
        subject = EXCLUDED.subject,
        body = EXCLUDED.body,
        received_at = EXCLUDED.received_at,
        converted_resource_uri = COALESCE(EXCLUDED.converted_resource_uri, email_messages.converted_resource_uri)
      RETURNING *
    `;
    recordSql(pgSql, [id, sender, subject], performance.now() - t0, rows.length);
    return normalizeEmailRow(rows[0] as Record<string, unknown>);
  }

  const db = ensureSqlite();
  db.prepare(`
    INSERT INTO email_messages (
      id, sender, recipient, subject, body, received_at, converted_resource_uri, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT (id) DO UPDATE SET
      sender = excluded.sender,
      recipient = excluded.recipient,
      subject = excluded.subject,
      body = excluded.body,
      received_at = excluded.received_at,
      converted_resource_uri = COALESCE(excluded.converted_resource_uri, email_messages.converted_resource_uri)
  `).run(id, sender, recipient, subject, body, receivedAt, convertedUri, now);
  const row = db.prepare('SELECT * FROM email_messages WHERE id = ?').get(id) as Record<string, unknown>;
  recordSql(pgSql, [id, sender, subject], performance.now() - t0, 1);
  return normalizeEmailRow(row);
}

export async function listEmailMessages(filter?: {
  search?: string;
  sender?: string;
  onlyUnconverted?: boolean;
  limit?: number;
}): Promise<EmailMessage[]> {
  const search = filter?.search?.trim() || '';
  const sender = filter?.sender?.trim() || '';
  const onlyUnconverted = Boolean(filter?.onlyUnconverted);
  const limit = Math.max(1, Math.min(200, Number(filter?.limit ?? 50)));
  const t0 = performance.now();

  if (currentMode === 'postgres_live' && pgClient) {
    const likePattern = search ? `%${search}%` : '';
    const senderPattern = sender ? `%${sender}%` : '';
    const rows = await pgClient`
      SELECT id, sender, recipient, subject, body, received_at, converted_resource_uri, created_at
      FROM email_messages
      WHERE (${likePattern} = '' OR subject ILIKE ${likePattern} OR body ILIKE ${likePattern} OR sender ILIKE ${likePattern})
        AND (${senderPattern} = '' OR sender ILIKE ${senderPattern})
        AND (${onlyUnconverted} = false OR converted_resource_uri IS NULL)
      ORDER BY received_at DESC, created_at DESC
      LIMIT ${limit}
    `;
    recordSql('SELECT * FROM email_messages', [search, sender, onlyUnconverted, limit], performance.now() - t0, rows.length);
    return rows.map((r) => normalizeEmailRow(r as Record<string, unknown>));
  }

  const db = ensureSqlite();
  const clauses: string[] = [];
  const params: (string | number)[] = [];
  if (search) {
    clauses.push('(LOWER(subject) LIKE LOWER(?) OR LOWER(body) LIKE LOWER(?) OR LOWER(sender) LIKE LOWER(?))');
    params.push(`%${search}%`, `%${search}%`, `%${search}%`);
  }
  if (sender) {
    clauses.push('LOWER(sender) LIKE LOWER(?)');
    params.push(`%${sender}%`);
  }
  if (onlyUnconverted) {
    clauses.push('converted_resource_uri IS NULL');
  }
  const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
  params.push(limit);
  const rows = db
    .prepare(
      `SELECT id, sender, recipient, subject, body, received_at, converted_resource_uri, created_at FROM email_messages ${whereSql} ORDER BY received_at DESC, created_at DESC LIMIT ?`,
    )
    .all(...params) as Record<string, unknown>[];
  recordSql(`SELECT * FROM email_messages ${whereSql}`, params, performance.now() - t0, rows.length);
  return rows.map(normalizeEmailRow);
}

export async function getConvertedResourceByUri(resourceUri: string): Promise<ConvertedResource | null> {
  const uri = resourceUri.trim();
  if (!uri) return null;
  const t0 = performance.now();

  if (currentMode === 'postgres_live' && pgClient) {
    const resRows = await pgClient`
      SELECT resource_uri, title, source_type, summary, created_at, updated_at
      FROM converted_resources
      WHERE resource_uri = ${uri}
      LIMIT 1
    `;
    if (resRows.length === 0) return null;
    const secRows = await pgClient`
      SELECT id, resource_uri, section_index, heading, content, cliente, cidade, produto, licenca_ativa, valor_brl, tags_json, attributes_json,
        level, items_json, paragraphs_json
      FROM resource_sections
      WHERE resource_uri = ${uri}
      ORDER BY section_index ASC
    `;
    const r = resRows[0] as Record<string, unknown>;
    recordSql('SELECT * FROM converted_resources WHERE resource_uri = $1', [uri], performance.now() - t0, 1);
    return {
      resource_uri: String(r.resource_uri),
      title: String(r.title),
      source_type: String(r.source_type ?? 'email'),
      summary: r.summary ? String(r.summary) : null,
      sections: secRows.map((s) => normalizeSectionRow(s as Record<string, unknown>)),
      created_at: toIsoStringOrNull(r.created_at) ?? new Date().toISOString(),
      updated_at: toIsoStringOrNull(r.updated_at) ?? new Date().toISOString(),
    };
  }

  const db = ensureSqlite();
  const resRow = db
    .prepare('SELECT resource_uri, title, source_type, summary, created_at, updated_at FROM converted_resources WHERE resource_uri = ?')
    .get(uri) as Record<string, unknown> | undefined;
  if (!resRow) return null;
  const secRows = db
    .prepare(
      'SELECT id, resource_uri, section_index, heading, content, cliente, cidade, produto, licenca_ativa, valor_brl, tags_json, attributes_json, level, items_json, paragraphs_json FROM resource_sections WHERE resource_uri = ? ORDER BY section_index ASC',
    )
    .all(uri) as Record<string, unknown>[];
  recordSql('SELECT * FROM converted_resources WHERE resource_uri = ?', [uri], performance.now() - t0, 1);
  return {
    resource_uri: String(resRow.resource_uri),
    title: String(resRow.title),
    source_type: String(resRow.source_type ?? 'email'),
    summary: resRow.summary ? String(resRow.summary) : null,
    sections: secRows.map(normalizeSectionRow),
    created_at: toIsoStringOrNull(resRow.created_at) ?? new Date().toISOString(),
    updated_at: toIsoStringOrNull(resRow.updated_at) ?? new Date().toISOString(),
  };
}

export async function upsertConvertedResource(input: {
  resource_uri: string;
  title: string;
  source_type?: string;
  summary?: string | null;
  sections: ResourceSectionInput[];
  email_id?: string;
}): Promise<ConvertedResource> {
  const uri = input.resource_uri.trim();
  const title = input.title.trim();
  if (!uri || !title) {
    throw new Error('resource_uri e title são obrigatórios em ConvertedResource.');
  }
  const sourceType = input.source_type?.trim() || 'email';
  const summary = input.summary?.trim() || null;
  const sectionsInput = Array.isArray(input.sections) ? input.sections : [];
  const rawJson = JSON.stringify({
    resource_uri: uri,
    title,
    source_type: sourceType,
    summary,
    sections: sectionsInput,
  });
  const now = new Date().toISOString();
  const t0 = performance.now();

  if (currentMode === 'postgres_live' && pgClient) {
    await pgClient`
      INSERT INTO converted_resources (resource_uri, title, source_type, summary, raw_json, created_at, updated_at)
      VALUES (${uri}, ${title}, ${sourceType}, ${summary}, ${rawJson}, NOW(), NOW())
      ON CONFLICT (resource_uri) DO UPDATE SET
        title = EXCLUDED.title,
        source_type = EXCLUDED.source_type,
        summary = EXCLUDED.summary,
        raw_json = EXCLUDED.raw_json,
        updated_at = NOW()
    `;
    await pgClient`DELETE FROM resource_sections WHERE resource_uri = ${uri}`;
    for (let i = 0; i < sectionsInput.length; i += 1) {
      const s = sectionsInput[i];
      const attrs = s.attributes || {};
      const secId = `sec_${crypto.createHash('sha1').update(`${uri}#${i}`).digest('hex').slice(0, 12)}`;
      const licInt = typeof attrs.licenca_ativa === 'boolean' ? (attrs.licenca_ativa ? 1 : 0) : null;
      const valor = typeof attrs.valor_brl === 'number' ? attrs.valor_brl : null;
      const tagsJson = JSON.stringify(Array.isArray(attrs.tags) ? attrs.tags : []);
      const struct = sectionStructColumns(s);
      await pgClient`
        INSERT INTO resource_sections (
          id, resource_uri, section_index, heading, content, cliente, cidade, produto, licenca_ativa, valor_brl, tags_json, attributes_json,
          level, items_json, paragraphs_json
        ) VALUES (
          ${secId}, ${uri}, ${i}, ${s.heading ?? null}, ${s.content},
          ${attrs.cliente ?? null}, ${attrs.cidade ?? null}, ${attrs.produto ?? null},
          ${licInt}, ${valor}, ${tagsJson}, ${struct.attrsJson},
          ${struct.level}, ${struct.itemsJson}, ${struct.paragraphsJson}
        )
      `;
    }
    if (input.email_id) {
      await pgClient`UPDATE email_messages SET converted_resource_uri = ${uri} WHERE id = ${input.email_id}`;
    }
    recordSql('UPSERT converted_resources + resource_sections', [uri, sectionsInput.length], performance.now() - t0, sectionsInput.length);
  } else {
    const db = ensureSqlite();
    db.prepare(`
      INSERT INTO converted_resources (resource_uri, title, source_type, summary, raw_json, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT (resource_uri) DO UPDATE SET
        title = excluded.title,
        source_type = excluded.source_type,
        summary = excluded.summary,
        raw_json = excluded.raw_json,
        updated_at = excluded.updated_at
    `).run(uri, title, sourceType, summary, rawJson, now, now);

    db.prepare('DELETE FROM resource_sections WHERE resource_uri = ?').run(uri);
    const insertSec = db.prepare(`
      INSERT INTO resource_sections (
        id, resource_uri, section_index, heading, content, cliente, cidade, produto, licenca_ativa, valor_brl, tags_json, attributes_json,
        level, items_json, paragraphs_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (let i = 0; i < sectionsInput.length; i += 1) {
      const s = sectionsInput[i];
      const attrs = s.attributes || {};
      const secId = `sec_${crypto.createHash('sha1').update(`${uri}#${i}`).digest('hex').slice(0, 12)}`;
      const licInt = typeof attrs.licenca_ativa === 'boolean' ? (attrs.licenca_ativa ? 1 : 0) : null;
      const valor = typeof attrs.valor_brl === 'number' ? attrs.valor_brl : null;
      const tagsJson = JSON.stringify(Array.isArray(attrs.tags) ? attrs.tags : []);
      const struct = sectionStructColumns(s);
      insertSec.run(
        secId,
        uri,
        i,
        s.heading ?? null,
        s.content,
        attrs.cliente ?? null,
        attrs.cidade ?? null,
        attrs.produto ?? null,
        licInt,
        valor,
        tagsJson,
        struct.attrsJson,
        struct.level,
        struct.itemsJson,
        struct.paragraphsJson,
      );
    }
    if (input.email_id) {
      db.prepare('UPDATE email_messages SET converted_resource_uri = ? WHERE id = ?').run(uri, input.email_id);
    }
    recordSql('UPSERT converted_resources + resource_sections', [uri, sectionsInput.length], performance.now() - t0, sectionsInput.length);
  }

  const saved = await getConvertedResourceByUri(uri);
  if (!saved) {
    throw new Error(`Falha ao recarregar ConvertedResource ${uri}.`);
  }
  return saved;
}

export async function queryClientsLicenses(filter?: {
  cliente?: string;
  cidade?: string;
  produto?: string;
  licenca_ativa?: boolean;
  search?: string;
  limit?: number;
}): Promise<ClientLicenseRecord[]> {
  const cliente = filter?.cliente?.trim() || '';
  const cidade = filter?.cidade?.trim() || '';
  const produto = filter?.produto?.trim() || '';
  const search = filter?.search?.trim() || '';
  const hasLicFilter = typeof filter?.licenca_ativa === 'boolean';
  const licVal = filter?.licenca_ativa ? 1 : 0;
  const limit = Math.max(1, Math.min(200, Number(filter?.limit ?? 50)));
  const t0 = performance.now();

  if (currentMode === 'postgres_live' && pgClient) {
    const cPat = cliente ? `%${cliente}%` : '';
    const cidPat = cidade ? `%${cidade}%` : '';
    const pPat = produto ? `%${produto}%` : '';
    const sPat = search ? `%${search}%` : '';
    const rows = await pgClient`
      SELECT
        cr.resource_uri, cr.title, cr.updated_at,
        rs.id AS section_id, rs.heading, rs.content, rs.cliente, rs.cidade, rs.produto,
        rs.licenca_ativa, rs.valor_brl, rs.tags_json
      FROM resource_sections rs
      JOIN converted_resources cr ON cr.resource_uri = rs.resource_uri
      WHERE (${cPat} = '' OR rs.cliente ILIKE ${cPat})
        AND (${cidPat} = '' OR rs.cidade ILIKE ${cidPat})
        AND (${pPat} = '' OR rs.produto ILIKE ${pPat})
        AND (${hasLicFilter} = false OR rs.licenca_ativa = ${licVal})
        AND (
          ${sPat} = '' OR cr.title ILIKE ${sPat} OR rs.content ILIKE ${sPat}
          OR COALESCE(rs.cliente, '') ILIKE ${sPat} OR COALESCE(rs.produto, '') ILIKE ${sPat}
        )
      ORDER BY cr.updated_at DESC, rs.section_index ASC
      LIMIT ${limit}
    `;
    recordSql('SELECT ... FROM resource_sections JOIN converted_resources', [cliente, cidade, produto, search], performance.now() - t0, rows.length);
    return rows.map((r) => {
      const row = r as Record<string, unknown>;
      const lic = row.licenca_ativa;
      return {
        resource_uri: String(row.resource_uri),
        title: String(row.title),
        section_id: String(row.section_id),
        heading: row.heading ? String(row.heading) : null,
        content: String(row.content ?? ''),
        cliente: row.cliente ? String(row.cliente) : null,
        cidade: row.cidade ? String(row.cidade) : null,
        produto: row.produto ? String(row.produto) : null,
        licenca_ativa: lic === null || lic === undefined ? null : Number(lic) === 1,
        valor_brl: row.valor_brl === null || row.valor_brl === undefined ? null : Number(row.valor_brl),
        tags: parseJsonSafe<string[]>(row.tags_json, []),
        updated_at: toIsoStringOrNull(row.updated_at) ?? new Date().toISOString(),
      };
    });
  }

  const db = ensureSqlite();
  const clauses: string[] = [];
  const params: (string | number)[] = [];
  if (cliente) {
    clauses.push("LOWER(COALESCE(rs.cliente, '')) LIKE LOWER(?)");
    params.push(`%${cliente}%`);
  }
  if (cidade) {
    clauses.push("LOWER(COALESCE(rs.cidade, '')) LIKE LOWER(?)");
    params.push(`%${cidade}%`);
  }
  if (produto) {
    clauses.push("LOWER(COALESCE(rs.produto, '')) LIKE LOWER(?)");
    params.push(`%${produto}%`);
  }
  if (hasLicFilter) {
    clauses.push('rs.licenca_ativa = ?');
    params.push(licVal);
  }
  if (search) {
    clauses.push(
      "(LOWER(cr.title) LIKE LOWER(?) OR LOWER(rs.content) LIKE LOWER(?) OR LOWER(COALESCE(rs.cliente, '')) LIKE LOWER(?) OR LOWER(COALESCE(rs.produto, '')) LIKE LOWER(?))",
    );
    params.push(`%${search}%`, `%${search}%`, `%${search}%`, `%${search}%`);
  }
  const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
  params.push(limit);
  const rows = db
    .prepare(
      `SELECT
        cr.resource_uri, cr.title, cr.updated_at,
        rs.id AS section_id, rs.heading, rs.content, rs.cliente, rs.cidade, rs.produto,
        rs.licenca_ativa, rs.valor_brl, rs.tags_json
       FROM resource_sections rs
       JOIN converted_resources cr ON cr.resource_uri = rs.resource_uri
       ${whereSql}
       ORDER BY cr.updated_at DESC, rs.section_index ASC
       LIMIT ?`,
    )
    .all(...params) as Record<string, unknown>[];
  recordSql(`SELECT ... FROM resource_sections JOIN converted_resources ${whereSql}`, params, performance.now() - t0, rows.length);
  return rows.map((row) => {
    const lic = row.licenca_ativa;
    return {
      resource_uri: String(row.resource_uri),
      title: String(row.title),
      section_id: String(row.section_id),
      heading: row.heading ? String(row.heading) : null,
      content: String(row.content ?? ''),
      cliente: row.cliente ? String(row.cliente) : null,
      cidade: row.cidade ? String(row.cidade) : null,
      produto: row.produto ? String(row.produto) : null,
      licenca_ativa: lic === null || lic === undefined ? null : Number(lic) === 1,
      valor_brl: row.valor_brl === null || row.valor_brl === undefined ? null : Number(row.valor_brl),
      tags: parseJsonSafe<string[]>(row.tags_json, []),
      updated_at: toIsoStringOrNull(row.updated_at) ?? new Date().toISOString(),
    };
  });
}

function rowToAuthUserRecord(row: Record<string, unknown>): AuthUserRecord {
  return {
    id: String(row.id),
    email: String(row.email).toLowerCase(),
    name: String(row.name),
    role: String(row.role ?? 'member') as UserRole,
    status: String(row.status ?? 'active') as UserStatus,
    passwordHash: row.password_hash ? String(row.password_hash) : null,
  };
}

async function revokeActiveUserTokens(userId: string): Promise<void> {
  const nowMs = Date.now();
  const client = livePg();
  if (client) {
    await new PgAuthStore(client).revokeUserRefreshTokens(userId, nowMs);
    return;
  }
  await new SqliteAuthStore(ensureSqlite, { getUserByEmail: getAuthUserByEmail, getUserById: getAuthUserById }).revokeUserRefreshTokens(
    userId,
    nowMs,
  );
}

export async function setUserPassword(email: string, password: string): Promise<void> {
  const normEmail = email.trim().toLowerCase();
  if (typeof password !== 'string' || !password.trim()) {
    throw new TypeError('A senha não pode ser vazia ou conter apenas espaços.');
  }
  const hashed = hashPassword(password);
  if (currentMode === 'postgres_live' && pgClient) {
    const rows = await pgClient`
      UPDATE oauth_users SET password_hash = ${hashed} WHERE LOWER(email) = ${normEmail} RETURNING id
    `;
    if (rows.length === 0) throw new Error(`Usuário ${normEmail} não encontrado para definir senha.`);
    await revokeActiveUserTokens(String(rows[0].id));
    return;
  }
  const db = ensureSqlite();
  const found = db
    .prepare('SELECT id FROM oauth_users WHERE LOWER(email) = ? LIMIT 1')
    .get(normEmail) as { id?: string } | undefined;
  if (!found?.id) {
    throw new Error(`Usuário ${normEmail} não encontrado para definir senha.`);
  }
  db.prepare('UPDATE oauth_users SET password_hash = ? WHERE id = ?').run(hashed, found.id);
  await revokeActiveUserTokens(found.id);
}

export async function setUserPasswordById(id: string, password: string): Promise<OAuthUser> {
  const cleanId = id.trim();
  if (!cleanId) throw new Error('ID do usuário é obrigatório para definir senha.');
  if (typeof password !== 'string' || !password.trim()) {
    throw new TypeError('A senha não pode ser vazia ou conter apenas espaços.');
  }
  const hashed = hashPassword(password);
  const t0 = performance.now();
  const pgSql = 'UPDATE oauth_users SET password_hash = [SCRYPT] WHERE id = $1 RETURNING *';

  if (currentMode === 'postgres_live' && pgClient) {
    const rows = await pgClient`
      UPDATE oauth_users SET password_hash = ${hashed} WHERE id = ${cleanId} RETURNING *
    `;
    recordSql(pgSql, [cleanId], performance.now() - t0, rows.length);
    if (rows.length === 0) throw new Error(`Usuário ${cleanId} não encontrado.`);
    await revokeActiveUserTokens(cleanId);
    return normalizeUserRow(rows[0] as Record<string, unknown>);
  }

  const db = ensureSqlite();
  const res = db.prepare('UPDATE oauth_users SET password_hash = ? WHERE id = ?').run(hashed, cleanId);
  if (Number(res.changes ?? 0) === 0) {
    throw new Error(`Usuário ${cleanId} não encontrado.`);
  }
  await revokeActiveUserTokens(cleanId);
  const row = db.prepare('SELECT * FROM oauth_users WHERE id = ?').get(cleanId) as Record<string, unknown>;
  recordSql(pgSql, [cleanId], performance.now() - t0, 1);
  return normalizeUserRow(row);
}

export async function listUserIdsWithPassword(): Promise<string[]> {
  if (currentMode === 'postgres_live' && pgClient) {
    const rows = await pgClient`
      SELECT id FROM oauth_users WHERE password_hash IS NOT NULL AND password_hash <> ''
    `;
    return rows.map((r) => String(r.id));
  }
  const rows = ensureSqlite()
    .prepare("SELECT id FROM oauth_users WHERE password_hash IS NOT NULL AND password_hash <> ''")
    .all() as Array<{ id: string }>;
  return rows.map((r) => String(r.id));
}

export async function getAuthUserByEmail(email: string): Promise<AuthUserRecord | null> {
  const normEmail = email.trim().toLowerCase();
  if (!normEmail) return null;
  if (currentMode === 'postgres_live' && pgClient) {
    const rows = await pgClient`
      SELECT id, email, name, role, status, password_hash FROM oauth_users WHERE LOWER(email) = ${normEmail} LIMIT 1
    `;
    return rows.length > 0 ? rowToAuthUserRecord(rows[0] as Record<string, unknown>) : null;
  }
  const db = ensureSqlite();
  const row = db
    .prepare('SELECT id, email, name, role, status, password_hash FROM oauth_users WHERE LOWER(email) = ? LIMIT 1')
    .get(normEmail) as Record<string, unknown> | undefined;
  return row ? rowToAuthUserRecord(row) : null;
}

export async function getAuthUserById(id: string): Promise<AuthUserRecord | null> {
  const cleanId = id.trim();
  if (!cleanId) return null;
  if (currentMode === 'postgres_live' && pgClient) {
    const rows = await pgClient`
      SELECT id, email, name, role, status, password_hash FROM oauth_users WHERE id = ${cleanId} LIMIT 1
    `;
    return rows.length > 0 ? rowToAuthUserRecord(rows[0] as Record<string, unknown>) : null;
  }
  const db = ensureSqlite();
  const row = db
    .prepare('SELECT id, email, name, role, status, password_hash FROM oauth_users WHERE id = ? LIMIT 1')
    .get(cleanId) as Record<string, unknown> | undefined;
  return row ? rowToAuthUserRecord(row) : null;
}

async function seedInitialAdminAndDevPasswords(): Promise<void> {
  const adminEmail = process.env.MCP_ADMIN_EMAIL?.trim().toLowerCase();
  const adminPass = process.env.MCP_ADMIN_PASSWORD?.trim();
  if (adminEmail && adminPass && adminPass.length >= 10) {
    const existing = await getAuthUserByEmail(adminEmail);
    const hashed = hashPassword(adminPass);
    if (!existing) {
      await createUser({ email: adminEmail, name: 'Admin Autum MCP', role: 'admin', status: 'active', provider: 'oauth2' });
      await setUserPassword(adminEmail, adminPass);
    } else if (!existing.passwordHash) {
      if (currentMode === 'postgres_live' && pgClient) {
        await pgClient`UPDATE oauth_users SET password_hash = ${hashed}, role = 'admin', status = 'active' WHERE id = ${existing.id}`;
      } else {
        ensureSqlite()
          .prepare("UPDATE oauth_users SET password_hash = ?, role = 'admin', status = 'active' WHERE id = ?")
          .run(hashed, existing.id);
      }
    }
  }

  if (process.env.NODE_ENV !== 'production') {
    const devSeedEmail = 'ana.silva@empresa.dev';
    const seedUser = await getAuthUserByEmail(devSeedEmail);
    if (seedUser && !seedUser.passwordHash) {
      const devPass = process.env.MCP_DEV_PASSWORD?.trim() || 'autum-dev-admin-2026';
      await setUserPassword(devSeedEmail, devPass);
    }
  }
}

/**
 * Em postgres_live, os stores abaixo despacham para os Pg*Store de src/core/db-postgres.ts (dono
 * único do SQL Postgres dessas tabelas). O modo é lido a cada chamada porque configurePostgres
 * pode trocar sandbox ↔ live com o servidor no ar.
 */
function livePg(): PgClient | null {
  return currentMode === 'postgres_live' && pgStoreClient ? pgStoreClient : null;
}

export function createDbAuthStore(): AuthStore {
  const sqliteStore = new SqliteAuthStore(ensureSqlite, {
    getUserByEmail: getAuthUserByEmail,
    getUserById: getAuthUserById,
  });
  const pg = (): PgAuthStore | null => {
    const client = livePg();
    return client ? new PgAuthStore(client) : null;
  };

  return {
    getUserByEmail(email: string): Promise<AuthUserRecord | null> {
      return (pg() ?? sqliteStore).getUserByEmail(email.trim());
    },
    getUserById(id: string): Promise<AuthUserRecord | null> {
      return (pg() ?? sqliteStore).getUserById(id.trim());
    },
    saveClient(record: OAuthClientRecord): Promise<void> {
      return (pg() ?? sqliteStore).saveClient(record);
    },
    getClient(clientId: string): Promise<OAuthClientRecord | null> {
      return (pg() ?? sqliteStore).getClient(clientId);
    },
    saveCode(record: AuthCodeRecord): Promise<void> {
      return (pg() ?? sqliteStore).saveCode(record);
    },
    consumeCode(codeHash: string, nowMs: number): Promise<AuthCodeRecord | null> {
      return (pg() ?? sqliteStore).consumeCode(codeHash, nowMs);
    },
    saveRefreshToken(record: RefreshTokenRecord): Promise<void> {
      return (pg() ?? sqliteStore).saveRefreshToken(record);
    },
    getRefreshToken(tokenHash: string): Promise<RefreshTokenRecord | null> {
      return (pg() ?? sqliteStore).getRefreshToken(tokenHash);
    },
    markRefreshTokenUsed(tokenHash: string, nowMs: number): Promise<boolean> {
      return (pg() ?? sqliteStore).markRefreshTokenUsed(tokenHash, nowMs);
    },
    revokeRefreshFamily(familyId: string, nowMs: number): Promise<void> {
      return (pg() ?? sqliteStore).revokeRefreshFamily(familyId, nowMs);
    },
    revokeUserRefreshTokens(userId: string, nowMs: number): Promise<void> {
      return (pg() ?? sqliteStore).revokeUserRefreshTokens(userId, nowMs);
    },
  };
}

export function createDbAuditStore(): AuditStore {
  const sqliteStore = new SqliteAuditStore(ensureSqlite);
  return {
    insert(entry: AuditEntry): Promise<void> {
      const client = livePg();
      return client ? new PgAuditStore(client).insert(entry) : sqliteStore.insert(entry);
    },
    list(filter?: AuditFilter): Promise<AuditEntry[]> {
      const client = livePg();
      return client ? new PgAuditStore(client).list(filter) : sqliteStore.list(filter);
    },
  };
}

export function createDbHierarchyStore(): HierarchyStore {
  const sqliteStore = new SqliteHierarchyStore(ensureSqlite);
  return {
    get(role: HierarchyRole): Promise<StoredConnector | null> {
      const client = livePg();
      return client ? new PgHierarchyStore(client).get(role) : sqliteStore.get(role);
    },
    put(record: StoredConnector): Promise<void> {
      const client = livePg();
      return client ? new PgHierarchyStore(client).put(record) : sqliteStore.put(record);
    },
  };
}

export function createDbOAuthTokenStore(): OAuthTokenStore {
  const sqliteStore = new SqliteOAuthTokenStore(ensureSqlite);
  return {
    get(accountId: string): Promise<StoredOAuthTokens | null> {
      const client = livePg();
      return client ? new PgOAuthTokenStore(client).get(accountId) : sqliteStore.get(accountId);
    },
    put(record: StoredOAuthTokens): Promise<void> {
      const client = livePg();
      return client ? new PgOAuthTokenStore(client).put(record) : sqliteStore.put(record);
    },
  };
}

export function createDbExternalDbStore(): ExternalDbStore {
  const sqliteStore = new SqliteExternalDbStore(ensureSqlite);
  return {
    get(targetId: string): Promise<StoredExternalDbConfig | null> {
      const client = livePg();
      return client ? new PgExternalDbStore(client).get(targetId) : sqliteStore.get(targetId);
    },
    list(): Promise<StoredExternalDbConfig[]> {
      const client = livePg();
      return client ? new PgExternalDbStore(client).list() : sqliteStore.list();
    },
    put(record: StoredExternalDbConfig): Promise<void> {
      const client = livePg();
      return client ? new PgExternalDbStore(client).put(record) : sqliteStore.put(record);
    },
    remove(targetId: string): Promise<boolean> {
      const client = livePg();
      return client ? new PgExternalDbStore(client).remove(targetId) : sqliteStore.remove(targetId);
    },
  };
}
