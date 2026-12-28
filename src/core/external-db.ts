// Controle seguro de banco de dados externo (v1.1).
//
// Isola completamente o banco interno do Autum MCP (DATABASE_URL: oauth_users, tokens, audit_logs)
// de bancos externos de clientes (ERP, CRM, catálogo, licenças legadas):
//   - Credencial de conexão cifrada em repouso com AES-256-GCM (SECRET_PURPOSES.externalDatabaseUrl).
//   - Bloqueio anti-auto-conexão: recusa apontar para o mesmo host/porta/database do banco interno.
//   - Bloqueio de tabelas internas reservadas (oauth_*, audit_logs, model_hierarchy_configs...).
//   - Consultas (ext_db_query) validadas por lexer SQL (apenas SELECT / WITH / EXPLAIN sem DML/DDL)
//     e executadas em transação READ ONLY com statement_timeout no Postgres (ou PRAGMA query_only no SQLite).
//   - Gravações (ext_db_execute) restritas a admin, estruturadas e 100% parametrizadas (sem DROP/TRUNCATE,
//     exigindo filtro WHERE não-vazio em UPDATE e DELETE).

import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  SECRET_PURPOSES,
  decryptSecret,
  encryptSecret,
  getDefaultKeyring,
  type Keyring,
} from './crypto.ts';
import {
  connectPostgres,
  maskDatabaseUrl,
  type PgClient,
  type PostgresDriverFactory,
} from './db-postgres.ts';
import {
  JSON_RPC_ERRORS,
  McpRpcException,
  type AuthUserContext,
  type McpToolCallResult,
  type McpToolDefinition,
} from './types.ts';

export type ExternalDbEngine = 'postgres' | 'sqlite_sandbox';

export interface StoredExternalDbConfig {
  targetId: string;
  engine: ExternalDbEngine;
  connectionUrlEnc: string | null;
  readOnly: boolean;
  allowedSchemas: string[];
  maxRows: number;
  statementTimeoutMs: number;
  updatedAt: string;
  updatedBy: string;
}

export interface ExternalDbStore {
  get(targetId: string): Promise<StoredExternalDbConfig | null>;
  list(): Promise<StoredExternalDbConfig[]>;
  put(record: StoredExternalDbConfig): Promise<void>;
  remove(targetId: string): Promise<boolean>;
}

export class InMemoryExternalDbStore implements ExternalDbStore {
  #items = new Map<string, StoredExternalDbConfig>();

  async get(targetId: string): Promise<StoredExternalDbConfig | null> {
    const item = this.#items.get(targetId);
    return item ? { ...item, allowedSchemas: [...item.allowedSchemas] } : null;
  }

  async list(): Promise<StoredExternalDbConfig[]> {
    return [...this.#items.values()]
      .sort((a, b) => a.targetId.localeCompare(b.targetId))
      .map((item) => ({ ...item, allowedSchemas: [...item.allowedSchemas] }));
  }

  async put(record: StoredExternalDbConfig): Promise<void> {
    this.#items.set(record.targetId, {
      ...record,
      allowedSchemas: [...record.allowedSchemas],
    });
  }

  async remove(targetId: string): Promise<boolean> {
    return this.#items.delete(targetId);
  }
}

export class ExternalDbError extends Error {
  readonly code: number;
  constructor(message: string, code: number = JSON_RPC_ERRORS.INVALID_PARAMS) {
    super(message);
    this.name = 'ExternalDbError';
    this.code = code;
  }
}

const TARGET_ID_PATTERN = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const IDENTIFIER_PATTERN = /^[A-Za-z_][A-Za-z0-9_]{0,62}$/;
const DEFAULT_MAX_ROWS = 200;
const MIN_MAX_ROWS = 1;
const MAX_MAX_ROWS = 1000;
const DEFAULT_TIMEOUT_MS = 5000;
const MIN_TIMEOUT_MS = 200;
const MAX_TIMEOUT_MS = 30000;

export const INTERNAL_RESERVED_TABLES = new Set([
  'oauth_users',
  'oauth_clients',
  'oauth_dcr_clients',
  'oauth_authorization_codes',
  'oauth_refresh_tokens',
  'oauth_provider_tokens',
  'model_hierarchy_configs',
  'audit_logs',
  'external_db_configs',
]);

const SYSTEM_SCHEMAS = new Set(['pg_catalog', 'information_schema', 'pg_toast']);

const FORBIDDEN_READ_TOKENS = new Set([
  'INSERT',
  'UPDATE',
  'DELETE',
  'DROP',
  'ALTER',
  'TRUNCATE',
  'CREATE',
  'REPLACE',
  'MERGE',
  'UPSERT',
  'GRANT',
  'REVOKE',
  'COPY',
  'CALL',
  'DO',
  'EXECUTE',
  'PREPARE',
  'DEALLOCATE',
  'SET',
  'RESET',
  'DISCARD',
  'LISTEN',
  'NOTIFY',
  'UNLISTEN',
  'LOCK',
  'VACUUM',
  'CLUSTER',
  'REINDEX',
  'REFRESH',
  'COMMENT',
  'SECURITY',
  'REASSIGN',
  'IMPORT',
  'LOAD',
  'CHECKPOINT',
  'ATTACH',
  'DETACH',
  'PRAGMA',
  'PG_SLEEP',
  'PG_READ_FILE',
  'PG_READ_BINARY_FILE',
  'PG_LS_DIR',
  'PG_STAT_FILE',
  'PG_TERMINATE_BACKEND',
  'PG_CANCEL_BACKEND',
  'PG_RELOAD_CONF',
  'PG_ROTATE_LOGFILE',
  'LO_IMPORT',
  'LO_EXPORT',
  'DBLINK',
  'DBLINK_EXEC',
  'DBLINK_CONNECT',
  'DBLINK_OPEN',
  'DBLINK_FETCH',
  'QUERY_TO_XML',
  'TABLE_TO_XML',
  'SCHEMA_TO_XML',
  'DATABASE_TO_XML',
  'QUERY_TO_XML_AND_XMLSCHEMA',
  'TABLE_TO_XML_AND_XMLSCHEMA',
  'SCHEMA_TO_XML_AND_XMLSCHEMA',
  'DATABASE_TO_XML_AND_XMLSCHEMA',
  'CURSOR_TO_XML',
  'CURSOR_TO_XMLSCHEMA',
  'PG_EXECUTE_SERVER_PROGRAM',
]);

const ALLOWED_COLUMN_TYPES: Readonly<Record<string, { pg: string; sqlite: string }>> = {
  TEXT: { pg: 'TEXT', sqlite: 'TEXT' },
  INTEGER: { pg: 'INTEGER', sqlite: 'INTEGER' },
  BIGINT: { pg: 'BIGINT', sqlite: 'INTEGER' },
  BOOLEAN: { pg: 'BOOLEAN', sqlite: 'INTEGER' },
  NUMERIC: { pg: 'NUMERIC', sqlite: 'REAL' },
  'DOUBLE PRECISION': { pg: 'DOUBLE PRECISION', sqlite: 'REAL' },
  REAL: { pg: 'REAL', sqlite: 'REAL' },
  TIMESTAMPTZ: { pg: 'TIMESTAMPTZ', sqlite: 'TEXT' },
  DATE: { pg: 'DATE', sqlite: 'TEXT' },
  JSONB: { pg: 'JSONB', sqlite: 'TEXT' },
  UUID: { pg: 'UUID', sqlite: 'TEXT' },
};

function secretCtx(targetId: string) {
  return { purpose: SECRET_PURPOSES.externalDatabaseUrl, ownerId: targetId };
}

export function normalizeTargetId(raw: unknown): string {
  const id = typeof raw === 'string' && raw.trim() ? raw.trim().toLowerCase() : 'default';
  if (!TARGET_ID_PATTERN.test(id)) {
    throw new ExternalDbError(
      'targetId inválido: use de 1 a 32 caracteres minúsculos (a-z, 0-9, _ ou -), começando por letra ou número.',
    );
  }
  return id;
}

export function requireIdentifier(raw: unknown, label: string): string {
  const name = typeof raw === 'string' ? raw.trim() : '';
  if (!IDENTIFIER_PATTERN.test(name)) {
    throw new ExternalDbError(`${label} inválido: "${name.slice(0, 40)}". Use apenas letras, números e _.`);
  }
  return name;
}

function assertNotReservedTable(table: string): void {
  if (INTERNAL_RESERVED_TABLES.has(table.toLowerCase())) {
    throw new ExternalDbError(
      `Tabela reservada do núcleo (${table.toLowerCase()}) não pode ser acessada pelo controlador de banco externo.`,
      JSON_RPC_ERRORS.FORBIDDEN_ERROR,
    );
  }
}

function quoteIdent(ident: string): string {
  return `"${ident.replace(/"/g, '""')}"`;
}

function clampInt(raw: unknown, fallback: number, min: number, max: number): number {
  if (raw === undefined || raw === null || raw === '') return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.floor(n)));
}

function parsePgIdentity(rawUrl: string): { host: string; port: number; database: string } | null {
  if (!rawUrl || !rawUrl.trim()) return null;
  try {
    const u = new URL(rawUrl.trim());
    if (u.protocol !== 'postgres:' && u.protocol !== 'postgresql:') return null;
    const host = (u.hostname || 'localhost').replace(/^\[|\]$/g, '').toLowerCase();
    const normHost = host === '127.0.0.1' || host === '::1' ? 'localhost' : host;
    const port = u.port ? Number(u.port) || 5432 : 5432;
    const database = decodeURIComponent(u.pathname.replace(/^\//, '')).toLowerCase();
    return database ? { host: normHost, port, database } : null;
  } catch {
    return null;
  }
}

export function assertNotInternalDatabase(externalUrl: string, internalUrls: Array<string | undefined>): void {
  const ext = parsePgIdentity(externalUrl);
  if (!ext) return;
  for (const candidate of internalUrls) {
    if (!candidate) continue;
    const internal = parsePgIdentity(candidate);
    if (
      internal &&
      internal.host === ext.host &&
      internal.port === ext.port &&
      internal.database === ext.database
    ) {
      throw new ExternalDbError(
        'Conexão recusada: o banco externo não pode apontar para o próprio banco interno do Autum MCP. Use um banco lógico dedicado da cliente.',
        JSON_RPC_ERRORS.FORBIDDEN_ERROR,
      );
    }
  }
}

interface SqlScanResult {
  cleanedSql: string;
  words: string[];
  quotedIdentifiers: string[];
  hasInternalSemicolon: boolean;
}

/**
 * Lexer leve de SQL: remove comentários (-- e /* *\/), substitui literais '...' por marcador neutro
 * e extrai palavras estruturais + identificadores entre aspas, impedindo bypass via comentários ou strings.
 */
function scanSql(rawSql: string): SqlScanResult {
  const trimmed = rawSql.trim();
  if (!trimmed) throw new ExternalDbError('Consulta SQL vazia.');

  const words: string[] = [];
  const quotedIdentifiers: string[] = [];
  let structural = '';
  let i = 0;
  let semicolonSeenAt = -1;

  while (i < trimmed.length) {
    const ch = trimmed[i];
    const next = trimmed[i + 1];

    // Comentário de linha --
    if (ch === '-' && next === '-') {
      i += 2;
      while (i < trimmed.length && trimmed[i] !== '\n') i += 1;
      structural += ' ';
      continue;
    }

    // Comentário de bloco /* ... */
    if (ch === '/' && next === '*') {
      const end = trimmed.indexOf('*/', i + 2);
      if (end < 0) throw new ExternalDbError('Comentário de bloco SQL não fechado.');
      i = end + 2;
      structural += ' ';
      continue;
    }

    // Literais especiais do Postgres (E'...', U&'...', B'...', X'...', U&"...") bloqueados para evitar
    // diferencial de parsing (ex.: escape \' dentro de E'...').
    if (
      /[EeBbXx]/.test(ch) &&
      next === "'" &&
      (i === 0 || !/[A-Za-z0-9_$]/.test(trimmed[i - 1]))
    ) {
      throw new ExternalDbError(
        "Literais especiais (E'...', B'...', X'...') não são permitidos em ext_db_query; use strings padrão ou parâmetros $1..$n.",
      );
    }
    if (
      (ch === 'U' || ch === 'u') &&
      next === '&' &&
      (trimmed[i + 2] === "'" || trimmed[i + 2] === '"') &&
      (i === 0 || !/[A-Za-z0-9_$]/.test(trimmed[i - 1]))
    ) {
      throw new ExternalDbError(
        'Literais Unicode com escape (U&\'...\') não são permitidos em ext_db_query; use strings UTF-8 padrão ou parâmetros $1..$n.',
      );
    }

    // Literal string simples '...'
    if (ch === "'") {
      i += 1;
      let closed = false;
      while (i < trimmed.length) {
        if (trimmed[i] === "'" && trimmed[i + 1] === "'") {
          i += 2;
          continue;
        }
        if (trimmed[i] === "'") {
          i += 1;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) throw new ExternalDbError('Literal de string SQL não fechado.');
      structural += " '' ";
      continue;
    }

    // Dollar-quoting do Postgres ($tag$...$tag$) bloqueado em consultas externas
    if (ch === '$' && (next === '$' || /[A-Za-z_]/.test(next ?? ''))) {
      throw new ExternalDbError('Dollar-quoting ($$) não é permitido em consultas de banco externo; use parâmetros posicionais.');
    }

    // Identificador entre aspas duplas "..."
    if (ch === '"') {
      i += 1;
      let ident = '';
      let closed = false;
      while (i < trimmed.length) {
        if (trimmed[i] === '"' && trimmed[i + 1] === '"') {
          ident += '"';
          i += 2;
          continue;
        }
        if (trimmed[i] === '"') {
          i += 1;
          closed = true;
          break;
        }
        ident += trimmed[i];
        i += 1;
      }
      if (!closed) throw new ExternalDbError('Identificador entre aspas duplas não fechado.');
      quotedIdentifiers.push(ident);
      structural += ' "IDENT" ';
      continue;
    }

    if (ch === ';') {
      if (semicolonSeenAt >= 0) {
        return { cleanedSql: '', words, quotedIdentifiers, hasInternalSemicolon: true };
      }
      semicolonSeenAt = i;
      i += 1;
      continue;
    }

    if (semicolonSeenAt >= 0 && !/\s/.test(ch)) {
      return { cleanedSql: '', words, quotedIdentifiers, hasInternalSemicolon: true };
    }

    structural += ch;
    i += 1;
  }

  for (const match of structural.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\b/g)) {
    if (match[1] !== 'IDENT') {
      words.push(match[1]);
    }
  }

  const withoutTrailingSemi =
    semicolonSeenAt >= 0 ? trimmed.slice(0, semicolonSeenAt).trim() : trimmed;
  return {
    cleanedSql: withoutTrailingSemi,
    words,
    quotedIdentifiers,
    hasInternalSemicolon: false,
  };
}

/**
 * Valida que uma query SQL é estritamente de leitura (SELECT / WITH ... SELECT / EXPLAIN SELECT),
 * uma única instrução, sem funções administrativas perigosas e sem tocar tabelas internas.
 */
export function validateReadOnlySql(rawSql: string, allowedSchemas: readonly string[] = ['public']): string {
  const scan = scanSql(rawSql);
  if (scan.hasInternalSemicolon) {
    throw new ExternalDbError('Múltiplas instruções SQL (;) não são permitidas em ext_db_query.');
  }
  if (!scan.cleanedSql || scan.words.length === 0) {
    throw new ExternalDbError('Consulta SQL vazia.');
  }

  const upperWords = scan.words.map((w) => w.toUpperCase());
  const first = upperWords[0];
  if (first !== 'SELECT' && first !== 'WITH' && first !== 'EXPLAIN') {
    throw new ExternalDbError(
      `ext_db_query aceita apenas consultas de leitura (SELECT, WITH ou EXPLAIN); recebido: ${first}.`,
      JSON_RPC_ERRORS.FORBIDDEN_ERROR,
    );
  }
  if (first === 'WITH' && !upperWords.includes('SELECT')) {
    throw new ExternalDbError('CTE (WITH) em ext_db_query precisa terminar em SELECT.', JSON_RPC_ERRORS.FORBIDDEN_ERROR);
  }
  if (first === 'EXPLAIN') {
    if (upperWords.includes('ANALYZE')) {
      throw new ExternalDbError('EXPLAIN ANALYZE não é permitido em ext_db_query (use EXPLAIN simples).');
    }
    if (!upperWords.includes('SELECT')) {
      throw new ExternalDbError('EXPLAIN em ext_db_query só é permitido sobre SELECT.');
    }
  }

  for (const token of upperWords) {
    if (FORBIDDEN_READ_TOKENS.has(token)) {
      throw new ExternalDbError(
        `Instrução ou função bloqueada em consulta de leitura: ${token}.`,
        JSON_RPC_ERRORS.FORBIDDEN_ERROR,
      );
    }
  }

  for (const rawName of [...scan.words, ...scan.quotedIdentifiers]) {
    const lower = rawName.toLowerCase();
    if (INTERNAL_RESERVED_TABLES.has(lower)) {
      throw new ExternalDbError(
        `Acesso à tabela reservada "${lower}" bloqueado.`,
        JSON_RPC_ERRORS.FORBIDDEN_ERROR,
      );
    }
    if (SYSTEM_SCHEMAS.has(lower)) {
      throw new ExternalDbError(
        `Acesso direto ao schema de sistema "${lower}" bloqueado em ext_db_query; use ext_db_list_tables / ext_db_describe_table.`,
        JSON_RPC_ERRORS.FORBIDDEN_ERROR,
      );
    }
  }

  // Verificar referências explícitas schema.tabela contra allowedSchemas quando houver restrição.
  if (allowedSchemas.length > 0 && !allowedSchemas.includes('*')) {
    const allowedSet = new Set(allowedSchemas.map((s) => s.toLowerCase()));
    for (const match of scan.cleanedSql.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)/g)) {
      const prefix = match[1].toLowerCase();
      if (SYSTEM_SCHEMAS.has(prefix) && !allowedSet.has(prefix)) {
        throw new ExternalDbError(`Schema "${prefix}" não está liberado para este banco externo.`);
      }
    }
    for (const match of scan.cleanedSql.matchAll(/\b(?:FROM|JOIN)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)/gi)) {
      const schemaRef = match[1].toLowerCase();
      if (!allowedSet.has(schemaRef)) {
        throw new ExternalDbError(`Schema "${schemaRef}" não está liberado para este banco externo.`);
      }
    }
  }

  return scan.cleanedSql;
}

function safeJsonStringify(val: unknown): string {
  try {
    return JSON.stringify(val);
  } catch {
    throw new ExternalDbError('Parâmetro inválido (objeto circular ou não serializável).');
  }
}

function normalizeScalarParam(val: unknown): string | number | null {
  if (val === null || val === undefined) return null;
  if (typeof val === 'boolean') return val ? 1 : 0;
  if (typeof val === 'number') {
    if (!Number.isFinite(val)) throw new ExternalDbError('Parâmetro numérico inválido (NaN/Infinity).');
    return val;
  }
  if (typeof val === 'string') return val;
  return safeJsonStringify(val);
}

function normalizePgParam(val: unknown): unknown {
  if (val === undefined) return null;
  if (typeof val === 'number' && !Number.isFinite(val)) {
    throw new ExternalDbError('Parâmetro numérico inválido (NaN/Infinity).');
  }
  if (val !== null && typeof val === 'object' && !(val instanceof Date)) {
    return safeJsonStringify(val);
  }
  return val;
}

/**
 * Converte placeholders $1, $2... para ?1, ?2... aceitos nativamente pelo SQLite (node:sqlite),
 * preservando intactos quaisquer textos dentro de literais '...' ou identificadores "...".
 */
function pgPlaceholdersToSqlite(sql: string): string {
  let out = '';
  let i = 0;
  while (i < sql.length) {
    const ch = sql[i];
    if (ch === "'" || ch === '"') {
      const quote = ch;
      out += ch;
      i += 1;
      while (i < sql.length) {
        out += sql[i];
        if (sql[i] === quote && sql[i + 1] === quote) {
          out += sql[i + 1];
          i += 2;
          continue;
        }
        if (sql[i] === quote) {
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }
    if (ch === '$') {
      const m = /^\$(\d+)\b/.exec(sql.slice(i));
      if (m) {
        out += `?${m[1]}`;
        i += m[0].length;
        continue;
      }
    }
    out += ch;
    i += 1;
  }
  return out;
}

export const EXTERNAL_DB_TOOLS: readonly McpToolDefinition[] = [
  {
    name: 'ext_db_status',
    title: 'Status do Banco de Dados Externo',
    description:
      'Consulta o status das conexões de banco de dados externo configuradas (separadas do banco interno do Autum MCP), incluindo modo, limites de linhas/timeout e disponibilidade.',
    inputSchema: {
      type: 'object',
      properties: {
        targetId: {
          type: 'string',
          description: 'Identificador da conexão externa (padrão: "default"). Omita para listar todas.',
        },
        ping: {
          type: 'boolean',
          description: 'Se true, testa a conectividade ativa (SELECT 1) no banco externo.',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'ext_db_configure',
    title: 'Configurar Banco de Dados Externo (Admin)',
    description:
      'Configura, testa e salva (cifrada com AES-256-GCM) uma conexão dedicada a um banco PostgreSQL externo da cliente (ou desconecta). Nunca altera o banco interno do Autum MCP.',
    inputSchema: {
      type: 'object',
      properties: {
        action: {
          type: 'string',
          enum: ['connect_postgres', 'connect_sandbox', 'disconnect'],
          description: 'Operação: conectar PostgreSQL externo, ativar sandbox externo de homologação (apenas dev/test) ou desconectar.',
        },
        targetId: {
          type: 'string',
          description: 'Identificador da conexão externa (padrão: "default", ex.: "erp", "crm").',
        },
        connectionUrl: {
          type: 'string',
          description: 'URL PostgreSQL do banco externo (obrigatória para connect_postgres). Cifrada com AES-256-GCM em repouso.',
        },
        readOnly: {
          type: 'boolean',
          description: 'Padrão true (somente-leitura). Só permite ext_db_execute quando explicitamente false e sem trava global.',
        },
        allowedSchemas: {
          type: 'array',
          items: { type: 'string' },
          description: 'Schemas permitidos para inspeção e gravação (padrão: ["public"]).',
        },
        maxRows: {
          type: 'number',
          description: 'Limite máximo de linhas por consulta ext_db_query (1 a 1000, padrão: 200).',
        },
        statementTimeoutMs: {
          type: 'number',
          description: 'Timeout máximo por query em milissegundos (200 a 30000, padrão: 5000).',
        },
      },
      required: ['action'],
      additionalProperties: false,
    },
  },
  {
    name: 'ext_db_list_tables',
    title: 'Listar Tabelas do Banco Externo',
    description:
      'Lista tabelas e views disponíveis nos schemas liberados do banco de dados externo conectado.',
    inputSchema: {
      type: 'object',
      properties: {
        targetId: { type: 'string', description: 'Conexão externa alvo (padrão: "default").' },
        schema: { type: 'string', description: 'Filtro opcional por schema (ex.: "public").' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'ext_db_describe_table',
    title: 'Descrever Estrutura de Tabela do Banco Externo',
    description:
      'Retorna colunas (nome, tipo, nulabilidade, valor padrão), chave primária e índices de uma tabela do banco de dados externo.',
    inputSchema: {
      type: 'object',
      properties: {
        targetId: { type: 'string', description: 'Conexão externa alvo (padrão: "default").' },
        schema: { type: 'string', description: 'Schema da tabela (padrão: "public").' },
        table: { type: 'string', description: 'Nome da tabela a inspecionar.' },
      },
      required: ['table'],
      additionalProperties: false,
    },
  },
  {
    name: 'ext_db_query',
    title: 'Consultar Banco Externo (Somente Leitura)',
    description:
      'Executa uma consulta SQL estritamente somente-leitura (SELECT / WITH / EXPLAIN) no banco de dados externo, em transação READ ONLY com timeout curto e teto de linhas.',
    inputSchema: {
      type: 'object',
      properties: {
        targetId: { type: 'string', description: 'Conexão externa alvo (padrão: "default").' },
        sql: {
          type: 'string',
          description: 'Instrução SELECT única (use $1, $2... para parâmetros posicionais).',
        },
        params: {
          type: 'array',
          description: 'Valores posicionais ($1, $2...) parametrizados.',
          items: {},
        },
        limit: {
          type: 'number',
          description: 'Limite de linhas desejado (respeitando o teto maxRows da conexão).',
        },
      },
      required: ['sql'],
      additionalProperties: false,
    },
  },
  {
    name: 'ext_db_execute',
    title: 'Executar Gravação Controlada no Banco Externo (Admin)',
    description:
      'Executa gravação estruturada, auditada e parametrizada (insert, update, delete com WHERE obrigatório, ou create_table aditivo) no banco externo. Exclusivo para admin e sem DROP/TRUNCATE.',
    inputSchema: {
      type: 'object',
      properties: {
        targetId: { type: 'string', description: 'Conexão externa alvo (padrão: "default").' },
        operation: {
          type: 'string',
          enum: ['insert', 'update', 'delete', 'create_table'],
          description: 'Tipo de operação controlada.',
        },
        schema: { type: 'string', description: 'Schema alvo (padrão: "public").' },
        table: { type: 'string', description: 'Nome da tabela alvo.' },
        values: {
          type: 'object',
          description: 'Mapa coluna -> valor para insert ou update (100% parametrizado).',
        },
        where: {
          type: 'object',
          description: 'Filtro igualdade coluna -> valor (OBRIGATÓRIO e não-vazio em update e delete).',
        },
        returning: {
          type: 'array',
          items: { type: 'string' },
          description: 'Colunas opcionais a retornar após insert/update/delete.',
        },
        columns: {
          type: 'array',
          description: 'Definição de colunas para create_table (CREATE TABLE IF NOT EXISTS).',
          items: {
            type: 'object',
            properties: {
              name: { type: 'string' },
              type: {
                type: 'string',
                enum: Object.keys(ALLOWED_COLUMN_TYPES),
              },
              primaryKey: { type: 'boolean' },
              notNull: { type: 'boolean' },
            },
            required: ['name', 'type'],
            additionalProperties: false,
          },
        },
      },
      required: ['operation', 'table'],
      additionalProperties: false,
    },
  },
];

export function isExternalDbTool(name: string): boolean {
  return EXTERNAL_DB_TOOLS.some((t) => t.name === name);
}

export interface ExternalDbManagerDeps {
  store: ExternalDbStore;
  dataDir: string;
  env?: NodeJS.ProcessEnv;
  keyring?: Keyring;
  pgFactory?: PostgresDriverFactory;
  getInternalDatabaseUrls?: () => Array<string | undefined>;
}

export function createExternalDbManager(deps: ExternalDbManagerDeps) {
  const env = deps.env ?? process.env;
  const keyring = () => deps.keyring ?? getDefaultKeyring();
  const pgPools = new Map<string, { url: string; client: PgClient }>();
  const sqlitePools = new Map<string, DatabaseSync>();

  function isProduction(): boolean {
    return env.NODE_ENV === 'production';
  }

  function globalReadOnly(): boolean {
    return env.EXTERNAL_DATABASE_READ_ONLY?.trim().toLowerCase() === 'true';
  }

  function buildPgEnv(): Record<string, string | undefined> {
    return {
      ...env,
      // A política TLS do banco externo usa sua própria flag de rede privada, sem herdar a do banco interno Docker.
      DATABASE_ALLOW_PLAINTEXT: env.EXTERNAL_DATABASE_ALLOW_PLAINTEXT,
    };
  }

  function internalUrls(): Array<string | undefined> {
    return [env.DATABASE_URL, ...(deps.getInternalDatabaseUrls?.() ?? [])];
  }

  async function resolveConfig(targetId: string): Promise<{
    config: StoredExternalDbConfig;
    rawUrl: string | null;
    source: 'store' | 'env';
  } | null> {
    const stored = await deps.store.get(targetId);
    if (stored) {
      if (stored.engine === 'sqlite_sandbox') {
        if (isProduction()) {
          throw new ExternalDbError(
            'Conexão sqlite_sandbox externa está bloqueada em produção; reconfigure com connect_postgres.',
            JSON_RPC_ERRORS.FORBIDDEN_ERROR,
          );
        }
        return { config: stored, rawUrl: null, source: 'store' };
      }
      if (!stored.connectionUrlEnc) {
        throw new ExternalDbError(`Conexão externa "${targetId}" sem URL cifrada válida.`);
      }
      const rawUrl = decryptSecret(stored.connectionUrlEnc, secretCtx(targetId), keyring());
      assertNotInternalDatabase(rawUrl, internalUrls());
      return { config: stored, rawUrl, source: 'store' };
    }

    const envUrl = targetId === 'default' ? env.EXTERNAL_DATABASE_URL?.trim() || '' : '';
    if (envUrl) {
      assertNotInternalDatabase(envUrl, internalUrls());
      return {
        config: {
          targetId: 'default',
          engine: 'postgres',
          connectionUrlEnc: null,
          readOnly: globalReadOnly(),
          allowedSchemas: ['public'],
          maxRows: DEFAULT_MAX_ROWS,
          statementTimeoutMs: DEFAULT_TIMEOUT_MS,
          updatedAt: new Date(0).toISOString(),
          updatedBy: 'env:EXTERNAL_DATABASE_URL',
        },
        rawUrl: envUrl,
        source: 'env',
      };
    }

    return null;
  }

  async function closeTargetPools(targetId: string): Promise<void> {
    const pg = pgPools.get(targetId);
    if (pg) {
      pgPools.delete(targetId);
      await pg.client.close();
    }
    const sq = sqlitePools.get(targetId);
    if (sq) {
      sqlitePools.delete(targetId);
      try {
        sq.close();
      } catch {
        // best-effort
      }
    }
  }

  function getPgClient(targetId: string, rawUrl: string): PgClient {
    const existing = pgPools.get(targetId);
    if (existing && existing.url === rawUrl) return existing.client;
    if (existing) {
      void existing.client.close();
      pgPools.delete(targetId);
    }
    const client = connectPostgres(rawUrl, {
      env: buildPgEnv(),
      factory: deps.pgFactory,
    });
    pgPools.set(targetId, { url: rawUrl, client });
    return client;
  }

  function getExternalSqlite(targetId: string): DatabaseSync {
    const existing = sqlitePools.get(targetId);
    if (existing) return existing;
    fs.mkdirSync(deps.dataDir, { recursive: true });
    const filePath = path.join(deps.dataDir, `ext_db_${targetId}.sqlite`);
    const sq = new DatabaseSync(filePath);
    sqlitePools.set(targetId, sq);
    return sq;
  }

  function assertAllowedSchema(schema: string, cfg: StoredExternalDbConfig): string {
    const clean = requireIdentifier(schema, 'schema');
    if (SYSTEM_SCHEMAS.has(clean.toLowerCase())) {
      throw new ExternalDbError(`Schema de sistema "${clean}" não pode ser manipulado.`);
    }
    if (
      cfg.engine === 'postgres' &&
      cfg.allowedSchemas.length > 0 &&
      !cfg.allowedSchemas.includes('*') &&
      !cfg.allowedSchemas.some((s) => s.toLowerCase() === clean.toLowerCase())
    ) {
      throw new ExternalDbError(
        `Schema "${clean}" fora da lista permitida (${cfg.allowedSchemas.join(', ')}) para "${cfg.targetId}".`,
        JSON_RPC_ERRORS.FORBIDDEN_ERROR,
      );
    }
    return clean;
  }

  async function closeAll(): Promise<void> {
    for (const id of [...pgPools.keys(), ...sqlitePools.keys()]) {
      await closeTargetPools(id);
    }
  }

  async function handleToolCall(
    toolName: string,
    args: Record<string, unknown>,
    authUser?: AuthUserContext | null,
  ): Promise<McpToolCallResult | null> {
    if (!isExternalDbTool(toolName)) return null;

    try {
      switch (toolName) {
        case 'ext_db_status': {
          const singleTarget =
            typeof args.targetId === 'string' && args.targetId.trim()
              ? normalizeTargetId(args.targetId)
              : null;
          const doPing = Boolean(args.ping);
          const isAdmin = authUser?.role === 'admin';

          const storedList = await deps.store.list();
          const targetIds = singleTarget
            ? [singleTarget]
            : [...new Set([...storedList.map((s) => s.targetId), ...(env.EXTERNAL_DATABASE_URL?.trim() ? ['default'] : [])])];

          const targets: Array<Record<string, unknown>> = [];
          for (const id of targetIds) {
            const resolved = await resolveConfig(id);
            if (!resolved) continue;
            let reachable: boolean | undefined;
            if (doPing) {
              if (resolved.config.engine === 'postgres' && resolved.rawUrl) {
                reachable = await getPgClient(id, resolved.rawUrl).ping();
              } else {
                const sq = getExternalSqlite(id);
                const r = sq.prepare('SELECT 1 AS ok').get() as { ok?: number } | undefined;
                reachable = r?.ok === 1;
              }
            }
            targets.push({
              targetId: id,
              configured: true,
              source: resolved.source,
              engine: resolved.config.engine,
              readOnly: resolved.config.readOnly || globalReadOnly(),
              allowedSchemas: resolved.config.allowedSchemas,
              maxRows: resolved.config.maxRows,
              statementTimeoutMs: resolved.config.statementTimeoutMs,
              updatedAt: resolved.config.updatedAt,
              ...(doPing ? { reachable } : {}),
              ...(isAdmin
                ? {
                    maskedConnectionUrl:
                      resolved.config.engine === 'postgres' && resolved.rawUrl
                        ? maskDatabaseUrl(resolved.rawUrl)
                        : `sqlite://ext_db_${id}.sqlite`,
                  }
                : {}),
            });
          }

          if (targets.length === 0) {
            return {
              content: [
                {
                  type: 'text',
                  text: singleTarget
                    ? `Banco externo "${singleTarget}" não está configurado. Um admin pode configurá-lo com ext_db_configure.`
                    : 'Nenhum banco de dados externo configurado. Um admin pode conectar um banco PostgreSQL externo com ext_db_configure (ou EXTERNAL_DATABASE_URL no .env).',
                },
              ],
              structuredContent: { configured: false, targets: [] },
            };
          }

          const lines = targets.map(
            (t) =>
              `- [${t.targetId}] engine=${t.engine} | readOnly=${t.readOnly} | maxRows=${t.maxRows} | timeout=${t.statementTimeoutMs}ms${
                'reachable' in t ? ` | ping=${t.reachable ? 'ok' : 'falhou'}` : ''
              }`,
          );
          return {
            content: [
              {
                type: 'text',
                text: `Banco(s) externo(s) configurado(s) (${targets.length}):\n${lines.join('\n')}`,
              },
            ],
            structuredContent: { configured: true, targets },
          };
        }

        case 'ext_db_configure': {
          const action = String(args.action || '');
          const targetId = normalizeTargetId(args.targetId);
          const actor = authUser?.email || authUser?.id || 'admin';

          if (action === 'disconnect') {
            await closeTargetPools(targetId);
            const removed = await deps.store.remove(targetId);
            return {
              content: [
                {
                  type: 'text',
                  text: removed
                    ? `Banco externo "${targetId}" desconectado e removido.`
                    : `Banco externo "${targetId}" já estava desconectado.`,
                },
              ],
              structuredContent: { targetId, connected: false, removed },
            };
          }

          const readOnly = args.readOnly === undefined ? true : Boolean(args.readOnly);
          const rawSchemas = Array.isArray(args.allowedSchemas) && args.allowedSchemas.length > 0
            ? args.allowedSchemas.map((s) => requireIdentifier(s, 'allowedSchema'))
            : ['public'];
          const maxRows = clampInt(args.maxRows, DEFAULT_MAX_ROWS, MIN_MAX_ROWS, MAX_MAX_ROWS);
          const statementTimeoutMs = clampInt(
            args.statementTimeoutMs,
            DEFAULT_TIMEOUT_MS,
            MIN_TIMEOUT_MS,
            MAX_TIMEOUT_MS,
          );

          if (action === 'connect_sandbox') {
            if (isProduction()) {
              throw new ExternalDbError(
                'Modo connect_sandbox não é permitido em produção; use connect_postgres com TLS.',
                JSON_RPC_ERRORS.FORBIDDEN_ERROR,
              );
            }
            await closeTargetPools(targetId);
            const sq = getExternalSqlite(targetId);
            sq.prepare('SELECT 1 AS ok').get();
            const record: StoredExternalDbConfig = {
              targetId,
              engine: 'sqlite_sandbox',
              connectionUrlEnc: null,
              readOnly,
              allowedSchemas: rawSchemas,
              maxRows,
              statementTimeoutMs,
              updatedAt: new Date().toISOString(),
              updatedBy: actor,
            };
            await deps.store.put(record);
            return {
              content: [
                {
                  type: 'text',
                  text: `Banco externo sandbox "${targetId}" conectado (ext_db_${targetId}.sqlite, isolado do banco interno).`,
                },
              ],
              structuredContent: {
                targetId,
                connected: true,
                engine: 'sqlite_sandbox',
                readOnly: readOnly || globalReadOnly(),
                allowedSchemas: rawSchemas,
                maxRows,
                statementTimeoutMs,
              },
            };
          }

          if (action === 'connect_postgres') {
            const rawUrl = typeof args.connectionUrl === 'string' ? args.connectionUrl.trim() : '';
            if (!rawUrl) {
              throw new ExternalDbError('connectionUrl é obrigatória para connect_postgres.');
            }
            assertNotInternalDatabase(rawUrl, internalUrls());

            // Testa conexão real antes de persistir a configuração cifrada.
            const testClient = connectPostgres(rawUrl, {
              env: buildPgEnv(),
              factory: deps.pgFactory,
            });
            const ok = await testClient.ping();
            if (!ok) {
              await testClient.close();
              throw new ExternalDbError(
                `Falha ao conectar ao PostgreSQL externo (${maskDatabaseUrl(rawUrl)}): ping sem resposta.`,
                JSON_RPC_ERRORS.PROVIDER_ERROR,
              );
            }

            const encryptedUrl = encryptSecret(rawUrl, secretCtx(targetId), keyring());
            const record: StoredExternalDbConfig = {
              targetId,
              engine: 'postgres',
              connectionUrlEnc: encryptedUrl,
              readOnly,
              allowedSchemas: rawSchemas,
              maxRows,
              statementTimeoutMs,
              updatedAt: new Date().toISOString(),
              updatedBy: actor,
            };
            await closeTargetPools(targetId);
            pgPools.set(targetId, { url: rawUrl, client: testClient });
            await deps.store.put(record);

            const masked = maskDatabaseUrl(rawUrl);
            return {
              content: [
                {
                  type: 'text',
                  text: `Banco PostgreSQL externo "${targetId}" conectado e cifrado em repouso (${masked}).`,
                },
              ],
              structuredContent: {
                targetId,
                connected: true,
                engine: 'postgres',
                maskedConnectionUrl: masked,
                readOnly: readOnly || globalReadOnly(),
                allowedSchemas: rawSchemas,
                maxRows,
                statementTimeoutMs,
              },
            };
          }

          throw new ExternalDbError(`action inválida em ext_db_configure: "${action}".`);
        }

        case 'ext_db_list_tables': {
          const targetId = normalizeTargetId(args.targetId);
          const resolved = await resolveConfig(targetId);
          if (!resolved) {
            throw new ExternalDbError(
              `Banco externo "${targetId}" não configurado. Use ext_db_configure primeiro.`,
            );
          }

          if (resolved.config.engine === 'postgres' && resolved.rawUrl) {
            const client = getPgClient(targetId, resolved.rawUrl);
            const filterSchema =
              typeof args.schema === 'string' && args.schema.trim()
                ? [assertAllowedSchema(args.schema, resolved.config)]
                : resolved.config.allowedSchemas;
            const placeholders = filterSchema.map((_, idx) => `$${idx + 1}`).join(', ');
            const rows = await client.query(
              `SELECT table_schema, table_name, table_type
               FROM information_schema.tables
               WHERE table_schema IN (${placeholders})
               ORDER BY table_schema ASC, table_name ASC`,
              filterSchema,
            );
            const tables = rows
              .filter((r) => !INTERNAL_RESERVED_TABLES.has(String(r.table_name ?? '').toLowerCase()))
              .map((r) => ({
                schema: String(r.table_schema ?? 'public'),
                name: String(r.table_name ?? ''),
                type: String(r.table_type ?? 'BASE TABLE'),
              }));
            return {
              content: [
                {
                  type: 'text',
                  text:
                    tables.length === 0
                      ? `Nenhuma tabela encontrada em "${targetId}".`
                      : `Tabelas em "${targetId}" (${tables.length}):\n` +
                        tables.map((t) => `- ${t.schema}.${t.name} (${t.type})`).join('\n'),
                },
              ],
              structuredContent: { targetId, total: tables.length, tables },
            };
          }

          const sq = getExternalSqlite(targetId);
          const rows = sq
            .prepare(
              `SELECT name, type FROM sqlite_master
               WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%'
               ORDER BY name ASC`,
            )
            .all() as Array<{ name: string; type: string }>;
          const tables = rows
            .filter((r) => !INTERNAL_RESERVED_TABLES.has(r.name.toLowerCase()))
            .map((r) => ({
              schema: 'public',
              name: r.name,
              type: r.type === 'view' ? 'VIEW' : 'BASE TABLE',
            }));
          return {
            content: [
              {
                type: 'text',
                text:
                  tables.length === 0
                    ? `Nenhuma tabela encontrada em "${targetId}".`
                    : `Tabelas em "${targetId}" (${tables.length}):\n` +
                      tables.map((t) => `- ${t.name} (${t.type})`).join('\n'),
              },
            ],
            structuredContent: { targetId, total: tables.length, tables },
          };
        }

        case 'ext_db_describe_table': {
          const targetId = normalizeTargetId(args.targetId);
          const resolved = await resolveConfig(targetId);
          if (!resolved) {
            throw new ExternalDbError(
              `Banco externo "${targetId}" não configurado. Use ext_db_configure primeiro.`,
            );
          }
          const schema = assertAllowedSchema(
            typeof args.schema === 'string' && args.schema.trim() ? args.schema : 'public',
            resolved.config,
          );
          const table = requireIdentifier(args.table, 'table');
          assertNotReservedTable(table);

          if (resolved.config.engine === 'postgres' && resolved.rawUrl) {
            const client = getPgClient(targetId, resolved.rawUrl);
            const colRows = await client.query(
              `SELECT column_name, data_type, is_nullable, column_default
               FROM information_schema.columns
               WHERE table_schema = $1 AND table_name = $2
               ORDER BY ordinal_position ASC`,
              [schema, table],
            );
            if (colRows.length === 0) {
              throw new ExternalDbError(`Tabela "${schema}.${table}" não encontrada em "${targetId}".`);
            }
            const pkRows = await client.query(
              `SELECT kcu.column_name
               FROM information_schema.table_constraints tc
               JOIN information_schema.key_column_usage kcu
                 ON tc.constraint_name = kcu.constraint_name
                AND tc.table_schema = kcu.table_schema
               WHERE tc.constraint_type = 'PRIMARY KEY'
                 AND tc.table_schema = $1
                 AND tc.table_name = $2
               ORDER BY kcu.ordinal_position ASC`,
              [schema, table],
            );
            const idxRows = await client.query(
              `SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = $1 AND tablename = $2 ORDER BY indexname ASC`,
              [schema, table],
            );

            const primaryKey = pkRows.map((r) => String(r.column_name));
            const pkSet = new Set(primaryKey);
            const columns = colRows.map((c) => ({
              name: String(c.column_name),
              type: String(c.data_type),
              nullable: String(c.is_nullable).toUpperCase() === 'YES',
              defaultValue: c.column_default === null || c.column_default === undefined ? null : String(c.column_default),
              primaryKey: pkSet.has(String(c.column_name)),
            }));
            const indexes = idxRows.map((i) => ({
              name: String(i.indexname),
              definition: String(i.indexdef),
            }));

            return {
              content: [
                {
                  type: 'text',
                  text:
                    `Estrutura de ${schema}.${table} (${columns.length} coluna(s)):\n` +
                    columns
                      .map(
                        (c) =>
                          `- ${c.name}: ${c.type}${c.primaryKey ? ' [PK]' : ''}${c.nullable ? '' : ' NOT NULL'}`,
                      )
                      .join('\n'),
                },
              ],
              structuredContent: { targetId, schema, table, columns, primaryKey, indexes },
            };
          }

          const sq = getExternalSqlite(targetId);
          const colRows = sq.prepare(`PRAGMA table_info(${quoteIdent(table)})`).all() as Array<{
            name: string;
            type: string;
            notnull: number;
            dflt_value: string | null;
            pk: number;
          }>;
          if (colRows.length === 0) {
            throw new ExternalDbError(`Tabela "${table}" não encontrada em "${targetId}".`);
          }
          const idxRows = sq.prepare(`PRAGMA index_list(${quoteIdent(table)})`).all() as Array<{
            name: string;
            unique: number;
          }>;
          const columns = colRows.map((c) => ({
            name: c.name,
            type: c.type || 'TEXT',
            nullable: c.notnull === 0 && c.pk === 0,
            defaultValue: c.dflt_value ?? null,
            primaryKey: c.pk > 0,
          }));
          const primaryKey = columns.filter((c) => c.primaryKey).map((c) => c.name);
          const indexes = idxRows.map((i) => ({
            name: i.name,
            definition: i.unique ? 'UNIQUE INDEX' : 'INDEX',
          }));

          return {
            content: [
              {
                type: 'text',
                text:
                  `Estrutura de ${table} (${columns.length} coluna(s)):\n` +
                  columns
                    .map(
                      (c) =>
                        `- ${c.name}: ${c.type}${c.primaryKey ? ' [PK]' : ''}${c.nullable ? '' : ' NOT NULL'}`,
                    )
                    .join('\n'),
              },
            ],
            structuredContent: { targetId, schema: 'public', table, columns, primaryKey, indexes },
          };
        }

        case 'ext_db_query': {
          const targetId = normalizeTargetId(args.targetId);
          const resolved = await resolveConfig(targetId);
          if (!resolved) {
            throw new ExternalDbError(
              `Banco externo "${targetId}" não configurado. Use ext_db_configure primeiro.`,
            );
          }

          const cleanSql = validateReadOnlySql(
            typeof args.sql === 'string' ? args.sql : '',
            resolved.config.allowedSchemas,
          );
          const rawParams = Array.isArray(args.params) ? args.params : [];
          if (rawParams.length > 100) {
            throw new ExternalDbError('Máximo de 100 parâmetros posicionais excedido em ext_db_query.');
          }
          const requestedLimit = clampInt(
            args.limit,
            resolved.config.maxRows,
            1,
            resolved.config.maxRows,
          );
          const timeoutMs = resolved.config.statementTimeoutMs;
          const t0 = performance.now();
          // O teto de linhas é aplicado no próprio banco (LIMIT n+1), nunca depois de carregar tudo na memória.
          // EXPLAIN não aceita subconsulta, mas devolve só o plano (poucas linhas).
          const isExplain = /^\s*EXPLAIN\b/i.test(cleanSql);
          const boundedSql = isExplain
            ? cleanSql
            : `SELECT * FROM (\n${cleanSql}\n) AS _ext_q LIMIT ${requestedLimit + 1}`;

          if (resolved.config.engine === 'postgres' && resolved.rawUrl) {
            const client = getPgClient(targetId, resolved.rawUrl);
            const pgParams = rawParams.map(normalizePgParam);
            const allRows = await client.transaction(async (tx) => {
              await tx.query('SET LOCAL TRANSACTION READ ONLY');
              await tx.query(`SET LOCAL statement_timeout = ${timeoutMs}`);
              if (
                resolved.config.allowedSchemas.length > 0 &&
                !resolved.config.allowedSchemas.includes('*')
              ) {
                const searchPathSql = resolved.config.allowedSchemas.map(quoteIdent).join(', ');
                await tx.query(`SET LOCAL search_path = ${searchPathSql}`);
              }
              return tx.query(boundedSql, pgParams);
            });
            const truncated = allRows.length > requestedLimit;
            const rows = allRows.slice(0, requestedLimit);
            const durationMs = Number((performance.now() - t0).toFixed(2));
            return {
              content: [
                {
                  type: 'text',
                  text: `Consulta em "${targetId}" retornou ${rows.length} linha(s)${truncated ? ` (truncada no limite ${requestedLimit})` : ''} em ${durationMs} ms.`,
                },
              ],
              structuredContent: {
                targetId,
                rowCount: rows.length,
                truncated,
                limit: requestedLimit,
                durationMs,
                rows,
              },
            };
          }

          const sq = getExternalSqlite(targetId);
          const sqliteSql = pgPlaceholdersToSqlite(boundedSql);
          const sqliteParams = rawParams.map(normalizeScalarParam);
          sq.exec('PRAGMA query_only = ON');
          let allRows: Record<string, unknown>[];
          try {
            allRows = sq.prepare(sqliteSql).all(...sqliteParams) as Record<string, unknown>[];
          } finally {
            sq.exec('PRAGMA query_only = OFF');
          }
          const truncated = allRows.length > requestedLimit;
          const rows = allRows.slice(0, requestedLimit);
          const durationMs = Number((performance.now() - t0).toFixed(2));
          return {
            content: [
              {
                type: 'text',
                text: `Consulta em "${targetId}" retornou ${rows.length} linha(s)${truncated ? ` (truncada no limite ${requestedLimit})` : ''} em ${durationMs} ms.`,
              },
            ],
            structuredContent: {
              targetId,
              rowCount: rows.length,
              truncated,
              limit: requestedLimit,
              durationMs,
              rows,
            },
          };
        }

        case 'ext_db_execute': {
          const targetId = normalizeTargetId(args.targetId);
          const resolved = await resolveConfig(targetId);
          if (!resolved) {
            throw new ExternalDbError(
              `Banco externo "${targetId}" não configurado. Use ext_db_configure primeiro.`,
            );
          }
          if (resolved.config.readOnly || globalReadOnly()) {
            throw new ExternalDbError(
              `Gravação recusada: a conexão externa "${targetId}" está travada em modo somente-leitura (readOnly).`,
              JSON_RPC_ERRORS.FORBIDDEN_ERROR,
            );
          }

          const operation = String(args.operation || '');
          const schema = assertAllowedSchema(
            typeof args.schema === 'string' && args.schema.trim() ? args.schema : 'public',
            resolved.config,
          );
          const table = requireIdentifier(args.table, 'table');
          assertNotReservedTable(table);
          const qualifiedPg = `${quoteIdent(schema)}.${quoteIdent(table)}`;
          const qualifiedSq = quoteIdent(table);
          const timeoutMs = resolved.config.statementTimeoutMs;
          const t0 = performance.now();

          if (operation === 'create_table') {
            const colsInput = Array.isArray(args.columns) ? args.columns : [];
            if (colsInput.length === 0 || colsInput.length > 64) {
              throw new ExternalDbError('Informe de 1 a 64 colunas em create_table.');
            }
            const pgCols: string[] = [];
            const sqCols: string[] = [];
            for (const rawCol of colsInput as Array<Record<string, unknown>>) {
              const colName = requireIdentifier(rawCol?.name, 'column.name');
              const rawType = String(rawCol?.type || '').trim().toUpperCase();
              const mapped = ALLOWED_COLUMN_TYPES[rawType];
              if (!mapped) {
                throw new ExternalDbError(
                  `Tipo de coluna não permitido: "${rawType}". Use: ${Object.keys(ALLOWED_COLUMN_TYPES).join(', ')}.`,
                );
              }
              const pk = rawCol?.primaryKey ? ' PRIMARY KEY' : '';
              const nn = rawCol?.notNull && !rawCol?.primaryKey ? ' NOT NULL' : '';
              pgCols.push(`${quoteIdent(colName)} ${mapped.pg}${pk}${nn}`);
              sqCols.push(`${quoteIdent(colName)} ${mapped.sqlite}${pk}${nn}`);
            }

            if (resolved.config.engine === 'postgres' && resolved.rawUrl) {
              const client = getPgClient(targetId, resolved.rawUrl);
              await client.transaction(async (tx) => {
                await tx.query(`SET LOCAL statement_timeout = ${timeoutMs}`);
                await tx.query(`CREATE TABLE IF NOT EXISTS ${qualifiedPg} (${pgCols.join(', ')})`);
              });
            } else {
              getExternalSqlite(targetId).exec(
                `CREATE TABLE IF NOT EXISTS ${qualifiedSq} (${sqCols.join(', ')})`,
              );
            }

            const durationMs = Number((performance.now() - t0).toFixed(2));
            return {
              content: [
                {
                  type: 'text',
                  text: `Tabela ${schema}.${table} garantida em "${targetId}" (${colsInput.length} coluna(s), ${durationMs} ms).`,
                },
              ],
              structuredContent: {
                targetId,
                operation: 'create_table',
                schema,
                table,
                columnCount: colsInput.length,
                durationMs,
              },
            };
          }

          const returningCols =
            Array.isArray(args.returning) && args.returning.length > 0
              ? args.returning.map((c) => quoteIdent(requireIdentifier(c, 'returning'))).join(', ')
              : '';
          const returningClause = returningCols ? ` RETURNING ${returningCols}` : '';

          if (operation === 'insert') {
            const valObj =
              args.values && typeof args.values === 'object' && !Array.isArray(args.values)
                ? (args.values as Record<string, unknown>)
                : null;
            const entries = valObj ? Object.entries(valObj) : [];
            if (entries.length === 0 || entries.length > 100) {
              throw new ExternalDbError('insert exige objeto "values" com 1 a 100 colunas.');
            }
            const colIdents = entries.map(([k]) => quoteIdent(requireIdentifier(k, 'values.column')));
            const rawVals = entries.map(([, v]) => v);

            if (resolved.config.engine === 'postgres' && resolved.rawUrl) {
              const client = getPgClient(targetId, resolved.rawUrl);
              const pgPlaceholders = entries.map((_, idx) => `$${idx + 1}`).join(', ');
              const sql = `INSERT INTO ${qualifiedPg} (${colIdents.join(', ')}) VALUES (${pgPlaceholders})${returningClause}`;
              const rows = await client.transaction(async (tx) => {
                await tx.query(`SET LOCAL statement_timeout = ${timeoutMs}`);
                return tx.query(sql, rawVals.map(normalizePgParam));
              });
              const durationMs = Number((performance.now() - t0).toFixed(2));
              return {
                content: [
                  {
                    type: 'text',
                    text: `INSERT executado em ${schema}.${table} ("${targetId}", ${durationMs} ms).`,
                  },
                ],
                structuredContent: {
                  targetId,
                  operation: 'insert',
                  schema,
                  table,
                  affectedRows: returningCols ? rows.length : 1,
                  rows,
                  durationMs,
                },
              };
            }

            const sq = getExternalSqlite(targetId);
            const sqPlaceholders = entries.map(() => '?').join(', ');
            const sql = `INSERT INTO ${qualifiedSq} (${colIdents.join(', ')}) VALUES (${sqPlaceholders})${returningClause}`;
            const sqParams = rawVals.map(normalizeScalarParam);
            const rows = returningCols
              ? (sq.prepare(sql).all(...sqParams) as Record<string, unknown>[])
              : [];
            const affectedRows = returningCols
              ? rows.length
              : Number(sq.prepare(sql).run(...sqParams).changes ?? 0);
            const durationMs = Number((performance.now() - t0).toFixed(2));
            return {
              content: [
                {
                  type: 'text',
                  text: `INSERT executado em ${table} ("${targetId}", ${affectedRows} linha(s), ${durationMs} ms).`,
                },
              ],
              structuredContent: {
                targetId,
                operation: 'insert',
                schema: 'public',
                table,
                affectedRows,
                rows,
                durationMs,
              },
            };
          }

          if (operation === 'update' || operation === 'delete') {
            const whereObj =
              args.where && typeof args.where === 'object' && !Array.isArray(args.where)
                ? (args.where as Record<string, unknown>)
                : null;
            const whereEntries = whereObj ? Object.entries(whereObj) : [];
            if (whereEntries.length === 0) {
              throw new ExternalDbError(
                `${operation.toUpperCase()} sem filtro "where" não é permitido por segurança (evita alteração/remoção da tabela inteira).`,
                JSON_RPC_ERRORS.FORBIDDEN_ERROR,
              );
            }

            for (const [wCol, wVal] of whereEntries) {
              if (wVal === undefined) {
                throw new ExternalDbError(`Valor undefined inválido na coluna "${wCol}" do filtro "where".`);
              }
            }
            const setEntries: Array<[string, unknown]> =
              operation === 'update'
                ? args.values && typeof args.values === 'object' && !Array.isArray(args.values)
                  ? Object.entries(args.values as Record<string, unknown>)
                  : []
                : [];
            if (operation === 'update' && setEntries.length === 0) {
              throw new ExternalDbError('update exige objeto "values" com ao menos 1 coluna.');
            }

            if (resolved.config.engine === 'postgres' && resolved.rawUrl) {
              const pgParams: unknown[] = [];
              const setClauses = setEntries.map(([col, val]) => {
                pgParams.push(normalizePgParam(val));
                return `${quoteIdent(requireIdentifier(col, 'values.column'))} = $${pgParams.length}`;
              });
              const whereClauses = whereEntries.map(([col, val]) => {
                const qCol = quoteIdent(requireIdentifier(col, 'where.column'));
                if (val === null) return `${qCol} IS NULL`;
                pgParams.push(normalizePgParam(val));
                return `${qCol} = $${pgParams.length}`;
              });
              const baseSql =
                operation === 'update'
                  ? `UPDATE ${qualifiedPg} SET ${setClauses.join(', ')} WHERE ${whereClauses.join(' AND ')}`
                  : `DELETE FROM ${qualifiedPg} WHERE ${whereClauses.join(' AND ')}`;
              // Sempre usa RETURNING 1 interno quando returning não foi pedido, para contar linhas afetadas com precisão.
              const effectiveSql = returningClause ? `${baseSql}${returningClause}` : `${baseSql} RETURNING 1 AS _affected`;
              const client = getPgClient(targetId, resolved.rawUrl);
              const rawRows = await client.transaction(async (tx) => {
                await tx.query(`SET LOCAL statement_timeout = ${timeoutMs}`);
                return tx.query(effectiveSql, pgParams);
              });
              const rows = returningClause ? rawRows : [];
              const affectedRows = rawRows.length;
              const durationMs = Number((performance.now() - t0).toFixed(2));
              return {
                content: [
                  {
                    type: 'text',
                    text: `${operation.toUpperCase()} em ${schema}.${table} ("${targetId}"): ${affectedRows} linha(s) afetada(s) em ${durationMs} ms.`,
                  },
                ],
                structuredContent: {
                  targetId,
                  operation,
                  schema,
                  table,
                  affectedRows,
                  rows,
                  durationMs,
                },
              };
            }

            const sqParams: Array<string | number | null> = [];
            const setClauses = setEntries.map(([col, val]) => {
              sqParams.push(normalizeScalarParam(val));
              return `${quoteIdent(requireIdentifier(col, 'values.column'))} = ?`;
            });
            const whereClauses = whereEntries.map(([col, val]) => {
              const qCol = quoteIdent(requireIdentifier(col, 'where.column'));
              if (val === null) return `${qCol} IS NULL`;
              sqParams.push(normalizeScalarParam(val));
              return `${qCol} = ?`;
            });
            const sql =
              operation === 'update'
                ? `UPDATE ${qualifiedSq} SET ${setClauses.join(', ')} WHERE ${whereClauses.join(' AND ')}${returningClause}`
                : `DELETE FROM ${qualifiedSq} WHERE ${whereClauses.join(' AND ')}${returningClause}`;
            const sq = getExternalSqlite(targetId);
            const rows = returningClause
              ? (sq.prepare(sql).all(...sqParams) as Record<string, unknown>[])
              : [];
            const affectedRows = returningClause
              ? rows.length
              : Number(sq.prepare(sql).run(...sqParams).changes ?? 0);
            const durationMs = Number((performance.now() - t0).toFixed(2));
            return {
              content: [
                {
                  type: 'text',
                  text: `${operation.toUpperCase()} em ${table} ("${targetId}"): ${affectedRows} linha(s) afetada(s) em ${durationMs} ms.`,
                },
              ],
              structuredContent: {
                targetId,
                operation,
                schema: 'public',
                table,
                affectedRows,
                rows,
                durationMs,
              },
            };
          }

          throw new ExternalDbError(`operation inválida em ext_db_execute: "${operation}".`);
        }

        default:
          return null;
      }
    } catch (error) {
      if (error instanceof ExternalDbError) {
        throw new McpRpcException(error.code, error.message);
      }
      throw error;
    }
  }

  return {
    handleToolCall,
    closeAll,
  };
}

export type ExternalDbManager = ReturnType<typeof createExternalDbManager>;
