// Parte 13.a / 13.b — Trilha de auditoria (audit_logs) com redaction estrita.
//
// Regra rígida: nada sensível chega ao banco nem aos logs. Toda string passa por
// redactAuditText() e todo objeto por redactAuditPayload() antes de gravar. Bearer, JWT,
// apiKey, refresh_token, senhas, segredo de cliente, chave de criptografia e texto cifrado
// (`v1:iv:tag:dados`, Parte 9) viram [REDACTED].
//
// Falha de gravação nunca derruba a tool call: AuditLogger.record() não lança; conta as
// falhas em `failedWrites` para o /healthz. Persistência atrás de AuditStore (memória aqui;
// PostgreSQL em src/core/db-postgres.ts).

import crypto from 'node:crypto';

export type AuditStatus = 'ok' | 'denied' | 'error';
export const AUDIT_STATUSES: readonly AuditStatus[] = ['ok', 'denied', 'error'];

export interface AuditEntry {
  id: string;
  userId: string | null;
  userEmail: string | null;
  role: string | null;
  toolName: string;
  status: AuditStatus;
  summary: string;
  /** ISO 8601 */
  createdAt: string;
}

export interface AuditFilter {
  userId?: string;
  toolName?: string;
  status?: AuditStatus;
  /** ISO 8601: só entradas com createdAt >= since */
  since?: string;
  /** 1..500 (padrão 50) */
  limit?: number;
}

export interface AuditStore {
  insert(entry: AuditEntry): Promise<void>;
  /** Mais recentes primeiro. */
  list(filter?: AuditFilter): Promise<AuditEntry[]>;
}

// ------------------------------------------------------------------ redaction (13.b)

const REDACTED = '[REDACTED]';
const MAX_SUMMARY_CHARS = 500;
const MAX_DEPTH = 6;
const MAX_ARRAY_ITEMS = 20;
const MAX_STRING_IN_PAYLOAD = 200;

/** Nomes de campo cujo valor nunca é registrado, em qualquer profundidade. */
const SENSITIVE_KEY =
  /^(authorization|proxy[-_]?authorization|cookie|set[-_]?cookie|password|new[-_]?password|passwd|pwd|senha|secret|.*[-_]secret|api[-_]?key|x[-_]api[-_]key|access[-_]?token|refresh[-_]?token|id[-_]?token|token|bearer|code[-_]?verifier|private[-_]?key|jwt|credentials?|encryption[-_]?key|.*[-_]enc|.*signing[-_]?secret|request[-_]?token|connection[-_]?url|connection[-_]?string|database[-_]?url|external[-_]?database[-_]?url|body|html[-_]?body|text[-_]?body|email[-_]?body)$/i;

const KEY_NAMES =
  'password|new[_-]?password|passwd|pwd|senha|secret|client[_-]?secret|api[_-]?key|apikey|x-api-key|access[_-]?token|refresh[_-]?token|id[_-]?token|token|authorization|code[_-]?verifier|private[_-]?key|encryption[_-]?key|jwt[_-]?signing[_-]?secret|jwt_secret|connection[_-]?url|connection[_-]?string|database[_-]?url|external[_-]?database[_-]?url|body|html[_-]?body|text[_-]?body|email[_-]?body';

const TEXT_RULES: Array<[RegExp, string]> = [
  [/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}/gi, '$1 [REDACTED]'],
  [/\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*/g, '[REDACTED_JWT]'],
  [/\bv\d{1,3}:[A-Za-z0-9_-]{16,}:[A-Za-z0-9_-]{16,}:[A-Za-z0-9_-]*/g, '[REDACTED_CIPHERTEXT]'],
  [/\b(?:sk|pk|rk)-[A-Za-z0-9_-]{8,}/g, '[REDACTED_API_KEY]'],
  [/\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{16,}/g, '[REDACTED_API_KEY]'],
  [/\bxox[abprs]-[A-Za-z0-9-]{10,}/g, '[REDACTED_API_KEY]'],
  [/\bAKIA[0-9A-Z]{16}\b/g, '[REDACTED_API_KEY]'],
  [/\bAIza[0-9A-Za-z_-]{30,}/g, '[REDACTED_API_KEY]'],
  [/(:\/\/)[^\s/:@]+:[^\s/@]+@/g, '$1[REDACTED]@'],
  // "chave": "valor" (JSON)
  [new RegExp(`("(?:${KEY_NAMES})"\\s*:\\s*)"(?:[^"\\\\]|\\\\.)*"`, 'gi'), `$1"${REDACTED}"`],
  // chave=valor, chave: valor
  [new RegExp(`\\b(${KEY_NAMES})(\\s*[:=]\\s*)("[^"]*"|'[^']*'|[^\\s,;&}\\]]+)`, 'gi'), `$1$2${REDACTED}`],
  [/\b[A-Za-z0-9_-]{40,}\b/g, '[REDACTED_OPAQUE]'],
];

/** Mascara qualquer segredo reconhecível dentro de um texto livre. */
export function redactAuditText(text: unknown): string {
  let out = typeof text === 'string' ? text : String(text ?? '');
  for (const [pattern, replacement] of TEXT_RULES) out = out.replace(pattern, replacement);
  return out;
}

/** Copia profunda sem valores sensíveis: chaves sensíveis viram [REDACTED]; strings passam por redactAuditText. */
export function redactAuditPayload(value: unknown, depth = 0): unknown {
  if (value === null || value === undefined) return value ?? null;
  if (typeof value === 'string') {
    const clean = redactAuditText(value);
    return clean.length > MAX_STRING_IN_PAYLOAD ? `${clean.slice(0, MAX_STRING_IN_PAYLOAD)}…` : clean;
  }
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  if (typeof value === 'bigint') return value.toString();
  if (depth >= MAX_DEPTH) return '[TRUNCATED_DEPTH]';
  if (Array.isArray(value)) {
    const items = value.slice(0, MAX_ARRAY_ITEMS).map((item) => redactAuditPayload(item, depth + 1));
    if (value.length > MAX_ARRAY_ITEMS) items.push(`[+${value.length - MAX_ARRAY_ITEMS} itens]`);
    return items;
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
      out[key] = SENSITIVE_KEY.test(key) ? REDACTED : redactAuditPayload(val, depth + 1);
    }
    return out;
  }
  return '[UNSERIALIZABLE]';
}

/**
 * Resumo seguro de uma tool call: nome das tools e argumentos já redigidos, sem nunca copiar
 * o payload bruto. Ex.: `delegate_operation {"task":"...","apiKey":"[REDACTED]"}`.
 */
export function summarizeToolCall(toolName: string, args: unknown, outcome?: string): string {
  const safeArgs = args === undefined ? '' : ` ${JSON.stringify(redactAuditPayload(args))}`;
  const suffix = outcome ? ` → ${redactAuditText(outcome)}` : '';
  return `${redactAuditText(toolName)}${safeArgs}${suffix}`.slice(0, MAX_SUMMARY_CHARS);
}

// ------------------------------------------------------------------ armazenamento em memória

export class InMemoryAuditStore implements AuditStore {
  #entries: AuditEntry[] = [];
  readonly capacity: number;

  constructor(capacity = 5000) {
    this.capacity = capacity;
  }

  async insert(entry: AuditEntry): Promise<void> {
    this.#entries.push({ ...entry });
    if (this.#entries.length > this.capacity) this.#entries.splice(0, this.#entries.length - this.capacity);
  }

  async list(filter: AuditFilter = {}): Promise<AuditEntry[]> {
    const limit = clampLimit(filter.limit);
    return this.#entries
      .filter(
        (e) =>
          (!filter.userId || e.userId === filter.userId) &&
          (!filter.toolName || e.toolName === filter.toolName) &&
          (!filter.status || e.status === filter.status) &&
          (!filter.since || e.createdAt >= filter.since),
      )
      .slice()
      .reverse()
      .slice(0, limit)
      .map((e) => ({ ...e }));
  }
}

export function clampLimit(limit: number | undefined): number {
  if (typeof limit !== 'number' || !Number.isFinite(limit)) return 50;
  return Math.min(500, Math.max(1, Math.floor(limit)));
}

// ------------------------------------------------------------------ logger (13.a)

export interface AuditActor {
  id?: string | null;
  email?: string | null;
  role?: string | null;
}

export interface AuditRecordInput {
  user?: AuditActor | null;
  toolName: string;
  status: AuditStatus;
  summary: string;
}

export interface AuditLoggerOptions {
  now?: () => Date;
  newId?: () => string;
  /** Recebe só uma mensagem já redigida; use para console.error/metrics. */
  onError?: (message: string) => void;
}

export function createAuditLogger(store: AuditStore, options: AuditLoggerOptions = {}) {
  const now = options.now ?? (() => new Date());
  const newId = options.newId ?? (() => crypto.randomUUID());
  let failedWrites = 0;

  function toEntry(input: AuditRecordInput): AuditEntry {
    if (!AUDIT_STATUSES.includes(input.status)) throw new TypeError(`status de auditoria inválido: ${String(input.status)}`);
    const toolName = redactAuditText(input.toolName).slice(0, 128);
    if (!toolName) throw new TypeError('toolName é obrigatório na auditoria.');
    const field = (value: string | null | undefined, max: number) => (value ? redactAuditText(value).slice(0, max) : null);
    return {
      id: newId(),
      userId: field(input.user?.id, 128),
      userEmail: field(input.user?.email, 254),
      role: field(input.user?.role, 32),
      toolName,
      status: input.status,
      summary: redactAuditText(input.summary).slice(0, MAX_SUMMARY_CHARS),
      createdAt: now().toISOString(),
    };
  }

  /** Grava uma entrada. Nunca lança: devolve a entrada gravada ou null se falhou. */
  async function record(input: AuditRecordInput): Promise<AuditEntry | null> {
    try {
      const entry = toEntry(input);
      await store.insert(entry);
      return entry;
    } catch (error) {
      failedWrites += 1;
      options.onError?.(redactAuditText(`Falha ao gravar audit_logs: ${(error as Error)?.message ?? 'erro'}`).slice(0, 300));
      return null;
    }
  }

  return {
    record,
    /** Encaixa em McpRouterOptions.onAuditToolCall. */
    onAuditToolCall: (entry: { user?: AuditActor | null; toolName: string; status: AuditStatus; summary: string }) => record(entry).then(() => undefined),
    list: (filter?: AuditFilter) => store.list(filter),
    get failedWrites() {
      return failedWrites;
    },
  };
}

export type AuditLogger = ReturnType<typeof createAuditLogger>;
