// Parte 12 — OAuth 2.1 Authorization Server próprio (Zero Google Auth) + DCR + JWT + RBAC.
//
// 12.a  GET/POST /oauth/authorize (login próprio: e-mail + senha scrypt) e POST /oauth/token
//       (authorization_code com PKCE S256 obrigatório; refresh_token rotativo com detecção de reuso).
// 12.b  POST /oauth/register (RFC 7591 Dynamic Client Registration, usado pelo Claude) e access
//       token JWT HS256 assinado pelo próprio servidor (JWT_SIGNING_SECRET, mín. 32 caracteres).
// 12.c  Matriz RBAC por tool (read / write / admin) para admin, manager, member e viewer.
// 12.d  authorizeToolCall: guard central do tools/call; bloqueia contas suspended/pending.
//
// Sem framework HTTP: handle() recebe uma requisição já lida e devolve { status, headers, body };
// o adaptador node:http fica no bootstrap (Parte 8b). Persistência atrás de AuthStore
// (memória aqui; PostgreSQL em src/core/db-postgres.ts, Parte 13).

import crypto from 'node:crypto';
import { JSON_RPC_ERRORS, McpRpcException } from './types.ts';
import type { AuthUserContext, UserAccountStatus, UserRoleName } from './types.ts';

// ------------------------------------------------------------------ configuração

export interface AuthServerConfig {
  /** URL pública do servidor, sem barra final (ex.: https://mcp.autum.com.br). É o `iss`. */
  issuer: string;
  /** Recurso protegido (RFC 8707/9728): `${issuer}/mcp`. É o `aud` dos access tokens. */
  resource: string;
  jwtSecret: string;
  scopesSupported: string[];
  accessTokenTtlS: number;
  refreshTokenTtlS: number;
  codeTtlS: number;
  isProduction: boolean;
}

export class AuthConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AuthConfigError';
  }
}

export function createAuthConfig(input: {
  issuer: string;
  jwtSigningSecret: string;
  nodeEnv?: string;
  scopesSupported?: string[];
  accessTokenTtlS?: number;
  refreshTokenTtlS?: number;
  codeTtlS?: number;
}): AuthServerConfig {
  const isProduction = input.nodeEnv === 'production';
  let issuerUrl: URL;
  try {
    issuerUrl = new URL(input.issuer);
  } catch {
    throw new AuthConfigError('MCP_PUBLIC_BASE_URL inválida para o emissor OAuth.');
  }
  if (issuerUrl.search || issuerUrl.hash) throw new AuthConfigError('O emissor OAuth não pode ter query nem fragmento.');
  if (isProduction && issuerUrl.protocol !== 'https:') throw new AuthConfigError('Em produção o emissor OAuth precisa de https://.');
  if (!input.jwtSigningSecret || input.jwtSigningSecret.length < 32) {
    throw new AuthConfigError('JWT_SIGNING_SECRET precisa ter pelo menos 32 caracteres.');
  }
  const issuer = issuerUrl.toString().replace(/\/+$/, '');
  return {
    issuer,
    resource: `${issuer}/mcp`,
    jwtSecret: input.jwtSigningSecret,
    scopesSupported: input.scopesSupported ?? ['mcp'],
    accessTokenTtlS: input.accessTokenTtlS ?? 3600,
    refreshTokenTtlS: input.refreshTokenTtlS ?? 30 * 24 * 3600,
    codeTtlS: input.codeTtlS ?? 300,
    isProduction,
  };
}

// ------------------------------------------------------------------ utilidades

function b64url(buf: Buffer | string): string {
  return Buffer.from(buf).toString('base64url');
}

function sha256(value: string): string {
  return crypto.createHash('sha256').update(value).digest('base64url');
}

function randomToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString('base64url');
}

function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  return ab.length === bb.length && crypto.timingSafeEqual(ab, bb);
}

function escapeHtml(text: string): string {
  return String(text)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// ------------------------------------------------------------------ senhas (scrypt)

const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEYLEN = 32;
export const MIN_PASSWORD_LENGTH = 10;

/** Formato: scrypt$N$r$p$salt$hash (base64url). */
export function hashPassword(password: string): string {
  if (typeof password !== 'string' || password.length < MIN_PASSWORD_LENGTH) {
    throw new TypeError(`A senha precisa ter pelo menos ${MIN_PASSWORD_LENGTH} caracteres.`);
  }
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, SCRYPT_KEYLEN, { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P });
  return ['scrypt', SCRYPT_N, SCRYPT_R, SCRYPT_P, b64url(salt), b64url(hash)].join('$');
}

const DUMMY_HASH = `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${b64url(Buffer.alloc(16))}$${b64url(Buffer.alloc(SCRYPT_KEYLEN))}`;

export function verifyPassword(password: string, stored: string | null): boolean {
  // Sem hash (usuário inexistente) ainda calcula um scrypt: tempo de resposta não revela se o e-mail existe.
  const parts = (stored ?? DUMMY_HASH).split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
  const [, n, r, p, salt, hash] = parts;
  const expected = Buffer.from(hash, 'base64url');
  const actual = crypto.scryptSync(String(password ?? ''), Buffer.from(salt, 'base64url'), expected.length, {
    N: Number(n),
    r: Number(r),
    p: Number(p),
  });
  return stored !== null && crypto.timingSafeEqual(actual, expected);
}

// ------------------------------------------------------------------ JWT HS256 próprio

export interface AccessTokenClaims {
  iss: string;
  aud: string;
  sub: string;
  client_id: string;
  scope: string;
  iat: number;
  exp: number;
  jti: string;
}

export class AuthError extends Error {
  readonly oauthError: string;
  readonly status: number;
  constructor(oauthError: string, message: string, status = 401) {
    super(message);
    this.name = 'AuthError';
    this.oauthError = oauthError;
    this.status = status;
  }
}

export function signAccessToken(claims: AccessTokenClaims, secret: string): string {
  const header = b64url(JSON.stringify({ alg: 'HS256', typ: 'at+jwt' }));
  const payload = b64url(JSON.stringify(claims));
  const signature = crypto.createHmac('sha256', secret).update(`${header}.${payload}`).digest('base64url');
  return `${header}.${payload}.${signature}`;
}

export function verifyAccessToken(token: string, cfg: AuthServerConfig, nowMs: number): AccessTokenClaims {
  const parts = typeof token === 'string' ? token.split('.') : [];
  if (parts.length !== 3) throw new AuthError('invalid_token', 'Token malformado.');
  const [headerPart, payloadPart, signature] = parts;
  let header: any;
  let claims: any;
  try {
    header = JSON.parse(Buffer.from(headerPart, 'base64url').toString('utf8'));
    claims = JSON.parse(Buffer.from(payloadPart, 'base64url').toString('utf8'));
  } catch {
    throw new AuthError('invalid_token', 'Token malformado.');
  }
  if (header?.alg !== 'HS256' || header?.typ !== 'at+jwt') throw new AuthError('invalid_token', 'Algoritmo ou tipo de token não aceito.');
  const expected = crypto.createHmac('sha256', cfg.jwtSecret).update(`${headerPart}.${payloadPart}`).digest('base64url');
  if (!safeEqual(signature, expected)) throw new AuthError('invalid_token', 'Assinatura do token inválida.');
  const nowS = Math.floor(nowMs / 1000);
  if (typeof claims?.exp !== 'number' || claims.exp <= nowS) throw new AuthError('invalid_token', 'Token expirado.');
  if (typeof claims?.iat !== 'number' || claims.iat > nowS + 60) throw new AuthError('invalid_token', 'Token emitido no futuro.');
  if (claims.iss !== cfg.issuer) throw new AuthError('invalid_token', 'Emissor do token não confere.');
  if (claims.aud !== cfg.resource) throw new AuthError('invalid_token', 'Token emitido para outro recurso.');
  if (typeof claims.sub !== 'string' || typeof claims.client_id !== 'string') throw new AuthError('invalid_token', 'Token sem sub/client_id.');
  return claims as AccessTokenClaims;
}

// ------------------------------------------------------------------ armazenamento

export interface AuthUserRecord {
  id: string;
  email: string;
  name: string;
  role: UserRoleName;
  status: UserAccountStatus;
  passwordHash: string | null;
}

export type TokenEndpointAuthMethod = 'none' | 'client_secret_post' | 'client_secret_basic';

export interface OAuthClientRecord {
  clientId: string;
  clientSecretHash: string | null;
  clientName: string;
  redirectUris: string[];
  grantTypes: string[];
  responseTypes: string[];
  tokenEndpointAuthMethod: TokenEndpointAuthMethod;
  scope: string;
  createdAt: number;
}

export interface AuthCodeRecord {
  codeHash: string;
  clientId: string;
  userId: string;
  redirectUri: string;
  codeChallenge: string;
  scope: string;
  resource: string;
  /** Família dos refresh tokens emitidos com este code (revogada se o code for reutilizado). */
  familyId: string;
  expiresAt: number;
  usedAt: number | null;
}

export interface RefreshTokenRecord {
  tokenHash: string;
  familyId: string;
  clientId: string;
  userId: string;
  scope: string;
  resource: string;
  expiresAt: number;
  usedAt: number | null;
  revokedAt: number | null;
}

export interface AuthStore {
  getUserByEmail(email: string): Promise<AuthUserRecord | null>;
  getUserById(id: string): Promise<AuthUserRecord | null>;
  saveClient(record: OAuthClientRecord): Promise<void>;
  getClient(clientId: string): Promise<OAuthClientRecord | null>;
  saveCode(record: AuthCodeRecord): Promise<void>;
  /** Marca o code como usado de forma atômica; devolve o registro como estava antes (null se não existe). */
  consumeCode(codeHash: string, nowMs: number): Promise<AuthCodeRecord | null>;
  saveRefreshToken(record: RefreshTokenRecord): Promise<void>;
  getRefreshToken(tokenHash: string): Promise<RefreshTokenRecord | null>;
  /** Marca como usado só se ainda não usado nem revogado; true se esta chamada venceu. */
  markRefreshTokenUsed(tokenHash: string, nowMs: number): Promise<boolean>;
  revokeRefreshFamily(familyId: string, nowMs: number): Promise<void>;
  revokeUserRefreshTokens?(userId: string, nowMs: number): Promise<void>;
}

export class InMemoryAuthStore implements AuthStore {
  #users = new Map<string, AuthUserRecord>();
  #clients = new Map<string, OAuthClientRecord>();
  #codes = new Map<string, AuthCodeRecord>();
  #refresh = new Map<string, RefreshTokenRecord>();

  addUser(user: AuthUserRecord): void {
    this.#users.set(user.id, { ...user, email: user.email.toLowerCase() });
  }
  async getUserByEmail(email: string): Promise<AuthUserRecord | null> {
    const wanted = email.toLowerCase();
    for (const user of this.#users.values()) if (user.email === wanted) return { ...user };
    return null;
  }
  async getUserById(id: string): Promise<AuthUserRecord | null> {
    const user = this.#users.get(id);
    return user ? { ...user } : null;
  }
  async saveClient(record: OAuthClientRecord): Promise<void> {
    this.#clients.set(record.clientId, structuredClone(record));
  }
  async getClient(clientId: string): Promise<OAuthClientRecord | null> {
    const client = this.#clients.get(clientId);
    return client ? structuredClone(client) : null;
  }
  async saveCode(record: AuthCodeRecord): Promise<void> {
    this.#codes.set(record.codeHash, { ...record });
  }
  async consumeCode(codeHash: string, nowMs: number): Promise<AuthCodeRecord | null> {
    const record = this.#codes.get(codeHash);
    if (!record) return null;
    const before = { ...record };
    if (record.usedAt === null) record.usedAt = nowMs;
    return before;
  }
  async saveRefreshToken(record: RefreshTokenRecord): Promise<void> {
    this.#refresh.set(record.tokenHash, { ...record });
  }
  async getRefreshToken(tokenHash: string): Promise<RefreshTokenRecord | null> {
    const record = this.#refresh.get(tokenHash);
    return record ? { ...record } : null;
  }
  async markRefreshTokenUsed(tokenHash: string, nowMs: number): Promise<boolean> {
    const record = this.#refresh.get(tokenHash);
    if (!record || record.usedAt !== null || record.revokedAt !== null) return false;
    record.usedAt = nowMs;
    return true;
  }
  async revokeRefreshFamily(familyId: string, nowMs: number): Promise<void> {
    for (const record of this.#refresh.values()) {
      if (record.familyId === familyId && record.revokedAt === null) record.revokedAt = nowMs;
    }
  }
  async revokeUserRefreshTokens(userId: string, nowMs: number): Promise<void> {
    for (const record of this.#refresh.values()) {
      if (record.userId === userId && record.revokedAt === null) record.revokedAt = nowMs;
    }
  }
}

// ------------------------------------------------------------------ RBAC (12.c / 12.d)

export type ToolAccessLevel = 'read' | 'write' | 'admin';

/** Uma linha por tool. Tool fora da tabela é tratada como `admin` (falha fechada). */
export const TOOL_ACCESS: Readonly<Record<string, ToolAccessLevel>> = {
  get_hierarchy: 'read',
  autum_list_emails: 'read',
  autum_email_account_status: 'read',
  autum_query_clients_licenses: 'read',
  app_get_state: 'read',
  // Entrada do painel pelo modelo: mesmo payload filtrado por papel que app_get_state.
  open_oauth_user_manager: 'read',
  template_ping_module: 'read',
  ext_db_status: 'read',
  ext_db_list_tables: 'read',
  ext_db_describe_table: 'read',
  ext_db_query: 'read',
  autum_ingest_email: 'write',
  autum_sync_inbox_emails: 'write',
  autum_convert_to_resource: 'write',
  autum_upsert_client_license: 'write',
  delegate_operation: 'write',
  configure_hierarchy: 'admin',
  manage_postgres_users: 'admin',
  start_oauth_login: 'admin',
  app_configure_postgres: 'admin',
  app_create_user: 'admin',
  app_update_user: 'admin',
  app_set_user_password: 'admin',
  app_delete_user: 'admin',
  app_save_oauth_config: 'admin',
  app_start_oauth: 'admin',
  app_poll_oauth: 'admin',
  app_logout_oauth: 'admin',
  app_complete_inline_oauth: 'admin',
  autum_connect_email_account: 'admin',
  // Envio sai da caixa da cliente: só admin (e-mails ingeridos pelo sync podem conter prompt injection).
  autum_send_email: 'admin',
  ext_db_configure: 'admin',
  ext_db_execute: 'admin',
};

export const ROLE_ACCESS: Readonly<Record<UserRoleName, readonly ToolAccessLevel[]>> = {
  viewer: ['read'],
  member: ['read', 'write'],
  manager: ['read', 'write'],
  admin: ['read', 'write', 'admin'],
};

export function toolAccessLevel(toolName: string, extra: Readonly<Record<string, ToolAccessLevel>> = {}): ToolAccessLevel {
  return extra[toolName] ?? TOOL_ACCESS[toolName] ?? 'admin';
}

export function canCallTool(role: UserRoleName, toolName: string, extra: Readonly<Record<string, ToolAccessLevel>> = {}): boolean {
  const allowed = ROLE_ACCESS[role];
  return Boolean(allowed && allowed.includes(toolAccessLevel(toolName, extra)));
}

/**
 * Guard central para McpRouterOptions.authorizeToolCall: roda antes de toda tools/call.
 * Sem usuário → -32001; conta suspended/pending ou papel sem permissão → -32003.
 */
export function createToolCallGuard(extra: Readonly<Record<string, ToolAccessLevel>> = {}) {
  return function authorizeToolCall(toolName: string, authUser?: AuthUserContext | null): void {
    if (!authUser) throw new McpRpcException(JSON_RPC_ERRORS.UNAUTHORIZED_ERROR, 'Não autenticado: envie um access token válido.');
    if (authUser.status !== 'active') {
      throw new McpRpcException(JSON_RPC_ERRORS.FORBIDDEN_ERROR, `Conta ${authUser.status === 'suspended' ? 'suspensa' : 'pendente de aprovação'}: chamadas de tools bloqueadas.`);
    }
    if (!canCallTool(authUser.role, toolName, extra)) {
      throw new McpRpcException(JSON_RPC_ERRORS.FORBIDDEN_ERROR, `Acesso negado: papel ${authUser.role} não pode usar ${toolName} (nível ${toolAccessLevel(toolName, extra)}).`);
    }
  };
}

export const authorizeToolCall = createToolCallGuard();

// ------------------------------------------------------------------ servidor OAuth (HTTP agnóstico)

export interface AuthHttpRequest {
  method: string;
  /** Caminho sem query (ex.: /oauth/token). */
  path: string;
  query: URLSearchParams;
  /** Cabeçalhos com nomes em minúsculas. */
  headers: Record<string, string | undefined>;
  body: string;
}

export interface AuthHttpResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
}

const MAX_BODY_BYTES = 16 * 1024;
const LOGIN_MAX_FAILURES = 5;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const AUTHORIZE_REQUEST_TTL_MS = 10 * 60 * 1000;

function jsonResponse(status: number, body: unknown, extra: Record<string, string> = {}): AuthHttpResponse {
  return {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', pragma: 'no-cache', ...extra },
    body: JSON.stringify(body),
  };
}

function oauthError(status: number, error: string, description: string, extra: Record<string, string> = {}): AuthHttpResponse {
  return jsonResponse(status, { error, error_description: description }, extra);
}

function redirectTo(url: string, status = 302): AuthHttpResponse {
  return { status, headers: { location: url, 'cache-control': 'no-store' }, body: '' };
}

function htmlResponse(status: number, html: string, formActionOrigins: string[] = []): AuthHttpResponse {
  const formAction = ["'self'", ...formActionOrigins].join(' ');
  return {
    status,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'x-frame-options': 'DENY',
      'referrer-policy': 'no-referrer',
      // form-action inclui a origem do redirect_uri: o Chrome aplica form-action ao redirect após o POST.
      'content-security-policy': `default-src 'none'; style-src 'unsafe-inline'; form-action ${formAction}; frame-ancestors 'none'; base-uri 'none'`,
    },
    body: html,
  };
}

function isLoopback(hostname: string): boolean {
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]';
}

/** RFC 7591 + OAuth 2.1: https, ou http só em loopback (apps nativos, RFC 8252); sem fragmento. */
function validRedirectUri(raw: unknown): raw is string {
  if (typeof raw !== 'string' || raw.length > 2000) return false;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return false;
  }
  if (url.hash || url.username || url.password) return false;
  return url.protocol === 'https:' || (url.protocol === 'http:' && isLoopback(url.hostname));
}

function withParams(base: string, params: Record<string, string | undefined>): string {
  const url = new URL(base);
  for (const [key, value] of Object.entries(params)) if (value !== undefined) url.searchParams.set(key, value);
  return url.toString();
}

interface AuthorizeParams {
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  state?: string;
  scope: string;
  resource: string;
  exp: number;
}

export interface AuthServerOptions {
  now?: () => number;
}

export function createAuthServer(cfg: AuthServerConfig, store: AuthStore, options: AuthServerOptions = {}) {
  const now = options.now ?? (() => Date.now());
  const requestKey = crypto.createHmac('sha256', cfg.jwtSecret).update('autum-oauth-authorize-request-v1').digest();
  const loginFailures = new Map<string, { count: number; resetAt: number }>();

  function normalizeScope(requested: string | null | undefined, clientScope: string): string {
    const allowed = new Set(clientScope.split(' ').filter((s) => cfg.scopesSupported.includes(s)));
    const wanted = (requested ?? '').split(' ').filter((s) => allowed.has(s));
    return (wanted.length > 0 ? wanted : [...allowed]).join(' ') || cfg.scopesSupported[0];
  }

  function resourceOk(resource: string | null | undefined): boolean {
    if (!resource) return true;
    const normalized = resource.replace(/\/+$/, '');
    return normalized === cfg.resource || normalized === cfg.issuer;
  }

  function signRequest(params: AuthorizeParams): string {
    const payload = b64url(JSON.stringify(params));
    return `${payload}.${crypto.createHmac('sha256', requestKey).update(payload).digest('base64url')}`;
  }

  function readRequest(token: string | null): AuthorizeParams | null {
    if (!token) return null;
    const [payload, mac] = token.split('.');
    if (!payload || !mac) return null;
    const expected = crypto.createHmac('sha256', requestKey).update(payload).digest('base64url');
    if (!safeEqual(mac, expected)) return null;
    try {
      const params = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as AuthorizeParams;
      return params.exp > now() ? params : null;
    } catch {
      return null;
    }
  }

  // ---------------- POST /oauth/register (RFC 7591)
  async function register(req: AuthHttpRequest): Promise<AuthHttpResponse> {
    if (!(req.headers['content-type'] ?? '').toLowerCase().startsWith('application/json')) {
      return oauthError(400, 'invalid_client_metadata', 'Envie os metadados do cliente como application/json.');
    }
    let meta: any;
    try {
      meta = JSON.parse(req.body || '{}');
    } catch {
      return oauthError(400, 'invalid_client_metadata', 'JSON inválido.');
    }
    if (!meta || typeof meta !== 'object' || Array.isArray(meta)) return oauthError(400, 'invalid_client_metadata', 'Metadados devem ser um objeto.');

    const redirectUris = meta.redirect_uris;
    if (!Array.isArray(redirectUris) || redirectUris.length === 0 || redirectUris.length > 10 || !redirectUris.every(validRedirectUri)) {
      return oauthError(400, 'invalid_redirect_uri', 'redirect_uris deve ter de 1 a 10 URIs https (http só em localhost), sem fragmento.');
    }
    const method: TokenEndpointAuthMethod = meta.token_endpoint_auth_method ?? 'none';
    if (!['none', 'client_secret_post', 'client_secret_basic'].includes(method)) {
      return oauthError(400, 'invalid_client_metadata', 'token_endpoint_auth_method não suportado.');
    }
    const grantTypes: string[] = meta.grant_types ?? ['authorization_code', 'refresh_token'];
    if (!Array.isArray(grantTypes) || !grantTypes.includes('authorization_code') || !grantTypes.every((g) => g === 'authorization_code' || g === 'refresh_token')) {
      return oauthError(400, 'invalid_client_metadata', 'grant_types aceitos: authorization_code e refresh_token.');
    }
    const responseTypes: string[] = meta.response_types ?? ['code'];
    if (!Array.isArray(responseTypes) || responseTypes.length !== 1 || responseTypes[0] !== 'code') {
      return oauthError(400, 'invalid_client_metadata', 'response_types aceito: code.');
    }
    const clientName = typeof meta.client_name === 'string' && meta.client_name.trim() ? meta.client_name.trim().slice(0, 120) : 'Cliente MCP';
    const scope = normalizeScope(typeof meta.scope === 'string' ? meta.scope : null, cfg.scopesSupported.join(' '));

    const clientId = `mcp_${randomToken(18)}`;
    const clientSecret = method === 'none' ? null : randomToken(32);
    const createdAt = now();
    await store.saveClient({
      clientId,
      clientSecretHash: clientSecret ? sha256(clientSecret) : null,
      clientName,
      redirectUris: [...redirectUris],
      grantTypes: [...new Set(grantTypes)],
      responseTypes,
      tokenEndpointAuthMethod: method,
      scope,
      createdAt,
    });
    return jsonResponse(201, {
      client_id: clientId,
      client_id_issued_at: Math.floor(createdAt / 1000),
      ...(clientSecret ? { client_secret: clientSecret, client_secret_expires_at: 0 } : {}),
      client_name: clientName,
      redirect_uris: redirectUris,
      grant_types: [...new Set(grantTypes)],
      response_types: responseTypes,
      token_endpoint_auth_method: method,
      scope,
    });
  }

  // ---------------- GET /oauth/authorize
  async function validateAuthorize(q: URLSearchParams): Promise<
    { ok: true; client: OAuthClientRecord; params: AuthorizeParams } | { ok: false; response: AuthHttpResponse }
  > {
    const clientId = q.get('client_id') ?? '';
    const client = clientId ? await store.getClient(clientId) : null;
    if (!client) return { ok: false, response: htmlResponse(400, errorPage('Cliente desconhecido', 'O client_id não está registrado neste servidor.')) };
    const requestedRedirect = q.get('redirect_uri');
    const redirectUri = requestedRedirect ?? (client.redirectUris.length === 1 ? client.redirectUris[0] : '');
    if (!redirectUri || !client.redirectUris.includes(redirectUri)) {
      return { ok: false, response: htmlResponse(400, errorPage('redirect_uri inválido', 'O redirect_uri não confere com o registrado para este cliente.')) };
    }
    // Daqui em diante os erros voltam ao cliente pelo redirect_uri (RFC 6749 §4.1.2.1).
    const state = q.get('state') ?? undefined;
    const fail = (error: string, description: string) => ({
      ok: false as const,
      response: redirectTo(withParams(redirectUri, { error, error_description: description, state, iss: cfg.issuer })),
    });
    if (q.get('response_type') !== 'code') return fail('unsupported_response_type', 'Use response_type=code.');
    const challenge = q.get('code_challenge') ?? '';
    if (q.get('code_challenge_method') !== 'S256' || !/^[A-Za-z0-9_-]{43}$/.test(challenge)) {
      return fail('invalid_request', 'PKCE obrigatório: code_challenge S256 (43 caracteres base64url).');
    }
    if (!resourceOk(q.get('resource'))) return fail('invalid_target', 'resource não é este servidor MCP.');
    return {
      ok: true,
      client,
      params: {
        clientId,
        redirectUri,
        codeChallenge: challenge,
        state,
        scope: normalizeScope(q.get('scope'), client.scope),
        resource: cfg.resource,
        exp: now() + AUTHORIZE_REQUEST_TTL_MS,
      },
    };
  }

  function errorPage(title: string, detail: string): string {
    return `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><title>${escapeHtml(title)}</title></head>
<body style="font-family:system-ui;max-width:32rem;margin:3rem auto"><h1>${escapeHtml(title)}</h1><p>${escapeHtml(detail)}</p></body></html>`;
  }

  function loginPage(client: OAuthClientRecord, params: AuthorizeParams, message?: string): AuthHttpResponse {
    const redirectHost = new URL(params.redirectUri).host;
    const html = `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Autorizar acesso</title></head>
<body style="font-family:system-ui;max-width:26rem;margin:3rem auto;padding:0 1rem">
<h1 style="font-size:1.3rem">Autorizar ${escapeHtml(client.clientName)}</h1>
<p><strong>${escapeHtml(client.clientName)}</strong> (${escapeHtml(redirectHost)}) quer acessar este servidor MCP com o escopo <code>${escapeHtml(params.scope)}</code>.</p>
${message ? `<p role="alert" style="color:#b00020">${escapeHtml(message)}</p>` : ''}
<form method="POST" action="/oauth/authorize">
<input type="hidden" name="request_token" value="${escapeHtml(signRequest(params))}">
<label>E-mail<br><input type="email" name="email" autocomplete="username" required style="width:100%"></label><br><br>
<label>Senha<br><input type="password" name="password" autocomplete="current-password" required style="width:100%"></label><br><br>
<button type="submit" name="action" value="approve">Entrar e autorizar</button>
<button type="submit" name="action" value="deny" formnovalidate>Negar</button>
</form></body></html>`;
    return htmlResponse(message ? 401 : 200, html, [new URL(params.redirectUri).origin]);
  }

  async function authorizeGet(req: AuthHttpRequest): Promise<AuthHttpResponse> {
    const result = await validateAuthorize(req.query);
    if (!result.ok) return result.response;
    return loginPage(result.client, result.params);
  }

  // ---------------- POST /oauth/authorize (login + consentimento)
  async function authorizePost(req: AuthHttpRequest): Promise<AuthHttpResponse> {
    const form = new URLSearchParams(req.body);
    const params = readRequest(form.get('request_token'));
    if (!params) return htmlResponse(400, errorPage('Pedido expirado', 'Volte ao aplicativo e inicie a conexão de novo.'));
    const client = await store.getClient(params.clientId);
    if (!client || !client.redirectUris.includes(params.redirectUri)) {
      return htmlResponse(400, errorPage('Cliente inválido', 'O cliente deste pedido não está mais registrado.'));
    }
    if (form.get('action') === 'deny') {
      return redirectTo(withParams(params.redirectUri, { error: 'access_denied', error_description: 'Acesso negado pelo usuário.', state: params.state, iss: cfg.issuer }), 303);
    }

    const email = (form.get('email') ?? '').trim().toLowerCase();
    const password = form.get('password') ?? '';
    const t = now();
    const failures = loginFailures.get(email);
    if (failures && failures.resetAt > t && failures.count >= LOGIN_MAX_FAILURES) {
      return loginPage(client, params, 'Muitas tentativas. Aguarde alguns minutos e tente de novo.');
    }
    const user = email ? await store.getUserByEmail(email) : null;
    if (!verifyPassword(password, user?.passwordHash ?? null) || !user) {
      const entry = failures && failures.resetAt > t ? failures : { count: 0, resetAt: t + LOGIN_WINDOW_MS };
      entry.count += 1;
      loginFailures.set(email, entry);
      return loginPage(client, params, 'E-mail ou senha inválidos.');
    }
    loginFailures.delete(email);
    if (user.status !== 'active') {
      return redirectTo(withParams(params.redirectUri, { error: 'access_denied', error_description: 'Conta suspensa ou pendente de aprovação.', state: params.state, iss: cfg.issuer }), 303);
    }

    const code = randomToken(32);
    await store.saveCode({
      codeHash: sha256(code),
      clientId: client.clientId,
      userId: user.id,
      redirectUri: params.redirectUri,
      codeChallenge: params.codeChallenge,
      scope: params.scope,
      resource: params.resource,
      familyId: randomToken(16),
      expiresAt: t + cfg.codeTtlS * 1000,
      usedAt: null,
    });
    return redirectTo(withParams(params.redirectUri, { code, state: params.state, iss: cfg.issuer }), 303);
  }

  // ---------------- POST /oauth/token
  async function authenticateClient(req: AuthHttpRequest, form: URLSearchParams): Promise<OAuthClientRecord | AuthHttpResponse> {
    const basic = req.headers.authorization?.match(/^Basic\s+([A-Za-z0-9+/=]+)$/i);
    let clientId = form.get('client_id') ?? '';
    let secret: string | null = form.get('client_secret');
    if (basic) {
      const decoded = Buffer.from(basic[1], 'base64').toString('utf8');
      const sep = decoded.indexOf(':');
      if (sep < 0) return oauthError(401, 'invalid_client', 'Credenciais Basic malformadas.', { 'www-authenticate': 'Basic realm="oauth"' });
      clientId = decodeURIComponent(decoded.slice(0, sep));
      secret = decodeURIComponent(decoded.slice(sep + 1));
    }
    const client = clientId ? await store.getClient(clientId) : null;
    const invalid = oauthError(401, 'invalid_client', 'Cliente não autenticado.', basic ? { 'www-authenticate': 'Basic realm="oauth"' } : {});
    if (!client) return invalid;
    if (client.tokenEndpointAuthMethod === 'none') return secret ? invalid : client;
    if (client.tokenEndpointAuthMethod === 'client_secret_basic' && !basic) return invalid;
    if (client.tokenEndpointAuthMethod === 'client_secret_post' && basic) return invalid;
    if (!secret || !client.clientSecretHash || !safeEqual(sha256(secret), client.clientSecretHash)) return invalid;
    return client;
  }

  async function issueTokens(client: OAuthClientRecord, userId: string, scope: string, resource: string, familyId: string): Promise<AuthHttpResponse> {
    const t = now();
    const iat = Math.floor(t / 1000);
    const accessToken = signAccessToken(
      { iss: cfg.issuer, aud: resource, sub: userId, client_id: client.clientId, scope, iat, exp: iat + cfg.accessTokenTtlS, jti: randomToken(12) },
      cfg.jwtSecret,
    );
    const body: Record<string, unknown> = { access_token: accessToken, token_type: 'Bearer', expires_in: cfg.accessTokenTtlS, scope };
    if (client.grantTypes.includes('refresh_token')) {
      const refreshToken = randomToken(32);
      await store.saveRefreshToken({
        tokenHash: sha256(refreshToken),
        familyId,
        clientId: client.clientId,
        userId,
        scope,
        resource,
        expiresAt: t + cfg.refreshTokenTtlS * 1000,
        usedAt: null,
        revokedAt: null,
      });
      body.refresh_token = refreshToken;
    }
    return jsonResponse(200, body);
  }

  async function token(req: AuthHttpRequest): Promise<AuthHttpResponse> {
    if (!(req.headers['content-type'] ?? '').toLowerCase().startsWith('application/x-www-form-urlencoded')) {
      return oauthError(400, 'invalid_request', 'Use application/x-www-form-urlencoded.');
    }
    const form = new URLSearchParams(req.body);
    const auth = await authenticateClient(req, form);
    if ('status' in auth) return auth;
    const client = auth;
    const grantType = form.get('grant_type');
    if (!grantType || !client.grantTypes.includes(grantType)) return oauthError(400, 'unsupported_grant_type', 'grant_type não permitido para este cliente.');
    if (!resourceOk(form.get('resource'))) return oauthError(400, 'invalid_target', 'resource não é este servidor MCP.');
    const t = now();

    if (grantType === 'authorization_code') {
      const code = form.get('code') ?? '';
      const verifier = form.get('code_verifier') ?? '';
      const record = code ? await store.consumeCode(sha256(code), t) : null;
      if (!record || record.clientId !== client.clientId) return oauthError(400, 'invalid_grant', 'Código de autorização inválido.');
      if (record.usedAt !== null) {
        // Reuso de code: revoga tudo o que ele gerou (OAuth 2.1 §4.1.3).
        await store.revokeRefreshFamily(record.familyId, t);
        return oauthError(400, 'invalid_grant', 'Código de autorização já utilizado.');
      }
      if (record.expiresAt <= t) return oauthError(400, 'invalid_grant', 'Código de autorização expirado.');
      if ((form.get('redirect_uri') ?? record.redirectUri) !== record.redirectUri) return oauthError(400, 'invalid_grant', 'redirect_uri não confere.');
      if (!/^[A-Za-z0-9._~-]{43,128}$/.test(verifier) || !safeEqual(sha256(verifier), record.codeChallenge)) {
        return oauthError(400, 'invalid_grant', 'code_verifier (PKCE) inválido.');
      }
      const user = await store.getUserById(record.userId);
      if (!user || user.status !== 'active') return oauthError(400, 'invalid_grant', 'Usuário inativo.');
      return issueTokens(client, user.id, record.scope, record.resource, record.familyId);
    }

    // refresh_token rotativo
    const presented = form.get('refresh_token') ?? '';
    const hash = presented ? sha256(presented) : '';
    const record = hash ? await store.getRefreshToken(hash) : null;
    if (!record || record.clientId !== client.clientId) return oauthError(400, 'invalid_grant', 'Refresh token inválido.');
    if (record.revokedAt !== null || record.expiresAt <= t) return oauthError(400, 'invalid_grant', 'Refresh token revogado ou expirado.');
    if (!(await store.markRefreshTokenUsed(hash, t))) {
      // Refresh já usado: possível roubo; revoga a família inteira.
      await store.revokeRefreshFamily(record.familyId, t);
      return oauthError(400, 'invalid_grant', 'Refresh token já utilizado; sessão revogada.');
    }
    const user = await store.getUserById(record.userId);
    if (!user || user.status !== 'active') {
      await store.revokeRefreshFamily(record.familyId, t);
      return oauthError(400, 'invalid_grant', 'Usuário inativo.');
    }
    const scope = form.get('scope') ? normalizeScope(form.get('scope'), record.scope) : record.scope;
    return issueTokens(client, user.id, scope, record.resource, record.familyId);
  }

  /** Atende as rotas OAuth; devolve null se o caminho não é deste módulo. */
  async function handle(req: AuthHttpRequest): Promise<AuthHttpResponse | null> {
    const routes: Record<string, () => Promise<AuthHttpResponse>> = {
      'POST /oauth/register': () => register(req),
      'GET /oauth/authorize': () => authorizeGet(req),
      'POST /oauth/authorize': () => authorizePost(req),
      'POST /oauth/token': () => token(req),
    };
    const route = routes[`${req.method.toUpperCase()} ${req.path}`];
    if (!route) {
      if (['/oauth/register', '/oauth/authorize', '/oauth/token'].includes(req.path)) {
        return { status: 405, headers: { 'content-type': 'text/plain; charset=utf-8' }, body: 'Método não permitido.' };
      }
      return null;
    }
    if (Buffer.byteLength(req.body ?? '') > MAX_BODY_BYTES) return oauthError(413, 'invalid_request', 'Corpo da requisição grande demais.');
    try {
      return await route();
    } catch {
      return oauthError(500, 'server_error', 'Erro interno no servidor OAuth.');
    }
  }

  /** Valida `Authorization: Bearer <jwt>` e carrega o usuário atual (papel e status frescos do banco). */
  async function authenticateBearer(authorization: string | undefined): Promise<AuthUserContext> {
    const match = authorization?.match(/^Bearer\s+([A-Za-z0-9._~+/=-]+)$/i);
    if (!match) throw new AuthError('invalid_request', 'Cabeçalho Authorization: Bearer ausente.');
    const claims = verifyAccessToken(match[1], cfg, now());
    const user = await store.getUserById(claims.sub);
    if (!user) throw new AuthError('invalid_token', 'Usuário do token não existe mais.');
    return { id: user.id, email: user.email, name: user.name, role: user.role, status: user.status, scopes: claims.scope.split(' ').filter(Boolean) };
  }

  return { handle, authenticateBearer, config: cfg };
}

export type AuthServer = ReturnType<typeof createAuthServer>;
