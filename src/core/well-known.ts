// Parte 14 — Descoberta OAuth para o Claude (RFC 9728 + RFC 8414) e porta HTTP do endpoint /mcp.
//
// Fluxo do Claude: POST /mcp sem token → 401 + WWW-Authenticate (resource_metadata) →
// GET /.well-known/oauth-protected-resource → GET /.well-known/oauth-authorization-server →
// POST /oauth/register (DCR) → /oauth/authorize (PKCE S256) → /oauth/token → POST /mcp com Bearer.
//
// Independente de framework: recebe AuthHttpRequest e devolve AuthHttpResponse (ou null se o
// caminho não é deste módulo). O bootstrap (server.ts, Parte 8b) só precisa adaptar req/res.

import type { AuthHttpRequest, AuthHttpResponse, AuthServer, AuthServerConfig } from './auth.ts';
import { AuthError } from './auth.ts';
import type { McpRouterInstance } from './mcp-router.ts';

export const PROTECTED_RESOURCE_PATH = '/.well-known/oauth-protected-resource';
export const AUTHORIZATION_SERVER_PATH = '/.well-known/oauth-authorization-server';
export const MCP_PATH = '/mcp';
const MAX_MCP_BODY_BYTES = 1024 * 1024;
const REALM = 'autum-mcp';

const JSON_HEADERS = { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' };

function json(status: number, body: unknown, headers: Record<string, string> = {}): AuthHttpResponse {
  return { status, headers: { ...JSON_HEADERS, ...headers }, body: JSON.stringify(body) };
}

/** RFC 9728 — metadados do recurso protegido (`/mcp`). */
export function buildProtectedResourceMetadata(cfg: AuthServerConfig) {
  return {
    resource: cfg.resource,
    authorization_servers: [cfg.issuer],
    scopes_supported: cfg.scopesSupported,
    bearer_methods_supported: ['header'],
    resource_name: 'Autum MCP',
  };
}

/** RFC 8414 — metadados do servidor de autorização, incluindo o registration_endpoint (RFC 7591). */
export function buildAuthorizationServerMetadata(cfg: AuthServerConfig) {
  return {
    issuer: cfg.issuer,
    authorization_endpoint: `${cfg.issuer}/oauth/authorize`,
    token_endpoint: `${cfg.issuer}/oauth/token`,
    registration_endpoint: `${cfg.issuer}/oauth/register`,
    scopes_supported: cfg.scopesSupported,
    response_types_supported: ['code'],
    response_modes_supported: ['query'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: ['none', 'client_secret_post', 'client_secret_basic'],
  };
}

/** Valor de `WWW-Authenticate` (RFC 6750 §3 + RFC 9728 §5.1). Sem `oauthError` = token simplesmente ausente. */
export function buildWwwAuthenticate(cfg: AuthServerConfig, oauthError?: string): string {
  const parts = [`realm="${REALM}"`];
  if (oauthError && /^[a-z_]+$/.test(oauthError)) parts.push(`error="${oauthError}"`);
  parts.push(`resource_metadata="${cfg.issuer}${PROTECTED_RESOURCE_PATH}"`);
  return `Bearer ${parts.join(', ')}`;
}

export interface RemoteMcpHttpOptions {
  auth: AuthServer;
  router: McpRouterInstance;
}

export function createRemoteMcpHttp({ auth, router }: RemoteMcpHttpOptions) {
  const cfg = auth.config;

  function unauthorized(error?: AuthError): AuthHttpResponse {
    const status = error?.status === 403 ? 403 : 401;
    return json(
      status,
      { jsonrpc: '2.0', id: null, error: { code: status === 403 ? -32003 : -32001, message: status === 403 ? 'Acesso negado.' : 'Autenticação necessária.' } },
      { 'www-authenticate': buildWwwAuthenticate(cfg, error && error.oauthError !== 'invalid_request' ? error.oauthError : undefined) },
    );
  }

  async function handleMcp(req: AuthHttpRequest): Promise<AuthHttpResponse> {
    if (req.method !== 'POST') {
      return json(405, { jsonrpc: '2.0', id: null, error: { code: -32000, message: 'Use POST em /mcp.' } }, { allow: 'POST' });
    }
    // Autenticação ANTES do despacho: o roteador mapeia qualquer falha a -32003; aqui o contrato é 401.
    let user;
    try {
      user = await auth.authenticateBearer(req.headers.authorization);
    } catch (error) {
      if (error instanceof AuthError) return unauthorized(error);
      return unauthorized(new AuthError('invalid_token', 'Token inválido.'));
    }
    if (user.status !== 'active') return unauthorized(new AuthError('insufficient_scope', 'Conta inativa.', 403));

    if (Buffer.byteLength(req.body ?? '') > MAX_MCP_BODY_BYTES) {
      return json(413, { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Requisição grande demais.' } });
    }
    let payload: unknown;
    try {
      payload = JSON.parse(req.body);
    } catch {
      return json(400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'JSON inválido.' } });
    }
    const requested = req.headers['mcp-session-id'];
    const sessionId = requested && router.hasSession(requested) ? requested : undefined;
    const outcome = await router.dispatch(payload, { authUser: user, sessionId });
    const sessionHeader: Record<string, string> = outcome.sessionId ? { 'mcp-session-id': outcome.sessionId } : {};
    if (outcome.kind === 'no_content') return { status: 202, headers: sessionHeader, body: '' };
    return json(200, outcome.body, sessionHeader);
  }

  /** Atende descoberta, OAuth e /mcp; null se o caminho não é nosso. */
  async function handle(req: AuthHttpRequest): Promise<AuthHttpResponse | null> {
    const method = req.method.toUpperCase();
    const path = req.path.replace(/\/+$/, '') || '/';

    if (path === PROTECTED_RESOURCE_PATH || path === `${PROTECTED_RESOURCE_PATH}${MCP_PATH}`) {
      if (method !== 'GET' && method !== 'HEAD') return json(405, { error: 'method_not_allowed' }, { allow: 'GET, HEAD' });
      return json(200, buildProtectedResourceMetadata(cfg), { 'cache-control': 'public, max-age=3600' });
    }
    if (path === AUTHORIZATION_SERVER_PATH) {
      if (method !== 'GET' && method !== 'HEAD') return json(405, { error: 'method_not_allowed' }, { allow: 'GET, HEAD' });
      return json(200, buildAuthorizationServerMetadata(cfg), { 'cache-control': 'public, max-age=3600' });
    }
    if (path === MCP_PATH) return handleMcp({ ...req, method });
    return auth.handle({ ...req, method });
  }

  return { handle };
}

export type RemoteMcpHttp = ReturnType<typeof createRemoteMcpHttp>;
