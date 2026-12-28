// Parte 11.a / 11.b / 11.d — Tokens OAuth 2.0 da conta de e-mail: cifrados em repouso,
// decifrados só no instante da requisição e renovados automaticamente.
//
// - access_token e refresh_token ficam cifrados (AES-256-GCM, Parte 9) no OAuthTokenStore.
// - getValidAccessToken() renova quando faltam menos de 5 minutos para expires_at.
// - Uma renovação por conta por vez (single-flight): refresh_token rotativo não é gasto duas vezes.
// - invalid_grant (refresh revogado/expirado) marca a conta como `reauth_required` e lança
//   ReauthRequiredError — o processo segue de pé; o chamador mostra "reconectar conta".
// - Falha transitória (rede, timeout, 5xx) não marca reautenticação; se o token atual ainda
//   não expirou, ele é usado.
//
// Agnóstico de provedor: o token endpoint vem do .env (EMAIL_OAUTH_*), sem Google fixo.
// Persistência real (SQLite/PostgreSQL) implementa OAuthTokenStore nas Partes 7 e 13.

import { SECRET_PURPOSES, decryptSecret, encryptSecret, getDefaultKeyring } from './crypto.ts';
import type { Keyring } from './crypto.ts';
import type { FetchLike } from './providers.ts';

export const REFRESH_MARGIN_MS = 5 * 60 * 1000;
const DEFAULT_TIMEOUT_MS = 15_000;
const DEFAULT_EXPIRES_IN_S = 3600;

export type ClientAuthMethod = 'client_secret_post' | 'client_secret_basic' | 'none';

export interface OAuthClientConfig {
  tokenUrl: string;
  clientId: string;
  clientSecret: string | null;
  clientAuth: ClientAuthMethod;
  scope: string | null;
}

export type TokenStatus = 'active' | 'reauth_required';

export interface StoredOAuthTokens {
  accountId: string;
  provider: string;
  accessTokenEnc: string;
  refreshTokenEnc: string | null;
  /** epoch em milissegundos */
  expiresAt: number;
  scope: string | null;
  status: TokenStatus;
  /** Motivo curto (`invalid_grant`, `refresh_token_ausente`...); nunca contém token. */
  lastError: string | null;
  updatedAt: string;
}

export interface OAuthTokenStore {
  get(accountId: string): Promise<StoredOAuthTokens | null>;
  put(record: StoredOAuthTokens): Promise<void>;
}

export class InMemoryOAuthTokenStore implements OAuthTokenStore {
  #records = new Map<string, StoredOAuthTokens>();
  async get(accountId: string): Promise<StoredOAuthTokens | null> {
    const record = this.#records.get(accountId);
    return record ? { ...record } : null;
  }
  async put(record: StoredOAuthTokens): Promise<void> {
    this.#records.set(record.accountId, { ...record });
  }
}

export class ReauthRequiredError extends Error {
  readonly accountId: string;
  readonly reason: string;
  constructor(accountId: string, reason: string) {
    super(`Conta de e-mail ${accountId} precisa ser reconectada (${reason}).`);
    this.name = 'ReauthRequiredError';
    this.accountId = accountId;
    this.reason = reason;
  }
}

export class TokenRefreshError extends Error {
  readonly transient: boolean;
  constructor(message: string, transient: boolean) {
    super(message);
    this.name = 'TokenRefreshError';
    this.transient = transient;
  }
}

export class OAuthConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'OAuthConfigError';
  }
}

/**
 * Lê o cliente OAuth da conta de e-mail do ambiente. Devolve null se não configurado.
 *   EMAIL_OAUTH_TOKEN_URL       token endpoint (https)
 *   EMAIL_OAUTH_CLIENT_ID       client_id
 *   EMAIL_OAUTH_CLIENT_SECRET   opcional (cliente público usa EMAIL_OAUTH_CLIENT_AUTH=none)
 *   EMAIL_OAUTH_CLIENT_AUTH     client_secret_post (padrão) | client_secret_basic | none
 *   EMAIL_OAUTH_SCOPE           opcional
 */
export function loadEmailOAuthConfig(env: NodeJS.ProcessEnv = process.env): OAuthClientConfig | null {
  const tokenUrl = env.EMAIL_OAUTH_TOKEN_URL?.trim();
  const clientId = env.EMAIL_OAUTH_CLIENT_ID?.trim();
  if (!tokenUrl && !clientId) return null;
  if (!tokenUrl || !clientId) {
    throw new OAuthConfigError('EMAIL_OAUTH_TOKEN_URL e EMAIL_OAUTH_CLIENT_ID precisam ser definidos juntos.');
  }
  let url: URL;
  try {
    url = new URL(tokenUrl);
  } catch {
    throw new OAuthConfigError('EMAIL_OAUTH_TOKEN_URL inválida.');
  }
  const isLocal = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLocal && env.NODE_ENV !== 'production')) {
    throw new OAuthConfigError('EMAIL_OAUTH_TOKEN_URL precisa usar https://.');
  }
  const clientAuth = (env.EMAIL_OAUTH_CLIENT_AUTH?.trim() || 'client_secret_post') as ClientAuthMethod;
  if (!['client_secret_post', 'client_secret_basic', 'none'].includes(clientAuth)) {
    throw new OAuthConfigError('EMAIL_OAUTH_CLIENT_AUTH deve ser client_secret_post, client_secret_basic ou none.');
  }
  const clientSecret = env.EMAIL_OAUTH_CLIENT_SECRET?.trim() || null;
  if (clientAuth !== 'none' && !clientSecret) {
    throw new OAuthConfigError('EMAIL_OAUTH_CLIENT_SECRET ausente (ou use EMAIL_OAUTH_CLIENT_AUTH=none para cliente público).');
  }
  return { tokenUrl: url.toString(), clientId, clientSecret, clientAuth, scope: env.EMAIL_OAUTH_SCOPE?.trim() || null };
}

export interface TokenManagerDeps {
  store: OAuthTokenStore;
  config: OAuthClientConfig;
  keyring?: Keyring;
  fetchImpl?: FetchLike;
  timeoutMs?: number;
  /** Relógio em epoch ms (injetável nos testes). */
  now?: () => number;
}

export interface IncomingTokens {
  accessToken: string;
  refreshToken?: string | null;
  /** segundos, como no token response OAuth */
  expiresIn?: number;
  scope?: string | null;
}

function accessCtx(accountId: string) {
  return { purpose: SECRET_PURPOSES.oauthAccessToken, ownerId: accountId };
}

function refreshCtx(accountId: string) {
  return { purpose: SECRET_PURPOSES.oauthRefreshToken, ownerId: accountId };
}

function scrub(text: string, secrets: Array<string | null | undefined>): string {
  let out = String(text ?? '');
  for (const secret of secrets) if (secret && secret.length >= 4) out = out.split(secret).join('[REDACTED]');
  return out.slice(0, 300);
}

export function createTokenManager(deps: TokenManagerDeps) {
  const keyring = deps.keyring ?? getDefaultKeyring();
  const now = deps.now ?? (() => Date.now());
  const fetchImpl = deps.fetchImpl ?? (globalThis.fetch as FetchLike);
  const inFlight = new Map<string, Promise<string>>();

  function encryptRecord(accountId: string, provider: string, tokens: IncomingTokens, previous: StoredOAuthTokens | null): StoredOAuthTokens {
    if (typeof tokens.accessToken !== 'string' || tokens.accessToken === '') {
      throw new TokenRefreshError('Resposta OAuth sem access_token.', false);
    }
    const expiresIn = typeof tokens.expiresIn === 'number' && tokens.expiresIn > 0 ? tokens.expiresIn : DEFAULT_EXPIRES_IN_S;
    const refreshTokenEnc = tokens.refreshToken
      ? encryptSecret(tokens.refreshToken, refreshCtx(accountId), keyring)
      : previous?.refreshTokenEnc ?? null;
    return {
      accountId,
      provider,
      accessTokenEnc: encryptSecret(tokens.accessToken, accessCtx(accountId), keyring),
      refreshTokenEnc,
      expiresAt: now() + expiresIn * 1000,
      scope: tokens.scope ?? previous?.scope ?? null,
      status: 'active',
      lastError: null,
      updatedAt: new Date(now()).toISOString(),
    };
  }

  /** 11.a — grava os tokens recebidos no callback OAuth, já cifrados. */
  async function saveTokens(accountId: string, provider: string, tokens: IncomingTokens): Promise<void> {
    const previous = await deps.store.get(accountId);
    await deps.store.put(encryptRecord(accountId, provider, tokens, previous));
  }

  async function markReauth(record: StoredOAuthTokens, reason: string): Promise<never> {
    await deps.store.put({ ...record, status: 'reauth_required', lastError: reason, updatedAt: new Date(now()).toISOString() });
    throw new ReauthRequiredError(record.accountId, reason);
  }

  async function refresh(record: StoredOAuthTokens): Promise<string> {
    if (!record.refreshTokenEnc) return markReauth(record, 'refresh_token_ausente');
    let refreshToken: string;
    try {
      refreshToken = decryptSecret(record.refreshTokenEnc, refreshCtx(record.accountId), keyring);
    } catch {
      return markReauth(record, 'refresh_token_ilegivel');
    }

    const form = new URLSearchParams({ grant_type: 'refresh_token', refresh_token: refreshToken });
    if (deps.config.scope) form.set('scope', deps.config.scope);
    const headers: Record<string, string> = { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' };
    if (deps.config.clientAuth === 'client_secret_basic') {
      const basic = Buffer.from(`${encodeURIComponent(deps.config.clientId)}:${encodeURIComponent(deps.config.clientSecret ?? '')}`).toString('base64');
      headers.authorization = `Basic ${basic}`;
    } else {
      form.set('client_id', deps.config.clientId);
      if (deps.config.clientAuth === 'client_secret_post' && deps.config.clientSecret) form.set('client_secret', deps.config.clientSecret);
    }
    const secrets = [refreshToken, deps.config.clientSecret];

    let response: Response;
    try {
      response = await fetchImpl(deps.config.tokenUrl, {
        method: 'POST',
        headers,
        body: form.toString(),
        signal: AbortSignal.timeout(deps.timeoutMs ?? DEFAULT_TIMEOUT_MS),
      });
    } catch (error) {
      const name = (error as Error)?.name;
      const kind = name === 'TimeoutError' || name === 'AbortError' ? 'tempo esgotado' : 'falha de rede';
      throw new TokenRefreshError(`Renovação do token: ${kind}.`, true);
    }

    const raw = await response.text().catch(() => '');
    let body: any = null;
    try {
      body = raw ? JSON.parse(raw) : null;
    } catch {
      body = null;
    }

    if (!response.ok) {
      const oauthError = typeof body?.error === 'string' ? body.error : '';
      if (oauthError === 'invalid_grant') return markReauth(record, 'invalid_grant');
      if (response.status >= 500 || response.status === 429) {
        throw new TokenRefreshError(`Renovação do token: provedor respondeu HTTP ${response.status}.`, true);
      }
      const detail = typeof body?.error_description === 'string' ? `: ${scrub(body.error_description, secrets)}` : '';
      throw new TokenRefreshError(`Renovação do token recusada (HTTP ${response.status} ${oauthError || 'erro'})${detail}.`, false);
    }

    if (!body || typeof body.access_token !== 'string' || body.access_token === '') {
      throw new TokenRefreshError('Resposta de renovação sem access_token.', false);
    }
    const updated = encryptRecord(
      record.accountId,
      record.provider,
      {
        accessToken: body.access_token,
        refreshToken: typeof body.refresh_token === 'string' && body.refresh_token ? body.refresh_token : null,
        expiresIn: typeof body.expires_in === 'number' ? body.expires_in : Number(body.expires_in) || undefined,
        scope: typeof body.scope === 'string' ? body.scope : null,
      },
      record,
    );
    await deps.store.put(updated);
    return body.access_token;
  }

  function singleFlight(accountId: string, task: () => Promise<string>): Promise<string> {
    const running = inFlight.get(accountId);
    if (running) return running;
    const promise = task().finally(() => inFlight.delete(accountId));
    inFlight.set(accountId, promise);
    return promise;
  }

  /** 11.b — devolve um access_token válido, renovando se faltar < 5 min (ou se `force`). */
  async function getValidAccessToken(accountId: string, options: { force?: boolean } = {}): Promise<string> {
    const record = await deps.store.get(accountId);
    if (!record) throw new ReauthRequiredError(accountId, 'conta_nao_conectada');
    if (record.status === 'reauth_required') throw new ReauthRequiredError(accountId, record.lastError ?? 'reauth_required');

    const remaining = record.expiresAt - now();
    if (!options.force && remaining > REFRESH_MARGIN_MS) {
      return decryptSecret(record.accessTokenEnc, accessCtx(accountId), keyring);
    }

    try {
      return await singleFlight(accountId, () => refresh(record));
    } catch (error) {
      // Falha transitória com token ainda válido: segue com o atual (não derruba a leitura de e-mails).
      if (error instanceof TokenRefreshError && error.transient && !options.force && remaining > 0) {
        return decryptSecret(record.accessTokenEnc, accessCtx(accountId), keyring);
      }
      throw error;
    }
  }

  async function getStatus(accountId: string): Promise<{ connected: boolean; status: TokenStatus | null; expiresAt: number | null; lastError: string | null }> {
    const record = await deps.store.get(accountId);
    return {
      connected: Boolean(record),
      status: record?.status ?? null,
      expiresAt: record?.expiresAt ?? null,
      lastError: record?.lastError ?? null,
    };
  }

  return { saveTokens, getValidAccessToken, getStatus };
}

export type TokenManager = ReturnType<typeof createTokenManager>;
