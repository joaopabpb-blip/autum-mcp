import http from 'node:http';
import crypto from 'node:crypto';
import {
  AuthError,
  ROLE_ACCESS,
  toolAccessLevel,
  type AuthHttpRequest,
  type AuthHttpResponse,
  type AuthServer,
} from './core/auth.ts';
import type { AppConfig } from './core/config.ts';
import type { AuthUserContext, McpToolDefinition } from './core/types.ts';
import {
  AUTHORIZATION_SERVER_PATH,
  PROTECTED_RESOURCE_PATH,
  buildAuthorizationServerMetadata,
  buildProtectedResourceMetadata,
  buildWwwAuthenticate,
} from './core/well-known.ts';
import type { TokenVisualStatus } from './core/state.ts';
import {
  getAuthUserByEmail,
  getStorageLabel,
  loadPersistedConfig,
  savePersistedConfig,
  upsertOAuthUser,
  type OAuthUser,
  type UserRole,
} from './db.ts';

export interface OAuthProviderConfig {
  mode: 'builtin_idp' | 'external';
  providerName: string;
  authorizeUrl: string;
  tokenUrl: string;
  userInfoUrl: string;
  clientId: string;
  clientSecret: string;
  scopes: string;
  redirectUri: string;
}

export interface RedirectReceipt {
  sessionId: string;
  provider: string;
  redirectUri: string;
  state: string;
  codeChallenge: string;
  pkceVerified: boolean;
  /** Só o status visual: nenhum pedaço de code ou token sai do servidor. */
  tokenStatus: TokenVisualStatus;
  /** Onde o usuário foi gravado (PostgreSQL ou SQLite local), conforme o modo ativo. */
  storageLabel: string;
  scopes: string;
  sqlExecuted: string;
  user: OAuthUser;
  completedAt: string;
  steps: Array<{
    id: string;
    label: string;
    detail: string;
    status: 'done';
  }>;
}

export interface OAuthSessionState {
  sessionId: string;
  status: 'idle' | 'pending' | 'authenticated' | 'error' | 'denied';
  provider: string;
  state?: string;
  codeChallenge?: string;
  authorizeStartUrl?: string;
  redirectUri: string;
  user?: OAuthUser;
  tokenStatus?: TokenVisualStatus;
  scopes?: string;
  error?: string;
  receipt?: RedirectReceipt;
  updatedAt: string;
}

interface PendingAuth {
  sessionId: string;
  state: string;
  codeVerifier: string;
  codeChallenge: string;
  createdAt: number;
  selectedProfile?: {
    email: string;
    name: string;
    role: UserRole;
    scopes: string;
    provider: string;
  };
}

const DEFAULT_OAUTH_CONFIG: Omit<OAuthProviderConfig, 'redirectUri'> = {
  mode: 'builtin_idp',
  providerName: 'Autum Cloud OAuth 2.1',
  authorizeUrl: '',
  tokenUrl: '',
  userInfoUrl: '',
  clientId: 'mcp-app-oauth-client',
  clientSecret: '',
  scopes: 'openid profile email',
};

export type CoreMcpHttpDispatcher = (
  payload: unknown,
  ctx: { authUser: AuthUserContext; sessionId?: string },
) => Promise<{ status: number; headers?: Record<string, string>; body: string }>;

let httpServer: http.Server | null = null;
let serverPort = Number(process.env.PORT || 18492) || 18492;
let serverHost = process.env.HOST?.trim() || '127.0.0.1';
const activeBearerTokens = new Map<string, OAuthUser>();
let mcpHttpHandler: ((body: unknown, user: OAuthUser) => Promise<unknown | null>) | null = null;
let coreAuthServer: AuthServer | null = null;
let coreAppConfig: AppConfig | null = null;
let coreMcpHttpDispatcher: CoreMcpHttpDispatcher | null = null;
let coreListTools: (() => McpToolDefinition[]) | null = null;
let dynamicAuthIssuerResolver: ((actualBaseUrl: string) => AuthServer) | null = null;
const pendingBySession = new Map<string, PendingAuth>();
const pendingByState = new Map<string, PendingAuth>();
const issuedCodes = new Map<
  string,
  {
    sessionId: string;
    email: string;
    name: string;
    role: UserRole;
    scopes: string;
    provider: string;
  }
>();

let currentSession: OAuthSessionState = {
  sessionId: 'default',
  status: 'idle',
  provider: DEFAULT_OAUTH_CONFIG.providerName,
  redirectUri: `http://127.0.0.1:${serverPort}/oauth/callback`,
  updatedAt: new Date().toISOString(),
};

function base64Url(buf: Buffer): string {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function resolveRedirectUri(): string {
  const envUri = process.env.OAUTH_REDIRECT_URI?.trim();
  if (envUri) return coreAppConfig?.oauthRedirectUri || envUri;
  if (coreAppConfig && serverPort === coreAppConfig.port) {
    return coreAppConfig.oauthRedirectUri;
  }
  const listenHost = serverHost === '0.0.0.0' ? '127.0.0.1' : serverHost;
  return `http://${listenHost}:${serverPort}/oauth/callback`;
}

export function setMcpHttpHandler(
  handler: ((body: unknown, user: OAuthUser) => Promise<unknown | null>) | null,
): void {
  mcpHttpHandler = handler;
}

export function setCoreAuthAndMcp(deps: {
  authServer: AuthServer;
  appConfig: AppConfig;
  dispatchMcpHttp: CoreMcpHttpDispatcher;
  listTools?: () => McpToolDefinition[];
  onActualListenBaseUrl?: (actualBaseUrl: string) => AuthServer;
}): void {
  coreAuthServer = deps.authServer;
  coreAppConfig = deps.appConfig;
  coreMcpHttpDispatcher = deps.dispatchMcpHttp;
  coreListTools = deps.listTools ?? null;
  dynamicAuthIssuerResolver = deps.onActualListenBaseUrl ?? null;
}

function isProductionEnv(): boolean {
  return (coreAppConfig?.nodeEnv ?? process.env.NODE_ENV) === 'production';
}

export function validateBearerToken(authHeader?: string): OAuthUser | null {
  if (isProductionEnv()) return null;
  if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
  const token = authHeader.slice('Bearer '.length).trim();
  if (!token) return null;

  const envToken = process.env.MCP_BEARER_TOKEN?.trim();
  if (envToken && token === envToken) {
    return {
      id: 'usr_env_bearer',
      email: process.env.MCP_ADMIN_EMAIL?.trim() || 'admin@localhost.test',
      name: 'Autum MCP Token Client',
      avatar_url: null,
      provider: 'oauth2',
      provider_user_id: 'env_bearer',
      role: 'admin',
      status: 'active',
      access_token_preview: null,
      scopes: 'openid profile email mcp:tools',
      last_login_at: new Date().toISOString(),
      created_at: new Date().toISOString(),
    };
  }

  return activeBearerTokens.get(token) || null;
}

export function getOAuthConfig(): OAuthProviderConfig {
  const saved = loadPersistedConfig().oauthConfig;
  const merged = {
    ...DEFAULT_OAUTH_CONFIG,
    ...(saved || {}),
  };
  return {
    ...merged,
    redirectUri: resolveRedirectUri(),
  };
}

export function saveOAuthConfig(
  patch: Partial<Omit<OAuthProviderConfig, 'redirectUri'>> & { clearClientSecret?: boolean },
): OAuthProviderConfig {
  const current = getOAuthConfig();
  const nextSecret =
    patch.clearClientSecret === true
      ? ''
      : patch.clientSecret?.trim()
        ? patch.clientSecret
        : current.clientSecret;
  const next = {
    mode: patch.mode ?? current.mode,
    providerName: patch.providerName ?? current.providerName,
    authorizeUrl: patch.authorizeUrl ?? current.authorizeUrl,
    tokenUrl: patch.tokenUrl ?? current.tokenUrl,
    userInfoUrl: patch.userInfoUrl ?? current.userInfoUrl,
    clientId: patch.clientId ?? current.clientId,
    // Segredo é só-escrita: vazio mantém o atual; clearClientSecret=true apaga explicitamente.
    clientSecret: nextSecret,
    scopes: patch.scopes ?? current.scopes,
  };
  savePersistedConfig({ oauthConfig: next });
  return getOAuthConfig();
}

export function getCurrentOAuthSession(): OAuthSessionState {
  return {
    ...currentSession,
    redirectUri: resolveRedirectUri(),
  };
}

export function logoutOAuthSession(): OAuthSessionState {
  const cfg = getOAuthConfig();
  currentSession = {
    sessionId: `sess_${crypto.randomBytes(6).toString('hex')}`,
    status: 'idle',
    provider: cfg.providerName,
    redirectUri: cfg.redirectUri,
    updatedAt: new Date().toISOString(),
  };
  return getCurrentOAuthSession();
}

export function startOAuthSession(): OAuthSessionState {
  const cfg = getOAuthConfig();
  const sessionId = `sess_${crypto.randomBytes(8).toString('hex')}`;
  const state = base64Url(crypto.randomBytes(24));
  const codeVerifier = base64Url(crypto.randomBytes(32));
  const codeChallenge = base64Url(crypto.createHash('sha256').update(codeVerifier).digest());

  const pending: PendingAuth = {
    sessionId,
    state,
    codeVerifier,
    codeChallenge,
    createdAt: Date.now(),
  };

  pendingBySession.set(sessionId, pending);
  pendingByState.set(state, pending);

  const authorizeStartUrl = `http://127.0.0.1:${serverPort}/oauth/start?session_id=${encodeURIComponent(sessionId)}`;

  currentSession = {
    sessionId,
    status: 'pending',
    provider: cfg.providerName,
    state,
    codeChallenge,
    authorizeStartUrl,
    redirectUri: cfg.redirectUri,
    updatedAt: new Date().toISOString(),
  };

  return getCurrentOAuthSession();
}

export function getOAuthSessionById(sessionId?: string): OAuthSessionState {
  if (!sessionId || currentSession.sessionId === sessionId) {
    return getCurrentOAuthSession();
  }
  const pending = pendingBySession.get(sessionId);
  const cfg = getOAuthConfig();
  if (pending) {
    return {
      sessionId,
      status: 'pending',
      provider: cfg.providerName,
      state: pending.state,
      codeChallenge: pending.codeChallenge,
      authorizeStartUrl: `http://127.0.0.1:${serverPort}/oauth/start?session_id=${encodeURIComponent(sessionId)}`,
      redirectUri: cfg.redirectUri,
      updatedAt: new Date(pending.createdAt).toISOString(),
    };
  }
  return getCurrentOAuthSession();
}

/**
 * Encerra um fluxo que não vai concluir (negado pelo provedor ou recusado aqui): sai dos dois índices
 * de pendentes e vira a sessão atual, para o painel não ficar "aguardando redirect" de um fluxo morto.
 */
function endPendingOAuth(pending: PendingAuth, status: 'denied' | 'error', message: string): void {
  const cfg = getOAuthConfig();
  pendingBySession.delete(pending.sessionId);
  pendingByState.delete(pending.state);
  currentSession = {
    sessionId: pending.sessionId,
    status,
    provider: cfg.providerName,
    state: pending.state,
    redirectUri: cfg.redirectUri,
    error: message,
    updatedAt: new Date().toISOString(),
  };
}

// Não recebe o authorization code: ele já foi consumido por quem chama e nada dele vai para recibo ou banco.
async function finalizeOAuthLogin(params: {
  pending: PendingAuth;
  provider: string;
  email: string;
  name: string;
  role: UserRole;
  scopes: string;
  providerUserId: string;
  rawToken?: string;
  avatarUrl?: string | null;
}): Promise<RedirectReceipt> {
  const cfg = getOAuthConfig();
  const expectedChallenge = base64Url(
    crypto.createHash('sha256').update(params.pending.codeVerifier).digest(),
  );
  const pkceVerified = expectedChallenge === params.pending.codeChallenge;
  if (!pkceVerified) {
    throw new Error('Falha na verificação PKCE (code_challenge inválido).');
  }

  // Conta suspensa ou pendente continua bloqueada: o login não a reabre nem atualiza (decisão de admin).
  const existing = await getAuthUserByEmail(params.email);
  if (existing && existing.status !== 'active') {
    throw new Error(
      `Conta ${existing.status === 'suspended' ? 'suspensa' : 'pendente de aprovação'}: login bloqueado pelo administrador.`,
    );
  }

  const { user, sqlExecuted } = await upsertOAuthUser({
    email: params.email,
    name: params.name,
    provider: params.provider,
    providerUserId: params.providerUserId,
    scopes: params.scopes,
    // A coluna guarda só o status; prefixo de token nunca é gravado.
    accessTokenPreview: 'Token ativo',
    role: params.role,
    avatarUrl: params.avatarUrl ?? null,
  });

  // Fechamento anti-TOCTOU: se um admin suspendeu a conta na janela entre getAuthUserByEmail e o UPSERT,
  // o registro retornado reflete o status real do banco e bloqueia a emissão de sessão/token.
  if (user.status !== 'active') {
    throw new Error(
      `Conta ${user.status === 'suspended' ? 'suspensa' : 'pendente de aprovação'}: login bloqueado pelo administrador.`,
    );
  }

  if (params.rawToken) {
    activeBearerTokens.set(params.rawToken, user);
  }

  const completedAt = new Date().toISOString();
  const storageLabel = getStorageLabel();
  const receipt: RedirectReceipt = {
    sessionId: params.pending.sessionId,
    provider: params.provider,
    redirectUri: cfg.redirectUri,
    state: params.pending.state,
    codeChallenge: params.pending.codeChallenge,
    pkceVerified: true,
    tokenStatus: 'Token ativo',
    storageLabel,
    scopes: params.scopes,
    sqlExecuted,
    user,
    completedAt,
    steps: [
      {
        id: 'pkce',
        label: 'Parâmetro state e desafio PKCE S256 verificados',
        detail: `state=${params.pending.state.slice(0, 14)}... | challenge=${params.pending.codeChallenge.slice(0, 14)}...`,
        status: 'done',
      },
      {
        id: 'token',
        label: 'Authorization Code trocado por Access Token',
        detail: 'Code de uso único consumido; access token emitido (Token ativo)',
        status: 'done',
      },
      {
        id: 'postgres',
        label: `Usuário persistido na tabela oauth_users — ${storageLabel}`,
        detail: `${user.email} (${user.role}) sincronizado via ON CONFLICT DO UPDATE`,
        status: 'done',
      },
      {
        id: 'session',
        label: 'Sessão OAuth 2.0 autenticada no servidor MCP',
        detail: `Escopos: ${params.scopes}`,
        status: 'done',
      },
    ],
  };

  pendingBySession.delete(params.pending.sessionId);
  pendingByState.delete(params.pending.state);

  currentSession = {
    sessionId: params.pending.sessionId,
    status: 'authenticated',
    provider: params.provider,
    state: params.pending.state,
    codeChallenge: params.pending.codeChallenge,
    redirectUri: cfg.redirectUri,
    user,
    tokenStatus: 'Token ativo',
    scopes: params.scopes,
    receipt,
    updatedAt: completedAt,
  };

  return receipt;
}

export async function completeInlineOAuth(input: {
  sessionId?: string;
  email: string;
  name: string;
  role?: UserRole;
  provider?: string;
  scopes?: string;
}): Promise<OAuthSessionState> {
  const cfg = getOAuthConfig();
  let pending = input.sessionId ? pendingBySession.get(input.sessionId) : undefined;
  if (!pending) {
    const started = startOAuthSession();
    pending = pendingBySession.get(started.sessionId)!;
  }

  const rawToken = `mcp_oauth_${base64Url(crypto.randomBytes(24))}`;
  const email = input.email.trim().toLowerCase();
  const name = input.name.trim() || email.split('@')[0];
  const provider = input.provider?.trim() || 'oauth2';
  const scopes = input.scopes?.trim() || cfg.scopes;
  const role: UserRole = input.role || 'member';

  try {
    await finalizeOAuthLogin({
      pending,
      provider,
      email,
      name,
      role,
      scopes,
      providerUserId: `${provider}_${crypto.createHash('md5').update(email).digest('hex').slice(0, 10)}`,
      rawToken,
    });
  } catch (err) {
    // Login recusado (conta suspensa/pendente, PKCE): o fluxo termina em erro, como no callback HTTP.
    endPendingOAuth(pending, 'error', err instanceof Error ? err.message : String(err));
    throw err;
  }

  return getCurrentOAuthSession();
}

function renderAuthorizePage(pending: PendingAuth, cfg: OAuthProviderConfig): string {
  const presets = [
    { name: 'Ana Silva', email: 'ana.silva@empresa.dev', role: 'admin', provider: 'google' },
    { name: 'Carlos Mendes', email: 'carlos.mendes@empresa.dev', role: 'manager', provider: 'github' },
    { name: 'Novo Usuário OAuth', email: 'dev.oauth@empresa.dev', role: 'member', provider: 'oauth2' },
  ];

  const presetButtons = presets
    .map(
      (p) => `
      <button type="button" class="preset-btn" onclick="fillPreset('${escapeHtml(p.name)}', '${escapeHtml(p.email)}', '${escapeHtml(p.role)}', '${escapeHtml(p.provider)}')">
        <span class="preset-avatar">${escapeHtml(p.name[0])}</span>
        <span class="preset-meta">
          <strong>${escapeHtml(p.name)}</strong>
          <small>${escapeHtml(p.email)} · ${escapeHtml(p.role)} (${escapeHtml(p.provider)})</small>
        </span>
      </button>`,
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Autorizar Acesso OAuth 2.0 — ${escapeHtml(cfg.providerName)}</title>
  <style>
    :root { color-scheme: dark; }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: radial-gradient(circle at top right, #1e293b, #090d16 65%);
      color: #f8fafc;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
    }
    .card {
      width: 100%;
      max-width: 520px;
      background: rgba(15, 23, 42, 0.9);
      border: 1px solid rgba(148, 163, 184, 0.22);
      border-radius: 16px;
      padding: 28px;
      box-shadow: 0 24px 60px rgba(0,0,0,0.45);
    }
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-size: 12px;
      font-weight: 600;
      color: #60a5fa;
      background: rgba(59, 130, 246, 0.14);
      border: 1px solid rgba(59, 130, 246, 0.35);
      padding: 4px 10px;
      border-radius: 999px;
      margin-bottom: 14px;
    }
    h1 { margin: 0 0 8px; font-size: 21px; }
    p { margin: 0 0 18px; color: #94a3b8; font-size: 14px; line-height: 1.5; }
    .meta-box {
      background: rgba(2, 6, 23, 0.6);
      border: 1px solid rgba(148, 163, 184, 0.18);
      border-radius: 10px;
      padding: 12px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 12px;
      color: #cbd5e1;
      margin-bottom: 18px;
      word-break: break-all;
    }
    .presets { display: flex; flex-direction: column; gap: 8px; margin-bottom: 18px; }
    .preset-btn {
      display: flex;
      align-items: center;
      gap: 12px;
      width: 100%;
      text-align: left;
      padding: 10px 12px;
      border-radius: 10px;
      border: 1px solid rgba(148, 163, 184, 0.2);
      background: rgba(30, 41, 59, 0.55);
      color: #f8fafc;
      cursor: pointer;
    }
    .preset-btn:hover { border-color: #60a5fa; background: rgba(30, 41, 59, 0.9); }
    .preset-avatar {
      width: 34px; height: 34px; border-radius: 50%;
      background: linear-gradient(135deg, #3b82f6, #8b5cf6);
      display: grid; place-items: center; font-weight: 700; flex-shrink: 0;
    }
    .preset-meta { display: flex; flex-direction: column; }
    .preset-meta small { color: #94a3b8; font-size: 12px; }
    label { display: block; font-size: 12px; font-weight: 600; color: #cbd5e1; margin-bottom: 5px; }
    input, select {
      width: 100%;
      padding: 10px 12px;
      border-radius: 8px;
      border: 1px solid rgba(148, 163, 184, 0.25);
      background: rgba(2, 6, 23, 0.7);
      color: #f8fafc;
      font-size: 14px;
      margin-bottom: 12px;
    }
    .row { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
    .actions { display: flex; gap: 10px; margin-top: 8px; }
    .btn {
      flex: 1;
      padding: 11px 16px;
      border-radius: 10px;
      border: none;
      font-weight: 600;
      font-size: 14px;
      cursor: pointer;
      text-decoration: none;
      text-align: center;
    }
    .btn-primary { background: #2563eb; color: #fff; }
    .btn-primary:hover { background: #1d4ed8; }
    .btn-danger { background: rgba(239, 68, 68, 0.14); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.35); }
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">OAuth 2.0 + PKCE Authorization Server</div>
    <h1>Conceder acesso ao app ${escapeHtml(coreAppConfig?.appTitle || 'Autum MCP')}</h1>
    <p>Selecione ou preencha uma identidade abaixo para concluir a autorização e ser redirecionado para a tela de callback.</p>
    <div class="meta-box">
      <div><strong>redirect_uri:</strong> ${escapeHtml(cfg.redirectUri)}</div>
      <div><strong>state:</strong> ${escapeHtml(pending.state)}</div>
      <div><strong>code_challenge (S256):</strong> ${escapeHtml(pending.codeChallenge)}</div>
      <div><strong>scope:</strong> ${escapeHtml(cfg.scopes)}</div>
    </div>

    <div class="presets">
      ${presetButtons}
    </div>

    <form method="GET" action="/oauth/authorize-approve">
      <input type="hidden" name="state" value="${escapeHtml(pending.state)}" />
      <label>Nome Completo</label>
      <input id="f-name" name="name" value="Ana Silva" required />
      <label>E-mail</label>
      <input id="f-email" name="email" type="email" value="ana.silva@empresa.dev" required />
      <div class="row">
        <div>
          <label>Papel (Role)</label>
          <select id="f-role" name="role">
            <option value="admin">admin</option>
            <option value="manager">manager</option>
            <option value="member" selected>member</option>
            <option value="viewer">viewer</option>
          </select>
        </div>
        <div>
          <label>Provedor</label>
          <select id="f-provider" name="provider">
            <option value="google">google</option>
            <option value="github">github</option>
            <option value="oauth2" selected>oauth2</option>
          </select>
        </div>
      </div>
      <div class="actions">
        <a class="btn btn-danger" href="/oauth/callback?error=access_denied&error_description=Autoriza%C3%A7%C3%A3o+negada+pelo+usu%C3%A1rio&state=${encodeURIComponent(pending.state)}">Negar Acesso</a>
        <button class="btn btn-primary" type="submit">Autorizar e Redirecionar →</button>
      </div>
    </form>
  </div>
  <script>
    function fillPreset(name, email, role, provider) {
      document.getElementById('f-name').value = name;
      document.getElementById('f-email').value = email;
      document.getElementById('f-role').value = role;
      document.getElementById('f-provider').value = provider;
    }
  </script>
</body>
</html>`;
}

function renderCallbackRedirectScreen(receipt: RedirectReceipt): string {
  const stepsHtml = receipt.steps
    .map(
      (s, i) => `
      <div class="step">
        <div class="step-num">${i + 1}</div>
        <div>
          <div class="step-title">${escapeHtml(s.label)}</div>
          <div class="step-detail">${escapeHtml(s.detail)}</div>
        </div>
      </div>`,
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Redirecionamento OAuth 2.0 Concluído</title>
  <style>
    :root { color-scheme: dark; }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: radial-gradient(circle at top left, #064e3b, #090d16 55%);
      color: #f8fafc;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
    }
    .card {
      width: 100%;
      max-width: 620px;
      background: rgba(15, 23, 42, 0.94);
      border: 1px solid rgba(52, 211, 153, 0.35);
      border-radius: 18px;
      padding: 30px;
      box-shadow: 0 24px 60px rgba(0,0,0,0.5);
    }
    .status-pill {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 6px 12px;
      border-radius: 999px;
      background: rgba(16, 185, 129, 0.16);
      border: 1px solid rgba(52, 211, 153, 0.45);
      color: #6ee7b7;
      font-size: 13px;
      font-weight: 600;
      margin-bottom: 14px;
    }
    h1 { margin: 0 0 8px; font-size: 23px; }
    p { margin: 0 0 20px; color: #94a3b8; font-size: 14px; line-height: 1.5; }
    .user-card {
      display: flex;
      align-items: center;
      gap: 14px;
      padding: 14px 16px;
      border-radius: 12px;
      background: rgba(30, 41, 59, 0.65);
      border: 1px solid rgba(148, 163, 184, 0.2);
      margin-bottom: 18px;
    }
    .avatar {
      width: 44px; height: 44px; border-radius: 50%;
      background: linear-gradient(135deg, #10b981, #3b82f6);
      display: grid; place-items: center; font-weight: 700; font-size: 18px;
    }
    .steps { display: flex; flex-direction: column; gap: 10px; margin-bottom: 18px; }
    .step {
      display: flex;
      align-items: flex-start;
      gap: 12px;
      padding: 10px 12px;
      border-radius: 10px;
      background: rgba(2, 6, 23, 0.55);
      border: 1px solid rgba(52, 211, 153, 0.2);
    }
    .step-num {
      width: 24px; height: 24px; border-radius: 50%;
      background: #10b981; color: #022c22;
      display: grid; place-items: center; font-weight: 700; font-size: 12px; flex-shrink: 0;
    }
    .step-title { font-size: 13px; font-weight: 600; color: #e2e8f0; }
    .step-detail { font-size: 12px; color: #94a3b8; font-family: ui-monospace, Menlo, monospace; word-break: break-all; margin-top: 2px; }
    .sql-box {
      background: #020617;
      border: 1px solid rgba(148, 163, 184, 0.2);
      border-radius: 10px;
      padding: 12px;
      font-family: ui-monospace, Menlo, monospace;
      font-size: 12px;
      color: #93c5fd;
      overflow-x: auto;
      white-space: pre-wrap;
      margin-bottom: 18px;
    }
    .footer-note {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      font-size: 13px;
      color: #94a3b8;
    }
    .close-btn {
      padding: 9px 16px;
      border-radius: 8px;
      border: 1px solid rgba(148, 163, 184, 0.3);
      background: rgba(30, 41, 59, 0.8);
      color: #f8fafc;
      font-weight: 600;
      cursor: pointer;
    }
  </style>
</head>
<body>
  <div class="card">
    <div class="status-pill">✓ OAuth 2.0 Redirect Callback Concluído</div>
    <h1>Autenticação confirmada e salva no ${escapeHtml(receipt.storageLabel)}</h1>
    <p>O redirecionamento para <code>${escapeHtml(receipt.redirectUri)}</code> foi processado com sucesso. O painel do app <strong>${escapeHtml(coreAppConfig?.appTitle || 'Autum MCP')}</strong> já foi atualizado com esta sessão.</p>

    <div class="user-card">
      <div class="avatar">${escapeHtml(receipt.user.name[0]?.toUpperCase() || 'U')}</div>
      <div>
        <div><strong>${escapeHtml(receipt.user.name)}</strong> · <span style="color:#6ee7b7">${escapeHtml(receipt.user.role)}</span></div>
        <div style="font-size:13px;color:#94a3b8">${escapeHtml(receipt.user.email)} · provider: ${escapeHtml(receipt.user.provider)}</div>
      </div>
    </div>

    <div class="steps">${stepsHtml}</div>

    <div class="sql-box">${escapeHtml(receipt.sqlExecuted)}</div>

    <div class="footer-note">
      <span>Você já pode fechar esta janela e voltar ao app de origem.</span>
      <button class="close-btn" onclick="window.close()">Fechar Aba</button>
    </div>
  </div>
</body>
</html>`;
}

function renderCallbackErrorScreen(title: string, detail: string): string {
  return `<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Erro no Redirecionamento OAuth 2.0</title>
  <style>
    :root { color-scheme: dark; }
    body {
      margin: 0; min-height: 100vh;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: radial-gradient(circle at top, #450a0a, #090d16 60%);
      color: #f8fafc; display: flex; align-items: center; justify-content: center; padding: 24px;
    }
    .card {
      max-width: 520px; width: 100%; background: rgba(15, 23, 42, 0.94);
      border: 1px solid rgba(248, 113, 113, 0.4); border-radius: 16px; padding: 28px;
    }
    .pill {
      display: inline-block; padding: 4px 10px; border-radius: 999px;
      background: rgba(239, 68, 68, 0.16); color: #fca5a5; font-size: 12px; font-weight: 600; margin-bottom: 12px;
    }
    h1 { margin: 0 0 8px; font-size: 20px; }
    p { color: #cbd5e1; font-size: 14px; line-height: 1.5; }
  </style>
</head>
<body>
  <div class="card">
    <div class="pill">OAuth 2.0 Redirect Error</div>
    <h1>${escapeHtml(title)}</h1>
    <p>${escapeHtml(detail)}</p>
  </div>
</body>
</html>`;
}

async function exchangeExternalCode(
  cfg: OAuthProviderConfig,
  code: string,
  codeVerifier: string,
): Promise<{
  email: string;
  name: string;
  providerUserId: string;
  scopes: string;
  avatarUrl: string | null;
}> {
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: cfg.redirectUri,
    client_id: cfg.clientId,
    code_verifier: codeVerifier,
  });
  if (cfg.clientSecret) {
    body.set('client_secret', cfg.clientSecret);
  }

  const tokenResp = await fetch(cfg.tokenUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
    },
    body: body.toString(),
  });
  if (!tokenResp.ok) {
    const errText = await tokenResp.text();
    throw new Error(`Token endpoint retornou HTTP ${tokenResp.status}: ${errText.slice(0, 200)}`);
  }
  const tokenJson = (await tokenResp.json()) as Record<string, unknown>;
  const accessToken = String(tokenJson.access_token || '');
  if (!accessToken) {
    throw new Error('Token endpoint não retornou access_token.');
  }
  const scopes = String(tokenJson.scope || cfg.scopes);

  let email = '';
  let name = '';
  let providerUserId = '';
  let avatarUrl: string | null = null;

  if (cfg.userInfoUrl) {
    const userResp = await fetch(cfg.userInfoUrl, {
      headers: {
        Authorization: `Bearer ${accessToken}`,
        Accept: 'application/json',
      },
    });
    if (userResp.ok) {
      const u = (await userResp.json()) as Record<string, unknown>;
      email = String(u.email || '');
      name = String(u.name || u.login || u.preferred_username || '');
      providerUserId = String(u.sub || u.id || '');
      avatarUrl = u.picture ? String(u.picture) : u.avatar_url ? String(u.avatar_url) : null;
    }
  }

  if (!email && typeof tokenJson.id_token === 'string') {
    const parts = tokenJson.id_token.split('.');
    if (parts.length >= 2) {
      const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')) as Record<
        string,
        unknown
      >;
      email = String(payload.email || '');
      name = name || String(payload.name || '');
      providerUserId = providerUserId || String(payload.sub || '');
    }
  }

  if (!email) {
    email = `oauth_${crypto.randomBytes(3).toString('hex')}@external.oauth`;
  }
  if (!name) {
    name = email.split('@')[0];
  }

  return {
    email,
    name,
    providerUserId: providerUserId || `ext_${crypto.randomBytes(4).toString('hex')}`,
    scopes,
    avatarUrl,
  };
}

async function readBodyText(req: http.IncomingMessage, maxBytes = 1024 * 1024): Promise<string> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
    total += buf.byteLength;
    if (total > maxBytes) {
      throw new Error('Corpo da requisição excede o limite permitido.');
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function readJsonBody(req: http.IncomingMessage): Promise<unknown> {
  const raw = (await readBodyText(req, 1024 * 1024)).trim();
  if (!raw) return null;
  return JSON.parse(raw);
}

function toAuthHeaders(req: http.IncomingMessage): Record<string, string | undefined> {
  const out: Record<string, string | undefined> = {};
  for (const [key, val] of Object.entries(req.headers)) {
    out[key.toLowerCase()] = Array.isArray(val) ? val[0] : val;
  }
  return out;
}

function sendAuthResponse(res: http.ServerResponse, out: AuthHttpResponse): void {
  res.writeHead(out.status, out.headers);
  res.end(out.body);
}

async function authenticateMcpHttpRequest(
  req: http.IncomingMessage,
): Promise<{ ok: true; user: AuthUserContext } | { ok: false; error?: AuthError }> {
  const authHeader = req.headers.authorization;
  let caught: AuthError | undefined;

  if (coreAuthServer) {
    try {
      const user = await coreAuthServer.authenticateBearer(authHeader);
      return { ok: true, user };
    } catch (err) {
      caught = err instanceof AuthError ? err : new AuthError('invalid_token', 'Token inválido.');
    }
  }

  if (!isProductionEnv()) {
    const devUser = validateBearerToken(authHeader);
    if (devUser) {
      return {
        ok: true,
        user: {
          id: devUser.id,
          email: devUser.email,
          name: devUser.name,
          role: devUser.role,
          status: devUser.status,
          scopes: devUser.scopes.split(' ').filter(Boolean),
        },
      };
    }
  }

  return { ok: false, error: caught };
}

async function handleRequest(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
  const reqUrl = new URL(req.url || '/', `http://127.0.0.1:${serverPort}`);
  const cfg = getOAuthConfig();
  const isProd = isProductionEnv();
  const method = (req.method || 'GET').toUpperCase();
  const cleanPath = reqUrl.pathname.replace(/\/+$/, '') || '/';

  if (cleanPath === '/health' || cleanPath === '/healthz') {
    let domain = '127.0.0.1';
    try {
      domain = new URL(coreAppConfig?.mcpPublicBaseUrl || `http://127.0.0.1:${serverPort}`).hostname;
    } catch {
      domain = '127.0.0.1';
    }
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(
      JSON.stringify({
        ok: true,
        version: '1.1.1',
        service: coreAppConfig?.mcpServiceName || 'autum-mcp',
        domain,
        port: serverPort,
        redirectUri: cfg.redirectUri,
        googleAuthUsed: false,
      }),
    );
    return;
  }

  if (cleanPath === '/docs' || cleanPath === '/configure') {
    if (method !== 'GET' && method !== 'HEAD') {
      res.writeHead(405, { 'Content-Type': 'application/json; charset=utf-8', Allow: 'GET, HEAD' });
      res.end(JSON.stringify({ error: 'method_not_allowed' }));
      return;
    }
    const base = (coreAppConfig?.mcpPublicBaseUrl || `http://127.0.0.1:${serverPort}`).replace(/\/+$/, '');
    const tools = (coreListTools?.() ?? []).map((t) => {
      const level = toolAccessLevel(t.name);
      const roles = (Object.keys(ROLE_ACCESS) as Array<keyof typeof ROLE_ACCESS>).filter((r) =>
        ROLE_ACCESS[r].includes(level),
      );
      return {
        name: t.name,
        title: t.title || t.name,
        level,
        roles,
        uiOnly: Array.isArray((t._meta as any)?.ui?.visibility) &&
          !(t._meta as any).ui.visibility.includes('model'),
        description: t.description || '',
      };
    });
    const wantsJson =
      reqUrl.searchParams.get('format') === 'json' ||
      (req.headers.accept || '').includes('application/json');

    if (cleanPath === '/docs') {
      if (wantsJson) {
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(
          method === 'HEAD'
            ? ''
            : JSON.stringify({
                service: coreAppConfig?.mcpServiceName || 'autum-mcp',
                version: '1.1.1',
                mcpEndpoint: `${base}/mcp`,
                oauthProtectedResource: `${base}${PROTECTED_RESOURCE_PATH}`,
                oauthAuthorizationServer: `${base}${AUTHORIZATION_SERVER_PATH}`,
                dynamicClientRegistration: `${base}/oauth/register`,
                totalTools: tools.length,
                modelVisibleTools: tools.filter((t) => !t.uiOnly).length,
                tools,
              }),
        );
        return;
      }
      const rowsHtml = tools
        .filter((t) => !t.uiOnly)
        .map(
          (t) =>
            `<tr><td><code>${escapeHtml(t.name)}</code></td><td><span class="lvl lvl-${escapeHtml(t.level)}">${escapeHtml(t.level)}</span></td><td>${escapeHtml(t.roles.join(', '))}</td><td>${escapeHtml(t.description)}</td></tr>`,
        )
        .join('');
      const html = `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/><title>${escapeHtml(coreAppConfig?.appTitle || 'Autum MCP')} — Documentação v1.1</title><style>body{font-family:system-ui,-apple-system,sans-serif;background:#0b1020;color:#e2e8f0;margin:0;padding:32px;line-height:1.5}main{max-width:1040px;margin:0 auto}h1,h2{color:#f8fafc}code{background:#1e293b;padding:2px 6px;border-radius:4px;color:#93c5fd}table{width:100%;border-collapse:collapse;margin-top:16px;background:#111827;border-radius:8px;overflow:hidden}th,td{text-align:left;padding:10px 12px;border-bottom:1px solid #1f2937;font-size:14px;vertical-align:top}th{background:#1e293b;color:#cbd5e1}.card{background:#111827;border:1px solid #1f2937;border-radius:8px;padding:16px;margin-bottom:16px}.lvl{padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600}.lvl-read{background:#064e3b;color:#6ee7b7}.lvl-write{background:#78350f;color:#fcd34d}.lvl-admin{background:#7f1d1d;color:#fca5a5}a{color:#60a5fa}</style></head><body><main><h1>${escapeHtml(coreAppConfig?.appTitle || 'Autum MCP')} · Catálogo v1.1</h1><div class="card"><strong>Conector Claude (Streamable HTTP):</strong> <code>${escapeHtml(base)}/mcp</code><br/><strong>Discovery OAuth 2.1:</strong> <code>${escapeHtml(base)}${PROTECTED_RESOURCE_PATH}</code> · <code>${escapeHtml(base)}${AUTHORIZATION_SERVER_PATH}</code><br/><strong>Dynamic Client Registration (RFC 7591):</strong> <code>POST ${escapeHtml(base)}/oauth/register</code> · <a href="/configure">Guia de Configuração (/configure)</a></div><h2>Ferramentas MCP para o Modelo (${tools.filter((t) => !t.uiOnly).length})</h2><table><thead><tr><th>Ferramenta</th><th>Nível</th><th>Papéis</th><th>Descrição</th></tr></thead><tbody>${rowsHtml}</tbody></table></main></body></html>`;
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(method === 'HEAD' ? '' : html);
      return;
    }

    // /configure: guia e diagnóstico público sem segredos
    const configureSummary = {
      service: coreAppConfig?.mcpServiceName || 'autum-mcp',
      version: '1.1.1',
      module: coreAppConfig?.mcpModule || 'autum',
      nodeEnv: coreAppConfig?.nodeEnv || 'development',
      mcpEndpoint: `${base}/mcp`,
      docsEndpoint: `${base}/docs`,
      features: {
        oauth21OwnServer: true,
        multiUserPasswords: true,
        externalDatabaseControl: true,
        realEmailOAuthConnector: true,
        internalDbLockedInProduction: isProd,
      },
    };
    if (wantsJson) {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(method === 'HEAD' ? '' : JSON.stringify(configureSummary));
      return;
    }
    const cfgHtml = `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/><title>${escapeHtml(coreAppConfig?.appTitle || 'Autum MCP')} — Configuração v1.1</title><style>body{font-family:system-ui,-apple-system,sans-serif;background:#0b1020;color:#e2e8f0;margin:0;padding:32px;line-height:1.6}main{max-width:860px;margin:0 auto}h1,h2{color:#f8fafc}code{background:#1e293b;padding:2px 6px;border-radius:4px;color:#93c5fd}.card{background:#111827;border:1px solid #1f2937;border-radius:8px;padding:18px;margin-bottom:16px}a{color:#60a5fa}</style></head><body><main><h1>Configuração Operacional — ${escapeHtml(coreAppConfig?.appTitle || 'Autum MCP')} (v1.1)</h1><div class="card"><h2>1. Conectar no Claude</h2><ol><li>Abra <strong>claude.ai › Configurações › Conectores › Adicionar conector personalizado</strong>.</li><li>Informe a URL <code>${escapeHtml(base)}/mcp</code>.</li><li>Faça login com seu e-mail e senha cadastrados pelo administrador.</li></ol></div><div class="card"><h2>2. Controlar um Banco de Dados Externo</h2><p>O banco interno do servidor fica protegido e isolado. Para conectar o banco PostgreSQL externo da cliente, peça ao Claude (como <code>admin</code>) para usar <code>ext_db_configure</code>; a URL fica cifrada com AES-256-GCM. Depois use <code>ext_db_list_tables</code>, <code>ext_db_describe_table</code>, <code>ext_db_query</code> (somente leitura em transação <code>READ ONLY</code>) e <code>ext_db_execute</code> (gravação estruturada auditada).</p></div><div class="card"><h2>3. Usuários, Senhas e E-mail OAuth 2.0</h2><p>Use <code>manage_postgres_users</code> (ou o painel <code>open_oauth_user_manager</code>) para criar contas e definir/trocar senhas por usuário. Para leitura automática de e-mails, conecte os tokens OAuth 2.0 com <code>autum_connect_email_account</code> e sincronize com <code>autum_sync_inbox_emails</code>.</p><p><a href="/docs">Ver catálogo completo de ferramentas (/docs) →</a></p></div></main></body></html>`;
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(method === 'HEAD' ? '' : cfgHtml);
    return;
  }

  if (
    coreAuthServer &&
    (cleanPath === PROTECTED_RESOURCE_PATH || cleanPath === `${PROTECTED_RESOURCE_PATH}/mcp`)
  ) {
    if (method !== 'GET' && method !== 'HEAD') {
      res.writeHead(405, { 'Content-Type': 'application/json; charset=utf-8', Allow: 'GET, HEAD' });
      res.end(JSON.stringify({ error: 'method_not_allowed' }));
      return;
    }
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'public, max-age=3600',
    });
    res.end(method === 'HEAD' ? '' : JSON.stringify(buildProtectedResourceMetadata(coreAuthServer.config)));
    return;
  }

  if (coreAuthServer && cleanPath === AUTHORIZATION_SERVER_PATH) {
    if (method !== 'GET' && method !== 'HEAD') {
      res.writeHead(405, { 'Content-Type': 'application/json; charset=utf-8', Allow: 'GET, HEAD' });
      res.end(JSON.stringify({ error: 'method_not_allowed' }));
      return;
    }
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'public, max-age=3600',
    });
    res.end(method === 'HEAD' ? '' : JSON.stringify(buildAuthorizationServerMetadata(coreAuthServer.config)));
    return;
  }

  if (
    coreAuthServer &&
    (cleanPath === '/oauth/register' ||
      cleanPath === '/oauth/token' ||
      (cleanPath === '/oauth/authorize' &&
        (method === 'POST' || reqUrl.searchParams.has('client_id') || isProd)))
  ) {
    let bodyText = '';
    try {
      bodyText = method === 'GET' || method === 'HEAD' ? '' : await readBodyText(req, 32 * 1024);
    } catch {
      res.writeHead(413, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: 'invalid_request', error_description: 'Corpo da requisição grande demais.' }));
      return;
    }
    const authReq: AuthHttpRequest = {
      method,
      path: cleanPath,
      query: reqUrl.searchParams,
      headers: toAuthHeaders(req),
      body: bodyText,
    };
    const handled = await coreAuthServer.handle(authReq);
    if (handled) {
      sendAuthResponse(res, handled);
      return;
    }
  }

  if (cleanPath === '/mcp') {
    if (method === 'OPTIONS') {
      res.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Headers': 'Authorization, Content-Type, Accept, Mcp-Session-Id',
        'Access-Control-Expose-Headers': 'Mcp-Session-Id',
        'Access-Control-Allow-Methods': 'POST, OPTIONS',
      });
      res.end();
      return;
    }

    const authResult = await authenticateMcpHttpRequest(req);
    if (!authResult.ok) {
      const status = authResult.error?.status === 403 ? 403 : 401;
      const errCode = status === 403 ? -32003 : -32001;
      const wwwAuth = coreAuthServer
        ? buildWwwAuthenticate(
            coreAuthServer.config,
            authResult.error && authResult.error.oauthError !== 'invalid_request'
              ? authResult.error.oauthError
              : undefined,
          )
        : 'Bearer realm="autum-mcp", error="invalid_token"';
      res.writeHead(status, {
        'Content-Type': 'application/json; charset=utf-8',
        'WWW-Authenticate': wwwAuth,
      });
      res.end(
        JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: {
            code: errCode,
            message: status === 403 ? 'Acesso negado.' : 'Unauthorized: Bearer OAuth 2.1 token required.',
          },
        }),
      );
      return;
    }

    if (authResult.user.status !== 'active') {
      const wwwAuth = coreAuthServer
        ? buildWwwAuthenticate(coreAuthServer.config, 'insufficient_scope')
        : 'Bearer realm="autum-mcp", error="insufficient_scope"';
      res.writeHead(403, {
        'Content-Type': 'application/json; charset=utf-8',
        'WWW-Authenticate': wwwAuth,
      });
      res.end(
        JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32003, message: 'Conta inativa.' },
        }),
      );
      return;
    }

    if (method !== 'POST') {
      res.writeHead(405, { 'Content-Type': 'application/json; charset=utf-8', Allow: 'POST, OPTIONS' });
      res.end(JSON.stringify({ error: 'Method Not Allowed. Use POST /mcp.' }));
      return;
    }

    let body: unknown;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(
        JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: {
            code: -32700,
            message: err instanceof Error ? err.message : 'Invalid JSON-RPC payload',
          },
        }),
      );
      return;
    }

    if (coreMcpHttpDispatcher) {
      const rawSessionId = req.headers['mcp-session-id'];
      const sessionId = Array.isArray(rawSessionId) ? rawSessionId[0] : rawSessionId;
      const out = await coreMcpHttpDispatcher(body, {
        authUser: authResult.user,
        sessionId,
      });
      res.writeHead(out.status, {
        'Content-Type': 'application/json; charset=utf-8',
        ...(out.headers ?? {}),
      });
      res.end(out.body);
      return;
    }

    if (!mcpHttpHandler) {
      res.writeHead(503, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: 'MCP HTTP handler not initialized.' }));
      return;
    }

    const legacyUser: OAuthUser = {
      id: authResult.user.id,
      email: authResult.user.email,
      name: authResult.user.name || authResult.user.email,
      avatar_url: null,
      provider: 'oauth2',
      provider_user_id: authResult.user.id,
      role: authResult.user.role,
      status: authResult.user.status,
      access_token_preview: null,
      scopes: authResult.user.scopes.join(' '),
      last_login_at: null,
      created_at: new Date().toISOString(),
    };
    const responsePayload = await mcpHttpHandler(body, legacyUser);
    if (responsePayload === null || responsePayload === undefined) {
      res.writeHead(202, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end();
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify(responsePayload));
    return;
  }

  if (isProd && (cleanPath === '/oauth/start' || cleanPath === '/oauth/authorize-approve')) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Rota de demonstração desabilitada em produção.');
    return;
  }

  if (reqUrl.pathname === '/oauth/start') {
    const sessionIdParam = reqUrl.searchParams.get('session_id') || '';
    let pending = sessionIdParam ? pendingBySession.get(sessionIdParam) : undefined;
    if (!pending) {
      const started = startOAuthSession();
      pending = pendingBySession.get(started.sessionId)!;
    }

    if (cfg.mode === 'external' && cfg.authorizeUrl) {
      const extUrl = new URL(cfg.authorizeUrl);
      extUrl.searchParams.set('client_id', cfg.clientId);
      extUrl.searchParams.set('redirect_uri', cfg.redirectUri);
      extUrl.searchParams.set('response_type', 'code');
      extUrl.searchParams.set('scope', cfg.scopes);
      extUrl.searchParams.set('state', pending.state);
      extUrl.searchParams.set('code_challenge', pending.codeChallenge);
      extUrl.searchParams.set('code_challenge_method', 'S256');
      res.writeHead(302, { Location: extUrl.toString() });
      res.end();
      return;
    }

    const localAuth = new URL(`http://127.0.0.1:${serverPort}/oauth/authorize`);
    localAuth.searchParams.set('session_id', pending.sessionId);
    localAuth.searchParams.set('state', pending.state);
    localAuth.searchParams.set('code_challenge', pending.codeChallenge);
    res.writeHead(302, { Location: localAuth.toString() });
    res.end();
    return;
  }

  if (reqUrl.pathname === '/oauth/authorize') {
    const state = reqUrl.searchParams.get('state') || '';
    const pending = pendingByState.get(state);
    if (!pending) {
      res.writeHead(400, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(
        renderCallbackErrorScreen(
          'Sessão OAuth expirada ou inválida',
          'Inicie um novo login OAuth 2.0 pelo MCP App para gerar um state e desafio PKCE válidos.',
        ),
      );
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(renderAuthorizePage(pending, cfg));
    return;
  }

  if (reqUrl.pathname === '/oauth/authorize-approve') {
    const state = reqUrl.searchParams.get('state') || '';
    const pending = pendingByState.get(state);
    if (!pending) {
      res.writeHead(400, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(renderCallbackErrorScreen('State OAuth inválido', 'A sessão não foi encontrada.'));
      return;
    }
    const email = (reqUrl.searchParams.get('email') || 'usuario@empresa.dev').trim();
    const name = (reqUrl.searchParams.get('name') || 'Usuário OAuth').trim();
    const role = (reqUrl.searchParams.get('role') || 'member') as UserRole;
    const provider = (reqUrl.searchParams.get('provider') || 'oauth2').trim();

    const code = `ac_${base64Url(crypto.randomBytes(18))}`;
    issuedCodes.set(code, {
      sessionId: pending.sessionId,
      email,
      name,
      role,
      scopes: cfg.scopes,
      provider,
    });

    const callbackUrl = new URL(cfg.redirectUri);
    callbackUrl.searchParams.set('code', code);
    callbackUrl.searchParams.set('state', state);
    res.writeHead(302, { Location: callbackUrl.toString() });
    res.end();
    return;
  }

  if (reqUrl.pathname === '/oauth/callback') {
    const error = reqUrl.searchParams.get('error');
    const state = reqUrl.searchParams.get('state') || '';
    const code = reqUrl.searchParams.get('code') || '';
    const pending = pendingByState.get(state);

    if (error) {
      const desc = reqUrl.searchParams.get('error_description') || error;
      if (pending) endPendingOAuth(pending, 'denied', desc);
      res.writeHead(400, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(renderCallbackErrorScreen('Acesso negado pelo provedor OAuth', desc));
      return;
    }

    if (!pending || !code) {
      res.writeHead(400, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(
        renderCallbackErrorScreen(
          'Parâmetros de redirecionamento inválidos',
          'O callback OAuth exige parâmetros code e state válidos.',
        ),
      );
      return;
    }

    try {
      let receipt: RedirectReceipt;
      const issued = issuedCodes.get(code);
      if (cfg.mode === 'external' && !issued) {
        const extProfile = await exchangeExternalCode(cfg, code, pending.codeVerifier);
        receipt = await finalizeOAuthLogin({
          pending,
          provider: cfg.providerName.toLowerCase().includes('github')
            ? 'github'
            : cfg.providerName.toLowerCase().includes('google')
              ? 'google'
              : 'oauth2',
          email: extProfile.email,
          name: extProfile.name,
          role: 'member',
          scopes: extProfile.scopes,
          providerUserId: extProfile.providerUserId,
          avatarUrl: extProfile.avatarUrl,
        });
      } else {
        const profile = issued || {
          sessionId: pending.sessionId,
          email: 'oauth.user@empresa.dev',
          name: 'Usuário OAuth',
          role: 'member' as UserRole,
          scopes: cfg.scopes,
          provider: 'oauth2',
        };
        issuedCodes.delete(code);
        const rawToken = `mcp_oauth_${base64Url(crypto.randomBytes(24))}`;
        receipt = await finalizeOAuthLogin({
          pending,
          provider: profile.provider,
          email: profile.email,
          name: profile.name,
          role: profile.role,
          scopes: profile.scopes,
          providerUserId: `${profile.provider}_${crypto.createHash('md5').update(profile.email).digest('hex').slice(0, 10)}`,
          rawToken,
        });
      }

      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(renderCallbackRedirectScreen(receipt));
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      endPendingOAuth(pending, 'error', msg);
      res.writeHead(500, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(renderCallbackErrorScreen('Falha ao processar o callback OAuth 2.0', msg));
    }
    return;
  }

  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('Rota não encontrada. Use /mcp, /docs, /configure, /oauth/authorize ou /oauth/callback');
}

export async function startOAuthHttpServer(preferredPort?: number): Promise<number> {
  if (httpServer) return serverPort;
  const targetPort = preferredPort ?? coreAppConfig?.port ?? (Number(process.env.PORT || 18492) || 18492);
  serverHost = coreAppConfig?.host || process.env.HOST?.trim() || '127.0.0.1';

  const listenOnPort = (port: number): Promise<number> =>
    new Promise((resolve, reject) => {
      const srv = http.createServer((req, res) => {
        void handleRequest(req, res);
      });
      srv.once('error', reject);
      srv.listen(port, serverHost, () => {
        const addr = srv.address();
        const actualPort = typeof addr === 'object' && addr ? addr.port : port;
        httpServer = srv;
        serverPort = actualPort;
        currentSession.redirectUri = resolveRedirectUri();
        if (!process.env.MCP_PUBLIC_BASE_URL?.trim() && dynamicAuthIssuerResolver) {
          const listenHost = serverHost === '0.0.0.0' ? '127.0.0.1' : serverHost;
          coreAuthServer = dynamicAuthIssuerResolver(`http://${listenHost}:${actualPort}`);
        }
        resolve(actualPort);
      });
    });

  try {
    return await listenOnPort(targetPort);
  } catch {
    return await listenOnPort(0);
  }
}

export async function stopOAuthHttpServer(): Promise<void> {
  if (!httpServer) return;
  await new Promise<void>((resolve) => {
    httpServer!.close(() => resolve());
  });
  httpServer = null;
}
