declare const App: any;
declare function applyDocumentTheme(theme: 'light' | 'dark'): void;
declare function applyHostStyleVariables(vars: Record<string, string | undefined>): void;
declare function applyHostFonts(fontCss: string): void;

/** Espelho de SanitizedUserView (src/core/state.ts): o servidor só manda estes campos por usuário. */
interface UserRecord {
  id: string;
  email: string;
  name: string;
  provider: string;
  role: 'admin' | 'manager' | 'member' | 'viewer';
  status: 'active' | 'suspended' | 'pending';
  scopes: string[];
  tokenStatus: TokenVisualStatus;
  lastLoginAt: string | null;
  createdAt: string;
}

interface SqlLog {
  id: string;
  query: string;
  paramsPreview: string;
  durationMs: number;
  mode: string;
  timestamp: string;
  rowCount: number;
  error?: string;
}

interface DbStatusState {
  mode: 'postgres_live' | 'postgres_sandbox';
  connected: boolean;
  userCount: number;
  // Campos abaixo só chegam para admin (o servidor os omite para os demais papéis).
  maskedConnectionString?: string;
  rawConnectionConfigured?: boolean;
  lastError?: string | null;
  schemaDdl?: string;
  sqlHistory?: SqlLog[];
}

type TokenVisualStatus = 'Token ativo' | 'Expirado' | 'Sem token';

interface ConnectorViewState {
  role: 'controller' | 'executor';
  provider: string;
  model: string;
  baseUrlHost: string;
  updatedAt: string;
  updatedBy: string;
}

interface HierarchyStatusState {
  rule: 'A > B';
  ready: boolean;
  controller: ConnectorViewState | null;
  executor: ConnectorViewState | null;
}

interface PublicServiceStateLite {
  appTitle: string;
  nodeEnv?: string;
  sqlAdminAllowed: boolean;
  userAdminAllowed?: boolean;
}

interface RedirectReceiptState {
  sessionId: string;
  provider: string;
  redirectUri: string;
  state: string;
  codeChallenge: string;
  pkceVerified: boolean;
  tokenStatus: TokenVisualStatus;
  storageLabel: string;
  scopes: string;
  sqlExecuted: string;
  user: UserRecord;
  completedAt: string;
  steps: Array<{ id: string; label: string; detail: string; status: string }>;
}

interface OAuthSessionData {
  sessionId: string;
  status: 'idle' | 'pending' | 'authenticated' | 'error' | 'denied';
  provider: string;
  state?: string;
  codeChallenge?: string;
  authorizeStartUrl?: string;
  redirectUri: string;
  user?: UserRecord;
  tokenStatus?: TokenVisualStatus;
  scopes?: string;
  error?: string;
  receipt?: RedirectReceiptState;
  updatedAt: string;
}

interface OAuthConfigData {
  mode: 'builtin_idp' | 'external';
  providerName: string;
  authorizeUrl: string;
  tokenUrl: string;
  userInfoUrl: string;
  clientId: string;
  // clientSecret nunca chega ao painel (só-escrita no servidor).
  scopes: string;
  redirectUri: string;
}

interface AppPayload {
  activeTab?: 'users' | 'oauth' | 'postgres';
  users?: UserRecord[];
  userIdsWithPassword?: string[];
  oauthSession?: OAuthSessionData;
  oauthConfig?: OAuthConfigData;
  dbStatus?: DbStatusState;
  hierarchyStatus?: HierarchyStatusState | null;
  publicServiceState?: PublicServiceStateLite;
  notice?: string;
  error?: string;
}

interface UiState {
  connected: boolean;
  loading: boolean;
  busyAction: string | null;
  activeTab: 'users' | 'oauth' | 'postgres';
  users: UserRecord[];
  userIdsWithPassword: Set<string>;
  passwordEditUserId: string | null;
  selectedUserIds: Set<string>;
  search: string;
  roleFilter: string;
  statusFilter: string;
  showCreateForm: boolean;
  oauthSession: OAuthSessionData | null;
  oauthConfig: OAuthConfigData | null;
  dbStatus: DbStatusState | null;
  hierarchyStatus: HierarchyStatusState | null;
  publicServiceState: PublicServiceStateLite | null;
  inlineRedirectStage: 'consent' | 'redirecting' | 'callback';
  inlineConsentForm: {
    name: string;
    email: string;
    role: 'admin' | 'manager' | 'member' | 'viewer';
    provider: string;
  };
  pgUrlDraft: string;
  toast: { kind: 'ok' | 'err' | 'info'; message: string } | null;
  hostCaps: Record<string, unknown>;
}

const state: UiState = {
  connected: false,
  loading: true,
  busyAction: null,
  activeTab: 'users',
  users: [],
  userIdsWithPassword: new Set<string>(),
  passwordEditUserId: null,
  selectedUserIds: new Set<string>(),
  search: '',
  roleFilter: '',
  statusFilter: '',
  showCreateForm: false,
  oauthSession: null,
  oauthConfig: null,
  dbStatus: null,
  hierarchyStatus: null,
  publicServiceState: null,
  inlineRedirectStage: 'consent',
  inlineConsentForm: {
    name: 'Ana Silva',
    email: 'ana.silva@empresa.dev',
    role: 'admin',
    provider: 'google',
  },
  pgUrlDraft: '',
  toast: null,
  hostCaps: {},
};

let pollTimer: number | null = null;
let inFlightCalls = 0;

function esc(val: unknown): string {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function fmtDate(iso: string | null | undefined): string {
  if (!iso) return 'Nunca';
  try {
    return new Date(iso).toLocaleString('pt-BR', {
      day: '2-digit',
      month: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return String(iso);
  }
}

function showToast(kind: 'ok' | 'err' | 'info', message: string): void {
  state.toast = { kind, message };
  render();
  window.setTimeout(() => {
    if (state.toast && state.toast.message === message) {
      state.toast = null;
      render();
    }
  }, 4500);
}

/** Aba SQL/PostgreSQL só para admin. Sem estado do servidor ainda, falha fechada. */
function canSeeSql(): boolean {
  return state.publicServiceState?.sqlAdminAllowed === true;
}

/** Botões de escrita de usuários derivados do RBAC: sem permissão explícita do servidor, modo leitura. */
function canManageUsers(): boolean {
  return state.publicServiceState?.userAdminAllowed === true;
}

/**
 * Abas que dependem de permissão do servidor (falha fechada): SQL pelo flag sqlAdminAllowed;
 * OAuth só existe se o servidor mandou a config do provedor (ele manda null a quem o RBAC não libera).
 */
function tabAllowed(tab: 'users' | 'oauth' | 'postgres'): boolean {
  if (tab === 'postgres') return canSeeSql();
  if (tab === 'oauth') return state.oauthConfig !== null;
  return true;
}

function setTab(tab: 'users' | 'oauth' | 'postgres'): void {
  state.activeTab = tabAllowed(tab) ? tab : 'users';
}

function storageName(): string {
  return state.dbStatus?.mode === 'postgres_live' ? 'PostgreSQL' : 'SQLite local';
}

function tokenBadge(status: string | null | undefined): string {
  const s = status === 'Token ativo' || status === 'Expirado' ? status : 'Sem token';
  const cls = s === 'Token ativo' ? 'pill-ok' : s === 'Expirado' ? 'pill-warn' : 'pill-info';
  return `<span class="pill ${cls}">${esc(s)}</span>`;
}

function applyPayload(payload: AppPayload | undefined | null): void {
  if (!payload || typeof payload !== 'object') return;
  if (payload.publicServiceState) state.publicServiceState = payload.publicServiceState;
  if (payload.hierarchyStatus !== undefined) state.hierarchyStatus = payload.hierarchyStatus;
  if (Array.isArray(payload.users)) state.users = payload.users;
  if (Array.isArray(payload.userIdsWithPassword)) {
    state.userIdsWithPassword = new Set(payload.userIdsWithPassword);
  }
  // null = o servidor não liberou o painel OAuth para este papel.
  if ('oauthSession' in payload) state.oauthSession = payload.oauthSession ?? null;
  if ('oauthConfig' in payload) state.oauthConfig = payload.oauthConfig ?? null;
  if (payload.dbStatus) state.dbStatus = payload.dbStatus;
  // A aba pedida só é aplicada depois das permissões que a decidem.
  if (payload.activeTab) setTab(payload.activeTab);
  if (!tabAllowed(state.activeTab)) state.activeTab = 'users';
  if (payload.oauthSession?.status === 'authenticated' && payload.oauthSession.receipt) {
    state.inlineRedirectStage = 'callback';
    stopPolling();
  }
  if (payload.notice) {
    showToast('ok', payload.notice);
  } else if (payload.error) {
    showToast('err', payload.error);
  }
}

const app = new App({ name: 'OAuth & Postgres Users', version: '1.0.0' }, {});

function syncHostTheme(ctx: any): void {
  if (!ctx) return;
  if (ctx.theme === 'light' || ctx.theme === 'dark') {
    applyDocumentTheme(ctx.theme);
  }
  if (ctx.styles?.variables) {
    applyHostStyleVariables(ctx.styles.variables);
  }
  if (ctx.styles?.css?.fonts) {
    applyHostFonts(ctx.styles.css.fonts);
  }
}

// Register handlers BEFORE connect() so no notifications are missed
app.ontoolinput = (input: { arguments?: Record<string, unknown> }) => {
  state.loading = true;
  const tab = input?.arguments?.tab;
  if (tab === 'users' || tab === 'oauth' || tab === 'postgres') {
    setTab(tab);
  }
  render();
};

app.ontoolresult = (result: { structuredContent?: AppPayload; isError?: boolean }) => {
  state.loading = false;
  if (result?.structuredContent) {
    applyPayload(result.structuredContent);
  }
  render();
};

app.ontoolcancelled = () => {
  state.loading = false;
  state.busyAction = null;
  stopPolling();
  showToast('info', 'Execução da ferramenta foi cancelada.');
  render();
};

app.onhostcontextchanged = (ctx: any) => {
  syncHostTheme(ctx);
};

async function callServer(name: string, args: Record<string, unknown> = {}): Promise<AppPayload | null> {
  if (inFlightCalls >= 4) {
    showToast('info', 'Aguarde a conclusão das requisições em andamento...');
    return null;
  }
  inFlightCalls += 1;
  try {
    const res = await app.callServerTool({ name, arguments: args });
    if (res?.isError) {
      const textErr = res?.content?.[0]?.text || 'Erro ao executar ferramenta no servidor.';
      showToast('err', textErr);
      return null;
    }
    const data = (res?.structuredContent || null) as AppPayload | null;
    if (data) applyPayload(data);
    return data;
  } catch (err) {
    showToast('err', err instanceof Error ? err.message : String(err));
    return null;
  } finally {
    inFlightCalls = Math.max(0, inFlightCalls - 1);
  }
}

function stopPolling(): void {
  if (pollTimer !== null) {
    window.clearInterval(pollTimer);
    pollTimer = null;
  }
}

function startPolling(sessionId: string): void {
  stopPolling();
  pollTimer = window.setInterval(async () => {
    if (inFlightCalls >= 3) return;
    const data = await callServer('app_poll_oauth', { sessionId });
    const st = data?.oauthSession?.status;
    if (st === 'authenticated') {
      stopPolling();
      state.inlineRedirectStage = 'callback';
      showToast('ok', `Login OAuth concluído para ${data?.oauthSession?.user?.email}!`);
      render();
    } else if (st === 'denied' || st === 'error') {
      stopPolling();
      showToast('err', data?.oauthSession?.error || 'Falha no fluxo OAuth.');
      render();
    }
  }, 1500);
}

function getFilteredUsers(): UserRecord[] {
  const q = state.search.trim().toLowerCase();
  return state.users.filter((u) => {
    const matchText =
      !q || u.name.toLowerCase().includes(q) || u.email.toLowerCase().includes(q);
    const matchRole = !state.roleFilter || u.role === state.roleFilter;
    const matchStatus = !state.statusFilter || u.status === state.statusFilter;
    return matchText && matchRole && matchStatus;
  });
}

function renderTopBar(): string {
  const sess = state.oauthSession;
  const db = state.dbStatus;
  const isAuthed = sess?.status === 'authenticated' && sess.user;
  const isPgLive = db?.mode === 'postgres_live';

  const authBadge = !tabAllowed('oauth')
    ? ''
    : isAuthed
    ? `<div class="pill pill-ok" title="${esc(sess!.user!.email)}">
         <span class="dot dot-ok"></span>
         <span>OAuth: <strong>${esc(sess!.user!.name)}</strong> (${esc(sess!.user!.role)})</span>
       </div>
       <button class="btn btn-ghost btn-xs" data-action="oauth-logout">Logout</button>`
    : `<div class="pill pill-warn">
         <span class="dot dot-warn"></span>
         <span>OAuth: ${sess?.status === 'pending' ? 'Aguardando redirect...' : 'Não autenticado'}</span>
       </div>
       <button class="btn btn-primary btn-xs" data-action="go-oauth-login">Login OAuth 2.0</button>`;

  const pgBadge = `<div class="pill ${isPgLive ? 'pill-ok' : 'pill-info'}">
    <span class="dot ${isPgLive ? 'dot-ok' : 'dot-info'}"></span>
    <span>${isPgLive ? 'PostgreSQL Live' : 'SQLite local (sandbox)'} · ${db?.userCount ?? state.users.length} usuários</span>
  </div>`;

  // 5.c — status A > B: só provedor, modelo e host; apiKey nunca chega ao navegador.
  const h = state.hierarchyStatus;
  const describe = (label: string, c: ConnectorViewState | null) =>
    c ? `${label}: ${c.provider} · ${c.model} @ ${c.baseUrlHost}` : `${label}: não configurado`;
  const hierarchyBadge = `<div class="pill ${h?.ready ? 'pill-ok' : 'pill-warn'}" title="${esc(
    `${describe('A (controller)', h?.controller ?? null)}\n${describe('B (executor)', h?.executor ?? null)}`,
  )}">
    <span class="dot ${h?.ready ? 'dot-ok' : 'dot-warn'}"></span>
    <span>Hierarquia A &gt; B: ${h?.ready ? 'pronta' : h ? 'incompleta' : 'indisponível'}</span>
  </div>`;

  const appTitle = state.publicServiceState?.appTitle || 'Autum MCP';

  return `
    <header class="topbar">
      <div class="brand">
        <div class="brand-icon">A</div>
        <div>
          <div class="brand-title">${esc(appTitle)}</div>
          ${sess?.redirectUri ? `<div class="brand-sub">Redirect URI: <code>${esc(sess.redirectUri)}</code></div>` : ''}
        </div>
      </div>
      <div class="status-cluster">
        ${pgBadge}
        ${hierarchyBadge}
        ${authBadge}
      </div>
    </header>
    <nav class="tabs" role="tablist">
      <button class="tab ${state.activeTab === 'users' ? 'active' : ''}" data-tab="users">
        Usuários${state.dbStatus ? ` (${storageName()})` : ''} <span class="tab-count">${state.users.length}</span>
      </button>
      ${
        tabAllowed('oauth')
          ? `<button class="tab ${state.activeTab === 'oauth' ? 'active' : ''}" data-tab="oauth">
        Fluxo OAuth &amp; Tela de Redirecionamento
      </button>`
          : ''
      }
      ${
        canSeeSql()
          ? `<button class="tab ${state.activeTab === 'postgres' ? 'active' : ''}" data-tab="postgres">
        Configuração PostgreSQL &amp; SQL
      </button>`
          : ''
      }
    </nav>
  `;
}

function renderUsersTab(): string {
  const filtered = getFilteredUsers();
  const canContext = Boolean((state.hostCaps as any)?.updateModelContext);
  const canMessage = Boolean((state.hostCaps as any)?.message);
  const editable = canManageUsers();

  const createPanel =
    editable && state.showCreateForm
      ? `<form class="card form-grid" id="create-user-form">
         <div class="card-title-row">
           <strong>Cadastrar Novo Usuário no PostgreSQL</strong>
           <button type="button" class="btn btn-ghost btn-xs" data-action="toggle-create">Fechar</button>
         </div>
         <div class="grid-4">
           <div>
             <label>Nome</label>
             <input name="name" required placeholder="Ex: Beatriz Souza" />
           </div>
           <div>
             <label>E-mail</label>
             <input name="email" type="email" required placeholder="beatriz@empresa.dev" />
           </div>
           <div>
             <label>Papel (Role)</label>
             <select name="role">
               <option value="member">member</option>
               <option value="admin">admin</option>
               <option value="manager">manager</option>
               <option value="viewer">viewer</option>
             </select>
           </div>
           <div>
             <label>Senha OAuth 2.1 (opcional, mín. 10)</label>
             <input name="password" type="password" minlength="10" autocomplete="new-password" placeholder="Mínimo 10 caracteres" />
           </div>
         </div>
         <input type="hidden" name="provider" value="oauth2" />
         <div class="form-actions">
           <button type="submit" class="btn btn-primary btn-sm">Salvar Usuário no PostgreSQL</button>
         </div>
       </form>`
      : '';

  const targetPwUser =
    editable && state.passwordEditUserId
      ? state.users.find((u) => u.id === state.passwordEditUserId) ?? null
      : null;
  const passwordPanel = targetPwUser
    ? `<form class="card form-grid" id="set-password-form" data-pw-target="${esc(targetPwUser.id)}">
         <div class="card-title-row">
           <strong>Definir / Trocar Senha de Login — ${esc(targetPwUser.name)} (${esc(targetPwUser.email)})</strong>
           <button type="button" class="btn btn-ghost btn-xs" data-action="close-pw-form">Cancelar</button>
         </div>
         <div class="grid-2">
           <div>
             <label>Nova Senha OAuth 2.1 (mín. 10 caracteres, scrypt)</label>
             <input name="password" type="password" minlength="10" required autocomplete="new-password" placeholder="Digite a nova senha segura" />
           </div>
           <div class="form-actions" style="align-items:flex-end;">
             <button type="submit" class="btn btn-primary btn-sm">Salvar Nova Senha</button>
           </div>
         </div>
       </form>`
    : '';

  const rowsHtml =
    filtered.length === 0
      ? `<tr><td colspan="${editable ? 6 : 5}" class="empty-cell">Nenhum usuário encontrado para os filtros aplicados.</td></tr>`
      : filtered
          .map((u) => {
            const checked = state.selectedUserIds.has(u.id) ? 'checked' : '';
            const isCurrent = state.oauthSession?.user?.email === u.email;
            const hasPw = state.userIdsWithPassword.has(u.id);
            const pwPill = editable
              ? `<div class="meta-small"><span class="pill ${hasPw ? 'pill-ok' : 'pill-warn'}">${hasPw ? 'Senha ativa' : 'Sem senha'}</span></div>`
              : '';
            const roleCell = editable
              ? `<select class="inline-select" data-user-role="${esc(u.id)}">
                    <option value="admin" ${u.role === 'admin' ? 'selected' : ''}>admin</option>
                    <option value="manager" ${u.role === 'manager' ? 'selected' : ''}>manager</option>
                    <option value="member" ${u.role === 'member' ? 'selected' : ''}>member</option>
                    <option value="viewer" ${u.role === 'viewer' ? 'selected' : ''}>viewer</option>
                  </select>`
              : `<span class="badge-role">${esc(u.role)}</span>`;
            const statusCell = editable
              ? `<select class="inline-select status-${esc(u.status)}" data-user-status="${esc(u.id)}">
                    <option value="active" ${u.status === 'active' ? 'selected' : ''}>active</option>
                    <option value="pending" ${u.status === 'pending' ? 'selected' : ''}>pending</option>
                    <option value="suspended" ${u.status === 'suspended' ? 'selected' : ''}>suspended</option>
                  </select>`
              : `<span class="pill ${u.status === 'active' ? 'pill-ok' : 'pill-warn'}">${esc(u.status)}</span>`;
            const actionsCell = editable
              ? `<td class="col-actions">
                  <button class="btn btn-ghost btn-xs" data-pw-user="${esc(u.id)}" title="Definir ou trocar senha OAuth 2.1">Senha</button>
                  <button class="btn btn-danger btn-xs" data-delete-user="${esc(u.id)}" title="Remover do PostgreSQL">Excluir</button>
                </td>`
              : '';
            return `
              <tr class="${isCurrent ? 'row-highlight' : ''}">
                <td class="col-check">
                  <input type="checkbox" data-select-user="${esc(u.id)}" ${checked} />
                </td>
                <td>
                  <div class="user-cell">
                    <div class="avatar">${esc((u.name || u.email)[0]?.toUpperCase() || 'U')}</div>
                    <div>
                      <div class="user-name">
                        ${esc(u.name)}
                        ${isCurrent ? '<span class="mini-badge mini-ok">Sessão Atual</span>' : ''}
                      </div>
                      <div class="user-email">${esc(u.email)}</div>
                    </div>
                  </div>
                </td>
                <td>
                  <span class="provider-tag">${esc(u.provider)}</span>
                  <div class="meta-small">${tokenBadge(u.tokenStatus)}</div>
                  ${pwPill}
                </td>
                <td>${roleCell}</td>
                <td>
                  ${statusCell}
                  <div class="meta-small">Login: ${esc(fmtDate(u.lastLoginAt))}</div>
                </td>
                ${actionsCell}
              </tr>
            `;
          })
          .join('');

  const hostActions =
    canContext || canMessage
      ? `<div class="host-bar">
           <span class="host-bar-info">
             ${state.selectedUserIds.size > 0 ? `${state.selectedUserIds.size} selecionado(s)` : `${filtered.length} usuário(s) visíveis`}
           </span>
           <div class="host-bar-btns">
             ${canContext ? '<button class="btn btn-ghost btn-sm" data-action="attach-context">Anexar ao Contexto do Chat</button>' : ''}
             ${canMessage ? '<button class="btn btn-primary btn-sm" data-action="ask-audit">Pedir Auditoria ao Agente</button>' : ''}
           </div>
         </div>`
      : '';

  return `
    <div class="toolbar">
      <input class="search-input" id="search-input" placeholder="Buscar por nome ou e-mail..." value="${esc(state.search)}" />
      <select id="role-filter">
        <option value="">Todos os papéis</option>
        <option value="admin" ${state.roleFilter === 'admin' ? 'selected' : ''}>admin</option>
        <option value="manager" ${state.roleFilter === 'manager' ? 'selected' : ''}>manager</option>
        <option value="member" ${state.roleFilter === 'member' ? 'selected' : ''}>member</option>
        <option value="viewer" ${state.roleFilter === 'viewer' ? 'selected' : ''}>viewer</option>
      </select>
      <select id="status-filter">
        <option value="">Todos os status</option>
        <option value="active" ${state.statusFilter === 'active' ? 'selected' : ''}>active</option>
        <option value="pending" ${state.statusFilter === 'pending' ? 'selected' : ''}>pending</option>
        <option value="suspended" ${state.statusFilter === 'suspended' ? 'selected' : ''}>suspended</option>
      </select>
      ${editable ? '<button class="btn btn-primary btn-sm" data-action="toggle-create">+ Novo Usuário</button>' : ''}
      <button class="btn btn-ghost btn-sm" data-action="refresh-state">Atualizar</button>
    </div>

    ${createPanel}
    ${passwordPanel}

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th class="col-check"></th>
            <th>Usuário</th>
            <th>Provedor / Token</th>
            <th>Papel (Role)</th>
            <th>Status / Último Login</th>
            ${editable ? '<th class="col-actions">Ações</th>' : ''}
          </tr>
        </thead>
        <tbody>
          ${rowsHtml}
        </tbody>
      </table>
    </div>

    ${hostActions}
  `;
}

function renderOAuthTab(): string {
  const sess = state.oauthSession;
  const cfg = state.oauthConfig;
  const canOpenLink = Boolean((state.hostCaps as any)?.openLinks);
  const receipt = sess?.receipt;

  const browserFlowBox = `
    <div class="card">
      <div class="card-title-row">
        <div>
          <strong>1. Redirecionamento OAuth 2.0 no Navegador (PKCE S256)</strong>
          <div class="meta-small">Abre a tela de autorização e redireciona para <code>${esc(sess?.redirectUri || '')}</code></div>
        </div>
        <span class="pill ${sess?.status === 'authenticated' ? 'pill-ok' : sess?.status === 'pending' ? 'pill-warn' : 'pill-info'}">
          ${esc(sess?.status || 'idle')}
        </span>
      </div>

      <div class="code-box">
        <div><strong>redirect_uri:</strong> ${esc(sess?.redirectUri || '—')}</div>
        ${sess?.state ? `<div><strong>state:</strong> ${esc(sess.state)}</div>` : ''}
        ${sess?.codeChallenge ? `<div><strong>code_challenge (S256):</strong> ${esc(sess.codeChallenge)}</div>` : ''}
        ${sess?.authorizeStartUrl ? `<div><strong>authorize_url:</strong> ${esc(sess.authorizeStartUrl)}</div>` : ''}
      </div>

      <div class="btn-row">
        <button class="btn btn-primary btn-sm" data-action="start-external-oauth">
          ${canOpenLink ? 'Iniciar OAuth e Abrir Navegador →' : 'Gerar URL de Redirecionamento OAuth'}
        </button>
        ${sess?.status === 'pending' ? '<button class="btn btn-ghost btn-sm" data-action="poll-now">Verificar Callback Agora</button>' : ''}
      </div>
      ${sess?.status === 'pending' ? '<div class="pending-banner">Aguardando redirecionamento para <code>/oauth/callback</code>... (polling automático ativo)</div>' : ''}
    </div>
  `;

  let inlineScreenHtml = '';
  if (state.inlineRedirectStage === 'redirecting') {
    inlineScreenHtml = `
      <div class="redirect-screen redirecting">
        <div class="spinner"></div>
        <h3>Redirecionando para <code>/oauth/callback</code>...</h3>
        <p>Validando <code>state</code>, verificando desafio PKCE S256 e executando <code>INSERT ... ON CONFLICT (email) DO UPDATE</code> no ${esc(storageName())}.</p>
      </div>
    `;
  } else if (state.inlineRedirectStage === 'callback' && receipt) {
    const stepsHtml = receipt.steps
      .map(
        (s, i) => `
        <div class="r-step">
          <div class="r-num">${i + 1}</div>
          <div>
            <div class="r-title">${esc(s.label)}</div>
            <div class="r-detail">${esc(s.detail)}</div>
          </div>
        </div>`,
      )
      .join('');
    inlineScreenHtml = `
      <div class="redirect-screen success">
        <div class="card-title-row">
          <span class="pill pill-ok">✓ Tela de Redirecionamento OAuth 2.0 (/oauth/callback)</span>
          <button class="btn btn-ghost btn-xs" data-action="reset-inline-stage">Nova Autenticação</button>
        </div>
        <div class="receipt-user">
          <div class="avatar">${esc(receipt.user.name[0]?.toUpperCase() || 'U')}</div>
          <div>
            <div><strong>${esc(receipt.user.name)}</strong> · <span class="badge-role">${esc(receipt.user.role)}</span></div>
            <div class="meta-small">${esc(receipt.user.email)} · provider: ${esc(receipt.provider)} · ${tokenBadge(receipt.tokenStatus)} · gravado em ${esc(receipt.storageLabel)}</div>
          </div>
        </div>
        <div class="r-steps">${stepsHtml}</div>
        <pre class="sql-pre">${esc(receipt.sqlExecuted)}</pre>
        <div class="btn-row">
          <button class="btn btn-primary btn-sm" data-tab="users">Ver Usuário na Lista →</button>
        </div>
      </div>
    `;
  } else {
    inlineScreenHtml = `
      <form id="inline-oauth-form" class="form-grid">
        <div class="meta-small" style="margin-bottom:8px;">
          Simula o redirecionamento completo dentro do MCP App: Consentimento → <code>/oauth/callback?code=...&amp;state=...</code> → Upsert na tabela <code>oauth_users</code>.
        </div>
        <div class="preset-chips">
          <button type="button" class="chip" data-preset="ana">Ana Silva (admin · google)</button>
          <button type="button" class="chip" data-preset="carlos">Carlos Mendes (manager · github)</button>
          <button type="button" class="chip" data-preset="novo">Novo Dev OAuth (member · oauth2)</button>
        </div>
        <div class="grid-4">
          <div>
            <label>Nome</label>
            <input name="name" value="${esc(state.inlineConsentForm.name)}" required />
          </div>
          <div>
            <label>E-mail</label>
            <input name="email" type="email" value="${esc(state.inlineConsentForm.email)}" required />
          </div>
          <div>
            <label>Papel (Role)</label>
            <select name="role">
              <option value="admin" ${state.inlineConsentForm.role === 'admin' ? 'selected' : ''}>admin</option>
              <option value="manager" ${state.inlineConsentForm.role === 'manager' ? 'selected' : ''}>manager</option>
              <option value="member" ${state.inlineConsentForm.role === 'member' ? 'selected' : ''}>member</option>
              <option value="viewer" ${state.inlineConsentForm.role === 'viewer' ? 'selected' : ''}>viewer</option>
            </select>
          </div>
          <div>
            <label>Provedor</label>
            <select name="provider">
              <option value="google" ${state.inlineConsentForm.provider === 'google' ? 'selected' : ''}>google</option>
              <option value="github" ${state.inlineConsentForm.provider === 'github' ? 'selected' : ''}>github</option>
              <option value="oauth2" ${state.inlineConsentForm.provider === 'oauth2' ? 'selected' : ''}>oauth2</option>
            </select>
          </div>
        </div>
        <div class="form-actions">
          <button type="submit" class="btn btn-primary btn-sm">Autorizar e Abrir Tela de Redirecionamento →</button>
        </div>
      </form>
    `;
  }

  const providerConfigBox = cfg
    ? `<form id="oauth-config-form" class="card form-grid">
         <div class="card-title-row">
           <strong>3. Configuração do Provedor OAuth 2.0</strong>
           <div class="preset-chips">
             <button type="button" class="chip" data-oauth-preset="builtin">IdP Local (Pronto)</button>
             <button type="button" class="chip" data-oauth-preset="google">Google OAuth</button>
             <button type="button" class="chip" data-oauth-preset="github">GitHub OAuth</button>
           </div>
         </div>
         <div class="grid-2">
           <div>
             <label>Modo</label>
             <select name="mode">
               <option value="builtin_idp" ${cfg.mode === 'builtin_idp' ? 'selected' : ''}>Provedor OAuth 2.0 Integrado (Demo/Local)</option>
               <option value="external" ${cfg.mode === 'external' ? 'selected' : ''}>Provedor Externo (Google / GitHub / Keycloak)</option>
             </select>
           </div>
           <div>
             <label>Nome do Provedor</label>
             <input name="providerName" value="${esc(cfg.providerName)}" />
           </div>
           <div>
             <label>Client ID</label>
             <input name="clientId" value="${esc(cfg.clientId)}" />
           </div>
           <div>
             <label>Client Secret (opcional com PKCE)</label>
             <input name="clientSecret" type="password" value="" autocomplete="off" placeholder="em branco mantém o atual" />
             <label style="display:flex;align-items:center;gap:6px;margin-top:4px;font-weight:normal;font-size:12px;">
               <input name="clearClientSecret" type="checkbox" value="1" style="width:auto;" />
               Limpar Client Secret salvo
             </label>
           </div>
           <div>
             <label>Authorize URL</label>
             <input name="authorizeUrl" value="${esc(cfg.authorizeUrl)}" />
           </div>
           <div>
             <label>Token URL</label>
             <input name="tokenUrl" value="${esc(cfg.tokenUrl)}" />
           </div>
           <div>
             <label>UserInfo URL</label>
             <input name="userInfoUrl" value="${esc(cfg.userInfoUrl)}" />
           </div>
           <div>
             <label>Scopes</label>
             <input name="scopes" value="${esc(cfg.scopes)}" />
           </div>
         </div>
         <div class="form-actions">
           <button type="submit" class="btn btn-ghost btn-sm">Salvar Configuração OAuth</button>
         </div>
       </form>`
    : '';

  return `
    <div class="stack">
      ${browserFlowBox}
      <div class="card">
        <div class="card-title-row">
          <strong>2. Tela de Redirecionamento Integrada (Consentimento → /oauth/callback)</strong>
        </div>
        ${inlineScreenHtml}
      </div>
      ${providerConfigBox}
    </div>
  `;
}

function renderPostgresTab(): string {
  if (!canSeeSql()) {
    return `<div class="card"><strong>Acesso restrito</strong><div class="meta-small">A configuração PostgreSQL e o console SQL são exclusivos do papel admin.</div></div>`;
  }
  const db = state.dbStatus;
  const history = db?.sqlHistory ?? [];
  const logsHtml =
    history.length === 0
      ? `<div class="empty-cell">Nenhuma query registrada nesta sessão ainda.</div>`
      : history
          .map(
            (l) => `
          <div class="sql-log-item ${l.error ? 'sql-err' : ''}">
            <div class="sql-log-meta">
              <span>${esc(fmtDate(l.timestamp))}</span>
              <span>${esc(l.mode)}</span>
              <span>${l.durationMs} ms · ${l.rowCount} linha(s)</span>
            </div>
            <div class="sql-log-query">${esc(l.query)}</div>
            ${l.error ? `<div class="sql-log-error">Erro: ${esc(l.error)}</div>` : ''}
          </div>`,
          )
          .join('');

  const isProd = state.publicServiceState?.nodeEnv === 'production';
  const pgConfigSection = isProd
    ? `<div class="card">
         <div class="card-title-row">
           <div>
             <strong>Conexão PostgreSQL Interna (Travada em Produção)</strong>
             <div class="meta-small">Atual: <code>${esc(db?.maskedConnectionString || 'PostgreSQL Live')}</code></div>
           </div>
           <span class="pill pill-ok">Produção Blindada</span>
         </div>
         <div class="meta-small" style="margin-top:8px;">
           Em produção, o banco interno do Autum MCP é fixado por <code>DATABASE_URL</code> no servidor e não pode ser trocado nem reduzido a SQLite sandbox pelo painel. Para conectar e controlar um banco externo da cliente, utilize as ferramentas dedicadas <code>ext_db_configure</code>, <code>ext_db_list_tables</code>, <code>ext_db_describe_table</code>, <code>ext_db_query</code> e <code>ext_db_execute</code>.
         </div>
       </div>`
    : `<form id="pg-config-form" class="card form-grid">
        <div class="card-title-row">
          <div>
            <strong>Conexão PostgreSQL</strong>
            <div class="meta-small">Atual: <code>${esc(db?.maskedConnectionString || 'Sandbox SQL')}</code></div>
          </div>
          <span class="pill ${db?.mode === 'postgres_live' ? 'pill-ok' : 'pill-info'}">
            ${db?.mode === 'postgres_live' ? 'PostgreSQL Live' : 'Sandbox SQL'}
          </span>
        </div>
        <div>
          <label>DATABASE_URL (PostgreSQL)</label>
          <input id="pg-conn-input" name="connectionString" value="${esc(state.pgUrlDraft)}" placeholder="postgres://postgres:senha@localhost:5432/oauth_app" />
        </div>
        ${db?.lastError ? `<div class="pending-banner" style="border-color:rgba(239,68,68,0.4);color:#fca5a5;">Último erro PostgreSQL: ${esc(db.lastError)}</div>` : ''}
        <div class="btn-row">
          <button type="submit" class="btn btn-primary btn-sm">Testar &amp; Conectar PostgreSQL</button>
          <button type="button" class="btn btn-ghost btn-sm" data-action="use-sandbox">Usar PostgreSQL Sandbox Local</button>
        </div>
      </form>`;

  return `
    <div class="stack">
      ${pgConfigSection}

      <div class="card">
        <div class="card-title-row"><strong>Schema DDL (Tabela <code>oauth_users</code>)</strong></div>
        <pre class="sql-pre">${esc(db?.schemaDdl || '')}</pre>
      </div>

      <div class="card">
        <div class="card-title-row">
          <strong>Console de Queries SQL Executadas</strong>
          <button class="btn btn-ghost btn-xs" data-action="refresh-state">Atualizar Logs</button>
        </div>
        <div class="sql-logs">${logsHtml}</div>
      </div>
    </div>
  `;
}

function render(): void {
  const root = document.getElementById('app');
  if (!root) return;

  const toastHtml = state.toast
    ? `<div class="toast toast-${esc(state.toast.kind)}">${esc(state.toast.message)}</div>`
    : '';

  const bodyHtml =
    state.loading && state.users.length === 0
      ? `<div class="loading-box"><div class="spinner"></div><div>Conectando ao servidor MCP PostgreSQL &amp; OAuth 2.0...</div></div>`
      : state.activeTab === 'users'
        ? renderUsersTab()
        : state.activeTab === 'oauth'
          ? renderOAuthTab()
          : renderPostgresTab();

  root.innerHTML = `
    <div class="shell">
      ${renderTopBar()}
      ${toastHtml}
      <main class="content">
        ${bodyHtml}
      </main>
    </div>
  `;

  bindEvents();
}

function bindEvents(): void {
  document.querySelectorAll('[data-tab]').forEach((el) => {
    el.addEventListener('click', () => {
      const tab = (el as HTMLElement).dataset.tab as 'users' | 'oauth' | 'postgres';
      if (tab) {
        setTab(tab);
        render();
      }
    });
  });

  document.querySelectorAll('[data-action]').forEach((el) => {
    el.addEventListener('click', async () => {
      const action = (el as HTMLElement).dataset.action;
      if (action === 'go-oauth-login') {
        state.activeTab = 'oauth';
        render();
      } else if (action === 'oauth-logout') {
        await callServer('app_logout_oauth');
        state.inlineRedirectStage = 'consent';
        render();
      } else if (action === 'toggle-create') {
        state.showCreateForm = !state.showCreateForm;
        state.passwordEditUserId = null;
        render();
      } else if (action === 'close-pw-form') {
        state.passwordEditUserId = null;
        render();
      } else if (action === 'refresh-state') {
        await callServer('app_get_state');
        render();
      } else if (action === 'start-external-oauth') {
        const data = await callServer('app_start_oauth');
        const url = data?.oauthSession?.authorizeStartUrl;
        if (url && data?.oauthSession?.sessionId) {
          startPolling(data.oauthSession.sessionId);
          if ((state.hostCaps as any)?.openLinks) {
            try {
              await app.openLink({ url });
              showToast('info', 'Navegador aberto. Conclua o login na tela de redirecionamento.');
            } catch {
              showToast('info', `Abra a URL no navegador: ${url}`);
            }
          } else {
            showToast('info', `URL gerada: ${url}`);
          }
        }
        render();
      } else if (action === 'poll-now') {
        if (state.oauthSession?.sessionId) {
          await callServer('app_poll_oauth', { sessionId: state.oauthSession.sessionId });
          render();
        }
      } else if (action === 'reset-inline-stage') {
        state.inlineRedirectStage = 'consent';
        render();
      } else if (action === 'use-sandbox') {
        await callServer('app_configure_postgres', { connectionString: '', useSandbox: true });
        render();
      } else if (action === 'attach-context') {
        const targetUsers =
          state.selectedUserIds.size > 0
            ? state.users.filter((u) => state.selectedUserIds.has(u.id))
            : getFilteredUsers();
        const summary = targetUsers
          .map((u) => `- ${u.name} <${u.email}> | role=${u.role} | status=${u.status} | provider=${u.provider}`)
          .join('\n');
        await app.updateModelContext({
          content: [
            {
              type: 'text',
              text: `Lista de usuários PostgreSQL (${targetUsers.length} registro(s), modo=${state.dbStatus?.mode || 'sandbox'}):\n${summary}`,
            },
          ],
        });
        showToast('ok', 'Usuários anexados ao contexto da próxima mensagem!');
      } else if (action === 'ask-audit') {
        const total = state.users.length;
        const admins = state.users.filter((u) => u.role === 'admin').length;
        await app.sendMessage({
          role: 'user',
          content: [
            {
              type: 'text',
              text: `Analise a lista de ${total} usuários no PostgreSQL (${admins} admins) e sugira melhorias de segurança OAuth 2.0 e controle de acesso (RBAC).`,
            },
          ],
        });
        showToast('ok', 'Solicitação de auditoria enviada para a conversa!');
      }
    });
  });

  const searchInput = document.getElementById('search-input') as HTMLInputElement | null;
  searchInput?.addEventListener('input', () => {
    const pos = searchInput.selectionStart ?? searchInput.value.length;
    state.search = searchInput.value;
    render();
    const nextInput = document.getElementById('search-input') as HTMLInputElement | null;
    if (nextInput) {
      nextInput.focus();
      nextInput.setSelectionRange(pos, pos);
    }
  });

  const roleFilter = document.getElementById('role-filter') as HTMLSelectElement | null;
  roleFilter?.addEventListener('change', () => {
    state.roleFilter = roleFilter.value;
    render();
  });

  const statusFilter = document.getElementById('status-filter') as HTMLSelectElement | null;
  statusFilter?.addEventListener('change', () => {
    state.statusFilter = statusFilter.value;
    render();
  });

  document.querySelectorAll('[data-select-user]').forEach((el) => {
    el.addEventListener('change', () => {
      const id = (el as HTMLInputElement).dataset.selectUser!;
      if ((el as HTMLInputElement).checked) state.selectedUserIds.add(id);
      else state.selectedUserIds.delete(id);
      render();
    });
  });

  document.querySelectorAll('[data-user-role]').forEach((el) => {
    el.addEventListener('change', async () => {
      const select = el as HTMLSelectElement;
      const id = select.dataset.userRole!;
      await callServer('app_update_user', { id, role: select.value });
      render();
    });
  });

  document.querySelectorAll('[data-user-status]').forEach((el) => {
    el.addEventListener('change', async () => {
      const select = el as HTMLSelectElement;
      const id = select.dataset.userStatus!;
      await callServer('app_update_user', { id, status: select.value });
      render();
    });
  });

  document.querySelectorAll('[data-pw-user]').forEach((el) => {
    el.addEventListener('click', () => {
      const id = (el as HTMLElement).dataset.pwUser!;
      state.passwordEditUserId = state.passwordEditUserId === id ? null : id;
      state.showCreateForm = false;
      render();
    });
  });

  document.querySelectorAll('[data-delete-user]').forEach((el) => {
    el.addEventListener('click', async () => {
      const id = (el as HTMLElement).dataset.deleteUser!;
      await callServer('app_delete_user', { id });
      state.selectedUserIds.delete(id);
      render();
    });
  });

  const createForm = document.getElementById('create-user-form') as HTMLFormElement | null;
  createForm?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(createForm);
    const pw = String(fd.get('password') || '').trim();
    await callServer('app_create_user', {
      name: String(fd.get('name') || ''),
      email: String(fd.get('email') || ''),
      role: String(fd.get('role') || 'member'),
      provider: String(fd.get('provider') || 'oauth2'),
      ...(pw ? { password: pw } : {}),
    });
    state.showCreateForm = false;
    render();
  });

  const pwForm = document.getElementById('set-password-form') as HTMLFormElement | null;
  pwForm?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const id = pwForm.dataset.pwTarget || '';
    const fd = new FormData(pwForm);
    const pw = String(fd.get('password') || '');
    if (id && pw) {
      await callServer('app_set_user_password', { id, password: pw });
      state.passwordEditUserId = null;
      render();
    }
  });

  document.querySelectorAll('[data-preset]').forEach((el) => {
    el.addEventListener('click', () => {
      const p = (el as HTMLElement).dataset.preset;
      if (p === 'ana') {
        state.inlineConsentForm = { name: 'Ana Silva', email: 'ana.silva@empresa.dev', role: 'admin', provider: 'google' };
      } else if (p === 'carlos') {
        state.inlineConsentForm = { name: 'Carlos Mendes', email: 'carlos.mendes@empresa.dev', role: 'manager', provider: 'github' };
      } else {
        state.inlineConsentForm = { name: 'Novo Dev OAuth', email: 'dev.oauth@empresa.dev', role: 'member', provider: 'oauth2' };
      }
      render();
    });
  });

  const inlineForm = document.getElementById('inline-oauth-form') as HTMLFormElement | null;
  inlineForm?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(inlineForm);
    const name = String(fd.get('name') || '');
    const email = String(fd.get('email') || '');
    const role = String(fd.get('role') || 'member') as 'admin' | 'manager' | 'member' | 'viewer';
    const provider = String(fd.get('provider') || 'oauth2');
    state.inlineConsentForm = { name, email, role, provider };
    state.inlineRedirectStage = 'redirecting';
    render();
    await new Promise((r) => window.setTimeout(r, 450));
    const data = await callServer('app_complete_inline_oauth', {
      sessionId: state.oauthSession?.sessionId,
      name,
      email,
      role,
      provider,
    });
    if (data?.oauthSession?.receipt) {
      state.inlineRedirectStage = 'callback';
    } else {
      state.inlineRedirectStage = 'consent';
    }
    render();
  });

  document.querySelectorAll('[data-oauth-preset]').forEach((el) => {
    el.addEventListener('click', async () => {
      const kind = (el as HTMLElement).dataset.oauthPreset;
      if (kind === 'builtin') {
        await callServer('app_save_oauth_config', {
          mode: 'builtin_idp',
          providerName: 'Antigravity OAuth 2.0 IdP',
          scopes: 'openid profile email',
        });
      } else if (kind === 'google') {
        await callServer('app_save_oauth_config', {
          mode: 'external',
          providerName: 'Google OAuth 2.0',
          authorizeUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
          tokenUrl: 'https://oauth2.googleapis.com/token',
          userInfoUrl: 'https://openidconnect.googleapis.com/v1/userinfo',
          scopes: 'openid profile email',
        });
      } else if (kind === 'github') {
        await callServer('app_save_oauth_config', {
          mode: 'external',
          providerName: 'GitHub OAuth 2.0',
          authorizeUrl: 'https://github.com/login/oauth/authorize',
          tokenUrl: 'https://github.com/login/oauth/access_token',
          userInfoUrl: 'https://api.github.com/user',
          scopes: 'read:user user:email',
        });
      }
      render();
    });
  });

  const oauthCfgForm = document.getElementById('oauth-config-form') as HTMLFormElement | null;
  oauthCfgForm?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(oauthCfgForm);
    await callServer('app_save_oauth_config', {
      mode: String(fd.get('mode') || 'builtin_idp'),
      providerName: String(fd.get('providerName') || ''),
      clientId: String(fd.get('clientId') || ''),
      clientSecret: String(fd.get('clientSecret') || ''),
      clearClientSecret: Boolean(fd.get('clearClientSecret')),
      authorizeUrl: String(fd.get('authorizeUrl') || ''),
      tokenUrl: String(fd.get('tokenUrl') || ''),
      userInfoUrl: String(fd.get('userInfoUrl') || ''),
      scopes: String(fd.get('scopes') || ''),
    });
    render();
  });

  const pgForm = document.getElementById('pg-config-form') as HTMLFormElement | null;
  const pgInput = document.getElementById('pg-conn-input') as HTMLInputElement | null;
  pgInput?.addEventListener('input', () => {
    state.pgUrlDraft = pgInput.value;
  });
  pgForm?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(pgForm);
    const connectionString = String(fd.get('connectionString') || '');
    state.pgUrlDraft = connectionString;
    await callServer('app_configure_postgres', {
      connectionString,
      useSandbox: false,
    });
    render();
  });
}

async function boot(): Promise<void> {
  render();
  try {
    await app.connect();
    state.connected = true;
    state.hostCaps = (app.getHostCapabilities() || {}) as Record<string, unknown>;
    syncHostTheme(app.getHostContext());
    if (state.users.length === 0) {
      await callServer('app_get_state');
    }
    state.loading = false;
    render();
  } catch (err) {
    state.loading = false;
    showToast('err', err instanceof Error ? err.message : String(err));
    render();
  }
}

void boot();
