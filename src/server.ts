import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { createAuditLogger } from './core/audit.ts';
import {
  canCallTool,
  createAuthConfig,
  createAuthServer,
  createToolCallGuard,
  type AuthServer,
} from './core/auth.ts';
import { loadAppConfig } from './core/config.ts';
import {
  EXTERNAL_DB_TOOLS,
  createExternalDbManager,
  isExternalDbTool,
} from './core/external-db.ts';
import {
  HIERARCHY_TOOLS,
  McpToolError,
  getHierarchy,
  handleHierarchyToolCall,
  isHierarchyTool,
  type CallerContext,
} from './core/hierarchy.ts';
import { createMcpRouter } from './core/mcp-router.ts';
import { ConvertedResourceMemoryStore } from './core/resource-converter.ts';
import { buildPublicServiceState, sanitizePublicPayload, toSanitizedUserView } from './core/state.ts';
import {
  JSON_RPC_ERRORS,
  McpRpcException,
  type AuthUserContext,
  type McpClientModule,
  type McpResourceDefinition,
  type McpResourceReadResult,
  type McpToolCallResult,
  type McpToolDefinition,
} from './core/types.ts';
import {
  configurePostgres,
  createDbAuditStore,
  createDbAuthStore,
  createDbExternalDbStore,
  createDbHierarchyStore,
  createUser,
  deleteUser,
  getActiveConnectionString,
  getDbStatus,
  getStorageLabel,
  initDatabase,
  listUserIdsWithPassword,
  listUsers,
  setUserPassword,
  setUserPasswordById,
  updateUser,
  type UserRole,
  type UserStatus,
} from './db.ts';
import { createAutumModule } from './modules/autum/index.ts';
import { createTemplateModule } from './modules/template/index.ts';
import {
  completeInlineOAuth,
  getCurrentOAuthSession,
  getOAuthConfig,
  getOAuthSessionById,
  logoutOAuthSession,
  saveOAuthConfig,
  setCoreAuthAndMcp,
  startOAuthHttpServer,
  startOAuthSession,
  stopOAuthHttpServer,
} from './oauth-server.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_URI = 'ui://oauth-pg-users/app.html';
const APP_MIME_TYPE = 'text/html;profile=mcp-app';

function parseDataDirArg(): string {
  for (const arg of process.argv.slice(2)) {
    if (arg.startsWith('--data_dir=')) {
      return arg.slice('--data_dir='.length);
    }
  }
  return process.env.PLUGIN_DATA || path.resolve(__dirname, '../.data');
}

function getAppHtmlPath(): string {
  return process.env.OAUTH_PG_APP_HTML || path.resolve(__dirname, '../dist/app.html');
}

function makeCoreToolDefinitions(appTitle: string): McpToolDefinition[] {
  const inlineUiMeta = {
    ui: {
      resourceUri: APP_URI,
      visibility: ['model', 'app'],
    },
  };

  const paneUiMeta = {
    ui: {
      resourceUri: APP_URI,
      visibility: ['model', 'app'],
    },
    'com.google.antigravity/ui': {
      entrypoints: [
        { type: 'aux_pane', title: 'OAuth & Postgres Users' },
        { type: 'global', title: 'OAuth & Postgres Users' },
      ],
    },
  };

  const appOnlyMeta = {
    ui: {
      visibility: ['app'],
    },
  };

  const coreTools: McpToolDefinition[] = [
    {
      name: 'open_oauth_user_manager',
      title: 'OAuth & PostgreSQL Users',
      description: `Abre o painel interativo (${appTitle}) de gerenciamento de usuários PostgreSQL com autenticação OAuth e redirecionamento (/oauth/callback). Todos os argumentos são opcionais.`,
      inputSchema: {
        type: 'object',
        properties: {
          tab: {
            type: 'string',
            enum: ['users', 'oauth', 'postgres'],
            description: 'Aba inicial a exibir no aplicativo.',
          },
          search: { type: 'string', description: 'Filtro opcional de busca por nome ou e-mail.' },
          role: {
            type: 'string',
            enum: ['admin', 'manager', 'member', 'viewer'],
            description: 'Filtro opcional por papel do usuário.',
          },
        },
        additionalProperties: false,
      },
      _meta: paneUiMeta,
    },
    {
      name: 'manage_postgres_users',
      title: 'Gerenciar Usuários PostgreSQL',
      description:
        'Lista, filtra, cria, atualiza ou remove usuários na tabela oauth_users do PostgreSQL e renderiza a interface visual do app.',
      inputSchema: {
        type: 'object',
        properties: {
          action: {
            type: 'string',
            enum: ['list', 'create', 'update', 'delete', 'set_password'],
            description: 'Operação a executar (padrão: list).',
          },
          id: { type: 'string', description: 'ID do usuário (para update, delete ou set_password).' },
          name: { type: 'string', description: 'Nome completo (para create ou update).' },
          email: { type: 'string', description: 'E-mail (para create ou set_password).' },
          password: {
            type: 'string',
            description: 'Senha de login OAuth 2.1 (mín. 10 caracteres; cifrada com scrypt, nunca retornada).',
          },
          role: {
            type: 'string',
            enum: ['admin', 'manager', 'member', 'viewer'],
            description: 'Papel RBAC do usuário.',
          },
          status: {
            type: 'string',
            enum: ['active', 'pending', 'suspended'],
            description: 'Status da conta.',
          },
          provider: { type: 'string', description: 'Provedor OAuth.' },
          search: { type: 'string', description: 'Busca por nome ou e-mail (para list).' },
        },
        additionalProperties: false,
      },
      _meta: inlineUiMeta,
    },
    {
      name: 'start_oauth_login',
      title: 'Iniciar Login OAuth 2.0 (Redirect)',
      description:
        'Inicia uma nova sessão OAuth 2.0 com PKCE S256 e abre o aplicativo na tela de redirecionamento (/oauth/callback) com a URL de autorização pronta.',
      inputSchema: {
        type: 'object',
        properties: {
          providerName: { type: 'string', description: 'Nome opcional do provedor OAuth.' },
          scopes: { type: 'string', description: 'Escopos OAuth opcionais.' },
        },
        additionalProperties: false,
      },
      _meta: inlineUiMeta,
    },
    {
      name: 'app_get_state',
      title: 'Obter estado completo do App',
      description: 'Retorna usuários, sessão OAuth e status do PostgreSQL para a UI.',
      inputSchema: { type: 'object', properties: {}, additionalProperties: false },
      _meta: appOnlyMeta,
    },
    {
      name: 'app_start_oauth',
      title: 'Iniciar sessão OAuth 2.0',
      description: 'Gera state e desafio PKCE S256 para autenticação OAuth 2.0.',
      inputSchema: { type: 'object', properties: {}, additionalProperties: false },
      _meta: appOnlyMeta,
    },
    {
      name: 'app_poll_oauth',
      title: 'Consultar status do callback OAuth',
      description: 'Verifica se o redirecionamento /oauth/callback já concluiu.',
      inputSchema: {
        type: 'object',
        properties: {
          sessionId: { type: 'string' },
        },
        additionalProperties: false,
      },
      _meta: appOnlyMeta,
    },
    {
      name: 'app_complete_inline_oauth',
      title: 'Concluir redirecionamento OAuth inline',
      description: 'Executa a troca PKCE e upsert no PostgreSQL a partir da tela de redirecionamento.',
      inputSchema: {
        type: 'object',
        properties: {
          sessionId: { type: 'string' },
          email: { type: 'string' },
          name: { type: 'string' },
          role: { type: 'string', enum: ['admin', 'manager', 'member', 'viewer'] },
          provider: { type: 'string' },
          scopes: { type: 'string' },
        },
        required: ['email', 'name'],
        additionalProperties: false,
      },
      _meta: appOnlyMeta,
    },
    {
      name: 'app_logout_oauth',
      title: 'Encerrar sessão OAuth',
      description: 'Limpa a sessão OAuth 2.0 ativa.',
      inputSchema: { type: 'object', properties: {}, additionalProperties: false },
      _meta: appOnlyMeta,
    },
    {
      name: 'app_save_oauth_config',
      title: 'Salvar configuração OAuth',
      description: 'Atualiza as configurações do provedor OAuth 2.0.',
      inputSchema: {
        type: 'object',
        properties: {
          mode: { type: 'string', enum: ['builtin_idp', 'external'] },
          providerName: { type: 'string' },
          authorizeUrl: { type: 'string' },
          tokenUrl: { type: 'string' },
          userInfoUrl: { type: 'string' },
          clientId: { type: 'string' },
          clientSecret: { type: 'string' },
          clearClientSecret: { type: 'boolean' },
          scopes: { type: 'string' },
        },
        additionalProperties: false,
      },
      _meta: appOnlyMeta,
    },
    {
      name: 'app_configure_postgres',
      title: 'Configurar conexão PostgreSQL',
      description: 'Testa e salva a string de conexão PostgreSQL ou ativa o sandbox local.',
      inputSchema: {
        type: 'object',
        properties: {
          connectionString: { type: 'string' },
          useSandbox: { type: 'boolean' },
        },
        additionalProperties: false,
      },
      _meta: appOnlyMeta,
    },
    {
      name: 'app_create_user',
      title: 'Criar usuário no PostgreSQL',
      description: 'Insere um novo registro em oauth_users.',
      inputSchema: {
        type: 'object',
        properties: {
          email: { type: 'string' },
          name: { type: 'string' },
          role: { type: 'string', enum: ['admin', 'manager', 'member', 'viewer'] },
          status: { type: 'string', enum: ['active', 'pending', 'suspended'] },
          provider: { type: 'string' },
          password: { type: 'string' },
        },
        required: ['email', 'name'],
        additionalProperties: false,
      },
      _meta: appOnlyMeta,
    },
    {
      name: 'app_update_user',
      title: 'Atualizar usuário no PostgreSQL',
      description: 'Atualiza nome, role ou status de um usuário em oauth_users.',
      inputSchema: {
        type: 'object',
        properties: {
          id: { type: 'string' },
          name: { type: 'string' },
          role: { type: 'string', enum: ['admin', 'manager', 'member', 'viewer'] },
          status: { type: 'string', enum: ['active', 'pending', 'suspended'] },
          password: { type: 'string' },
        },
        required: ['id'],
        additionalProperties: false,
      },
      _meta: appOnlyMeta,
    },
    {
      name: 'app_set_user_password',
      title: 'Definir ou trocar senha de usuário no PostgreSQL',
      description: 'Define ou substitui a senha OAuth 2.1 (scrypt, mín. 10 caracteres) de um usuário em oauth_users.',
      inputSchema: {
        type: 'object',
        properties: {
          id: { type: 'string' },
          password: { type: 'string' },
        },
        required: ['id', 'password'],
        additionalProperties: false,
      },
      _meta: appOnlyMeta,
    },
    {
      name: 'app_delete_user',
      title: 'Excluir usuário no PostgreSQL',
      description: 'Remove um usuário da tabela oauth_users.',
      inputSchema: {
        type: 'object',
        properties: {
          id: { type: 'string' },
        },
        required: ['id'],
        additionalProperties: false,
      },
      _meta: appOnlyMeta,
    },
  ];

  for (const hTool of HIERARCHY_TOOLS) {
    coreTools.push({
      name: hTool.name,
      description: hTool.description,
      inputSchema: hTool.inputSchema as unknown as McpToolDefinition['inputSchema'],
    });
  }

  for (const extTool of EXTERNAL_DB_TOOLS) {
    coreTools.push(extTool);
  }

  return coreTools;
}

function sendJsonRpc(msg: Record<string, unknown>): void {
  process.stdout.write(JSON.stringify(msg) + '\n');
}

async function main(): Promise<void> {
  const dataDir = parseDataDirArg();
  const httpOnly = process.argv.includes('--http-only');
  const appConfig = loadAppConfig({ defaultDataDir: dataDir });

  await initDatabase(appConfig.dataDir);

  const resourceStore = new ConvertedResourceMemoryStore();
  const activeModules: McpClientModule[] =
    appConfig.mcpModule === 'none'
      ? []
      : appConfig.mcpModule === 'template'
        ? [createTemplateModule(appConfig.mcpServiceName)]
        : [createAutumModule({ resourceStore })];

  const auditLogger = createAuditLogger(createDbAuditStore(), {
    onError: (msg) => console.error(msg),
  });
  const hierarchyStore = createDbHierarchyStore();
  const authStore = createDbAuthStore();
  const externalDbManager = createExternalDbManager({
    store: createDbExternalDbStore(),
    dataDir: appConfig.dataDir,
    getInternalDatabaseUrls: () => [appConfig.databaseUrl, getActiveConnectionString()],
  });
  const guard = createToolCallGuard();

  const jwtSecret =
    appConfig.jwtSigningSecret && appConfig.jwtSigningSecret.length >= 32
      ? appConfig.jwtSigningSecret
      : crypto.randomBytes(36).toString('base64url');

  const buildAuthServerForIssuer = (issuerBaseUrl: string): AuthServer => {
    const authCfg = createAuthConfig({
      issuer: issuerBaseUrl,
      jwtSigningSecret: jwtSecret,
      nodeEnv: appConfig.nodeEnv,
      scopesSupported: ['mcp', 'openid', 'profile', 'email'],
    });
    return createAuthServer(authCfg, authStore);
  };

  const authServer = buildAuthServerForIssuer(appConfig.mcpPublicBaseUrl);

  /** Sessão OAuth do painel: usuários da sessão e do recibo projetados; o resto passa pelo sanitizador. */
  function toPublicOAuthSession(session: ReturnType<typeof getCurrentOAuthSession>) {
    const { user, receipt, ...rest } = session;
    let publicReceipt;
    if (receipt) {
      const { user: receiptUser, ...receiptRest } = receipt;
      publicReceipt = { ...sanitizePublicPayload(receiptRest), user: toSanitizedUserView(receiptUser) };
    }
    return {
      ...sanitizePublicPayload(rest),
      user: user ? toSanitizedUserView(user) : undefined,
      receipt: publicReceipt,
    };
  }

  async function buildStatePayload(opts?: {
    activeTab?: 'users' | 'oauth' | 'postgres';
    filter?: { search?: string; role?: string; status?: string };
    notice?: string;
    sessionId?: string;
    viewerRole?: AuthUserContext['role'] | null;
  }) {
    const [rawUsers, dbStatus] = await Promise.all([
      listUsers(opts?.filter),
      getDbStatus(),
    ]);
    // 6.b: cada usuário sai por lista fechada de campos (state.ts), nunca a linha do banco.
    const users = rawUsers.map(toSanitizedUserView);
    // Status A > B real (o que configure_hierarchy gravou), sem apiKey: sanitizePublicPayload remove a chave.
    const hierarchyStatus = await getHierarchy({ store: hierarchyStore })
      .then((h) => sanitizePublicPayload(h))
      .catch(() => null);
    const viewerRole = opts?.viewerRole ?? 'admin';
    // Um só status A > B no payload: o do hierarchyStore (acima). A intenção do .env (MODEL_A/B_*) sai daqui
    // para o painel não receber dois "ready" que podem divergir.
    const { hierarchy: _envHierarchyIntent, ...publicServiceState } = buildPublicServiceState(appConfig, viewerRole);
    const sqlAdminAllowed = publicServiceState.sqlAdminAllowed;
    const userAdminAllowed = publicServiceState.userAdminAllowed;
    // Painel OAuth legado: a sessão é global do servidor e a config é do provedor. Só vai para quem
    // pode operá-lo pela tabela RBAC; para os demais, null (a aba some no painel).
    const oauthPanelAllowed = canCallTool(viewerRole, 'app_start_oauth');
    const oauthSession = oauthPanelAllowed
      ? toPublicOAuthSession(opts?.sessionId ? getOAuthSessionById(opts.sessionId) : getCurrentOAuthSession())
      : null;
    const oauthConfig = oauthPanelAllowed ? sanitizePublicPayload(getOAuthConfig()) : null;
    const userIdsWithPassword = userAdminAllowed ? await listUserIdsWithPassword() : undefined;

    return {
      activeTab:
        (opts?.activeTab === 'postgres' && !sqlAdminAllowed) || (opts?.activeTab === 'oauth' && !oauthPanelAllowed)
          ? 'users'
          : opts?.activeTab,
      users,
      ...(userIdsWithPassword ? { userIdsWithPassword } : {}),
      oauthSession,
      oauthConfig,
      // Conexão, DDL e histórico SQL só para admin (5.b); demais papéis recebem só o modo e a contagem.
      dbStatus: sqlAdminAllowed
        ? dbStatus
        : { mode: dbStatus.mode, connected: dbStatus.connected, userCount: dbStatus.userCount },
      hierarchyStatus,
      publicServiceState,
      notice: opts?.notice,
    };
  }

  const coreResources = (): McpResourceDefinition[] => [
    {
      uri: APP_URI,
      name: 'OAuth & PostgreSQL Users App',
      title: 'OAuth & PostgreSQL Users App',
      description:
        'MCP App com fluxo OAuth 2.1, tela de redirecionamento e lista de usuários PostgreSQL.',
      mimeType: APP_MIME_TYPE,
      _meta: {
        ui: { prefersBorder: false },
      },
    },
  ];

  const handleCoreResourceRead = async (uri: string): Promise<McpResourceReadResult | null> => {
    if (uri !== APP_URI) return null;
    const html = fs.readFileSync(getAppHtmlPath(), 'utf8');
    return {
      contents: [
        {
          uri: APP_URI,
          mimeType: APP_MIME_TYPE,
          text: html,
          _meta: {
            ui: { prefersBorder: false },
          },
        },
      ],
    };
  };

  const handleCoreToolCall = async (
    name: string,
    args: Record<string, unknown>,
    authUser?: AuthUserContext | null,
  ): Promise<McpToolCallResult | null> => {
    if (isHierarchyTool(name)) {
      const caller: CallerContext = {
        userId: authUser?.id || 'anonymous',
        email: authUser?.email,
        role: authUser?.role || 'viewer',
      };
      try {
        const res = await handleHierarchyToolCall(name, args, caller, { store: hierarchyStore });
        return {
          content: res.content,
          structuredContent: res.structuredContent as Record<string, unknown>,
        };
      } catch (err) {
        if (err instanceof McpToolError) {
          throw new McpRpcException(err.code, err.message);
        }
        throw err;
      }
    }

    if (isExternalDbTool(name)) {
      return externalDbManager.handleToolCall(name, args, authUser);
    }

    switch (name) {
      case 'open_oauth_user_manager': {
        const tab = (args.tab as 'users' | 'oauth' | 'postgres' | undefined) || 'users';
        const payload = await buildStatePayload({
          activeTab: tab,
          viewerRole: authUser?.role ?? 'admin',
          filter: {
            search: typeof args.search === 'string' ? args.search : undefined,
            role: typeof args.role === 'string' ? args.role : undefined,
          },
        });
        return {
          content: [
            {
              type: 'text',
              text: `Painel OAuth 2.0 & PostgreSQL aberto (${payload.users.length} usuário(s), modo=${payload.dbStatus.mode}${payload.oauthSession ? `, redirect_uri=${payload.oauthSession.redirectUri}` : ''}).`,
            },
          ],
          structuredContent: payload,
        };
      }

      case 'manage_postgres_users': {
        const action = String(args.action || 'list');
        if (!['list', 'create', 'update', 'delete', 'set_password'].includes(action)) {
          throw new Error(`Ação inválida em manage_postgres_users: ${action}`);
        }
        let notice = '';
        if (action === 'create') {
          const rawPass = typeof args.password === 'string' && args.password.length > 0 ? args.password : undefined;
          const created = await createUser({
            email: String(args.email || ''),
            name: String(args.name || ''),
            role: (args.role as UserRole) || 'member',
            status: (args.status as UserStatus) || 'active',
            provider: typeof args.provider === 'string' ? args.provider : 'oauth2',
            password: rawPass,
          });
          notice = `Usuário ${created.email} criado no ${getStorageLabel()}${rawPass ? ' (com senha ativa)' : ''}.`;
        } else if (action === 'update') {
          const id = String(args.id || '');
          const updated = await updateUser(id, {
            name: typeof args.name === 'string' ? args.name : undefined,
            role: args.role as UserRole | undefined,
            status: args.status as UserStatus | undefined,
          });
          const rawPass = typeof args.password === 'string' && args.password.length > 0 ? args.password : undefined;
          if (rawPass) {
            await setUserPasswordById(id, rawPass);
          }
          notice = `Usuário ${updated.email} atualizado (${updated.role} / ${updated.status})${rawPass ? ' e senha atualizada' : ''}.`;
        } else if (action === 'set_password') {
          const rawPass = typeof args.password === 'string' ? args.password : '';
          const id = typeof args.id === 'string' ? args.id.trim() : '';
          const email = typeof args.email === 'string' ? args.email.trim() : '';
          if (id) {
            const target = await setUserPasswordById(id, rawPass);
            notice = `Senha atualizada para ${target.email}.`;
          } else if (email) {
            await setUserPassword(email, rawPass);
            notice = `Senha atualizada para ${email.toLowerCase()}.`;
          } else {
            throw new Error('Informe id ou email para definir/trocar a senha do usuário.');
          }
        } else if (action === 'delete') {
          const res = await deleteUser(String(args.id || ''));
          notice = `Usuário ${res.deletedId} removido.`;
        }

        const payload = await buildStatePayload({
          activeTab: 'users',
          viewerRole: authUser?.role ?? 'admin',
          filter:
            action === 'list'
              ? {
                  search: typeof args.search === 'string' ? args.search : undefined,
                  role: typeof args.role === 'string' ? args.role : undefined,
                  status: typeof args.status === 'string' ? args.status : undefined,
                }
              : undefined,
          notice: notice || undefined,
        });

        const summaryLines = payload.users
          .map((u) => `- ${u.name} <${u.email}> [${u.role}/${u.status}] (${u.provider})`)
          .join('\n');

        return {
          content: [
            {
              type: 'text',
              text: `${notice ? notice + '\n\n' : ''}Usuários (${payload.users.length}) [modo=${payload.dbStatus.mode}]:\n${summaryLines}`,
            },
          ],
          structuredContent: payload,
        };
      }

      case 'start_oauth_login': {
        if (typeof args.providerName === 'string' || typeof args.scopes === 'string') {
          saveOAuthConfig({
            providerName: typeof args.providerName === 'string' ? args.providerName : undefined,
            scopes: typeof args.scopes === 'string' ? args.scopes : undefined,
          });
        }
        const session = startOAuthSession();
        const payload = await buildStatePayload({
          activeTab: 'oauth',
          sessionId: session.sessionId,
          viewerRole: authUser?.role ?? 'admin',
          notice: `Sessão OAuth 2.0 iniciada. Redirecionamento configurado para ${session.redirectUri}`,
        });
        return {
          content: [
            {
              type: 'text',
              text: `Fluxo OAuth 2.0 iniciado!\nURL de autorização: ${session.authorizeStartUrl}\nTela de redirecionamento (callback): ${session.redirectUri}`,
            },
          ],
          structuredContent: payload,
        };
      }

      case 'app_get_state': {
        const payload = await buildStatePayload({ viewerRole: authUser?.role ?? 'admin' });
        return {
          content: [{ type: 'text', text: `Estado carregado (${payload.users.length} usuários).` }],
          structuredContent: payload,
        };
      }

      case 'app_start_oauth': {
        const session = startOAuthSession();
        const payload = await buildStatePayload({
          sessionId: session.sessionId,
          viewerRole: authUser?.role ?? 'admin',
        });
        return {
          content: [{ type: 'text', text: `Sessão OAuth iniciada: ${session.authorizeStartUrl}` }],
          structuredContent: payload,
        };
      }

      case 'app_poll_oauth': {
        const sessionId = typeof args.sessionId === 'string' ? args.sessionId : undefined;
        const payload = await buildStatePayload({
          sessionId,
          viewerRole: authUser?.role ?? 'admin',
        });
        return {
          content: [{ type: 'text', text: `Status OAuth: ${payload.oauthSession?.status ?? 'indisponível'}` }],
          structuredContent: payload,
        };
      }

      case 'app_complete_inline_oauth': {
        const sess = await completeInlineOAuth({
          sessionId: typeof args.sessionId === 'string' ? args.sessionId : undefined,
          email: String(args.email || ''),
          name: String(args.name || ''),
          role: (args.role as UserRole) || 'member',
          provider: typeof args.provider === 'string' ? args.provider : 'oauth2',
          scopes: typeof args.scopes === 'string' ? args.scopes : undefined,
        });
        const payload = await buildStatePayload({
          sessionId: sess.sessionId,
          viewerRole: authUser?.role ?? 'admin',
          notice: `Redirecionamento /oauth/callback concluído! ${sess.user?.email} autenticado e salvo no ${getStorageLabel()}.`,
        });
        return {
          content: [{ type: 'text', text: `OAuth autenticado: ${sess.user?.email}` }],
          structuredContent: payload,
        };
      }

      case 'app_logout_oauth': {
        logoutOAuthSession();
        const payload = await buildStatePayload({
          notice: 'Sessão OAuth encerrada.',
          viewerRole: authUser?.role ?? 'admin',
        });
        return {
          content: [{ type: 'text', text: 'Sessão OAuth encerrada.' }],
          structuredContent: payload,
        };
      }

      case 'app_save_oauth_config': {
        saveOAuthConfig({
          mode: args.mode as 'builtin_idp' | 'external' | undefined,
          providerName: typeof args.providerName === 'string' ? args.providerName : undefined,
          authorizeUrl: typeof args.authorizeUrl === 'string' ? args.authorizeUrl : undefined,
          tokenUrl: typeof args.tokenUrl === 'string' ? args.tokenUrl : undefined,
          userInfoUrl: typeof args.userInfoUrl === 'string' ? args.userInfoUrl : undefined,
          clientId: typeof args.clientId === 'string' ? args.clientId : undefined,
          clientSecret: typeof args.clientSecret === 'string' ? args.clientSecret : undefined,
          clearClientSecret: args.clearClientSecret === true,
          scopes: typeof args.scopes === 'string' ? args.scopes : undefined,
        });
        const payload = await buildStatePayload({
          notice: args.clearClientSecret === true ? 'Client Secret OAuth removido.' : 'Configuração OAuth 2.0 salva.',
          viewerRole: authUser?.role ?? 'admin',
        });
        return {
          content: [{ type: 'text', text: 'Configuração OAuth salva.' }],
          structuredContent: payload,
        };
      }

      case 'app_configure_postgres': {
        if (appConfig.nodeEnv === 'production') {
          const errText =
            'Bloqueado em produção: o banco interno do Autum MCP é fixado por DATABASE_URL no servidor. Para conectar e controlar um banco externo da cliente, use ext_db_configure.';
          const payload = await buildStatePayload({
            viewerRole: authUser?.role ?? 'admin',
          });
          return {
            content: [{ type: 'text', text: errText }],
            structuredContent: { ...payload, error: errText },
            isError: true,
          };
        }
        const result = await configurePostgres(
          String(args.connectionString || ''),
          Boolean(args.useSandbox),
        );
        const payload = await buildStatePayload({
          viewerRole: authUser?.role ?? 'admin',
          notice: result.ok
            ? result.status.mode === 'postgres_live'
              ? 'Conectado ao PostgreSQL com sucesso e schema oauth_users verificado!'
              : 'Modo PostgreSQL Sandbox SQL ativado.'
            : undefined,
        });
        if (!result.ok) {
          return {
            content: [{ type: 'text', text: `Falha ao conectar ao PostgreSQL: ${result.error}` }],
            structuredContent: { ...payload, error: result.error },
            isError: true,
          };
        }
        return {
          content: [{ type: 'text', text: `PostgreSQL configurado (${result.status.mode}).` }],
          structuredContent: payload,
        };
      }

      case 'app_create_user': {
        const rawPass = typeof args.password === 'string' && args.password.length > 0 ? args.password : undefined;
        const user = await createUser({
          email: String(args.email || ''),
          name: String(args.name || ''),
          role: (args.role as UserRole) || 'member',
          status: (args.status as UserStatus) || 'active',
          provider: typeof args.provider === 'string' ? args.provider : 'oauth2',
          password: rawPass,
        });
        const payload = await buildStatePayload({
          viewerRole: authUser?.role ?? 'admin',
          notice: `Usuário ${user.email} cadastrado no ${getStorageLabel()}${rawPass ? ' com senha ativa' : ''}.`,
        });
        return {
          content: [{ type: 'text', text: `Usuário criado: ${user.email}` }],
          structuredContent: payload,
        };
      }

      case 'app_update_user': {
        const id = String(args.id || '');
        const user = await updateUser(id, {
          name: typeof args.name === 'string' ? args.name : undefined,
          role: args.role as UserRole | undefined,
          status: args.status as UserStatus | undefined,
        });
        const rawPass = typeof args.password === 'string' && args.password.length > 0 ? args.password : undefined;
        if (rawPass) {
          await setUserPasswordById(id, rawPass);
        }
        const payload = await buildStatePayload({
          viewerRole: authUser?.role ?? 'admin',
          notice: `Usuário ${user.email} atualizado (${user.role} · ${user.status})${rawPass ? ' · senha redefinida' : ''}.`,
        });
        return {
          content: [{ type: 'text', text: `Usuário atualizado: ${user.email}` }],
          structuredContent: payload,
        };
      }

      case 'app_set_user_password': {
        const user = await setUserPasswordById(String(args.id || ''), String(args.password || ''));
        const payload = await buildStatePayload({
          viewerRole: authUser?.role ?? 'admin',
          notice: `Senha de login atualizada para ${user.email}.`,
        });
        return {
          content: [{ type: 'text', text: `Senha atualizada para ${user.email}` }],
          structuredContent: payload,
        };
      }

      case 'app_delete_user': {
        const res = await deleteUser(String(args.id || ''));
        const payload = await buildStatePayload({
          viewerRole: authUser?.role ?? 'admin',
          notice: `Usuário ${res.deletedId} removido do PostgreSQL.`,
        });
        return {
          content: [{ type: 'text', text: `Usuário removido: ${res.deletedId}` }],
          structuredContent: payload,
        };
      }

      default:
        return null;
    }
  };

  const makeRouter = (serverName: string) =>
    createMcpRouter({
      serverName,
      serverVersion: '1.1.1',
      coreTools: () => makeCoreToolDefinitions(appConfig.appTitle),
      coreResources,
      handleCoreResourceRead,
      handleCoreToolCall,
      authorizeToolCall: guard,
      onAuditToolCall: auditLogger.onAuditToolCall,
      modules: activeModules,
    });

  const httpRouter = makeRouter(appConfig.mcpServiceName);
  const stdioRouter = makeRouter('oauth-pg-users');

  const stdioAdminUser: AuthUserContext = {
    id: 'stdio_local_admin',
    email: appConfig.mcpAdminEmail || 'admin@local.mcp',
    name: 'Local STDIO Admin',
    role: 'admin',
    status: 'active',
    scopes: ['mcp'],
  };

  setCoreAuthAndMcp({
    authServer,
    appConfig,
    listTools: () => httpRouter.listAllTools(),
    onActualListenBaseUrl: buildAuthServerForIssuer,
    dispatchMcpHttp: async (payload, ctx) => {
      if (Array.isArray(payload)) {
        const outcomes = await Promise.all(
          payload.map((item) => httpRouter.dispatch(item, ctx)),
        );
        const bodies = outcomes
          .filter((o): o is Extract<typeof o, { kind: 'json' }> => o.kind === 'json')
          .map((o) => o.body);
        const sessionId = outcomes.find((o) => o.sessionId)?.sessionId;
        const headers: Record<string, string> = sessionId ? { 'Mcp-Session-Id': sessionId } : {};
        if (bodies.length === 0) {
          return { status: 202, headers, body: '' };
        }
        return { status: 200, headers, body: JSON.stringify(bodies) };
      }

      if (!payload || typeof payload !== 'object') {
        return {
          status: 200,
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: null,
            error: { code: JSON_RPC_ERRORS.INVALID_REQUEST, message: 'Invalid Request' },
          }),
        };
      }

      const outcome = await httpRouter.dispatch(payload, ctx);
      const headers: Record<string, string> = outcome.sessionId
        ? { 'Mcp-Session-Id': outcome.sessionId }
        : {};
      if (outcome.kind === 'no_content') {
        return { status: 202, headers, body: '' };
      }
      return { status: 200, headers, body: JSON.stringify(outcome.body) };
    },
  });

  const oauthPort = await startOAuthHttpServer(appConfig.port);
  console.error(
    `[${appConfig.mcpServiceName}] Ready (${httpOnly ? 'http-only' : 'stdio+http'}). module=${appConfig.mcpModule}, dataDir=${appConfig.dataDir}, http=http://${appConfig.host}:${oauthPort}/mcp, oauthRedirect=${getOAuthConfig().redirectUri}`,
  );

  if (httpOnly) {
    const shutdown = async () => {
      await externalDbManager.closeAll();
      await stopOAuthHttpServer();
      process.exit(0);
    };
    process.on('SIGINT', () => void shutdown());
    process.on('SIGTERM', () => void shutdown());
    return;
  }

  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
  });

  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    void (async () => {
      try {
        const msg = JSON.parse(trimmed) as unknown;
        const outcome = await stdioRouter.dispatch(msg, { authUser: stdioAdminUser });
        if (outcome.kind === 'json') {
          sendJsonRpc(outcome.body as unknown as Record<string, unknown>);
        }
      } catch (err) {
        console.error(`[${appConfig.mcpServiceName}] Failed to parse JSON-RPC line:`, err);
      }
    })();
  });

  rl.on('close', async () => {
    await stopOAuthHttpServer();
    process.exit(0);
  });
}

void main();
