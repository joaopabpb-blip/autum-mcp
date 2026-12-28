import {
  SECRET_PURPOSES,
  encryptSecret,
  getDefaultKeyring,
  type Keyring,
} from '../../core/crypto.ts';
import {
  createTokenManager,
  loadEmailOAuthConfig,
  type OAuthTokenStore,
} from '../../core/oauth-refresh.ts';
import type { FetchLike } from '../../core/providers.ts';
import {
  ConvertedResourceMemoryStore,
  buildConvertedResourceSchema,
  convertTextToResource,
  guessMimeType,
  normalizeBusinessAttributes,
  type ConvertedResource as CoreConvertedResource,
  type ConvertedSection,
} from '../../core/resource-converter.ts';
import type {
  AuthUserContext,
  McpClientModule,
  McpResourceDefinition,
  McpResourceReadResult,
  McpResourceTemplateDefinition,
  McpToolCallResult,
  McpToolDefinition,
} from '../../core/types.ts';
import {
  createDbOAuthTokenStore,
  getConvertedResourceByUri,
  ingestEmailMessage,
  listEmailMessages,
  queryClientsLicenses,
  upsertConvertedResource,
  type ResourceSectionInput,
} from '../../db.ts';
import { createEmailClient, type EmailTransport } from './email-client.ts';

export interface AutumModuleOptions {
  resourceStore?: ConvertedResourceMemoryStore;
  oauthTokenStore?: OAuthTokenStore;
  env?: NodeJS.ProcessEnv;
  keyring?: Keyring;
  fetchImpl?: FetchLike;
  emailTransport?: EmailTransport;
}

function toCoreResourceFromDb(
  saved: Awaited<ReturnType<typeof getConvertedResourceByUri>>,
): CoreConvertedResource | null {
  if (!saved) return null;
  const sections: ConvertedSection[] = saved.sections.map((s) => ({
    level: s.level ?? 1,
    heading: s.heading || 'Secao',
    items: s.items ?? [],
    paragraphs: s.paragraphs ?? (s.content ? [s.content] : []),
    ...(Object.keys(s.attributes ?? {}).length > 0 ? { attributes: s.attributes } : {}),
  }));
  return {
    resourceUri: saved.resource_uri,
    mimeType: guessMimeType(saved.resource_uri, 'application/json'),
    type: saved.source_type || 'structured_text',
    title: saved.title,
    sections,
  };
}

export function createAutumModule(opts?: AutumModuleOptions): McpClientModule {
  const resourceStore = opts?.resourceStore ?? new ConvertedResourceMemoryStore();
  const oauthTokenStore = opts?.oauthTokenStore ?? createDbOAuthTokenStore();
  const env = opts?.env ?? process.env;
  const SEND_MAX_RECIPIENTS = 20;
  const sendLog: number[] = []; // instantes dos envios bem-sucedidos na última hora
  const getKeyring = () => opts?.keyring ?? getDefaultKeyring();

  function normalizeAccountId(raw: unknown): string {
    const id = typeof raw === 'string' && raw.trim() ? raw.trim().toLowerCase() : 'default';
    if (!/^[a-z0-9._@-]{1,128}$/.test(id) || id.includes('|')) {
      throw new Error('accountId inválido.');
    }
    return id;
  }

  function buildEmailClient(accountId: string) {
    let oauthCfg = null;
    try {
      oauthCfg = loadEmailOAuthConfig(env);
    } catch {
      oauthCfg = null;
    }
    const tokens = oauthCfg
      ? createTokenManager({
          store: oauthTokenStore,
          config: oauthCfg,
          keyring: getKeyring(),
          fetchImpl: opts?.fetchImpl,
        })
      : undefined;
    return createEmailClient({
      accountId,
      env,
      tokens,
      fetchImpl: opts?.fetchImpl,
      transport: opts?.emailTransport,
    });
  }

  return {
    name: 'autum',
    version: '1.1.1',
    description: 'Modulo plugavel autum-mcp (Jujuba Sensei): e-mails, ConvertedResource hierarquico e licencas.',

    registerTools(): McpToolDefinition[] {
      return [
        {
          name: 'autum_list_emails',
          title: 'Listar E-mails (Autum MCP)',
          description: 'Lista e-mails armazenados para conversão em ConvertedResource (somente leitura).',
          inputSchema: {
            type: 'object',
            properties: {
              search: { type: 'string', description: 'Filtro textual em assunto, corpo ou remetente.' },
              sender: { type: 'string', description: 'Filtro por remetente.' },
              onlyUnconverted: { type: 'boolean', description: 'Retornar apenas e-mails ainda não convertidos.' },
              limit: { type: 'number', description: 'Limite de registros (1-200).' },
            },
            additionalProperties: false,
          },
        },
        {
          // Escrita em tool própria: o RBAC decide por nome de tool, então ler e gravar não podem dividir um nome.
          name: 'autum_ingest_email',
          title: 'Registrar E-mail Recebido (Autum MCP)',
          description: 'Registra um e-mail recebido para posterior conversão em ConvertedResource. Idempotente quando `id` é informado.',
          inputSchema: {
            type: 'object',
            properties: {
              id: { type: 'string', description: 'ID opcional para ingestão idempotente.' },
              sender: { type: 'string', description: 'Remetente.' },
              recipient: { type: 'string', description: 'Destinatário.' },
              subject: { type: 'string', description: 'Assunto.' },
              body: { type: 'string', description: 'Corpo do e-mail.' },
              received_at: { type: 'string', description: 'Data ISO do recebimento.' },
            },
            required: ['sender', 'subject', 'body'],
            additionalProperties: false,
          },
        },
        {
          name: 'autum_convert_to_resource',
          title: 'Converter E-mail/Texto em ConvertedResource',
          description:
            'Converte um e-mail (via email_id) ou texto livre em um ConvertedResource hierárquico (ResourceJSON) e persiste em converted_resources e resource_sections.',
          inputSchema: {
            type: 'object',
            properties: {
              resource_uri: {
                type: 'string',
                description: 'URI única do recurso (ex: autum://resource/cli-001). Opcional: gerada automaticamente se omitida.',
              },
              email_id: { type: 'string', description: 'ID do e-mail registrado em email_messages.' },
              title: { type: 'string', description: 'Título do recurso.' },
              text: { type: 'string', description: 'Texto livre de entrada quando não usar email_id.' },
              summary: { type: 'string', description: 'Resumo opcional.' },
              sections: {
                type: 'array',
                description:
                  'Seções estruturadas opcionais (quando omitido, o conversor hierárquico extrai level, heading, items, paragraphs e attributes).',
                items: {
                  type: 'object',
                  properties: {
                    level: { type: 'number' },
                    heading: { type: 'string' },
                    content: { type: 'string' },
                    items: { type: 'array', items: { type: 'string' } },
                    paragraphs: { type: 'array', items: { type: 'string' } },
                    attributes: {
                      type: 'object',
                      properties: {
                        cliente: { type: 'string' },
                        cidade: { type: 'string' },
                        produto: { type: 'string' },
                        licenca_ativa: { type: 'boolean' },
                        valor_brl: { type: 'number' },
                        tags: { type: 'array', items: { type: 'string' } },
                      },
                    },
                  },
                  required: ['content'],
                },
              },
            },
            additionalProperties: false,
          },
        },
        {
          name: 'autum_query_clients_licenses',
          title: 'Consultar Clientes e Licenças (PostgreSQL)',
          description:
            'Consulta clientes, cidades, produtos e status de licenças gravados em resource_sections/converted_resources.',
          inputSchema: {
            type: 'object',
            properties: {
              resource_uri: { type: 'string', description: 'Buscar um ConvertedResource completo pela URI.' },
              cliente: { type: 'string', description: 'Filtro por nome do cliente.' },
              cidade: { type: 'string', description: 'Filtro por cidade.' },
              produto: { type: 'string', description: 'Filtro por produto.' },
              licenca_ativa: { type: 'boolean', description: 'Filtro por licença ativa/inativa.' },
              search: { type: 'string', description: 'Busca textual livre.' },
              limit: { type: 'number', description: 'Limite máximo de registros.' },
            },
            additionalProperties: false,
          },
        },
        {
          name: 'autum_upsert_client_license',
          title: 'Gravar ou Atualizar Cliente/Licença',
          description: 'Grava ou atualiza diretamente um ConvertedResource de cliente e licença no PostgreSQL.',
          inputSchema: {
            type: 'object',
            properties: {
              resource_uri: { type: 'string', description: 'URI única do recurso (ex: autum://cliente/jujuba-sensei).' },
              title: { type: 'string', description: 'Título do registro.' },
              cliente: { type: 'string', description: 'Nome do cliente.' },
              cidade: { type: 'string', description: 'Cidade do cliente.' },
              produto: { type: 'string', description: 'Nome do produto ou plano.' },
              licenca_ativa: { type: 'boolean', description: 'Se a licença está ativa.' },
              valor_brl: { type: 'number', description: 'Valor em reais (BRL).' },
              tags: { type: 'array', items: { type: 'string' }, description: 'Tags associadas.' },
              notes: { type: 'string', description: 'Observações / conteúdo textual da seção.' },
            },
            required: ['cliente', 'produto'],
            additionalProperties: false,
          },
        },
        {
          name: 'autum_email_account_status',
          title: 'Status da Conta de E-mail OAuth 2.0 (Autum MCP)',
          description:
            'Verifica o status da conta de e-mail conectada (Microsoft Graph ou sandbox), validade do token e configuração de renovação automática, sem expor tokens.',
          inputSchema: {
            type: 'object',
            properties: {
              accountId: {
                type: 'string',
                description: 'Identificador da conta conectada (padrão: "default").',
              },
            },
            additionalProperties: false,
          },
        },
        {
          name: 'autum_connect_email_account',
          title: 'Conectar Conta de E-mail OAuth 2.0 (Admin)',
          description:
            'Salva ou atualiza tokens OAuth 2.0 da caixa de e-mail da cliente cifrados com AES-256-GCM em repouso para leitura e renovação automática.',
          inputSchema: {
            type: 'object',
            properties: {
              accountId: {
                type: 'string',
                description: 'Identificador da conta (padrão: "default", ex.: "contato@autum.com.br").',
              },
              provider: {
                type: 'string',
                description: 'Provedor OAuth (padrão: "microsoft_graph").',
              },
              accessToken: {
                type: 'string',
                description: 'Access token OAuth 2.0 inicial (cifrado em repouso com AES-256-GCM).',
              },
              refreshToken: {
                type: 'string',
                description: 'Refresh token OAuth 2.0 para renovação automática antes de expirar.',
              },
              expiresIn: {
                type: 'number',
                description: 'Tempo de vida do accessToken em segundos (padrão: 3600).',
              },
              scope: {
                type: 'string',
                description: 'Escopos concedidos (ex.: "Mail.ReadWrite Mail.Send offline_access").',
              },
            },
            required: ['accessToken'],
            additionalProperties: false,
          },
        },
        {
          name: 'autum_sync_inbox_emails',
          title: 'Sincronizar Caixa de E-mail Real (Autum MCP)',
          description:
            'Conecta à caixa de e-mail configurada (Microsoft Graph OAuth 2.0 com refresh automático ou sandbox local), lê mensagens recentes e registra em email_messages.',
          inputSchema: {
            type: 'object',
            properties: {
              accountId: { type: 'string', description: 'Conta conectada (padrão: "default").' },
              folder: { type: 'string', description: 'Pasta da caixa (padrão: "inbox").' },
              top: { type: 'number', description: 'Quantidade máxima de e-mails (1 a 50, padrão: 10).' },
              unreadOnly: { type: 'boolean', description: 'Se true, busca apenas não lidos.' },
              ingest: {
                type: 'boolean',
                description: 'Se true (padrão), persiste os e-mails sincronizados em email_messages para conversão.',
              },
              markAsRead: {
                type: 'boolean',
                description: 'Se true, marca na caixa os e-mails ingeridos como lidos.',
              },
            },
            additionalProperties: false,
          },
        },
        {
          name: 'autum_send_email',
          title: 'Enviar E-mail pela Conta Conectada (Autum MCP)',
          description:
            'Envia um e-mail autenticado via OAuth 2.0 pela conta conectada do Autum MCP (com renovação automática de token).',
          inputSchema: {
            type: 'object',
            properties: {
              accountId: { type: 'string', description: 'Conta conectada (padrão: "default").' },
              to: {
                type: 'array',
                items: { type: 'string' },
                description: 'Lista de destinatários (1 a 20 e-mails; restrita a AUTUM_EMAIL_ALLOWED_DOMAINS quando definida).',
              },
              subject: { type: 'string', description: 'Assunto do e-mail.' },
              body: { type: 'string', description: 'Corpo do e-mail.' },
              bodyType: {
                type: 'string',
                enum: ['text', 'html'],
                description: 'Formato do corpo (padrão: "text").',
              },
            },
            required: ['to', 'subject', 'body'],
            additionalProperties: false,
          },
        },
      ];
    },

    registerResources(): McpResourceDefinition[] {
      return resourceStore.listResources();
    },

    registerResourceTemplates(): McpResourceTemplateDefinition[] {
      return resourceStore.listResourceTemplates();
    },

    async handleResourceRead(uri: string): Promise<McpResourceReadResult | null> {
      const cached = resourceStore.readResource(uri);
      if (cached) return cached;

      if (!uri.startsWith('autum://')) return null;
      const fromDb = await getConvertedResourceByUri(uri);
      const coreRes = toCoreResourceFromDb(fromDb);
      if (!coreRes) return null;

      const schema = buildConvertedResourceSchema(coreRes);
      return {
        contents: [
          {
            uri: coreRes.resourceUri,
            mimeType: 'application/json',
            text: JSON.stringify({ resource: coreRes, schema }, null, 2),
          },
        ],
      };
    },

    async handleToolCall(
      toolName: string,
      args: Record<string, unknown>,
      _authUser?: AuthUserContext | null,
    ): Promise<McpToolCallResult | null> {
      switch (toolName) {
        case 'autum_ingest_email': {
          const mail = await ingestEmailMessage({
            id: typeof args.id === 'string' ? args.id : undefined,
            sender: String(args.sender || ''),
            recipient: typeof args.recipient === 'string' ? args.recipient : undefined,
            subject: String(args.subject || ''),
            body: String(args.body || ''),
            received_at: typeof args.received_at === 'string' ? args.received_at : undefined,
          });
          return {
            content: [
              {
                type: 'text',
                text: `E-mail registrado: ${mail.id} — "${mail.subject}" (${mail.sender})`,
              },
            ],
            structuredContent: { email: mail },
          };
        }

        case 'autum_list_emails': {
          const emails = await listEmailMessages({
            search: typeof args.search === 'string' ? args.search : undefined,
            sender: typeof args.sender === 'string' ? args.sender : undefined,
            onlyUnconverted: typeof args.onlyUnconverted === 'boolean' ? args.onlyUnconverted : undefined,
            limit: typeof args.limit === 'number' ? args.limit : undefined,
          });
          return {
            content: [
              {
                type: 'text',
                text:
                  emails.length === 0
                    ? 'Nenhum e-mail encontrado.'
                    : emails
                        .map(
                          (e) =>
                            `- [${e.id}] ${e.subject} | de: ${e.sender} | recurso: ${e.converted_resource_uri || 'pendente'}`,
                        )
                        .join('\n'),
              },
            ],
            structuredContent: { total: emails.length, emails },
          };
        }

        case 'autum_convert_to_resource': {
          const emailId = typeof args.email_id === 'string' ? args.email_id.trim() : '';
          let sourceTitle = typeof args.title === 'string' ? args.title.trim() : '';
          let rawText = typeof args.text === 'string' ? args.text.trim() : '';
          let sourceType = 'text';

          if (emailId) {
            const all = await listEmailMessages({ limit: 200 });
            const found = all.find((m) => m.id === emailId);
            if (!found) {
              throw new Error(`E-mail não encontrado: ${emailId}`);
            }
            sourceType = 'email';
            sourceTitle = sourceTitle || found.subject;
            rawText = rawText || found.body;
          }

          if (!rawText && !Array.isArray(args.sections)) {
            throw new Error('Informe email_id, text ou sections para converter em ConvertedResource.');
          }

          const slugBase = (sourceTitle || 'recurso')
            .toLowerCase()
            .replace(/[^a-z0-9]+/g, '-')
            .replace(/^-|-$/g, '')
            .slice(0, 32);
          const resourceUri =
            typeof args.resource_uri === 'string' && args.resource_uri.trim()
              ? args.resource_uri.trim()
              : `autum://resource/${emailId || slugBase || Date.now()}`;

          let sectionsInput: ResourceSectionInput[];
          let detectedFormat = 'manual';
          let coreConverted: CoreConvertedResource;
          let schema: Record<string, unknown>;

          if (Array.isArray(args.sections) && args.sections.length > 0) {
            sectionsInput = (args.sections as ResourceSectionInput[]).map((sec) => ({
              level: typeof sec.level === 'number' ? sec.level : 1,
              heading: sec.heading,
              content: String(sec.content ?? ''),
              items: Array.isArray(sec.items) ? sec.items.map(String) : [],
              paragraphs: Array.isArray(sec.paragraphs)
                ? sec.paragraphs.map(String)
                : sec.content
                  ? [String(sec.content)]
                  : [],
              attributes: sec.attributes ? normalizeBusinessAttributes(sec.attributes) : undefined,
            }));
            coreConverted = {
              resourceUri,
              mimeType: 'application/json',
              type: sourceType,
              title: sourceTitle || resourceUri,
              sections: sectionsInput.map((s) => ({
                level: s.level ?? 1,
                heading: s.heading || 'Secao',
                items: s.items ?? [],
                paragraphs: s.paragraphs ?? (s.content ? [s.content] : []),
                ...(s.attributes ? { attributes: s.attributes } : {}),
              })),
            };
            schema = buildConvertedResourceSchema(coreConverted);
          } else {
            const convOut = convertTextToResource({
              text: rawText,
              resourceUri,
              title: sourceTitle || undefined,
              defaultType: sourceType,
            });
            detectedFormat = convOut.detectedFormat;
            coreConverted = convOut.resource;
            schema = convOut.schema;
            sectionsInput = convOut.resource.sections.map((sec) => {
              const joined = [
                ...sec.paragraphs,
                ...sec.items.map((item) => `- ${item}`),
              ]
                .join('\n')
                .trim();
              return {
                level: sec.level,
                heading: sec.heading,
                content: joined || rawText,
                items: sec.items,
                paragraphs: sec.paragraphs,
                attributes: sec.attributes,
              };
            });
          }

          resourceStore.put({
            uri: resourceUri,
            mimeType: coreConverted.mimeType,
            detectedFormat,
            resource: coreConverted,
            schema,
          });

          const saved = await upsertConvertedResource({
            resource_uri: resourceUri,
            title: sourceTitle || coreConverted.title || resourceUri,
            source_type: sourceType,
            summary: typeof args.summary === 'string' ? args.summary : rawText.slice(0, 180),
            sections: sectionsInput,
            email_id: emailId || undefined,
          });

          return {
            content: [
              {
                type: 'text',
                text: `ConvertedResource salvo: ${saved.resource_uri} (${saved.sections.length} seção(ões)).`,
              },
            ],
            structuredContent: {
              resource: saved,
              hierarchicalResource: coreConverted,
              schema,
              detectedFormat,
            },
          };
        }

        case 'autum_query_clients_licenses': {
          if (typeof args.resource_uri === 'string' && args.resource_uri.trim()) {
            const res = await getConvertedResourceByUri(args.resource_uri);
            if (!res) {
              throw new Error(`ConvertedResource não encontrado: ${args.resource_uri}`);
            }
            return {
              content: [
                {
                  type: 'text',
                  text: `Recurso ${res.resource_uri}: "${res.title}" (${res.sections.length} seção(ões)).`,
                },
              ],
              structuredContent: { resource: res },
            };
          }

          const records = await queryClientsLicenses({
            cliente: typeof args.cliente === 'string' ? args.cliente : undefined,
            cidade: typeof args.cidade === 'string' ? args.cidade : undefined,
            produto: typeof args.produto === 'string' ? args.produto : undefined,
            licenca_ativa: typeof args.licenca_ativa === 'boolean' ? args.licenca_ativa : undefined,
            search: typeof args.search === 'string' ? args.search : undefined,
            limit: typeof args.limit === 'number' ? args.limit : undefined,
          });
          return {
            content: [
              {
                type: 'text',
                text:
                  records.length === 0
                    ? 'Nenhum registro de cliente/licença encontrado.'
                    : records
                        .map(
                          (r) =>
                            `- ${r.cliente || r.title} | cidade=${r.cidade || '-'} | produto=${r.produto || '-'} | ativa=${r.licenca_ativa ?? '-'} | uri=${r.resource_uri}`,
                        )
                        .join('\n'),
              },
            ],
            structuredContent: { total: records.length, records },
          };
        }

        case 'autum_upsert_client_license': {
          const cliente = String(args.cliente || '').trim();
          const produto = String(args.produto || '').trim();
          if (!cliente || !produto) {
            throw new Error('Campos cliente e produto são obrigatórios.');
          }
          const slug = `${cliente}-${produto}`
            .toLowerCase()
            .replace(/[^a-z0-9]+/g, '-')
            .replace(/^-|-$/g, '')
            .slice(0, 48);
          const resourceUri =
            typeof args.resource_uri === 'string' && args.resource_uri.trim()
              ? args.resource_uri.trim()
              : `autum://cliente/${slug}`;
          const title =
            typeof args.title === 'string' && args.title.trim()
              ? args.title.trim()
              : `${cliente} — ${produto}`;
          const notes =
            typeof args.notes === 'string' && args.notes.trim()
              ? args.notes.trim()
              : `Cliente: ${cliente} | Produto: ${produto}`;

          const attributes = {
            cliente,
            cidade: typeof args.cidade === 'string' ? args.cidade.trim() : undefined,
            produto,
            licenca_ativa: typeof args.licenca_ativa === 'boolean' ? args.licenca_ativa : true,
            valor_brl: typeof args.valor_brl === 'number' ? args.valor_brl : undefined,
            tags: Array.isArray(args.tags) ? args.tags.map(String) : undefined,
          };

          const saved = await upsertConvertedResource({
            resource_uri: resourceUri,
            title,
            source_type: 'manual',
            summary: notes.slice(0, 180),
            sections: [
              {
                level: 1,
                heading: 'Licença & Cadastro',
                content: notes,
                items: [],
                paragraphs: [notes],
                attributes,
              },
            ],
          });

          const coreResource = toCoreResourceFromDb(saved);
          if (coreResource) {
            resourceStore.put({
              uri: resourceUri,
              mimeType: 'application/json',
              detectedFormat: 'manual',
              resource: coreResource,
              schema: buildConvertedResourceSchema(coreResource),
            });
          }

          return {
            content: [
              {
                type: 'text',
                text: `Cliente/licença salvo: ${saved.resource_uri} (${cliente} — ${produto}).`,
              },
            ],
            structuredContent: { resource: saved },
          };
        }

        case 'autum_email_account_status': {
          const accountId = normalizeAccountId(args.accountId);
          const stored = await oauthTokenStore.get(accountId);
          let oauthRefreshConfigured = false;
          let oauthConfigError: string | null = null;
          try {
            oauthRefreshConfigured = Boolean(loadEmailOAuthConfig(env));
          } catch (err) {
            oauthConfigError = err instanceof Error ? err.message : String(err);
          }
          const providerEnv = env.EMAIL_PROVIDER?.trim().toLowerCase() || null;
          const effectiveProvider =
            opts?.emailTransport?.kind ??
            providerEnv ??
            (env.NODE_ENV !== 'production' ? 'sandbox' : null);

          const payload = {
            accountId,
            effectiveProvider,
            oauthRefreshConfigured,
            ...(oauthConfigError ? { oauthConfigError } : {}),
            connected: Boolean(stored),
            tokenStatus: stored?.status ?? null,
            hasRefreshToken: Boolean(stored?.refreshTokenEnc),
            expiresAt: stored ? new Date(stored.expiresAt).toISOString() : null,
            lastError: stored?.lastError ?? null,
            updatedAt: stored?.updatedAt ?? null,
          };
          return {
            content: [
              {
                type: 'text',
                text: stored
                  ? `Conta de e-mail "${accountId}" conectada (${stored.provider}, status=${stored.status}, provedor=${effectiveProvider ?? 'não configurado'}).`
                  : `Conta de e-mail "${accountId}" ainda não possui tokens OAuth salvos (provedor=${effectiveProvider ?? 'não configurado'}).`,
              },
            ],
            structuredContent: payload,
          };
        }

        case 'autum_connect_email_account': {
          const accountId = normalizeAccountId(args.accountId);
          const provider =
            typeof args.provider === 'string' && args.provider.trim()
              ? args.provider.trim()
              : 'microsoft_graph';
          const accessToken = typeof args.accessToken === 'string' ? args.accessToken.trim() : '';
          if (!accessToken) {
            throw new Error('accessToken é obrigatório para conectar a conta de e-mail.');
          }
          const refreshToken =
            typeof args.refreshToken === 'string' && args.refreshToken.trim()
              ? args.refreshToken.trim()
              : null;
          const expiresIn =
            typeof args.expiresIn === 'number' && Number.isFinite(args.expiresIn) && args.expiresIn > 0
              ? Math.floor(args.expiresIn)
              : 3600;
          const scope =
            typeof args.scope === 'string' && args.scope.trim() ? args.scope.trim() : null;

          const keyring = getKeyring();
          const previous = await oauthTokenStore.get(accountId);
          const nowMs = Date.now();
          const expiresAt = nowMs + expiresIn * 1000;
          const refreshTokenEnc = refreshToken
            ? encryptSecret(
                refreshToken,
                { purpose: SECRET_PURPOSES.oauthRefreshToken, ownerId: accountId },
                keyring,
              )
            : previous?.refreshTokenEnc ?? null;

          await oauthTokenStore.put({
            accountId,
            provider,
            accessTokenEnc: encryptSecret(
              accessToken,
              { purpose: SECRET_PURPOSES.oauthAccessToken, ownerId: accountId },
              keyring,
            ),
            refreshTokenEnc,
            expiresAt,
            scope: scope ?? previous?.scope ?? null,
            status: 'active',
            lastError: null,
            updatedAt: new Date(nowMs).toISOString(),
          });

          return {
            content: [
              {
                type: 'text',
                text: `Conta de e-mail "${accountId}" (${provider}) conectada com tokens cifrados em AES-256-GCM.`,
              },
            ],
            structuredContent: {
              connected: true,
              accountId,
              provider,
              hasRefreshToken: Boolean(refreshTokenEnc),
              expiresAt: new Date(expiresAt).toISOString(),
            },
          };
        }

        case 'autum_sync_inbox_emails': {
          const accountId = normalizeAccountId(args.accountId);
          const folder = typeof args.folder === 'string' && args.folder.trim() ? args.folder.trim() : 'inbox';
          const top = typeof args.top === 'number' ? Math.floor(args.top) : 10;
          const unreadOnly = Boolean(args.unreadOnly);
          const shouldIngest = args.ingest !== false;
          const markAsRead = Boolean(args.markAsRead);

          const client = buildEmailClient(accountId);
          const listed = await client.listMessages({ folder, top, unreadOnly });
          if (!listed.ok) {
            return {
              content: [
                {
                  type: 'text',
                  text: `Sincronização de e-mails não executada (${listed.status}): ${listed.message}`,
                },
              ],
              structuredContent: {
                ok: false,
                accountId,
                status: listed.status,
                message: listed.message,
              },
              isError: true,
            };
          }

          const ingestedIds: string[] = [];
          for (const item of listed.data) {
            if (!shouldIngest) continue;
            const full = await client.getMessage(item.id);
            const bodyText = full.ok ? full.data.body || item.preview : item.preview;
            const safeId = `sync_${accountId}_${item.id}`.replace(/[^A-Za-z0-9_.-]/g, '_').slice(0, 120);
            await ingestEmailMessage({
              id: safeId,
              sender: item.from || 'desconhecido@externo',
              recipient: item.to[0] || 'contato@autum.com.br',
              subject: item.subject || '(sem assunto)',
              body: bodyText || '(sem conteúdo)',
              received_at: item.receivedAt || new Date().toISOString(),
            });
            ingestedIds.push(safeId);
            if (markAsRead && !item.isRead) {
              await client.markRead(item.id, true);
            }
          }

          return {
            content: [
              {
                type: 'text',
                text: `Sincronizados ${listed.data.length} e-mail(s) da pasta "${folder}" (${ingestedIds.length} registrado(s) em email_messages).`,
              },
            ],
            structuredContent: {
              ok: true,
              accountId,
              transport: client.transportKind,
              folder,
              listedCount: listed.data.length,
              ingestedCount: ingestedIds.length,
              ingestedIds,
              messages: listed.data,
            },
          };
        }

        case 'autum_send_email': {
          const accountId = normalizeAccountId(args.accountId);
          const to = Array.isArray(args.to) ? args.to.map(String) : [];
          const subject = typeof args.subject === 'string' ? args.subject : '';
          const body = typeof args.body === 'string' ? args.body : '';
          const bodyType = args.bodyType === 'html' ? 'html' : 'text';

          // Travas de saída: teto de destinatários, lista opcional de domínios e limite por hora.
          if (to.length > SEND_MAX_RECIPIENTS) {
            throw new Error(`Máximo de ${SEND_MAX_RECIPIENTS} destinatários por envio.`);
          }
          const allowedDomains = (env.AUTUM_EMAIL_ALLOWED_DOMAINS ?? '')
            .split(',')
            .map((d) => d.trim().toLowerCase())
            .filter(Boolean);
          if (allowedDomains.length > 0) {
            const blocked = to.filter((addr) => {
              const domain = addr.trim().toLowerCase().split('@').pop() ?? '';
              return !allowedDomains.some((d) => domain === d || domain.endsWith(`.${d}`));
            });
            if (blocked.length > 0) {
              throw new Error(
                `Destinatário(s) fora dos domínios permitidos (AUTUM_EMAIL_ALLOWED_DOMAINS): ${blocked.join(', ')}.`,
              );
            }
          }
          const nowSend = Date.now();
          while (sendLog.length > 0 && nowSend - sendLog[0] > 3_600_000) sendLog.shift();
          const hourlyLimit = Number(env.AUTUM_EMAIL_MAX_PER_HOUR) > 0 ? Number(env.AUTUM_EMAIL_MAX_PER_HOUR) : 30;
          if (sendLog.length >= hourlyLimit) {
            throw new Error(`Limite de ${hourlyLimit} envios por hora atingido; tente mais tarde.`);
          }

          const client = buildEmailClient(accountId);
          const sent = await client.sendMessage({ to, subject, body, bodyType });
          if (!sent.ok) {
            return {
              content: [
                {
                  type: 'text',
                  text: `Falha ao enviar e-mail (${sent.status}): ${sent.message}`,
                },
              ],
              structuredContent: {
                ok: false,
                accountId,
                status: sent.status,
                message: sent.message,
              },
              isError: true,
            };
          }
          sendLog.push(Date.now());

          return {
            content: [
              {
                type: 'text',
                text: `E-mail enviado com sucesso para ${to.join(', ')} ("${subject}").`,
              },
            ],
            structuredContent: {
              ok: true,
              accountId,
              transport: client.transportKind,
              to,
              subject,
            },
          };
        }

        default:
          return null;
      }
    },

    schemaDdl(dialect: 'postgres' | 'sqlite'): string[] {
      if (dialect === 'postgres') {
        return [
          `CREATE TABLE IF NOT EXISTS email_messages (
            id TEXT PRIMARY KEY,
            sender TEXT NOT NULL,
            recipient TEXT NOT NULL,
            subject TEXT NOT NULL,
            body TEXT NOT NULL,
            received_at TEXT NOT NULL,
            converted_resource_uri TEXT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
          );`,
          `CREATE TABLE IF NOT EXISTS converted_resources (
            resource_uri TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            source_type TEXT NOT NULL DEFAULT 'email',
            summary TEXT,
            raw_json TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
          );`,
          `CREATE TABLE IF NOT EXISTS resource_sections (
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
          );`,
        ];
      }
      return [
        `CREATE TABLE IF NOT EXISTS email_messages (
          id TEXT PRIMARY KEY,
          sender TEXT NOT NULL,
          recipient TEXT NOT NULL,
          subject TEXT NOT NULL,
          body TEXT NOT NULL,
          received_at TEXT NOT NULL,
          converted_resource_uri TEXT,
          created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );`,
        `CREATE TABLE IF NOT EXISTS converted_resources (
          resource_uri TEXT PRIMARY KEY,
          title TEXT NOT NULL,
          source_type TEXT NOT NULL DEFAULT 'email',
          summary TEXT,
          raw_json TEXT NOT NULL,
          created_at TEXT NOT NULL DEFAULT (datetime('now')),
          updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        );`,
        `CREATE TABLE IF NOT EXISTS resource_sections (
          id TEXT PRIMARY KEY,
          resource_uri TEXT NOT NULL,
          section_index INTEGER NOT NULL,
          heading TEXT,
          content TEXT NOT NULL,
          cliente TEXT,
          cidade TEXT,
          produto TEXT,
          licenca_ativa INTEGER,
          valor_brl REAL,
          tags_json TEXT,
          attributes_json TEXT
        );`,
      ];
    },
  };
}
