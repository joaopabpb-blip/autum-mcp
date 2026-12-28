// Parte 11.c / 11.d — Cliente de e-mail OAuth 2.0 do módulo autum (leitura, envio e gestão).
//
// Transportes:
//   - `graph`: API REST real com Bearer OAuth 2.0 (Microsoft Graph v1.0 — /me/messages,
//     /me/sendMail). Token sempre via TokenManager (Parte 11.b), nunca guardado aqui.
//   - `sandbox`: caixa em memória, determinística e sem rede, para dev e testes.
// Seleção por EMAIL_PROVIDER (graph | sandbox). Sem EMAIL_PROVIDER: sandbox fora de produção;
// em produção o cliente responde `not_configured` em vez de inventar uma caixa.
//
// 11.d: nenhum método lança para fora. Conta revogada vira { ok: false, status: 'reauth_required' }
// e o processo/container continua de pé.

import { ReauthRequiredError, TokenRefreshError } from '../../core/oauth-refresh.ts';
import type { TokenManager } from '../../core/oauth-refresh.ts';
import type { FetchLike } from '../../core/providers.ts';

export interface EmailSummary {
  id: string;
  from: string;
  to: string[];
  subject: string;
  receivedAt: string;
  isRead: boolean;
  preview: string;
}

export interface EmailFull extends EmailSummary {
  body: string;
  bodyType: 'text' | 'html';
}

export interface SendEmailInput {
  to: string[];
  subject: string;
  body: string;
  bodyType?: 'text' | 'html';
}

export interface ListOptions {
  folder?: string;
  top?: number;
  unreadOnly?: boolean;
}

export type EmailFailureStatus = 'reauth_required' | 'not_configured' | 'invalid_input' | 'error';
export type EmailResult<T> = { ok: true; data: T } | { ok: false; status: EmailFailureStatus; message: string };

export interface EmailTransport {
  readonly kind: 'graph' | 'sandbox';
  listMessages(options: Required<ListOptions>): Promise<EmailSummary[]>;
  getMessage(id: string): Promise<EmailFull>;
  sendMessage(input: SendEmailInput): Promise<void>;
  markRead(id: string, isRead: boolean): Promise<void>;
  moveMessage(id: string, destinationFolder: string): Promise<void>;
}

class EmailInputError extends Error {}

class EmailApiError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

const EMAIL_PATTERN = /^[^\s@<>()"',;:]+@[^\s@<>()"',;:]+\.[^\s@<>()"',;:]+$/;
const ID_PATTERN = /^[A-Za-z0-9=_+/.-]{1,512}$/;
const FOLDER_PATTERN = /^[A-Za-z0-9=_+/.-]{1,256}$/;
const MAX_SUBJECT = 998;
const MAX_BODY = 1_000_000;
const MAX_RECIPIENTS = 50;

// Ids do Graph podem conter "/" e "+" (vão codificados na URL); ".." nunca é id legítimo.
function requireId(id: string): string {
  if (typeof id !== 'string' || !ID_PATTERN.test(id) || id.includes('..')) throw new EmailInputError('id de mensagem inválido.');
  return id;
}

function requireFolder(folder: string): string {
  if (typeof folder !== 'string' || !FOLDER_PATTERN.test(folder) || folder.includes('..')) throw new EmailInputError('pasta inválida.');
  return folder;
}

function validateSend(input: SendEmailInput): SendEmailInput {
  if (!input || !Array.isArray(input.to) || input.to.length === 0 || input.to.length > MAX_RECIPIENTS) {
    throw new EmailInputError(`informe de 1 a ${MAX_RECIPIENTS} destinatários.`);
  }
  for (const address of input.to) {
    if (typeof address !== 'string' || !EMAIL_PATTERN.test(address)) throw new EmailInputError(`destinatário inválido: ${String(address).slice(0, 80)}`);
  }
  if (typeof input.subject !== 'string' || input.subject.length > MAX_SUBJECT || /[\r\n]/.test(input.subject)) {
    throw new EmailInputError('assunto inválido (máx. 998 caracteres, sem quebra de linha).');
  }
  if (typeof input.body !== 'string' || input.body.length > MAX_BODY) throw new EmailInputError('corpo inválido (máx. 1 MB).');
  if (input.bodyType && input.bodyType !== 'text' && input.bodyType !== 'html') throw new EmailInputError('bodyType deve ser text ou html.');
  return input;
}

// ---------------------------------------------------------------- sandbox

interface SandboxMessage extends EmailFull {
  folder: string;
}

export class SandboxEmailTransport implements EmailTransport {
  readonly kind = 'sandbox' as const;
  #messages: SandboxMessage[];
  #sent: SendEmailInput[] = [];
  #counter = 0;

  constructor(seed?: SandboxMessage[]) {
    this.#messages = (seed ?? SandboxEmailTransport.defaultSeed()).map((m) => ({ ...m, to: [...m.to] }));
  }

  static defaultSeed(): SandboxMessage[] {
    return [
      {
        id: 'sbx-1', folder: 'inbox', from: 'cliente@exemplo.test', to: ['contato@jujuba.test'],
        subject: 'Renovação de licença', receivedAt: '2026-12-01T10:00:00.000Z', isRead: false,
        preview: 'Olá, gostaria de renovar...', body: 'Olá, gostaria de renovar a licença anual.', bodyType: 'text',
      },
      {
        id: 'sbx-2', folder: 'inbox', from: 'financeiro@exemplo.test', to: ['contato@jujuba.test'],
        subject: 'Nota fiscal', receivedAt: '2026-11-28T15:30:00.000Z', isRead: true,
        preview: 'Segue a nota fiscal...', body: 'Segue a nota fiscal de novembro.', bodyType: 'text',
      },
    ];
  }

  get sentMessages(): readonly SendEmailInput[] {
    return this.#sent;
  }

  #find(id: string): SandboxMessage {
    const message = this.#messages.find((m) => m.id === id);
    if (!message) throw new EmailApiError(404, 'mensagem não encontrada.');
    return message;
  }

  async listMessages(options: Required<ListOptions>): Promise<EmailSummary[]> {
    return this.#messages
      .filter((m) => m.folder === options.folder && (!options.unreadOnly || !m.isRead))
      .sort((a, b) => b.receivedAt.localeCompare(a.receivedAt))
      .slice(0, options.top)
      .map(({ body: _body, bodyType: _bodyType, folder: _folder, ...summary }) => ({ ...summary, to: [...summary.to] }));
  }

  async getMessage(id: string): Promise<EmailFull> {
    const { folder: _folder, ...full } = this.#find(id);
    return { ...full, to: [...full.to] };
  }

  async sendMessage(input: SendEmailInput): Promise<void> {
    this.#sent.push({ ...input, to: [...input.to] });
    this.#counter += 1;
    this.#messages.push({
      id: `sbx-sent-${this.#counter}`, folder: 'sentitems', from: 'contato@jujuba.test', to: [...input.to],
      subject: input.subject, receivedAt: new Date(0).toISOString(), isRead: true,
      preview: input.body.slice(0, 120), body: input.body, bodyType: input.bodyType ?? 'text',
    });
  }

  async markRead(id: string, isRead: boolean): Promise<void> {
    this.#find(id).isRead = isRead;
  }

  async moveMessage(id: string, destinationFolder: string): Promise<void> {
    this.#find(id).folder = destinationFolder;
  }
}

// ---------------------------------------------------------------- graph (OAuth 2.0 real)

export interface GraphTransportDeps {
  accountId: string;
  tokens: TokenManager;
  baseUrl?: string;
  fetchImpl?: FetchLike;
  timeoutMs?: number;
}

const GRAPH_DEFAULT_BASE = 'https://graph.microsoft.com/v1.0';
const SUMMARY_FIELDS = 'id,subject,from,toRecipients,receivedDateTime,isRead,bodyPreview';

function mapGraphSummary(m: any): EmailSummary {
  return {
    id: String(m?.id ?? ''),
    from: String(m?.from?.emailAddress?.address ?? ''),
    to: Array.isArray(m?.toRecipients) ? m.toRecipients.map((r: any) => String(r?.emailAddress?.address ?? '')).filter(Boolean) : [],
    subject: String(m?.subject ?? ''),
    receivedAt: String(m?.receivedDateTime ?? ''),
    isRead: Boolean(m?.isRead),
    preview: String(m?.bodyPreview ?? ''),
  };
}

export class GraphEmailTransport implements EmailTransport {
  readonly kind = 'graph' as const;
  #deps: GraphTransportDeps;
  #base: string;

  constructor(deps: GraphTransportDeps) {
    this.#deps = deps;
    this.#base = (deps.baseUrl ?? GRAPH_DEFAULT_BASE).replace(/\/+$/, '');
  }

  /** Chama a API com o token válido; em 401 força uma renovação e tenta uma única vez de novo. */
  async #call(method: string, path: string, body?: unknown): Promise<any> {
    const fetchImpl = this.#deps.fetchImpl ?? (globalThis.fetch as FetchLike);
    const attempt = async (force: boolean): Promise<Response> => {
      const token = await this.#deps.tokens.getValidAccessToken(this.#deps.accountId, { force });
      const headers: Record<string, string> = { authorization: `Bearer ${token}`, accept: 'application/json' };
      if (body !== undefined) headers['content-type'] = 'application/json';
      try {
        return await fetchImpl(`${this.#base}${path}`, {
          method,
          headers,
          body: body === undefined ? undefined : JSON.stringify(body),
          signal: AbortSignal.timeout(this.#deps.timeoutMs ?? 20_000),
        });
      } catch (error) {
        const name = (error as Error)?.name;
        throw new EmailApiError(0, name === 'TimeoutError' || name === 'AbortError' ? 'tempo esgotado na API de e-mail.' : 'falha de rede na API de e-mail.');
      }
    };

    let response = await attempt(false);
    if (response.status === 401) response = await attempt(true);
    const raw = await response.text().catch(() => '');
    if (!response.ok) {
      let code = '';
      try {
        code = String(JSON.parse(raw)?.error?.code ?? '');
      } catch {
        code = '';
      }
      throw new EmailApiError(response.status, `API de e-mail respondeu HTTP ${response.status}${code ? ` (${code.slice(0, 60)})` : ''}.`);
    }
    if (!raw) return null;
    try {
      return JSON.parse(raw);
    } catch {
      throw new EmailApiError(response.status, 'API de e-mail devolveu resposta que não é JSON.');
    }
  }

  async listMessages(options: Required<ListOptions>): Promise<EmailSummary[]> {
    const params = new URLSearchParams({ $top: String(options.top), $select: SUMMARY_FIELDS, $orderby: 'receivedDateTime desc' });
    if (options.unreadOnly) params.set('$filter', 'isRead eq false');
    const body = await this.#call('GET', `/me/mailFolders/${encodeURIComponent(options.folder)}/messages?${params.toString()}`);
    return Array.isArray(body?.value) ? body.value.map(mapGraphSummary) : [];
  }

  async getMessage(id: string): Promise<EmailFull> {
    const params = new URLSearchParams({ $select: `${SUMMARY_FIELDS},body` });
    const m = await this.#call('GET', `/me/messages/${encodeURIComponent(id)}?${params.toString()}`);
    const contentType = String(m?.body?.contentType ?? 'text').toLowerCase();
    return { ...mapGraphSummary(m), body: String(m?.body?.content ?? ''), bodyType: contentType === 'html' ? 'html' : 'text' };
  }

  async sendMessage(input: SendEmailInput): Promise<void> {
    await this.#call('POST', '/me/sendMail', {
      message: {
        subject: input.subject,
        body: { contentType: input.bodyType === 'html' ? 'HTML' : 'Text', content: input.body },
        toRecipients: input.to.map((address) => ({ emailAddress: { address } })),
      },
      saveToSentItems: true,
    });
  }

  async markRead(id: string, isRead: boolean): Promise<void> {
    await this.#call('PATCH', `/me/messages/${encodeURIComponent(id)}`, { isRead });
  }

  async moveMessage(id: string, destinationFolder: string): Promise<void> {
    await this.#call('POST', `/me/messages/${encodeURIComponent(id)}/move`, { destinationId: destinationFolder });
  }
}

// ---------------------------------------------------------------- cliente

export interface EmailClientOptions {
  accountId: string;
  env?: NodeJS.ProcessEnv;
  /** Obrigatório para EMAIL_PROVIDER=graph. */
  tokens?: TokenManager;
  fetchImpl?: FetchLike;
  timeoutMs?: number;
  /** Injeta um transporte pronto (testes). */
  transport?: EmailTransport;
}

export function resolveTransport(options: EmailClientOptions): EmailTransport | { notConfigured: string } {
  if (options.transport) return options.transport;
  const env = options.env ?? process.env;
  const provider = env.EMAIL_PROVIDER?.trim().toLowerCase();
  if (provider === 'sandbox') {
    if (env.NODE_ENV === 'production') return { notConfigured: 'EMAIL_PROVIDER=sandbox não é permitido em produção.' };
    return new SandboxEmailTransport();
  }
  if (provider === 'graph') {
    if (!options.tokens) return { notConfigured: 'EMAIL_PROVIDER=graph exige o TokenManager OAuth (EMAIL_OAUTH_*).' };
    return new GraphEmailTransport({
      accountId: options.accountId,
      tokens: options.tokens,
      baseUrl: env.EMAIL_API_BASE_URL?.trim() || undefined,
      fetchImpl: options.fetchImpl,
      timeoutMs: options.timeoutMs,
    });
  }
  if (provider) return { notConfigured: `EMAIL_PROVIDER desconhecido: ${provider.slice(0, 32)} (use graph ou sandbox).` };
  if (env.NODE_ENV !== 'production') return new SandboxEmailTransport();
  return { notConfigured: 'Nenhum provedor de e-mail configurado (defina EMAIL_PROVIDER e EMAIL_OAUTH_*).' };
}

function toFailure(error: unknown): { ok: false; status: EmailFailureStatus; message: string } {
  if (error instanceof ReauthRequiredError) {
    return { ok: false, status: 'reauth_required', message: 'A conta de e-mail precisa ser reconectada (autorização revogada ou expirada).' };
  }
  if (error instanceof EmailInputError) return { ok: false, status: 'invalid_input', message: error.message };
  if (error instanceof TokenRefreshError) return { ok: false, status: 'error', message: error.message };
  if (error instanceof EmailApiError) return { ok: false, status: 'error', message: error.message };
  return { ok: false, status: 'error', message: 'Erro inesperado no cliente de e-mail.' };
}

export function createEmailClient(options: EmailClientOptions) {
  const resolved = resolveTransport(options);

  async function run<T>(operation: (transport: EmailTransport) => Promise<T>): Promise<EmailResult<T>> {
    if ('notConfigured' in resolved) return { ok: false, status: 'not_configured', message: resolved.notConfigured };
    try {
      return { ok: true, data: await operation(resolved) };
    } catch (error) {
      return toFailure(error);
    }
  }

  return {
    get transportKind(): EmailTransport['kind'] | null {
      return 'notConfigured' in resolved ? null : resolved.kind;
    },
    listMessages(options: ListOptions = {}): Promise<EmailResult<EmailSummary[]>> {
      return run((t) => {
        const top = options.top ?? 20;
        if (!Number.isInteger(top) || top < 1 || top > 50) throw new EmailInputError('top deve ser inteiro entre 1 e 50.');
        return t.listMessages({ folder: requireFolder(options.folder ?? 'inbox'), top, unreadOnly: Boolean(options.unreadOnly) });
      });
    },
    getMessage(id: string): Promise<EmailResult<EmailFull>> {
      return run((t) => t.getMessage(requireId(id)));
    },
    sendMessage(input: SendEmailInput): Promise<EmailResult<{ sent: true }>> {
      return run(async (t) => {
        await t.sendMessage(validateSend(input));
        return { sent: true as const };
      });
    },
    markRead(id: string, isRead = true): Promise<EmailResult<{ id: string; isRead: boolean }>> {
      return run(async (t) => {
        await t.markRead(requireId(id), isRead);
        return { id, isRead };
      });
    },
    moveMessage(id: string, destinationFolder: string): Promise<EmailResult<{ id: string; folder: string }>> {
      return run(async (t) => {
        await t.moveMessage(requireId(id), requireFolder(destinationFolder));
        return { id, folder: destinationFolder };
      });
    },
  };
}

export type EmailClient = ReturnType<typeof createEmailClient>;
