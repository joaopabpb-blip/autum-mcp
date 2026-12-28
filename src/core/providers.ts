// Parte 10.a — Adaptadores de provedores de modelo (Anthropic Messages + OpenAI-compatible).
//
// HTTP puro com `fetch` nativo do Node 22 (o projeto não usa dependências npm; ver vendor/).
// Regras:
//   - nome de modelo é intenção verificável: validateModel() consulta /models antes de usar;
//   - toda chamada tem timeout (AbortSignal.timeout);
//   - nenhuma mensagem de erro carrega a apiKey (redactSecret em todo texto vindo de fora).

export type ProviderKind = 'anthropic' | 'openai-compatible';

export interface ProviderConfig {
  kind: ProviderKind;
  /** Ex.: https://api.anthropic.com ou https://api.openai.com/v1 */
  baseUrl: string;
  model: string;
  /** Em texto puro só em memória, no instante da chamada. Nunca persistir nem logar. */
  apiKey: string;
}

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface CallOptions {
  fetchImpl?: FetchLike;
  timeoutMs?: number;
}

export interface CompletionRequest {
  system: string;
  prompt: string;
  maxTokens?: number;
  /** Só Anthropic: profundidade de raciocínio. Opus 5.5 tem padrão `medium`; aqui é explícito. */
  effort?: 'low' | 'medium' | 'high' | 'xhigh' | 'max';
}

export interface CompletionResult {
  text: string;
  stopReason: string;
  model: string;
  provider: ProviderKind;
  durationMs: number;
  usage: { inputTokens: number | null; outputTokens: number | null };
}

export type ProviderErrorCode =
  | 'timeout'
  | 'network'
  | 'auth'
  | 'permission'
  | 'not_found'
  | 'rate_limit'
  | 'bad_request'
  | 'overloaded'
  | 'server'
  | 'refusal'
  | 'invalid_response'
  | 'invalid_config';

export class ProviderError extends Error {
  readonly code: ProviderErrorCode;
  readonly status: number | null;
  constructor(code: ProviderErrorCode, message: string, status: number | null = null) {
    super(message);
    this.name = 'ProviderError';
    this.code = code;
    this.status = status;
  }
}

export const ANTHROPIC_API_VERSION = '2026-10-21';
export const ANTHROPIC_DEFAULT_BASE_URL = 'https://api.anthropic.com';
/** Modelos com fallback server-side para recusas de classificador (mesma regra de ~/model-bridge/bridge.py). */
const ANTHROPIC_FALLBACK_MODELS = new Set(['claude-opus-5-5', 'claude-sonnet-5-5']);
const ANTHROPIC_FALLBACK_BETA = 'server-side-fallback-2026-07-01';

export const DEFAULT_TIMEOUT_MS = 60_000;
export const DEFAULT_VALIDATE_TIMEOUT_MS = 15_000;
const DEFAULT_MAX_TOKENS = 16_000;
const MAX_ERROR_DETAIL = 300;

/** Remove a chave (e prefixos/sufixos dela) de qualquer texto antes de virar mensagem de erro. */
export function redactSecret(text: string, secret: string): string {
  let out = String(text ?? '');
  if (secret && secret.length >= 4) {
    out = out.split(secret).join('[REDACTED]');
    if (secret.length >= 12) {
      out = out.split(secret.slice(0, 12)).join('[REDACTED]').split(secret.slice(-12)).join('[REDACTED]');
    }
  }
  return out
    .replace(/sk-[A-Za-z0-9_-]{8,}/g, '[REDACTED]')
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, 'Bearer [REDACTED]');
}

/** Valida baseUrl: https obrigatório (http só em localhost para dev/mocks), sem credenciais na URL. */
export function normalizeBaseUrl(raw: string): string {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new ProviderError('invalid_config', 'baseUrl inválida.');
  }
  const isLocal = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLocal)) {
    throw new ProviderError('invalid_config', 'baseUrl precisa usar https:// (http:// só para localhost).');
  }
  if (url.username || url.password) {
    throw new ProviderError('invalid_config', 'baseUrl não pode conter usuário/senha.');
  }
  url.search = '';
  url.hash = '';
  return url.toString().replace(/\/+$/, '');
}

function assertConfig(config: ProviderConfig): void {
  if (config.kind !== 'anthropic' && config.kind !== 'openai-compatible') {
    throw new ProviderError('invalid_config', 'Provedor desconhecido (use anthropic ou openai-compatible).');
  }
  if (!config.model || !/^[A-Za-z0-9._:/-]{1,128}$/.test(config.model)) {
    throw new ProviderError('invalid_config', 'Nome de modelo inválido.');
  }
  if (!config.apiKey) throw new ProviderError('invalid_config', 'apiKey ausente.');
}

function statusToCode(status: number): ProviderErrorCode {
  if (status === 401) return 'auth';
  if (status === 403) return 'permission';
  if (status === 404) return 'not_found';
  if (status === 429) return 'rate_limit';
  if (status === 529 || status === 503) return 'overloaded';
  if (status >= 500) return 'server';
  return 'bad_request';
}

async function request(
  config: ProviderConfig,
  url: string,
  init: RequestInit,
  options: CallOptions,
  defaultTimeout: number,
): Promise<{ status: number; body: any }> {
  const fetchImpl = options.fetchImpl ?? (globalThis.fetch as FetchLike);
  const timeoutMs = options.timeoutMs ?? defaultTimeout;
  let response: Response;
  try {
    response = await fetchImpl(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
  } catch (error) {
    const name = (error as Error)?.name;
    if (name === 'TimeoutError' || name === 'AbortError') {
      throw new ProviderError('timeout', `Tempo esgotado (${timeoutMs} ms) chamando ${config.kind}.`);
    }
    throw new ProviderError('network', `Falha de rede chamando ${config.kind}: ${redactSecret((error as Error)?.message ?? 'erro', config.apiKey)}`);
  }

  const raw = await response.text().catch(() => '');
  let body: any = null;
  try {
    body = raw ? JSON.parse(raw) : null;
  } catch {
    body = null;
  }

  if (!response.ok) {
    const detail = typeof body?.error?.message === 'string' ? body.error.message : raw;
    const safe = redactSecret(detail, config.apiKey).slice(0, MAX_ERROR_DETAIL);
    throw new ProviderError(statusToCode(response.status), `${config.kind} respondeu HTTP ${response.status}: ${safe}`, response.status);
  }
  if (body === null) {
    throw new ProviderError('invalid_response', `${config.kind} devolveu uma resposta que não é JSON.`, response.status);
  }
  return { status: response.status, body };
}

function anthropicHeaders(config: ProviderConfig, beta: string | null): Record<string, string> {
  const headers: Record<string, string> = {
    'content-type': 'application/json',
    'x-api-key': config.apiKey,
    'anthropic-version': ANTHROPIC_API_VERSION,
  };
  if (beta) headers['anthropic-beta'] = beta;
  return headers;
}

function openAiHeaders(config: ProviderConfig): Record<string, string> {
  return { 'content-type': 'application/json', authorization: `Bearer ${config.apiKey}` };
}

/** Confirma em /models que o modelo existe e está liberado para esta chave (10.a / 1.c). */
export async function validateModel(config: ProviderConfig, options: CallOptions = {}): Promise<{ model: string; displayName: string | null }> {
  assertConfig(config);
  const base = normalizeBaseUrl(config.baseUrl);
  if (config.kind === 'anthropic') {
    try {
      const { body } = await request(
        config,
        `${base}/v1/models/${encodeURIComponent(config.model)}`,
        { method: 'GET', headers: anthropicHeaders(config, null) },
        options,
        DEFAULT_VALIDATE_TIMEOUT_MS,
      );
      if (body?.id !== config.model) throw new ProviderError('invalid_response', 'Resposta de /v1/models sem o id esperado.');
      return { model: body.id, displayName: typeof body.display_name === 'string' ? body.display_name : null };
    } catch (error) {
      if (error instanceof ProviderError && error.code === 'not_found') {
        throw new ProviderError('not_found', `Modelo ${config.model} não encontrado ou não liberado para esta chave.`, 404);
      }
      throw error;
    }
  }

  const { body } = await request(config, `${base}/models`, { method: 'GET', headers: openAiHeaders(config) }, options, DEFAULT_VALIDATE_TIMEOUT_MS);
  const ids: string[] = Array.isArray(body?.data) ? body.data.map((m: any) => m?.id).filter((id: unknown) => typeof id === 'string') : [];
  if (!ids.includes(config.model)) {
    throw new ProviderError('not_found', `Modelo ${config.model} não aparece em /models deste provedor.`, 404);
  }
  return { model: config.model, displayName: null };
}

/** Uma chamada de texto (system + prompt) no provedor configurado. */
export async function complete(config: ProviderConfig, req: CompletionRequest, options: CallOptions = {}): Promise<CompletionResult> {
  assertConfig(config);
  const base = normalizeBaseUrl(config.baseUrl);
  const started = Date.now();
  const maxTokens = req.maxTokens ?? DEFAULT_MAX_TOKENS;

  if (config.kind === 'anthropic') {
    const useFallback = ANTHROPIC_FALLBACK_MODELS.has(config.model);
    const payload: Record<string, unknown> = {
      model: config.model,
      max_tokens: maxTokens,
      system: req.system,
      messages: [{ role: 'user', content: req.prompt }],
      output_config: { effort: req.effort ?? 'medium' },
    };
    if (useFallback) payload.fallbacks = 'default';
    const { body } = await request(
      config,
      `${base}/v1/messages`,
      { method: 'POST', headers: anthropicHeaders(config, useFallback ? ANTHROPIC_FALLBACK_BETA : null), body: JSON.stringify(payload) },
      options,
      DEFAULT_TIMEOUT_MS,
    );
    const stopReason = typeof body?.stop_reason === 'string' ? body.stop_reason : 'unknown';
    if (stopReason === 'refusal') {
      const category = typeof body?.stop_details?.category === 'string' ? ` (${body.stop_details.category})` : '';
      throw new ProviderError('refusal', `O modelo recusou o pedido${category}.`);
    }
    const blocks: any[] = Array.isArray(body?.content) ? body.content : [];
    const text = blocks.filter((b) => b?.type === 'text' && typeof b.text === 'string').map((b) => b.text).join('').trim();
    return {
      text,
      stopReason,
      model: typeof body?.model === 'string' ? body.model : config.model,
      provider: config.kind,
      durationMs: Date.now() - started,
      usage: {
        inputTokens: typeof body?.usage?.input_tokens === 'number' ? body.usage.input_tokens : null,
        outputTokens: typeof body?.usage?.output_tokens === 'number' ? body.usage.output_tokens : null,
      },
    };
  }

  const payload = {
    model: config.model,
    max_tokens: maxTokens,
    messages: [
      { role: 'system', content: req.system },
      { role: 'user', content: req.prompt },
    ],
  };
  const { body } = await request(
    config,
    `${base}/chat/completions`,
    { method: 'POST', headers: openAiHeaders(config), body: JSON.stringify(payload) },
    options,
    DEFAULT_TIMEOUT_MS,
  );
  const choice = Array.isArray(body?.choices) ? body.choices[0] : null;
  const content = choice?.message?.content;
  if (typeof content !== 'string') {
    throw new ProviderError('invalid_response', 'Resposta de /chat/completions sem choices[0].message.content.');
  }
  return {
    text: content.trim(),
    stopReason: typeof choice?.finish_reason === 'string' ? choice.finish_reason : 'unknown',
    model: typeof body?.model === 'string' ? body.model : config.model,
    provider: config.kind,
    durationMs: Date.now() - started,
    usage: {
      inputTokens: typeof body?.usage?.prompt_tokens === 'number' ? body.usage.prompt_tokens : null,
      outputTokens: typeof body?.usage?.completion_tokens === 'number' ? body.usage.completion_tokens : null,
    },
  };
}
