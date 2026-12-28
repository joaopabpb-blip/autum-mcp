// Parte 10.b / 10.c — Motor hierárquico Model Bridge `A > B` e as 3 tools MCP do contrato.
//
// Regra estrita A > B:
//   1. A (controller) analisa e decompõe a tarefa; só devolve instruções delimitadas
//      entre <instrucoes_para_b> e </instrucoes_para_b>.
//   2. Apenas esse bloco delimitado vai para B (executor), que executa.
//   3. O retorno traz o resultado de B e os metadados dos 2 passos (nunca a apiKey).
//
// Persistência fica atrás de HierarchyStore: a Parte 7 (SQLite) e a Parte 13 (PostgreSQL)
// implementam a interface; aqui há só a versão em memória (dev e testes).
// O guard RBAC central (matriz completa) é da Parte 12; este módulo garante apenas a
// regra explícita da 10.c: configure_hierarchy exige papel `admin`.

import { SECRET_PURPOSES, decryptSecret, encryptSecret, getDefaultKeyring } from './crypto.ts';
import type { Keyring } from './crypto.ts';
import { ANTHROPIC_DEFAULT_BASE_URL, ProviderError, complete, normalizeBaseUrl, redactSecret, validateModel } from './providers.ts';
import type { CompletionResult, FetchLike, ProviderConfig, ProviderKind } from './providers.ts';

export const HIERARCHY_RULE = 'A > B';
export const HIERARCHY_ROLES = ['controller', 'executor'] as const;
export type HierarchyRole = (typeof HIERARCHY_ROLES)[number];

export const JSON_RPC_INVALID_PARAMS = -32602;
export const JSON_RPC_SERVER_ERROR = -32000;
export const JSON_RPC_METHOD_NOT_FOUND = -32601;

/** Erro com código JSON-RPC para o roteador MCP (Parte 2) devolver como `error`. */
export class McpToolError extends Error {
  readonly code: number;
  constructor(code: number, message: string) {
    super(message);
    this.name = 'McpToolError';
    this.code = code;
  }
}

export interface StoredConnector {
  role: HierarchyRole;
  provider: ProviderKind;
  baseUrl: string;
  model: string;
  /** Sempre cifrada (`v1:...`), finalidade hierarchy_api_key, dono = papel. */
  apiKeyEnc: string;
  updatedAt: string;
  updatedBy: string;
}

export interface HierarchyStore {
  get(role: HierarchyRole): Promise<StoredConnector | null>;
  put(record: StoredConnector): Promise<void>;
}

export class InMemoryHierarchyStore implements HierarchyStore {
  #records = new Map<HierarchyRole, StoredConnector>();
  async get(role: HierarchyRole): Promise<StoredConnector | null> {
    const record = this.#records.get(role);
    return record ? { ...record } : null;
  }
  async put(record: StoredConnector): Promise<void> {
    this.#records.set(record.role, { ...record });
  }
}

export interface CallerContext {
  userId: string;
  email?: string;
  role: 'admin' | 'manager' | 'member' | 'viewer';
}

export interface HierarchyDeps {
  store: HierarchyStore;
  keyring?: Keyring;
  fetchImpl?: FetchLike;
  timeoutMs?: number;
  now?: () => Date;
}

export interface ConnectorView {
  role: HierarchyRole;
  provider: ProviderKind;
  model: string;
  baseUrlHost: string;
  apiKey: 'configurada (cifrada)';
  updatedAt: string;
  updatedBy: string;
}

export interface StepMetadata {
  step: 1 | 2;
  role: HierarchyRole;
  provider: ProviderKind;
  model: string;
  stopReason: string;
  durationMs: number;
  inputTokens: number | null;
  outputTokens: number | null;
}

export interface DelegationResult {
  rule: typeof HIERARCHY_RULE;
  result: string;
  instructionsForB: string;
  steps: [StepMetadata, StepMetadata];
}

const MAX_TASK_CHARS = 20_000;
const MAX_API_KEY_CHARS = 512;
const INSTRUCTIONS_PATTERN = /<instrucoes_para_b>([\s\S]*?)<\/instrucoes_para_b>/i;

const CONTROLLER_SYSTEM = [
  'Você é o modelo A (controller) de uma hierarquia A > B.',
  'Analise a tarefa e decomponha-a em instruções objetivas e verificáveis para o modelo B (executor).',
  'Não execute a tarefa você mesmo.',
  'Escreva todas as instruções para B entre <instrucoes_para_b> e </instrucoes_para_b>.',
  'Fora dessas marcas, no máximo uma linha de análise.',
].join(' ');

const EXECUTOR_SYSTEM = [
  'Você é o modelo B (executor) de uma hierarquia A > B.',
  'Execute somente as instruções do controller A entregues entre <instrucoes_do_controller> e </instrucoes_do_controller>.',
  'Devolva apenas o resultado da execução.',
].join(' ');

function toView(record: StoredConnector): ConnectorView {
  return {
    role: record.role,
    provider: record.provider,
    model: record.model,
    baseUrlHost: new URL(record.baseUrl).host,
    apiKey: 'configurada (cifrada)',
    updatedAt: record.updatedAt,
    updatedBy: record.updatedBy,
  };
}

function requireObject(args: unknown, allowed: readonly string[]): Record<string, unknown> {
  if (args === undefined || args === null) return {};
  if (typeof args !== 'object' || Array.isArray(args)) {
    throw new McpToolError(JSON_RPC_INVALID_PARAMS, 'Parâmetros devem ser um objeto JSON.');
  }
  const record = args as Record<string, unknown>;
  const unknown = Object.keys(record).filter((key) => !allowed.includes(key));
  if (unknown.length > 0) {
    throw new McpToolError(JSON_RPC_INVALID_PARAMS, `Parâmetros desconhecidos: ${unknown.join(', ')}.`);
  }
  return record;
}

function requireString(record: Record<string, unknown>, key: string, max: number, optional = false): string | undefined {
  const value = record[key];
  if (value === undefined && optional) return undefined;
  if (typeof value !== 'string' || value.trim() === '') {
    throw new McpToolError(JSON_RPC_INVALID_PARAMS, `Parâmetro "${key}" é obrigatório (texto não vazio).`);
  }
  if (value.length > max) {
    throw new McpToolError(JSON_RPC_INVALID_PARAMS, `Parâmetro "${key}" excede ${max} caracteres.`);
  }
  return value;
}

/** get_hierarchy — visão sanitizada dos dois papéis (qualquer usuário autenticado). */
export async function getHierarchy(deps: HierarchyDeps): Promise<{
  rule: typeof HIERARCHY_RULE;
  ready: boolean;
  controller: ConnectorView | null;
  executor: ConnectorView | null;
}> {
  const [controller, executor] = await Promise.all([deps.store.get('controller'), deps.store.get('executor')]);
  return {
    rule: HIERARCHY_RULE,
    ready: Boolean(controller && executor),
    controller: controller ? toView(controller) : null,
    executor: executor ? toView(executor) : null,
  };
}

/** configure_hierarchy — só admin; valida o modelo em /models e grava a apiKey cifrada. */
export async function configureHierarchy(caller: CallerContext, args: unknown, deps: HierarchyDeps): Promise<ConnectorView> {
  if (caller.role !== 'admin') {
    throw new McpToolError(JSON_RPC_SERVER_ERROR, 'Acesso negado: configure_hierarchy exige papel admin.');
  }
  const input = requireObject(args, ['role', 'provider', 'model', 'apiKey', 'baseUrl']);
  const role = requireString(input, 'role', 16) as string;
  if (!HIERARCHY_ROLES.includes(role as HierarchyRole)) {
    throw new McpToolError(JSON_RPC_INVALID_PARAMS, 'Parâmetro "role" deve ser controller (A) ou executor (B).');
  }
  const provider = requireString(input, 'provider', 32) as string;
  if (provider !== 'anthropic' && provider !== 'openai-compatible') {
    throw new McpToolError(JSON_RPC_INVALID_PARAMS, 'Parâmetro "provider" deve ser anthropic ou openai-compatible.');
  }
  const model = requireString(input, 'model', 128) as string;
  const apiKey = requireString(input, 'apiKey', MAX_API_KEY_CHARS) as string;
  const rawBaseUrl = requireString(input, 'baseUrl', 512, provider === 'anthropic');
  const baseUrlInput = rawBaseUrl ?? ANTHROPIC_DEFAULT_BASE_URL;

  let baseUrl: string;
  try {
    baseUrl = normalizeBaseUrl(baseUrlInput);
  } catch (error) {
    throw new McpToolError(JSON_RPC_INVALID_PARAMS, (error as Error).message);
  }

  const config: ProviderConfig = { kind: provider, baseUrl, model, apiKey };
  try {
    await validateModel(config, { fetchImpl: deps.fetchImpl, timeoutMs: deps.timeoutMs });
  } catch (error) {
    const message = error instanceof ProviderError ? error.message : 'erro inesperado';
    throw new McpToolError(JSON_RPC_SERVER_ERROR, `Modelo não validado; nada foi salvo. ${redactSecret(message, apiKey)}`);
  }

  const keyring = deps.keyring ?? getDefaultKeyring();
  const record: StoredConnector = {
    role: role as HierarchyRole,
    provider,
    baseUrl,
    model,
    apiKeyEnc: encryptSecret(apiKey, { purpose: SECRET_PURPOSES.hierarchyApiKey, ownerId: role }, keyring),
    updatedAt: (deps.now?.() ?? new Date()).toISOString(),
    updatedBy: caller.email ?? caller.userId,
  };
  await deps.store.put(record);
  return toView(record);
}

async function loadConnector(role: HierarchyRole, deps: HierarchyDeps): Promise<ProviderConfig> {
  const record = await deps.store.get(role);
  if (!record) throw new McpToolError(JSON_RPC_SERVER_ERROR, `Hierarquia incompleta: papel ${role} não configurado.`);
  const keyring = deps.keyring ?? getDefaultKeyring();
  let apiKey: string;
  try {
    apiKey = decryptSecret(record.apiKeyEnc, { purpose: SECRET_PURPOSES.hierarchyApiKey, ownerId: role }, keyring);
  } catch {
    throw new McpToolError(JSON_RPC_SERVER_ERROR, `Não foi possível decifrar a chave do papel ${role}; reconfigure com configure_hierarchy.`);
  }
  return { kind: record.provider, baseUrl: record.baseUrl, model: record.model, apiKey };
}

function stepMetadata(step: 1 | 2, role: HierarchyRole, result: CompletionResult): StepMetadata {
  return {
    step,
    role,
    provider: result.provider,
    model: result.model,
    stopReason: result.stopReason,
    durationMs: result.durationMs,
    inputTokens: result.usage.inputTokens,
    outputTokens: result.usage.outputTokens,
  };
}

async function runStep(label: string, config: ProviderConfig, system: string, prompt: string, deps: HierarchyDeps, secrets: string[]): Promise<CompletionResult> {
  try {
    return await complete(config, { system, prompt }, { fetchImpl: deps.fetchImpl, timeoutMs: deps.timeoutMs });
  } catch (error) {
    let message = error instanceof ProviderError ? error.message : 'erro inesperado';
    for (const secret of secrets) message = redactSecret(message, secret);
    throw new McpToolError(JSON_RPC_SERVER_ERROR, `Falha no passo ${label}: ${message}`);
  }
}

/** delegate_operation — A decompõe, B executa; falha antes de qualquer chamada se A ou B faltar. */
export async function delegateOperation(args: unknown, deps: HierarchyDeps): Promise<DelegationResult> {
  const input = requireObject(args, ['task', 'context']);
  const task = requireString(input, 'task', MAX_TASK_CHARS) as string;
  const context = requireString(input, 'context', MAX_TASK_CHARS, true);

  const [controllerRecord, executorRecord] = await Promise.all([deps.store.get('controller'), deps.store.get('executor')]);
  const missing = [!controllerRecord && 'controller (A)', !executorRecord && 'executor (B)'].filter(Boolean);
  if (missing.length > 0) {
    throw new McpToolError(JSON_RPC_SERVER_ERROR, `Hierarquia incompleta: configure ${missing.join(' e ')} antes de delegar.`);
  }

  const controller = await loadConnector('controller', deps);
  const executor = await loadConnector('executor', deps);
  const secrets = [controller.apiKey, executor.apiKey];

  const controllerPrompt = `<tarefa>\n${task}\n</tarefa>` + (context ? `\n<contexto>\n${context}\n</contexto>` : '');
  const stepA = await runStep('A (controller)', controller, CONTROLLER_SYSTEM, controllerPrompt, deps, secrets);
  const match = INSTRUCTIONS_PATTERN.exec(stepA.text);
  const instructions = match?.[1]?.trim() ?? '';
  if (!instructions) {
    throw new McpToolError(JSON_RPC_SERVER_ERROR, 'O controller (A) não devolveu instruções delimitadas em <instrucoes_para_b>; B não foi chamado.');
  }

  const executorPrompt = `<instrucoes_do_controller>\n${instructions}\n</instrucoes_do_controller>`;
  const stepB = await runStep('B (executor)', executor, EXECUTOR_SYSTEM, executorPrompt, deps, secrets);

  return {
    rule: HIERARCHY_RULE,
    result: stepB.text,
    instructionsForB: instructions,
    steps: [stepMetadata(1, 'controller', stepA), stepMetadata(2, 'executor', stepB)],
  };
}

/** Definições das 3 tools para tools/list (formato MCP: name, description, inputSchema). */
export const HIERARCHY_TOOLS = [
  {
    name: 'get_hierarchy',
    description: 'Mostra a hierarquia A > B (controller e executor) configurada, sem expor chaves.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'configure_hierarchy',
    description: 'Somente admin. Configura o modelo do controller (A) ou do executor (B); valida o modelo em /models e guarda a apiKey cifrada (AES-256-GCM).',
    inputSchema: {
      type: 'object',
      properties: {
        role: { type: 'string', enum: ['controller', 'executor'] },
        provider: { type: 'string', enum: ['anthropic', 'openai-compatible'] },
        model: { type: 'string', description: 'Ex.: claude-opus-5-5 ou claude-sonnet-5-5' },
        apiKey: { type: 'string', description: 'Gravada cifrada; nunca é devolvida.' },
        baseUrl: { type: 'string', description: 'Opcional para anthropic; obrigatório para openai-compatible.' },
      },
      required: ['role', 'provider', 'model', 'apiKey'],
      additionalProperties: false,
    },
  },
  {
    name: 'delegate_operation',
    description: 'Delega uma tarefa pela regra A > B: o controller (A) decompõe e o executor (B) executa. Devolve o resultado e os metadados dos 2 passos.',
    inputSchema: {
      type: 'object',
      properties: {
        task: { type: 'string', description: 'Tarefa a delegar.' },
        context: { type: 'string', description: 'Contexto opcional para o controller.' },
      },
      required: ['task'],
      additionalProperties: false,
    },
  },
] as const;

export type HierarchyToolName = (typeof HIERARCHY_TOOLS)[number]['name'];

export function isHierarchyTool(name: string): name is HierarchyToolName {
  return HIERARCHY_TOOLS.some((tool) => tool.name === name);
}

/** Ponto único para o roteador MCP (Parte 2/8) despachar tools/call destas 3 tools. */
export async function handleHierarchyToolCall(
  name: string,
  args: unknown,
  caller: CallerContext,
  deps: HierarchyDeps,
): Promise<{ content: Array<{ type: 'text'; text: string }>; structuredContent: unknown }> {
  let result: unknown;
  if (name === 'get_hierarchy') {
    requireObject(args, []);
    result = await getHierarchy(deps);
  } else if (name === 'configure_hierarchy') {
    result = await configureHierarchy(caller, args, deps);
  } else if (name === 'delegate_operation') {
    result = await delegateOperation(args, deps);
  } else {
    throw new McpToolError(JSON_RPC_METHOD_NOT_FOUND, `Tool desconhecida neste módulo: ${name}.`);
  }
  return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }], structuredContent: result };
}
