// Parte 10.d — Testes isolados de providers.ts + hierarchy.ts com mocks determinísticos de fetch.
// Nenhuma chamada de rede real. Rodar:
//   "/Users/administrador/Library/Application Support/Antigravity/bin/agy-node" src/test-hierarchy.ts

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createKeyring } from './core/crypto.ts';
import {
  HIERARCHY_TOOLS,
  InMemoryHierarchyStore,
  JSON_RPC_INVALID_PARAMS,
  JSON_RPC_METHOD_NOT_FOUND,
  JSON_RPC_SERVER_ERROR,
  McpToolError,
  handleHierarchyToolCall,
} from './core/hierarchy.ts';
import type { CallerContext, HierarchyDeps } from './core/hierarchy.ts';
import { ANTHROPIC_API_VERSION, ProviderError, complete } from './core/providers.ts';

const KEY_A = 'sk-ant-api-CONTROLLER-0123456789abcdef';
const KEY_B = 'sk-openai-EXECUTOR-fedcba9876543210';
const OPENAI_BASE = 'https://llm.exemplo.com/v1';
const admin: CallerContext = { userId: 'u-admin', email: 'admin@autum.test', role: 'admin' };
const member: CallerContext = { userId: 'u-member', role: 'member' };

interface Recorded {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: any;
}

type Handler = (req: Recorded, signal: AbortSignal | undefined) => Response | Promise<Response>;

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

function mockFetch(routes: Record<string, Handler>) {
  const calls: Recorded[] = [];
  const fetchImpl = async (input: string, init?: RequestInit): Promise<Response> => {
    const req: Recorded = {
      url: input,
      method: init?.method ?? 'GET',
      headers: Object.fromEntries(Object.entries((init?.headers ?? {}) as Record<string, string>).map(([k, v]) => [k.toLowerCase(), v])),
      body: typeof init?.body === 'string' ? JSON.parse(init.body) : null,
    };
    calls.push(req);
    const handler = routes[`${req.method} ${req.url}`];
    if (!handler) return json(404, { error: { type: 'not_found_error', message: `rota não mockada ${req.url}` } });
    return handler(req, init?.signal ?? undefined);
  };
  return { fetchImpl, calls };
}

function freshDeps(fetchImpl: HierarchyDeps['fetchImpl']): HierarchyDeps {
  return {
    store: new InMemoryHierarchyStore(),
    keyring: createKeyring('v1', { v1: crypto.randomBytes(32).toString('hex') }),
    fetchImpl,
    timeoutMs: 2_000,
    now: () => new Date('2026-12-06T12:00:00.000Z'),
  };
}

const validModelRoutes: Record<string, Handler> = {
  'GET https://api.anthropic.com/v1/models/claude-opus-5-5': () => json(200, { id: 'claude-opus-5-5', type: 'model', display_name: 'Claude Opus 5.5' }),
  [`GET ${OPENAI_BASE}/models`]: () => json(200, { data: [{ id: 'modelo-executor' }, { id: 'outro' }] }),
};

const configureA = { role: 'controller', provider: 'anthropic', model: 'claude-opus-5-5', apiKey: KEY_A };
const configureB = { role: 'executor', provider: 'openai-compatible', model: 'modelo-executor', apiKey: KEY_B, baseUrl: OPENAI_BASE };

async function expectToolError(promise: Promise<unknown>, code: number, includes?: string): Promise<McpToolError> {
  try {
    await promise;
  } catch (error) {
    assert.ok(error instanceof McpToolError, `esperava McpToolError, veio ${(error as Error)?.name}: ${(error as Error)?.message}`);
    assert.equal(error.code, code, error.message);
    if (includes) assert.ok(error.message.includes(includes), `mensagem "${error.message}" sem "${includes}"`);
    assert.ok(!error.message.includes(KEY_A) && !error.message.includes(KEY_B), 'mensagem de erro ecoou apiKey');
    return error;
  }
  assert.fail('esperava erro');
}

function assertNoKeys(value: unknown): void {
  const text = JSON.stringify(value);
  for (const key of [KEY_A, KEY_B, KEY_A.slice(0, 12), KEY_B.slice(-12)]) {
    assert.ok(!text.includes(key), 'saída ecoou apiKey (ou parte dela)');
  }
}

async function configureBoth(deps: HierarchyDeps): Promise<void> {
  await handleHierarchyToolCall('configure_hierarchy', configureA, admin, deps);
  await handleHierarchyToolCall('configure_hierarchy', configureB, admin, deps);
}

const tests: Array<[string, () => Promise<void>]> = [
  ['tools/list expõe exatamente get_hierarchy, configure_hierarchy e delegate_operation', async () => {
    assert.deepEqual(HIERARCHY_TOOLS.map((t) => t.name), ['get_hierarchy', 'configure_hierarchy', 'delegate_operation']);
  }],
  ['get_hierarchy sem configuração: ready=false e papéis nulos', async () => {
    const { fetchImpl } = mockFetch({});
    const out = await handleHierarchyToolCall('get_hierarchy', {}, member, freshDeps(fetchImpl));
    assert.deepEqual(out.structuredContent, { rule: 'A > B', ready: false, controller: null, executor: null });
  }],
  ['configure_hierarchy por não-admin: -32000 antes de qualquer chamada externa', async () => {
    const { fetchImpl, calls } = mockFetch(validModelRoutes);
    const deps = freshDeps(fetchImpl);
    await expectToolError(handleHierarchyToolCall('configure_hierarchy', configureA, member, deps), JSON_RPC_SERVER_ERROR, 'admin');
    assert.equal(calls.length, 0);
    assert.equal(await deps.store.get('controller'), null);
  }],
  ['parâmetros inválidos: -32602 sem chamada externa', async () => {
    const { fetchImpl, calls } = mockFetch(validModelRoutes);
    const deps = freshDeps(fetchImpl);
    const bad = [
      { ...configureA, role: 'chefe' },
      { ...configureA, provider: 'outro' },
      { ...configureA, apiKey: '' },
      { ...configureA, extra: 1 },
      { ...configureB, baseUrl: undefined },
      { ...configureB, baseUrl: 'http://llm.exemplo.com/v1' },
      { ...configureB, baseUrl: 'https://user:senha@llm.exemplo.com/v1' },
      'texto',
    ];
    for (const args of bad) {
      await expectToolError(handleHierarchyToolCall('configure_hierarchy', args, admin, deps), JSON_RPC_INVALID_PARAMS);
    }
    await expectToolError(handleHierarchyToolCall('delegate_operation', {}, member, deps), JSON_RPC_INVALID_PARAMS, 'task');
    await expectToolError(handleHierarchyToolCall('delegate_operation', { task: 'x', zzz: 1 }, member, deps), JSON_RPC_INVALID_PARAMS);
    await expectToolError(handleHierarchyToolCall('get_hierarchy', { qualquer: true }, member, deps), JSON_RPC_INVALID_PARAMS);
    assert.equal(calls.length, 0);
  }],
  ['modelo inexistente em /models: -32000, nada salvo e sem eco da chave', async () => {
    const { fetchImpl } = mockFetch({
      'GET https://api.anthropic.com/v1/models/claude-opus-5-5': () =>
        json(404, { error: { type: 'not_found_error', message: `model not found for key ${KEY_A}` } }),
    });
    const deps = freshDeps(fetchImpl);
    await expectToolError(handleHierarchyToolCall('configure_hierarchy', configureA, admin, deps), JSON_RPC_SERVER_ERROR, 'nada foi salvo');
    assert.equal(await deps.store.get('controller'), null);
  }],
  ['modelo fora da lista do provedor openai-compatible: -32000', async () => {
    const { fetchImpl } = mockFetch(validModelRoutes);
    const deps = freshDeps(fetchImpl);
    await expectToolError(
      handleHierarchyToolCall('configure_hierarchy', { ...configureB, model: 'nao-existe' }, admin, deps),
      JSON_RPC_SERVER_ERROR,
      'não aparece em /models',
    );
  }],
  ['configure ok: valida com headers corretos, grava apiKey cifrada e não ecoa a chave', async () => {
    const { fetchImpl, calls } = mockFetch(validModelRoutes);
    const deps = freshDeps(fetchImpl);
    const outA = await handleHierarchyToolCall('configure_hierarchy', configureA, admin, deps);
    const outB = await handleHierarchyToolCall('configure_hierarchy', configureB, admin, deps);
    assert.equal(calls[0].headers['x-api-key'], KEY_A);
    assert.equal(calls[0].headers['anthropic-version'], ANTHROPIC_API_VERSION);
    assert.equal(calls[1].headers.authorization, `Bearer ${KEY_B}`);
    const storedA = await deps.store.get('controller');
    const storedB = await deps.store.get('executor');
    assert.ok(storedA?.apiKeyEnc.startsWith('v1:') && storedB?.apiKeyEnc.startsWith('v1:'));
    assertNoKeys([storedA, storedB, outA, outB]);
    const view = await handleHierarchyToolCall('get_hierarchy', {}, member, deps);
    assert.equal((view.structuredContent as any).ready, true);
    assert.equal((view.structuredContent as any).controller.apiKey, 'configurada (cifrada)');
    assert.equal((view.structuredContent as any).executor.baseUrlHost, 'llm.exemplo.com');
    assertNoKeys(view);
  }],
  ['delegate_operation sem A ou B: -32000 e zero chamadas externas', async () => {
    const { fetchImpl, calls } = mockFetch(validModelRoutes);
    const deps = freshDeps(fetchImpl);
    await expectToolError(handleHierarchyToolCall('delegate_operation', { task: 'x' }, member, deps), JSON_RPC_SERVER_ERROR, 'controller (A) e executor (B)');
    await handleHierarchyToolCall('configure_hierarchy', configureA, admin, deps);
    const before = calls.length;
    await expectToolError(handleHierarchyToolCall('delegate_operation', { task: 'x' }, member, deps), JSON_RPC_SERVER_ERROR, 'executor (B)');
    assert.equal(calls.length, before);
  }],
  ['delegate_operation A > B: só o bloco delimitado de A chega a B; retorna metadados dos 2 passos', async () => {
    const { fetchImpl, calls } = mockFetch({
      ...validModelRoutes,
      'POST https://api.anthropic.com/v1/messages': () =>
        json(200, {
          model: 'claude-opus-5-5',
          stop_reason: 'end_turn',
          content: [{ type: 'text', text: 'Análise curta.\n<instrucoes_para_b>1. Some 2 + 2.\n2. Responda só o número.</instrucoes_para_b>' }],
          usage: { input_tokens: 120, output_tokens: 30 },
        }),
      [`POST ${OPENAI_BASE}/chat/completions`]: () =>
        json(200, { model: 'modelo-executor', choices: [{ message: { content: '4' }, finish_reason: 'stop' }], usage: { prompt_tokens: 40, completion_tokens: 1 } }),
    });
    const deps = freshDeps(fetchImpl);
    await configureBoth(deps);
    const out = await handleHierarchyToolCall('delegate_operation', { task: 'TAREFA-ORIGINAL-ÚNICA: quanto é 2 + 2?' }, member, deps);
    const result = out.structuredContent as any;
    assert.equal(result.rule, 'A > B');
    assert.equal(result.result, '4');
    assert.equal(result.instructionsForB, '1. Some 2 + 2.\n2. Responda só o número.');
    assert.deepEqual(result.steps.map((s: any) => [s.step, s.role, s.model, s.stopReason]), [
      [1, 'controller', 'claude-opus-5-5', 'end_turn'],
      [2, 'executor', 'modelo-executor', 'stop'],
    ]);
    assert.equal(result.steps[0].inputTokens, 120);

    const callA = calls.find((c) => c.url.endsWith('/v1/messages'))!;
    assert.equal(callA.body.model, 'claude-opus-5-5');
    assert.equal(callA.body.fallbacks, 'default');
    assert.equal(callA.headers['anthropic-beta'], 'server-side-fallback-2026-07-01');
    assert.ok(callA.body.messages[0].content.includes('TAREFA-ORIGINAL-ÚNICA'));
    const callB = calls.find((c) => c.url.endsWith('/chat/completions'))!;
    const promptB = JSON.stringify(callB.body.messages);
    assert.ok(promptB.includes('Some 2 + 2'));
    assert.ok(!promptB.includes('TAREFA-ORIGINAL-ÚNICA'), 'B recebeu a tarefa original em vez da saída delimitada de A');
    assert.ok(!promptB.includes('Análise curta'), 'B recebeu texto fora do bloco delimitado');
    assertNoKeys(out);
    assert.equal(out.content[0].text, JSON.stringify(result, null, 2));
  }],
  ['controller sem bloco delimitado: -32000 e B não é chamado', async () => {
    const { fetchImpl, calls } = mockFetch({
      ...validModelRoutes,
      'POST https://api.anthropic.com/v1/messages': () => json(200, { stop_reason: 'end_turn', content: [{ type: 'text', text: 'Fiz tudo sozinho.' }] }),
    });
    const deps = freshDeps(fetchImpl);
    await configureBoth(deps);
    await expectToolError(handleHierarchyToolCall('delegate_operation', { task: 'x' }, member, deps), JSON_RPC_SERVER_ERROR, 'B não foi chamado');
    assert.ok(!calls.some((c) => c.url.endsWith('/chat/completions')));
  }],
  ['erro do provedor que ecoa a chave: mensagem redigida', async () => {
    const { fetchImpl } = mockFetch({
      ...validModelRoutes,
      'POST https://api.anthropic.com/v1/messages': () => json(401, { error: { type: 'authentication_error', message: `invalid x-api-key: ${KEY_A}` } }),
    });
    const deps = freshDeps(fetchImpl);
    await configureBoth(deps);
    const error = await expectToolError(handleHierarchyToolCall('delegate_operation', { task: 'x' }, member, deps), JSON_RPC_SERVER_ERROR, 'HTTP 401');
    assert.ok(error.message.includes('[REDACTED]'));
  }],
  ['recusa (stop_reason refusal) vira -32000 legível', async () => {
    const { fetchImpl } = mockFetch({
      ...validModelRoutes,
      'POST https://api.anthropic.com/v1/messages': () => json(200, { stop_reason: 'refusal', stop_details: { category: 'cyber' }, content: [] }),
    });
    const deps = freshDeps(fetchImpl);
    await configureBoth(deps);
    await expectToolError(handleHierarchyToolCall('delegate_operation', { task: 'x' }, member, deps), JSON_RPC_SERVER_ERROR, 'recusou o pedido (cyber)');
  }],
  ['timeout do provedor: -32000 com "Tempo esgotado"', async () => {
    const { fetchImpl } = mockFetch({
      ...validModelRoutes,
      'POST https://api.anthropic.com/v1/messages': (_req, signal) =>
        new Promise<Response>((_resolve, reject) => {
          // AbortSignal.timeout usa timer "unref": um socket real mantém o processo vivo; o mock precisa de um timer próprio.
          const keepAlive = setTimeout(() => reject(new Error('mock: abort não chegou')), 5_000);
          signal?.addEventListener('abort', () => {
            clearTimeout(keepAlive);
            reject(signal.reason);
          });
        }),
    });
    const deps = freshDeps(fetchImpl);
    await configureBoth(deps);
    deps.timeoutMs = 50;
    await expectToolError(handleHierarchyToolCall('delegate_operation', { task: 'x' }, member, deps), JSON_RPC_SERVER_ERROR, 'Tempo esgotado');
  }],
  ['apiKey cifrada adulterada no banco: -32000 sem chamada externa', async () => {
    const { fetchImpl, calls } = mockFetch(validModelRoutes);
    const deps = freshDeps(fetchImpl);
    await configureBoth(deps);
    const record = (await deps.store.get('executor'))!;
    // Adultera um byte da authTag (trocar o último caractere base64 pode cair só em bits de preenchimento).
    const parts = record.apiKeyEnc.split(':');
    const tag = Buffer.from(parts[2], 'base64url');
    tag[0] ^= 0x01;
    parts[2] = tag.toString('base64url');
    await deps.store.put({ ...record, apiKeyEnc: parts.join(':') });
    const before = calls.length;
    await expectToolError(handleHierarchyToolCall('delegate_operation', { task: 'x' }, member, deps), JSON_RPC_SERVER_ERROR, 'reconfigure');
    assert.equal(calls.length, before);
  }],
  ['tool desconhecida: -32601', async () => {
    const { fetchImpl } = mockFetch({});
    await expectToolError(handleHierarchyToolCall('apagar_tudo', {}, admin, freshDeps(fetchImpl)), JSON_RPC_METHOD_NOT_FOUND);
  }],
  ['providers.complete: resposta não-JSON e erro de rede tratados sem vazar chave', async () => {
    const config = { kind: 'anthropic' as const, baseUrl: 'https://api.anthropic.com', model: 'claude-opus-5-5', apiKey: KEY_A };
    const textResponse = async () => new Response('<html>gateway</html>', { status: 200 });
    await assert.rejects(complete(config, { system: 's', prompt: 'p' }, { fetchImpl: textResponse }), (e: unknown) => e instanceof ProviderError && e.code === 'invalid_response');
    const netFail = async () => { throw new Error(`connect ECONNREFUSED com chave ${KEY_A}`); };
    await assert.rejects(complete(config, { system: 's', prompt: 'p' }, { fetchImpl: netFail }), (e: unknown) =>
      e instanceof ProviderError && e.code === 'network' && !e.message.includes(KEY_A));
  }],
];

let failed = 0;
for (const [name, run] of tests) {
  try {
    await run();
    console.log(`ok   - ${name}`);
  } catch (error) {
    failed += 1;
    console.log(`FAIL - ${name}\n       ${(error as Error).message}`);
  }
}
console.log(`\ntest-hierarchy: ${tests.length - failed}/${tests.length} passaram`);
if (failed > 0) process.exit(1);
