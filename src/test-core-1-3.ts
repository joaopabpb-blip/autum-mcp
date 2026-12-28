import assert from 'node:assert/strict';
import { loadAppConfig, parseDotEnvContent, validateProductionConfig } from './core/config.ts';
import { createMcpRouter } from './core/mcp-router.ts';
import {
  ConvertedResourceMemoryStore,
  castScalar,
  convertTextToResource,
} from './core/resource-converter.ts';
import {
  buildPublicServiceState,
  computeTokenVisualStatus,
  sanitizePublicPayload,
} from './core/state.ts';
import { JSON_RPC_ERRORS } from './core/types.ts';
import { createTemplateModule } from './modules/template/index.ts';

async function runTests() {
  // --- PARTE 1: config.ts + state.ts ---
  const parsedEnv = parseDotEnvContent(`
    # Comentario
    PORT=19001
    export MCP_MODULE="autum"
    APP_TITLE='Painel Jujuba Sensei'
    MODEL_A_ID=claude-opus-5-5 # inline comment
  `);
  assert.equal(parsedEnv.PORT, '19001');
  assert.equal(parsedEnv.MCP_MODULE, 'autum');
  assert.equal(parsedEnv.APP_TITLE, 'Painel Jujuba Sensei');
  assert.equal(parsedEnv.MODEL_A_ID, 'claude-opus-5-5');

  const devCfg = loadAppConfig({
    env: {
      NODE_ENV: 'development',
      PORT: '18492',
      MODEL_A_ID: 'claude-opus-5-5',
      MODEL_A_API_KEY: 'sk-ant-secret-1234567890',
    },
  });
  assert.equal(devCfg.host, '127.0.0.1');
  assert.equal(devCfg.port, 18492);
  assert.equal(devCfg.mcpPublicBaseUrl, 'http://127.0.0.1:18492');
  assert.equal(devCfg.oauthRedirectUri, 'http://127.0.0.1:18492/oauth/callback');
  assert.equal(devCfg.modelA.apiKeyConfigured, true);

  // Producao sem chaves obrigatorias deve falhar imediatamente
  assert.throws(
    () =>
      validateProductionConfig({
        ...devCfg,
        nodeEnv: 'production',
      }),
    /Configuracao de producao invalida/,
  );

  // Producao completa com HTTPS, ENCRYPTION_KEY 32 bytes hex e JWT_SIGNING_SECRET forte deve passar
  const prodCfg = loadAppConfig({
    env: {
      NODE_ENV: 'production',
      PORT: '8080',
      DATABASE_URL: 'postgresql://autum:secret@postgres:5432/db_autum',
      MCP_PUBLIC_BASE_URL: 'https://mcp.autum.com.br',
      OAUTH_REDIRECT_URI: 'https://mcp.autum.com.br/oauth/callback',
      ENCRYPTION_KEY: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      JWT_SIGNING_SECRET: 'super-secret-cloud-oauth21-signing-key-32chars!',
    },
  });
  assert.equal(prodCfg.host, '0.0.0.0');
  assert.equal(prodCfg.mcpPublicBaseUrl, 'https://mcp.autum.com.br');

  // Sanitizacao de estado e mascaramento de JWT
  assert.equal(computeTokenVisualStatus({ rawToken: '' }), 'Sem token');
  assert.equal(
    computeTokenVisualStatus({ rawToken: 'tok', expiresAt: Date.now() - 5000 }),
    'Expirado',
  );
  assert.equal(
    computeTokenVisualStatus({ rawToken: 'tok', expiresAt: Date.now() + 60000 }),
    'Token ativo',
  );

  const dirtyPayload = {
    email: 'cliente@autum.com.br',
    apiKey: 'sk-ant-999999999999999',
    refresh_token: 'rt_secret',
    access_token_preview: 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...',
    note: 'Token vazado eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123456789 e Bearer secretToken12345',
  };
  const sanitized = sanitizePublicPayload(dirtyPayload) as Record<string, unknown>;
  assert.equal('apiKey' in sanitized, false);
  assert.equal('refresh_token' in sanitized, false);
  assert.equal(sanitized.access_token_preview, 'Token ativo');
  assert.equal(String(sanitized.note).includes('eyJ'), false);

  const pubStateViewer = buildPublicServiceState(prodCfg, 'viewer');
  assert.equal(pubStateViewer.googleAuthUsed, false);
  assert.equal(pubStateViewer.sqlAdminAllowed, false);
  assert.equal(
    pubStateViewer.oauthMetadataEndpoints.dynamicClientRegistration,
    'https://mcp.autum.com.br/oauth/register',
  );
  const pubStateAdmin = buildPublicServiceState(prodCfg, 'admin');
  assert.equal(pubStateAdmin.sqlAdminAllowed, true);
  console.log('✓ Parte 1 (config.ts + state.ts) validada com sucesso');

  // --- PARTE 2: types.ts + mcp-router.ts + modules/template ---
  const auditTrail: Array<{ toolName: string; status: string }> = [];
  const store = new ConvertedResourceMemoryStore();
  const router = createMcpRouter({
    serverName: 'autum-mcp-cloud',
    serverVersion: '1.1.0',
    modules: [createTemplateModule('template-test')],
    coreResourceTemplates: () => store.listResourceTemplates(),
    coreResources: () => store.listResources(),
    handleCoreResourceRead: async (uri) => store.readResource(uri),
    authorizeToolCall: (toolName, user) => {
      if (toolName === 'template_ping_module' && user?.status === 'suspended') {
        throw new Error('Conta suspensa pelo RBAC');
      }
    },
    onAuditToolCall: (entry) => {
      auditTrail.push({ toolName: entry.toolName, status: entry.status });
    },
  });

  const initOut = await router.dispatch({
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: { protocolVersion: '2025-03-26' },
  });
  assert.equal(initOut.kind, 'json');
  assert.ok(initOut.sessionId && router.hasSession(initOut.sessionId));

  // Notificacao sem id deve retornar 204 No Content
  const notifOut = await router.dispatch(
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { sessionId: initOut.sessionId },
  );
  assert.equal(notifOut.kind, 'no_content');
  assert.equal(notifOut.statusCode, 204);

  const pingOut = await router.dispatch({ jsonrpc: '2.0', id: 2, method: 'ping' });
  assert.equal(pingOut.kind, 'json');
  if (pingOut.kind === 'json' && 'result' in pingOut.body) {
    assert.deepEqual(pingOut.body.result, {});
  }

  const callOk = await router.dispatch(
    {
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'template_ping_module', arguments: { echo: 'fábrica pronta' } },
    },
    {
      authUser: {
        id: 'u1',
        email: 'admin@autum.com.br',
        role: 'admin',
        status: 'active',
        scopes: ['mcp:full'],
      },
    },
  );
  assert.equal(callOk.kind, 'json');

  const callDenied = await router.dispatch(
    {
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: { name: 'template_ping_module', arguments: {} },
    },
    {
      authUser: {
        id: 'u2',
        email: 'suspenso@autum.com.br',
        role: 'viewer',
        status: 'suspended',
        scopes: [],
      },
    },
  );
  assert.equal(callDenied.kind, 'json');
  if (callDenied.kind === 'json' && 'error' in callDenied.body) {
    assert.equal(callDenied.body.error.code, JSON_RPC_ERRORS.FORBIDDEN_ERROR);
  }

  const callUnknown = await router.dispatch({
    jsonrpc: '2.0',
    id: 5,
    method: 'tools/call',
    params: { name: 'inexistente', arguments: {} },
  });
  if (callUnknown.kind === 'json' && 'error' in callUnknown.body) {
    assert.equal(callUnknown.body.error.code, JSON_RPC_ERRORS.METHOD_NOT_FOUND);
  }
  assert.equal(auditTrail.length, 2);
  console.log('✓ Parte 2 (types.ts + mcp-router.ts + modules/template) validada com sucesso');

  // --- PARTE 3: resource-converter.ts (Port TS do ResourceJSON) ---
  assert.equal(castScalar('true'), true);
  assert.equal(castScalar('00123'), '00123');
  assert.equal(castScalar('42'), 42);
  assert.equal(castScalar('1490.50'), 1490.5);

  const mdSample = `# Proposta Jujuba Sensei
Cliente: Jujuba Sensei
Cidade: Belo Horizonte
Produto: Autum Enterprise MCP
Licenca Ativa: Sim
Valor: R$ 2.490,90
Tags: educacao, ia, mcp

Este documento consolida os termos tecnicos do contrato na VPS.

## Entregaveis Operacionais
- Servidor Streamable HTTP na rota /mcp
- OAuth 2.1 proprio com DCR para o Claude
`;

  const converted = convertTextToResource({
    text: mdSample,
    resourceUri: 'autum://cliente/jujuba-sensei',
  });
  assert.equal(converted.resource.title, 'Proposta Jujuba Sensei');
  assert.equal(converted.resource.sections.length, 2);
  assert.equal(converted.resource.sections[0].level, 1);
  assert.equal(converted.resource.sections[0].attributes?.cliente, 'Jujuba Sensei');
  assert.equal(converted.resource.sections[0].attributes?.cidade, 'Belo Horizonte');
  assert.equal(converted.resource.sections[0].attributes?.licenca_ativa, true);
  assert.equal(converted.resource.sections[0].attributes?.valor_brl, 2490.9);
  assert.deepEqual(converted.resource.sections[0].attributes?.tags, ['educacao', 'ia', 'mcp']);
  assert.equal(converted.resource.sections[0].paragraphs.length, 1);
  assert.equal(converted.resource.sections[1].level, 2);
  assert.equal(converted.resource.sections[1].items.length, 2);
  assert.equal(converted.schema.title, 'ConvertedResource');
  assert.equal(converted.schema.$schema, 'https://json-schema.org/draft/2020-12/schema');

  store.put(converted);
  const readOut = await router.dispatch({
    jsonrpc: '2.0',
    id: 6,
    method: 'resources/read',
    params: { uri: 'autum://cliente/jujuba-sensei' },
  });
  assert.equal(readOut.kind, 'json');
  if (readOut.kind === 'json' && 'result' in readOut.body) {
    const resObj = readOut.body.result as { contents: Array<{ text: string }> };
    const parsedBack = JSON.parse(resObj.contents[0].text);
    assert.equal(parsedBack.resource.sections[0].attributes.cliente, 'Jujuba Sensei');
  }

  const csvOut = convertTextToResource({
    text: 'cliente,cidade,produto,licenca_ativa,valor_brl\nJujuba Sensei,Nova Lima,Autum Pro,true,1990.00',
    resourceUri: 'autum://dataset/clientes',
    mimeType: 'text/csv',
  });
  assert.equal(csvOut.detectedFormat, 'csv');
  assert.equal(csvOut.resource.sections[0].attributes?.cidade, 'Nova Lima');
  assert.equal(csvOut.resource.sections[0].attributes?.licenca_ativa, true);
  console.log('✓ Parte 3 (resource-converter.ts — ResourceJSON TS + JSON Schema 2020-12) validada com sucesso');
}

runTests().catch((err) => {
  console.error('FALHA NOS TESTES PARTES 1-3:', err);
  process.exit(1);
});
