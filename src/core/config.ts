import { Buffer } from 'node:buffer';
import fs from 'node:fs';
import path from 'node:path';

export type NodeEnvironment = 'development' | 'production' | 'test';

export interface ModelEndpointIntent {
  label: string;
  /** Identificador solicitado (tratado como intencao verificavel em /models, nunca assumido cegamente). */
  requestedModelId: string;
  baseUrl: string;
  apiKeyConfigured: boolean;
}

export interface AppConfig {
  nodeEnv: NodeEnvironment;
  host: string;
  port: number;
  databaseUrl: string;
  externalDatabaseUrl: string;
  mcpPublicBaseUrl: string;
  oauthRedirectUri: string;
  encryptionKey: string;
  jwtSigningSecret: string;
  mcpBearerToken: string;
  mcpAdminEmail: string;
  mcpModule: string;
  mcpServiceName: string;
  appTitle: string;
  dataDir: string;
  modelA: ModelEndpointIntent;
  modelB: ModelEndpointIntent;
}

/**
 * Faz parsing deterministico de conteudo .env sem dependencias externas.
 */
export function parseDotEnvContent(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const rawLine of raw.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const withoutExport = trimmed.startsWith('export ')
      ? trimmed.slice('export '.length).trim()
      : trimmed;
    const eqIdx = withoutExport.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = withoutExport.slice(0, eqIdx).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    let val = withoutExport.slice(eqIdx + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    } else {
      const commentIdx = val.indexOf(' #');
      if (commentIdx >= 0) {
        val = val.slice(0, commentIdx).trim();
      }
    }
    out[key] = val;
  }
  return out;
}

export function loadDotEnvFile(envFilePath: string): Record<string, string> {
  try {
    if (!fs.existsSync(envFilePath)) return {};
    return parseDotEnvContent(fs.readFileSync(envFilePath, 'utf8'));
  } catch {
    return {};
  }
}

export function isValid32ByteKey(rawKey: string): boolean {
  const trimmed = rawKey.trim();
  if (!trimmed) return false;
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return true;
  }
  try {
    const decoded = Buffer.from(trimmed, 'base64');
    return decoded.byteLength === 32;
  } catch {
    return false;
  }
}

function normalizeBaseUrl(rawUrl: string): string {
  return rawUrl.trim().replace(/\/+$/, '');
}

function deriveBaseUrlFromRedirect(redirectUri: string): string {
  try {
    const parsed = new URL(redirectUri);
    return `${parsed.protocol}//${parsed.host}`;
  } catch {
    return '';
  }
}

export function loadAppConfig(options?: {
  env?: NodeJS.ProcessEnv;
  envFilePath?: string;
  defaultDataDir?: string;
  enforceProductionChecks?: boolean;
}): AppConfig {
  const fileVars = options?.envFilePath ? loadDotEnvFile(options.envFilePath) : {};
  const srcEnv = options?.env ?? process.env;

  const getVar = (key: string, fallback = ''): string => {
    const fromProc = srcEnv[key];
    if (typeof fromProc === 'string' && fromProc.trim() !== '') {
      return fromProc.trim();
    }
    const fromFile = fileVars[key];
    if (typeof fromFile === 'string' && fromFile.trim() !== '') {
      return fromFile.trim();
    }
    return fallback;
  };

  const rawEnv = getVar('NODE_ENV', 'development').toLowerCase();
  const nodeEnv: NodeEnvironment =
    rawEnv === 'production' ? 'production' : rawEnv === 'test' ? 'test' : 'development';

  const defaultHost = nodeEnv === 'production' ? '0.0.0.0' : '127.0.0.1';
  const host = getVar('HOST', defaultHost);

  const rawPort = Number(getVar('PORT', '18492'));
  if (!Number.isInteger(rawPort) || rawPort < 1 || rawPort > 65535) {
    throw new Error(`PORT invalida: "${getVar('PORT')}". Informe inteiro entre 1 e 65535.`);
  }
  const port = rawPort;

  const explicitRedirect = getVar('OAUTH_REDIRECT_URI', '');
  const explicitBaseUrl = normalizeBaseUrl(getVar('MCP_PUBLIC_BASE_URL', ''));
  const derivedFromRedirect = explicitRedirect ? deriveBaseUrlFromRedirect(explicitRedirect) : '';
  const localHostForUrl = host === '0.0.0.0' ? '127.0.0.1' : host;
  const mcpPublicBaseUrl =
    explicitBaseUrl || derivedFromRedirect || `http://${localHostForUrl}:${port}`;
  const oauthRedirectUri = explicitRedirect || `${mcpPublicBaseUrl}/oauth/callback`;

  const mcpModule = getVar('MCP_MODULE', 'autum').toLowerCase();
  const mcpServiceName = getVar('MCP_SERVICE_NAME', `${mcpModule}-mcp`);
  const appTitle = getVar('APP_TITLE', 'Autum MCP — Painel OAuth 2.1 & Multi-MCP');
  const dataDir = getVar(
    'PLUGIN_DATA',
    options?.defaultDataDir || path.resolve(process.cwd(), '.data'),
  );

  const cfg: AppConfig = {
    nodeEnv,
    host,
    port,
    databaseUrl: getVar('DATABASE_URL', ''),
    externalDatabaseUrl: getVar('EXTERNAL_DATABASE_URL', ''),
    mcpPublicBaseUrl,
    oauthRedirectUri,
    encryptionKey: getVar('ENCRYPTION_KEY', ''),
    jwtSigningSecret: getVar('JWT_SIGNING_SECRET', ''),
    mcpBearerToken: getVar('MCP_BEARER_TOKEN', ''),
    mcpAdminEmail: getVar('MCP_ADMIN_EMAIL', ''),
    mcpModule,
    mcpServiceName,
    appTitle,
    dataDir,
    modelA: {
      label: getVar('MODEL_A_LABEL', 'Modelo A (Controller)'),
      requestedModelId: getVar('MODEL_A_ID', ''),
      baseUrl: normalizeBaseUrl(getVar('MODEL_A_BASE_URL', '')),
      apiKeyConfigured: Boolean(getVar('MODEL_A_API_KEY', '')),
    },
    modelB: {
      label: getVar('MODEL_B_LABEL', 'Modelo B (Executor)'),
      requestedModelId: getVar('MODEL_B_ID', ''),
      baseUrl: normalizeBaseUrl(getVar('MODEL_B_BASE_URL', '')),
      apiKeyConfigured: Boolean(getVar('MODEL_B_API_KEY', '')),
    },
  };

  if (options?.enforceProductionChecks ?? nodeEnv === 'production') {
    validateProductionConfig(cfg);
  }

  return cfg;
}

export function validateProductionConfig(cfg: AppConfig): void {
  const missing: string[] = [];
  if (!cfg.databaseUrl) {
    missing.push('DATABASE_URL');
  }
  if (!cfg.encryptionKey || !isValid32ByteKey(cfg.encryptionKey)) {
    missing.push('ENCRYPTION_KEY (32 bytes em hex de 64 chars ou base64)');
  }
  if (!cfg.jwtSigningSecret || cfg.jwtSigningSecret.length < 32) {
    missing.push('JWT_SIGNING_SECRET (minimo 32 caracteres para OAuth 2.1 proprio na Cloud)');
  }
  if (!cfg.mcpPublicBaseUrl.startsWith('https://')) {
    missing.push('MCP_PUBLIC_BASE_URL com HTTPS obrigatorio em producao');
  }
  if (!cfg.oauthRedirectUri.startsWith('https://')) {
    missing.push('OAUTH_REDIRECT_URI com HTTPS obrigatorio em producao');
  }
  if (missing.length > 0) {
    throw new Error(
      `Configuracao de producao invalida ou incompleta: ${missing.join(', ')}.`,
    );
  }
}
