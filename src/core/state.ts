import { canCallTool } from './auth.ts';
import type { AppConfig, ModelEndpointIntent } from './config.ts';

/** Fonte única dos status visuais de token (UI, JSON e limpeza em repouso no banco). */
export const TOKEN_VISUAL_STATUSES = ['Token ativo', 'Expirado', 'Sem token'] as const;
export type TokenVisualStatus = (typeof TOKEN_VISUAL_STATUSES)[number];

export interface SanitizedUserView {
  id: string;
  email: string;
  name: string;
  role: 'admin' | 'manager' | 'member' | 'viewer';
  status: 'active' | 'suspended' | 'pending';
  provider: string;
  scopes: string[];
  tokenStatus: TokenVisualStatus;
  lastLoginAt: string | null;
  createdAt: string;
}

export interface SanitizedHierarchyStatus {
  rule: 'A > B';
  ready: boolean;
  controller: ModelEndpointIntent & { verifiedAvailable?: boolean };
  executor: ModelEndpointIntent & { verifiedAvailable?: boolean };
}

export interface PublicServiceState {
  serviceName: string;
  appTitle: string;
  activeModule: string;
  nodeEnv: string;
  mcpEndpoint: string;
  oauthMetadataEndpoints: {
    protectedResource: string;
    authorizationServer: string;
    dynamicClientRegistration: string;
  };
  googleAuthUsed: false;
  sqlAdminAllowed: boolean;
  userAdminAllowed: boolean;
  hierarchy: SanitizedHierarchyStatus;
}

const SECRET_KEY_PATTERN =
  /(api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|secret|encryption[_-]?key|authorization|private[_-]?key|^(?:connection[_-]?(?:url|string)|(?:external[_-]?)?database[_-]?url|new[_-]?password)$)/i;

const JWT_INLINE_PATTERN = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const JWT_PREFIX_PATTERN = /\beyJ[A-Za-z0-9_-]{5,}(?:\.\.\.|…)?/g;
const BEARER_PATTERN = /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi;
const SK_KEY_PATTERN = /\b(sk-[A-Za-z0-9_-]{10,})\b/g;

/**
 * Converte estado bruto de token em status estritamente visual,
 * impedindo vazamento de prefixos JWT (eyJ...) na UI ou em respostas JSON.
 */
export function computeTokenVisualStatus(input?: {
  hasToken?: boolean | null;
  rawToken?: string | null;
  expiresAt?: string | number | Date | null;
  nowMs?: number;
}): TokenVisualStatus {
  const present = Boolean(
    input?.hasToken || (typeof input?.rawToken === 'string' && input.rawToken.trim().length > 0),
  );
  if (!present) {
    return 'Sem token';
  }
  if (input?.expiresAt !== undefined && input?.expiresAt !== null && input.expiresAt !== '') {
    const expMs =
      typeof input.expiresAt === 'number'
        ? input.expiresAt
        : input.expiresAt instanceof Date
          ? input.expiresAt.getTime()
          : Date.parse(String(input.expiresAt));
    const refNow = input.nowMs ?? Date.now();
    if (!Number.isNaN(expMs) && expMs <= refNow) {
      return 'Expirado';
    }
  }
  return 'Token ativo';
}

export function redactSecretText(text: string): string {
  return text
    .replace(BEARER_PATTERN, 'Bearer [REDACTED]')
    .replace(JWT_INLINE_PATTERN, '[REDACTED_JWT]')
    .replace(JWT_PREFIX_PATTERN, '[REDACTED_TOKEN]')
    .replace(SK_KEY_PATTERN, '[REDACTED_API_KEY]');
}

/**
 * Remove recursivamente chaves sensiveis e mascara tokens em qualquer estrutura serializavel.
 */
export function sanitizePublicPayload<T>(value: T): T {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') {
    return redactSecretText(value) as unknown as T;
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizePublicPayload(item)) as unknown as T;
  }
  if (typeof value === 'object') {
    const src = value as Record<string, unknown>;
    const clean: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(src)) {
      if (key === 'access_token_preview') {
        if (val === 'Token ativo' || val === 'Expirado' || val === 'Sem token') {
          clean[key] = val;
        } else if (val === null || val === undefined || val === '') {
          clean[key] = 'Sem token';
        } else {
          clean[key] = computeTokenVisualStatus({ rawToken: String(val) });
        }
        continue;
      }
      if (SECRET_KEY_PATTERN.test(key)) {
        continue;
      }
      clean[key] = sanitizePublicPayload(val);
    }
    return clean as T;
  }
  return value;
}

/** Linha de usuário como o banco devolve (snake_case): só os campos que a projeção pública lê. */
export interface PublicUserSource {
  id: string;
  email: string;
  name: string;
  role: SanitizedUserView['role'];
  status: SanitizedUserView['status'];
  provider: string;
  scopes: string | null;
  access_token_preview: string | null;
  last_login_at: string | null;
  created_at: string;
}

/**
 * Projeção pública de um usuário, por lista fechada de campos: é o que sai para painel, modelo e JSON.
 * Coluna nova no banco não vaza por padrão; provider_user_id, avatar_url e password_hash ficam de fora.
 */
export function toSanitizedUserView(user: PublicUserSource): SanitizedUserView {
  const stored = user.access_token_preview;
  return {
    id: user.id,
    email: user.email,
    name: user.name,
    role: user.role,
    status: user.status,
    provider: user.provider,
    scopes: String(user.scopes ?? '').split(/\s+/).filter(Boolean),
    tokenStatus: (TOKEN_VISUAL_STATUSES as readonly string[]).includes(stored ?? '')
      ? (stored as TokenVisualStatus)
      : computeTokenVisualStatus({ rawToken: stored }),
    lastLoginAt: user.last_login_at,
    createdAt: user.created_at,
  };
}

export function buildPublicServiceState(
  cfg: AppConfig,
  viewerRole?: 'admin' | 'manager' | 'member' | 'viewer' | null,
  overrides?: {
    controllerVerified?: boolean;
    executorVerified?: boolean;
  },
): PublicServiceState {
  const base = cfg.mcpPublicBaseUrl.replace(/\/+$/, '');
  const controllerReady = Boolean(cfg.modelA.requestedModelId && cfg.modelA.apiKeyConfigured);
  const executorReady = Boolean(cfg.modelB.requestedModelId && cfg.modelB.apiKeyConfigured);

  return {
    serviceName: cfg.mcpServiceName,
    appTitle: cfg.appTitle,
    activeModule: cfg.mcpModule,
    nodeEnv: cfg.nodeEnv,
    mcpEndpoint: `${base}/mcp`,
    oauthMetadataEndpoints: {
      protectedResource: `${base}/.well-known/oauth-protected-resource`,
      authorizationServer: `${base}/.well-known/oauth-authorization-server`,
      dynamicClientRegistration: `${base}/oauth/register`,
    },
    googleAuthUsed: false,
    // Dono da regra é a tabela RBAC (auth.ts): aba SQL = poder chamar app_configure_postgres.
    sqlAdminAllowed: viewerRole ? canCallTool(viewerRole, 'app_configure_postgres') : false,
    userAdminAllowed: viewerRole ? canCallTool(viewerRole, 'app_create_user') : false,
    hierarchy: {
      rule: 'A > B',
      ready: controllerReady && executorReady,
      controller: {
        ...cfg.modelA,
        verifiedAvailable: overrides?.controllerVerified,
      },
      executor: {
        ...cfg.modelB,
        verifiedAvailable: overrides?.executorVerified,
      },
    },
  };
}
