import crypto from 'node:crypto';
import { redactSecretText } from './state.ts';
import {
  JSON_RPC_ERRORS,
  McpRpcException,
  type AuthUserContext,
  type JsonRpcId,
  type JsonRpcRequest,
  type JsonRpcResponse,
  type McpClientModule,
  type McpResourceDefinition,
  type McpResourceReadResult,
  type McpResourceTemplateDefinition,
  type McpToolCallResult,
  type McpToolDefinition,
} from './types.ts';

export const DEFAULT_MCP_PROTOCOL_VERSION = '2025-03-26';
export const SUPPORTED_MCP_PROTOCOLS = new Set([
  '2025-06-18',
  '2025-03-26',
  '2024-11-05',
]);

export type DispatchOutcome =
  | { kind: 'no_content'; statusCode: 204; sessionId?: string }
  | { kind: 'json'; statusCode: 200; body: JsonRpcResponse; sessionId?: string };

export interface McpRouterOptions {
  serverName: string;
  serverVersion: string;
  instructions?: string;
  coreTools?: () => McpToolDefinition[];
  coreResources?: () => McpResourceDefinition[];
  coreResourceTemplates?: () => McpResourceTemplateDefinition[];
  handleCoreToolCall?: (
    toolName: string,
    args: Record<string, unknown>,
    authUser?: AuthUserContext | null,
  ) => Promise<McpToolCallResult | null>;
  handleCoreResourceRead?: (
    uri: string,
    authUser?: AuthUserContext | null,
  ) => Promise<McpResourceReadResult | null>;
  authorizeToolCall?: (
    toolName: string,
    authUser?: AuthUserContext | null,
  ) => Promise<void> | void;
  onAuditToolCall?: (entry: {
    user?: AuthUserContext | null;
    toolName: string;
    status: 'ok' | 'denied' | 'error';
    summary: string;
  }) => Promise<void> | void;
  modules?: McpClientModule[];
}

export interface McpRouterInstance {
  dispatch(
    rawPayload: unknown,
    context?: { authUser?: AuthUserContext | null; sessionId?: string },
  ): Promise<DispatchOutcome>;
  createSession(): string;
  hasSession(sessionId: string): boolean;
  deleteSession(sessionId: string): boolean;
  listAllTools(): McpToolDefinition[];
}

function makeErrorResponse(
  id: JsonRpcId,
  code: number,
  message: string,
  data?: unknown,
): JsonRpcResponse {
  return {
    jsonrpc: '2.0',
    id,
    error: {
      code,
      message: redactSecretText(message),
      ...(data !== undefined ? { data } : {}),
    },
  };
}

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

export function createMcpRouter(opts: McpRouterOptions): McpRouterInstance {
  const activeModules = opts.modules ?? [];
  const sessions = new Map<string, { createdAt: number; lastSeenAt: number }>();
  const MAX_SESSIONS = 1024;

  const createSession = (): string => {
    if (sessions.size >= MAX_SESSIONS) {
      const oldestKey = sessions.keys().next().value;
      if (oldestKey) sessions.delete(oldestKey);
    }
    const id = crypto.randomUUID();
    const now = Date.now();
    sessions.set(id, { createdAt: now, lastSeenAt: now });
    return id;
  };

  const hasSession = (sessionId: string): boolean => {
    const found = sessions.get(sessionId);
    if (!found) return false;
    found.lastSeenAt = Date.now();
    return true;
  };

  const deleteSession = (sessionId: string): boolean => sessions.delete(sessionId);

  const listAllTools = (): McpToolDefinition[] => {
    const merged = new Map<string, McpToolDefinition>();
    for (const tool of opts.coreTools?.() ?? []) {
      merged.set(tool.name, tool);
    }
    for (const mod of activeModules) {
      for (const tool of mod.registerTools()) {
        merged.set(tool.name, tool);
      }
    }
    return Array.from(merged.values());
  };

  const listAllResources = (): McpResourceDefinition[] => {
    const merged = new Map<string, McpResourceDefinition>();
    for (const res of opts.coreResources?.() ?? []) {
      merged.set(res.uri, res);
    }
    for (const mod of activeModules) {
      for (const res of mod.registerResources?.() ?? []) {
        merged.set(res.uri, res);
      }
    }
    return Array.from(merged.values());
  };

  const listAllTemplates = (): McpResourceTemplateDefinition[] => {
    const merged = new Map<string, McpResourceTemplateDefinition>();
    for (const tpl of opts.coreResourceTemplates?.() ?? []) {
      merged.set(tpl.uriTemplate, tpl);
    }
    for (const mod of activeModules) {
      for (const tpl of mod.registerResourceTemplates?.() ?? []) {
        merged.set(tpl.uriTemplate, tpl);
      }
    }
    return Array.from(merged.values());
  };

  const safeAudit = async (entry: {
    user?: AuthUserContext | null;
    toolName: string;
    status: 'ok' | 'denied' | 'error';
    summary: string;
  }) => {
    if (!opts.onAuditToolCall) return;
    try {
      await opts.onAuditToolCall({
        ...entry,
        summary: redactSecretText(entry.summary).slice(0, 240),
      });
    } catch {
      // Falha em callback auxiliar de auditoria nao deve vazar segredo
    }
  };

  const dispatch = async (
    rawPayload: unknown,
    context?: { authUser?: AuthUserContext | null; sessionId?: string },
  ): Promise<DispatchOutcome> => {
    if (!isPlainObject(rawPayload) || rawPayload.jsonrpc !== '2.0' || typeof rawPayload.method !== 'string') {
      return {
        kind: 'json',
        statusCode: 200,
        body: makeErrorResponse(
          isPlainObject(rawPayload) && (typeof rawPayload.id === 'string' || typeof rawPayload.id === 'number')
            ? rawPayload.id
            : null,
          JSON_RPC_ERRORS.INVALID_REQUEST,
          'Requisicao JSON-RPC 2.0 invalida: esperado objeto com jsonrpc="2.0" e method.',
        ),
      };
    }

    const req = rawPayload as unknown as JsonRpcRequest;
    const hasId = Object.prototype.hasOwnProperty.call(rawPayload, 'id') && req.id !== undefined;
    const reqId: JsonRpcId = hasId ? (req.id ?? null) : null;
    const params = req.params === undefined ? {} : req.params;

    // Notificacoes JSON-RPC sem id (ex.: notifications/initialized, notifications/cancelled) -> 204 No Content
    if (!hasId) {
      return {
        kind: 'no_content',
        statusCode: 204,
        sessionId: context?.sessionId,
      };
    }

    if (!isPlainObject(params)) {
      return {
        kind: 'json',
        statusCode: 200,
        sessionId: context?.sessionId,
        body: makeErrorResponse(
          reqId,
          JSON_RPC_ERRORS.INVALID_PARAMS,
          'Parametros JSON-RPC devem ser um objeto.',
        ),
      };
    }

    try {
      switch (req.method) {
        case 'initialize': {
          const clientVersion =
            typeof params.protocolVersion === 'string' ? params.protocolVersion : '';
          const negotiated = SUPPORTED_MCP_PROTOCOLS.has(clientVersion)
            ? clientVersion
            : DEFAULT_MCP_PROTOCOL_VERSION;
          const assignedSession = context?.sessionId && hasSession(context.sessionId)
            ? context.sessionId
            : createSession();

          return {
            kind: 'json',
            statusCode: 200,
            sessionId: assignedSession,
            body: {
              jsonrpc: '2.0',
              id: reqId,
              result: {
                protocolVersion: negotiated,
                capabilities: {
                  tools: { listChanged: false },
                  resources: { subscribe: false, listChanged: false },
                },
                serverInfo: {
                  name: opts.serverName,
                  version: opts.serverVersion,
                },
                ...(opts.instructions ? { instructions: opts.instructions } : {}),
              },
            },
          };
        }

        case 'ping': {
          return {
            kind: 'json',
            statusCode: 200,
            sessionId: context?.sessionId,
            body: {
              jsonrpc: '2.0',
              id: reqId,
              result: {},
            },
          };
        }

        case 'tools/list': {
          return {
            kind: 'json',
            statusCode: 200,
            sessionId: context?.sessionId,
            body: {
              jsonrpc: '2.0',
              id: reqId,
              result: {
                tools: listAllTools(),
              },
            },
          };
        }

        case 'resources/list': {
          return {
            kind: 'json',
            statusCode: 200,
            sessionId: context?.sessionId,
            body: {
              jsonrpc: '2.0',
              id: reqId,
              result: {
                resources: listAllResources(),
              },
            },
          };
        }

        case 'resources/templates/list': {
          return {
            kind: 'json',
            statusCode: 200,
            sessionId: context?.sessionId,
            body: {
              jsonrpc: '2.0',
              id: reqId,
              result: {
                resourceTemplates: listAllTemplates(),
              },
            },
          };
        }

        case 'resources/read': {
          const uri = typeof params.uri === 'string' ? params.uri.trim() : '';
          if (!uri) {
            throw new McpRpcException(
              JSON_RPC_ERRORS.INVALID_PARAMS,
              'Parametro obrigatorio "uri" ausente em resources/read.',
            );
          }

          if (opts.handleCoreResourceRead) {
            const coreRead = await opts.handleCoreResourceRead(uri, context?.authUser);
            if (coreRead) {
              return {
                kind: 'json',
                statusCode: 200,
                sessionId: context?.sessionId,
                body: { jsonrpc: '2.0', id: reqId, result: coreRead },
              };
            }
          }

          for (const mod of activeModules) {
            if (!mod.handleResourceRead) continue;
            const modRead = await mod.handleResourceRead(uri, context?.authUser);
            if (modRead) {
              return {
                kind: 'json',
                statusCode: 200,
                sessionId: context?.sessionId,
                body: { jsonrpc: '2.0', id: reqId, result: modRead },
              };
            }
          }

          throw new McpRpcException(
            JSON_RPC_ERRORS.INVALID_PARAMS,
            `Recurso nao encontrado para URI: ${uri}`,
          );
        }

        case 'tools/call': {
          const toolName = typeof params.name === 'string' ? params.name.trim() : '';
          if (!toolName) {
            throw new McpRpcException(
              JSON_RPC_ERRORS.INVALID_PARAMS,
              'Parametro obrigatorio "name" ausente em tools/call.',
            );
          }
          const rawArgs = params.arguments === undefined ? {} : params.arguments;
          if (!isPlainObject(rawArgs)) {
            throw new McpRpcException(
              JSON_RPC_ERRORS.INVALID_PARAMS,
              'Parametro "arguments" em tools/call deve ser um objeto.',
            );
          }

          const knownTools = listAllTools();
          if (!knownTools.some((t) => t.name === toolName)) {
            throw new McpRpcException(
              JSON_RPC_ERRORS.METHOD_NOT_FOUND,
              `Ferramenta desconhecida: ${toolName}`,
            );
          }

          if (opts.authorizeToolCall) {
            try {
              await opts.authorizeToolCall(toolName, context?.authUser);
            } catch (authErr) {
              const msg = authErr instanceof Error ? authErr.message : 'Acesso negado pelo RBAC.';
              await safeAudit({
                user: context?.authUser,
                toolName,
                status: 'denied',
                summary: msg,
              });
              throw new McpRpcException(JSON_RPC_ERRORS.FORBIDDEN_ERROR, msg);
            }
          }

          try {
            if (opts.handleCoreToolCall) {
              const coreRes = await opts.handleCoreToolCall(toolName, rawArgs, context?.authUser);
              if (coreRes) {
                await safeAudit({
                  user: context?.authUser,
                  toolName,
                  status: coreRes.isError ? 'error' : 'ok',
                  summary: `Core tool ${toolName} executada.`,
                });
                return {
                  kind: 'json',
                  statusCode: 200,
                  sessionId: context?.sessionId,
                  body: { jsonrpc: '2.0', id: reqId, result: coreRes },
                };
              }
            }

            for (const mod of activeModules) {
              const modRes = await mod.handleToolCall(toolName, rawArgs, context?.authUser);
              if (modRes) {
                await safeAudit({
                  user: context?.authUser,
                  toolName,
                  status: modRes.isError ? 'error' : 'ok',
                  summary: `Modulo ${mod.name}: ${toolName} executada.`,
                });
                return {
                  kind: 'json',
                  statusCode: 200,
                  sessionId: context?.sessionId,
                  body: { jsonrpc: '2.0', id: reqId, result: modRes },
                };
              }
            }

            throw new McpRpcException(
              JSON_RPC_ERRORS.METHOD_NOT_FOUND,
              `Nenhum handler registrado para a ferramenta: ${toolName}`,
            );
          } catch (execErr) {
            if (execErr instanceof McpRpcException) {
              await safeAudit({
                user: context?.authUser,
                toolName,
                status: execErr.code === JSON_RPC_ERRORS.FORBIDDEN_ERROR ? 'denied' : 'error',
                summary: execErr.message,
              });
              throw execErr;
            }
            const errMsg = execErr instanceof Error ? execErr.message : String(execErr);
            await safeAudit({
              user: context?.authUser,
              toolName,
              status: 'error',
              summary: errMsg,
            });
            throw new McpRpcException(JSON_RPC_ERRORS.PROVIDER_ERROR, errMsg);
          }
        }

        default: {
          throw new McpRpcException(
            JSON_RPC_ERRORS.METHOD_NOT_FOUND,
            `Metodo JSON-RPC desconhecido: ${req.method}`,
          );
        }
      }
    } catch (err) {
      if (err instanceof McpRpcException) {
        return {
          kind: 'json',
          statusCode: 200,
          sessionId: context?.sessionId,
          body: makeErrorResponse(reqId, err.code, err.message, err.data),
        };
      }
      const message = err instanceof Error ? err.message : 'Erro interno inesperado no roteador MCP.';
      return {
        kind: 'json',
        statusCode: 200,
        sessionId: context?.sessionId,
        body: makeErrorResponse(reqId, JSON_RPC_ERRORS.INTERNAL_ERROR, message),
      };
    }
  };

  return {
    dispatch,
    createSession,
    hasSession,
    deleteSession,
    listAllTools,
  };
}
