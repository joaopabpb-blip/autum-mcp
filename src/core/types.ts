export type JsonRpcId = string | number | null;

export const JSON_RPC_ERRORS = {
  PARSE_ERROR: -32700,
  INVALID_REQUEST: -32600,
  METHOD_NOT_FOUND: -32601,
  INVALID_PARAMS: -32602,
  INTERNAL_ERROR: -32603,
  PROVIDER_ERROR: -32000,
  UNAUTHORIZED_ERROR: -32001,
  FORBIDDEN_ERROR: -32003,
} as const;

export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: JsonRpcId;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcErrorObject {
  code: number;
  message: string;
  data?: unknown;
}

export interface JsonRpcSuccessResponse {
  jsonrpc: '2.0';
  id: JsonRpcId;
  result: unknown;
}

export interface JsonRpcErrorResponse {
  jsonrpc: '2.0';
  id: JsonRpcId;
  error: JsonRpcErrorObject;
}

export type JsonRpcResponse = JsonRpcSuccessResponse | JsonRpcErrorResponse;

export class McpRpcException extends Error {
  readonly code: number;
  readonly data?: unknown;

  constructor(code: number, message: string, data?: unknown) {
    super(message);
    this.name = 'McpRpcException';
    this.code = code;
    this.data = data;
  }
}

export type UserRoleName = 'admin' | 'manager' | 'member' | 'viewer';
export type UserAccountStatus = 'active' | 'suspended' | 'pending';

export interface AuthUserContext {
  id: string;
  email: string;
  name?: string;
  role: UserRoleName;
  status: UserAccountStatus;
  scopes: string[];
}

export interface McpToolDefinition {
  name: string;
  title?: string;
  description: string;
  inputSchema: {
    type: 'object';
    properties?: Record<string, unknown>;
    required?: string[];
    additionalProperties?: boolean;
  };
  annotations?: Record<string, unknown>;
  _meta?: Record<string, unknown>;
}

export interface McpResourceDefinition {
  uri: string;
  name: string;
  title?: string;
  description?: string;
  mimeType: string;
  _meta?: Record<string, unknown>;
}

export interface McpResourceTemplateDefinition {
  uriTemplate: string;
  name: string;
  title?: string;
  description?: string;
  mimeType?: string;
}

export interface McpContentBlock {
  type: 'text' | 'image' | 'resource';
  text?: string;
  data?: string;
  mimeType?: string;
  resource?: {
    uri: string;
    mimeType?: string;
    text?: string;
    blob?: string;
  };
}

export interface McpToolCallResult {
  content: McpContentBlock[];
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
  _meta?: Record<string, unknown>;
}

export interface McpResourceContentItem {
  uri: string;
  mimeType: string;
  text?: string;
  blob?: string;
  _meta?: Record<string, unknown>;
}

export interface McpResourceReadResult {
  contents: McpResourceContentItem[];
}

export interface McpClientModule {
  readonly name: string;
  readonly version: string;
  readonly description: string;
  registerTools(): McpToolDefinition[];
  registerResources?(): McpResourceDefinition[];
  registerResourceTemplates?(): McpResourceTemplateDefinition[];
  handleToolCall(
    toolName: string,
    args: Record<string, unknown>,
    authUser?: AuthUserContext | null,
  ): Promise<McpToolCallResult | null>;
  handleResourceRead?(
    uri: string,
    authUser?: AuthUserContext | null,
  ): Promise<McpResourceReadResult | null>;
  schemaDdl?(dialect: 'postgres' | 'sqlite'): string[];
}
