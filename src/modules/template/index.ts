import type {
  AuthUserContext,
  McpClientModule,
  McpResourceDefinition,
  McpResourceReadResult,
  McpToolCallResult,
  McpToolDefinition,
} from '../../core/types.ts';

const TEMPLATE_INFO_URI = 'template://service/info';

export function createTemplateModule(serviceName = 'template-mcp'): McpClientModule {
  return {
    name: 'template',
    version: '1.0.0',
    description: 'Modulo esqueleto plugavel da Fabrica Multi-MCP para novos clientes.',

    registerTools(): McpToolDefinition[] {
      return [
        {
          name: 'template_ping_module',
          title: 'Template Module Health',
          description: 'Verifica se o modulo plugavel template esta carregado e isolado.',
          inputSchema: {
            type: 'object',
            properties: {
              echo: {
                type: 'string',
                description: 'Mensagem opcional de eco.',
              },
            },
            additionalProperties: false,
          },
        },
      ];
    },

    registerResources(): McpResourceDefinition[] {
      return [
        {
          uri: TEMPLATE_INFO_URI,
          name: 'Template Module Metadata',
          description: 'Metadados publicos do modulo plugavel de exemplo.',
          mimeType: 'application/json',
        },
      ];
    },

    async handleToolCall(
      toolName: string,
      args: Record<string, unknown>,
      authUser?: AuthUserContext | null,
    ): Promise<McpToolCallResult | null> {
      if (toolName !== 'template_ping_module') return null;
      const echo = typeof args.echo === 'string' ? args.echo.trim() : 'ok';
      const payload = {
        module: 'template',
        serviceName,
        echo,
        callerRole: authUser?.role ?? 'anonymous',
      };
      return {
        content: [
          {
            type: 'text',
            text: `Modulo template ativo (${serviceName}): ${echo}`,
          },
        ],
        structuredContent: payload,
      };
    },

    async handleResourceRead(uri: string): Promise<McpResourceReadResult | null> {
      if (uri !== TEMPLATE_INFO_URI) return null;
      return {
        contents: [
          {
            uri: TEMPLATE_INFO_URI,
            mimeType: 'application/json',
            text: JSON.stringify(
              {
                module: 'template',
                serviceName,
                plugAndPlay: true,
              },
              null,
              2,
            ),
          },
        ],
      };
    },

    schemaDdl(dialect: 'postgres' | 'sqlite'): string[] {
      if (dialect === 'postgres') {
        return [
          `CREATE TABLE IF NOT EXISTS template_items (
            id TEXT PRIMARY KEY,
            label TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
          );`,
        ];
      }
      return [
        `CREATE TABLE IF NOT EXISTS template_items (
          id TEXT PRIMARY KEY,
          label TEXT NOT NULL,
          created_at TEXT NOT NULL
        );`,
      ];
    },
  };
}
