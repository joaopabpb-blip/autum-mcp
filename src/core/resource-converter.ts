import type {
  McpResourceDefinition,
  McpResourceReadResult,
  McpResourceTemplateDefinition,
} from './types.ts';

export interface ResourceAttributes {
  cliente?: string;
  cidade?: string;
  produto?: string;
  licenca_ativa?: boolean;
  valor_brl?: number;
  tags?: string[];
  [key: string]: unknown;
}

export interface ConvertedSection {
  level: number;
  heading: string;
  items: string[];
  paragraphs: string[];
  attributes?: ResourceAttributes;
}

export interface ConvertedResource {
  resourceUri: string;
  mimeType: string;
  type: string;
  title: string;
  sections: ConvertedSection[];
  tables?: Array<Array<Record<string, unknown>>>;
  codeBlocks?: Array<{ language: string; code: string }>;
  rows?: Array<Record<string, unknown>>;
}

export interface ConversionOutput {
  uri: string;
  mimeType: string;
  detectedFormat: string;
  resource: ConvertedResource;
  schema: Record<string, unknown>;
}

const MIME_BY_EXT: Record<string, string> = {
  '.json': 'application/json',
  '.jsonl': 'application/x-ndjson',
  '.md': 'text/markdown',
  '.markdown': 'text/markdown',
  '.csv': 'text/csv',
  '.tsv': 'text/tab-separated-values',
  '.txt': 'text/plain',
  '.log': 'text/plain',
  '.eml': 'message/rfc822',
};

export function guessMimeType(nameOrUri: string, fallback = 'text/plain'): string {
  const clean = nameOrUri.split('?')[0].split('#')[0].toLowerCase();
  const dotIdx = clean.lastIndexOf('.');
  if (dotIdx >= 0) {
    const ext = clean.slice(dotIdx);
    if (MIME_BY_EXT[ext]) return MIME_BY_EXT[ext];
  }
  return fallback;
}

/**
 * Port direto de cast_scalar (ResourceJSON converter_engine.py) em TypeScript puro (Linux/VPS ready).
 */
export function castScalar(rawVal: string): unknown {
  const s = rawVal.trim();
  if (s === '') return null;
  const low = s.toLowerCase();
  if (low === 'true') return true;
  if (low === 'false') return false;
  if (low === 'null' || low === 'none' || low === 'nil') return null;

  if (/^[+-]?\d+$/.test(s)) {
    const unsigned = s.replace(/^[+-]/, '');
    if (unsigned.length > 1 && unsigned.startsWith('0')) {
      return s;
    }
    const asInt = Number.parseInt(s, 10);
    if (Number.isSafeInteger(asInt)) return asInt;
  }

  if (/^[+-]?(?:\d+\.\d*|\.\d+)(?:[eE][+-]?\d+)?$/.test(s)) {
    const asFloat = Number.parseFloat(s);
    if (Number.isFinite(asFloat)) return asFloat;
  }

  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }

  if ((s.startsWith('[') && s.endsWith(']')) || (s.startsWith('{') && s.endsWith('}'))) {
    try {
      return JSON.parse(s);
    } catch {
      return s;
    }
  }

  return s;
}

function parsePtBrBoolean(val: unknown): boolean | undefined {
  if (typeof val === 'boolean') return val;
  if (typeof val === 'number') return val !== 0;
  if (typeof val !== 'string') return undefined;
  const norm = val.trim().toLowerCase();
  if (/^(true|sim|ativa|ativo|1|yes|ok)$/.test(norm)) return true;
  if (/^(false|nao|não|inativa|inativo|expirada|expirado|0|no)$/.test(norm)) return false;
  return undefined;
}

function parseBrlCurrency(val: unknown): number | undefined {
  if (typeof val === 'number' && Number.isFinite(val)) return val;
  if (typeof val !== 'string') return undefined;
  let cleaned = val.replace(/[R$\s]/gi, '').trim();
  if (!cleaned) return undefined;
  // Se tiver formato brasileiro 1.234,56 -> remove pontos de milhar e troca virgula por ponto
  if (cleaned.includes(',') && cleaned.includes('.')) {
    if (cleaned.lastIndexOf(',') > cleaned.lastIndexOf('.')) {
      cleaned = cleaned.replace(/\./g, '').replace(',', '.');
    } else {
      cleaned = cleaned.replace(/,/g, '');
    }
  } else if (cleaned.includes(',')) {
    cleaned = cleaned.replace(',', '.');
  }
  const num = Number.parseFloat(cleaned);
  return Number.isFinite(num) ? num : undefined;
}

function parseTagsList(val: unknown): string[] | undefined {
  if (Array.isArray(val)) {
    const list = val.map((item) => String(item).trim()).filter(Boolean);
    return list.length > 0 ? list : undefined;
  }
  if (typeof val === 'string') {
    const list = val
      .split(/[,;|]/)
      .map((item) => item.trim())
      .filter(Boolean);
    return list.length > 0 ? list : undefined;
  }
  return undefined;
}

export function normalizeBusinessAttributes(raw: Record<string, unknown>): ResourceAttributes | undefined {
  const out: ResourceAttributes = {};

  for (const [rawKey, rawVal] of Object.entries(raw)) {
    if (rawVal === undefined || rawVal === null || rawVal === '') continue;
    const keyNorm = rawKey
      .trim()
      .toLowerCase()
      .normalize('NFD')
      .replace(/[\u0300-\u036f]/g, '')
      .replace(/[^a-z0-9]+/g, '_')
      .replace(/^_|_$/g, '');

    if (keyNorm === 'cliente' || keyNorm === 'client' || keyNorm === 'empresa') {
      out.cliente = String(rawVal).trim();
    } else if (keyNorm === 'cidade' || keyNorm === 'city' || keyNorm === 'municipio') {
      out.cidade = String(rawVal).trim();
    } else if (keyNorm === 'produto' || keyNorm === 'product' || keyNorm === 'plano') {
      out.produto = String(rawVal).trim();
    } else if (keyNorm === 'licenca' || keyNorm === 'licenca_ativa' || keyNorm === 'ativa' || keyNorm === 'status_licenca') {
      const boolVal = parsePtBrBoolean(rawVal);
      if (boolVal !== undefined) out.licenca_ativa = boolVal;
      else out[keyNorm] = rawVal;
    } else if (keyNorm === 'valor' || keyNorm === 'valor_brl' || keyNorm === 'preco' || keyNorm === 'mensalidade') {
      const numVal = parseBrlCurrency(rawVal);
      if (numVal !== undefined) out.valor_brl = numVal;
      else out[keyNorm] = rawVal;
    } else if (keyNorm === 'tags' || keyNorm === 'etiquetas' || keyNorm === 'categorias') {
      const tags = parseTagsList(rawVal);
      if (tags) out.tags = tags;
    } else {
      out[rawKey.trim()] = rawVal;
    }
  }

  return Object.keys(out).length > 0 ? out : undefined;
}

function splitDelimitedLine(line: string, delimiter: string): string[] {
  const cells: string[] = [];
  let cur = '';
  let inQuotes = false;

  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        cur += '"';
        i += 1;
      } else {
        inQuotes = !inQuotes;
      }
      continue;
    }
    if (ch === delimiter && !inQuotes) {
      cells.push(cur.trim());
      cur = '';
      continue;
    }
    cur += ch;
  }
  cells.push(cur.trim());
  return cells;
}

function tryParseDelimitedTable(
  text: string,
  mimeHint = '',
): { format: string; headers: string[]; rows: Array<Record<string, unknown>> } | null {
  const lines = text
    .trim()
    .split(/\r?\n/)
    .filter((ln) => ln.trim().length > 0);
  if (lines.length < 2 && mimeHint !== 'text/csv' && mimeHint !== 'text/tab-separated-values') {
    return null;
  }
  if (lines.length === 0) return null;

  const candidates: Array<{ delim: string; label: string }> = [
    { delim: '\t', label: 'tsv' },
    { delim: ',', label: 'csv' },
    { delim: ';', label: 'csv_semicolon' },
  ];

  for (const { delim, label } of candidates) {
    if (!lines[0].includes(delim)) continue;
    const parsedRows = lines.map((ln) => splitDelimitedLine(ln, delim));
    if (parsedRows.length < 2) continue;
    const width = parsedRows[0].length;
    if (width < 2) continue;
    if (!parsedRows.every((r) => r.length === width)) continue;
    if (parsedRows[0].some((h) => h.length > 60)) continue;

    const headers = parsedRows[0].map((h, idx) => h || `col_${idx + 1}`);
    const records = parsedRows.slice(1).map((row) => {
      const obj: Record<string, unknown> = {};
      for (let i = 0; i < headers.length; i += 1) {
        obj[headers[i]] = castScalar(row[i] ?? '');
      }
      return obj;
    });
    return { format: label, headers, rows: records };
  }

  return null;
}

function parseMarkdownTables(lines: string[]): Array<Array<Record<string, unknown>>> {
  const tables: Array<Array<Record<string, unknown>>> = [];
  let i = 0;
  while (i < lines.length - 1) {
    if (lines[i].includes('|') && /^\s*\|?[\s:-]+\|[\s|:-]*$/.test(lines[i + 1])) {
      const headers = lines[i]
        .trim()
        .replace(/^\||\|$/g, '')
        .split('|')
        .map((c) => c.trim());
      i += 2;
      const rows: Array<Record<string, unknown>> = [];
      while (i < lines.length && lines[i].includes('|')) {
        const cells = lines[i]
          .trim()
          .replace(/^\||\|$/g, '')
          .split('|')
          .map((c) => c.trim());
        const obj: Record<string, unknown> = {};
        for (let idx = 0; idx < headers.length; idx += 1) {
          obj[headers[idx]] = idx < cells.length ? castScalar(cells[idx]) : null;
        }
        rows.push(obj);
        i += 1;
      }
      if (rows.length > 0) tables.push(rows);
      continue;
    }
    i += 1;
  }
  return tables;
}

function tryParseJsonOrJsonl(text: string): { format: 'json' | 'jsonl'; data: unknown } | null {
  const stripped = text.trim();
  if (!stripped) return null;
  if (stripped.startsWith('{') || stripped.startsWith('[')) {
    try {
      return { format: 'json', data: JSON.parse(stripped) };
    } catch {
      // continua para verificar NDJSON
    }
  }
  const lines = stripped
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length >= 2 && lines.every((l) => l.startsWith('{') && l.endsWith('}'))) {
    try {
      return { format: 'jsonl', data: lines.map((l) => JSON.parse(l)) };
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Infere JSON Schema Draft 2020-12 recursivamente sem bibliotecas externas.
 */
export function inferJsonSchemaNode(value: unknown): Record<string, unknown> {
  if (value === null || value === undefined) {
    return { type: 'null' };
  }
  if (typeof value === 'boolean') {
    return { type: 'boolean' };
  }
  if (typeof value === 'number') {
    return { type: Number.isInteger(value) ? 'integer' : 'number' };
  }
  if (typeof value === 'string') {
    return { type: 'string' };
  }
  if (Array.isArray(value)) {
    if (value.length === 0) {
      return { type: 'array', items: {} };
    }
    const itemSchemas = value.slice(0, 10).map((item) => inferJsonSchemaNode(item));
    const serialized = Array.from(new Set(itemSchemas.map((s) => JSON.stringify(s)))).map((s) =>
      JSON.parse(s) as Record<string, unknown>,
    );
    return {
      type: 'array',
      items: serialized.length === 1 ? serialized[0] : { anyOf: serialized },
    };
  }
  if (typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    const properties: Record<string, unknown> = {};
    const required: string[] = [];
    for (const [k, v] of Object.entries(obj)) {
      if (v === undefined) continue;
      properties[k] = inferJsonSchemaNode(v);
      required.push(k);
    }
    return {
      type: 'object',
      properties,
      ...(required.length > 0 ? { required } : {}),
    };
  }
  return {};
}

export function buildConvertedResourceSchema(resource: ConvertedResource): Record<string, unknown> {
  return {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    title: 'ConvertedResource',
    ...inferJsonSchemaNode(resource),
  };
}

/**
 * Converte texto livre, e-mail, Markdown, CSV/TSV ou JSON/NDJSON em um ConvertedResource
 * hierarquico completo (level 1..6, heading, items[], paragraphs[], attributes).
 */
export function convertTextToResource(input: {
  text: string;
  resourceUri: string;
  title?: string;
  mimeType?: string;
  defaultType?: string;
}): ConversionOutput {
  const mimeType = input.mimeType || guessMimeType(input.resourceUri, 'text/plain');
  const rawText = input.text ?? '';

  // 1. JSON ou JSONL estruturado
  const parsedJson = tryParseJsonOrJsonl(rawText);
  if (parsedJson) {
    const rows = Array.isArray(parsedJson.data)
      ? parsedJson.data.filter((r): r is Record<string, unknown> => typeof r === 'object' && r !== null)
      : typeof parsedJson.data === 'object' && parsedJson.data !== null
        ? [parsedJson.data as Record<string, unknown>]
        : [];

    const sections: ConvertedSection[] = rows.map((row, idx) => {
      const attrs = normalizeBusinessAttributes(row);
      const heading =
        (typeof row.title === 'string' && row.title) ||
        attrs?.cliente ||
        input.title ||
        `Registro ${idx + 1}`;
      return {
        level: 1,
        heading,
        items: [],
        paragraphs: [JSON.stringify(row)],
        ...(attrs ? { attributes: attrs } : {}),
      };
    });

    const resource: ConvertedResource = {
      resourceUri: input.resourceUri,
      mimeType: parsedJson.format === 'jsonl' ? 'application/x-ndjson' : 'application/json',
      type: parsedJson.format === 'jsonl' ? 'jsonl_dataset' : 'json_document',
      title: input.title || sections[0]?.heading || input.resourceUri,
      sections:
        sections.length > 0
          ? sections
          : [
              {
                level: 1,
                heading: input.title || 'JSON',
                items: [],
                paragraphs: [rawText.trim()],
              },
            ],
      ...(rows.length > 0 ? { rows } : {}),
    };

    return {
      uri: input.resourceUri,
      mimeType: resource.mimeType,
      detectedFormat: parsedJson.format,
      resource,
      schema: buildConvertedResourceSchema(resource),
    };
  }

  // 2. CSV / TSV tabular
  const parsedCsv = tryParseDelimitedTable(rawText, mimeType);
  if (parsedCsv) {
    const sections: ConvertedSection[] = parsedCsv.rows.map((row, idx) => {
      const attrs = normalizeBusinessAttributes(row);
      const heading = attrs?.cliente || `Linha ${idx + 1}`;
      const summaryItems = Object.entries(row).map(([k, v]) => `${k}: ${String(v ?? '')}`);
      return {
        level: 2,
        heading,
        items: summaryItems,
        paragraphs: [],
        ...(attrs ? { attributes: attrs } : {}),
      };
    });

    const resource: ConvertedResource = {
      resourceUri: input.resourceUri,
      mimeType: parsedCsv.format === 'tsv' ? 'text/tab-separated-values' : 'text/csv',
      type: 'tabular_dataset',
      title: input.title || sections[0]?.attributes?.cliente || 'Dataset Tabular',
      sections,
      rows: parsedCsv.rows,
    };

    return {
      uri: input.resourceUri,
      mimeType: resource.mimeType,
      detectedFormat: parsedCsv.format,
      resource,
      schema: buildConvertedResourceSchema(resource),
    };
  }

  // 3. Markdown / E-mail / Texto Hierarquico (port direto do converter_engine.py)
  const lines = rawText.split(/\r?\n/);
  const sections: ConvertedSection[] = [];
  const codeBlocks: Array<{ language: string; code: string }> = [];

  let currentSec: {
    level: number;
    heading: string;
    items: string[];
    paragraphs: string[];
    rawAttrs: Record<string, unknown>;
  } = {
    level: 1,
    heading: input.title || 'Secao Principal',
    items: [],
    paragraphs: [],
    rawAttrs: {},
  };
  let touchedCurrent = false;

  let inCode = false;
  let codeLang = 'plain';
  let codeBuf: string[] = [];

  const flushCurrent = () => {
    const normalizedAttrs = normalizeBusinessAttributes(currentSec.rawAttrs);
    if (
      touchedCurrent ||
      currentSec.items.length > 0 ||
      currentSec.paragraphs.length > 0 ||
      normalizedAttrs
    ) {
      sections.push({
        level: currentSec.level,
        heading: currentSec.heading,
        items: currentSec.items,
        paragraphs: currentSec.paragraphs,
        ...(normalizedAttrs ? { attributes: normalizedAttrs } : {}),
      });
    }
  };

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (trimmed.startsWith('```')) {
      if (!inCode) {
        inCode = true;
        codeLang = trimmed.slice(3).trim() || 'plain';
        codeBuf = [];
      } else {
        inCode = false;
        codeBlocks.push({ language: codeLang, code: codeBuf.join('\n') });
      }
      continue;
    }

    if (inCode) {
      codeBuf.push(rawLine);
      continue;
    }

    const headingMatch = /^(#{1,6})\s+(.+)$/.exec(rawLine);
    if (headingMatch) {
      flushCurrent();
      currentSec = {
        level: headingMatch[1].length,
        heading: headingMatch[2].trim(),
        items: [],
        paragraphs: [],
        rawAttrs: {},
      };
      touchedCurrent = true;
      continue;
    }

    const bulletMatch = /^\s*(?:[-*+]|\d+[.)])\s+(.+)$/.exec(rawLine);
    if (bulletMatch) {
      const bulletBody = bulletMatch[1].trim();
      currentSec.items.push(bulletBody);
      const inlineKv = /^([A-Za-zÀ-ÿ0-9_.\s-]{1,40})\s*:\s+(.+)$/.exec(bulletBody);
      if (inlineKv && !bulletBody.toLowerCase().startsWith('http')) {
        currentSec.rawAttrs[inlineKv[1].trim()] = castScalar(inlineKv[2]);
      }
      touchedCurrent = true;
      continue;
    }

    const kvMatch = /^([A-Za-zÀ-ÿ0-9_.\s-]{1,40})\s*:\s+(.+)$/.exec(trimmed);
    if (kvMatch && !trimmed.toLowerCase().startsWith('http') && !trimmed.includes('|')) {
      currentSec.rawAttrs[kvMatch[1].trim()] = castScalar(kvMatch[2]);
      touchedCurrent = true;
      continue;
    }

    if (trimmed && !trimmed.includes('|')) {
      currentSec.paragraphs.push(trimmed);
      touchedCurrent = true;
    }
  }

  flushCurrent();

  const tables = parseMarkdownTables(lines);
  if (tables.length > 0 && sections.length === 0) {
    for (const [tIdx, tableRows] of tables.entries()) {
      for (const [rIdx, row] of tableRows.entries()) {
        const attrs = normalizeBusinessAttributes(row);
        sections.push({
          level: 2,
          heading: attrs?.cliente || `Tabela ${tIdx + 1} — Item ${rIdx + 1}`,
          items: Object.entries(row).map(([k, v]) => `${k}: ${String(v ?? '')}`),
          paragraphs: [],
          ...(attrs ? { attributes: attrs } : {}),
        });
      }
    }
  }

  if (sections.length === 0) {
    sections.push({
      level: 1,
      heading: input.title || 'Documento Vazio',
      items: [],
      paragraphs: rawText.trim() ? [rawText.trim()] : [],
    });
  }

  const detectedHeading =
    input.title ||
    sections.find((s) => s.level === 1)?.heading ||
    sections[0].heading ||
    input.resourceUri;

  const hasMarkdownSyntax =
    lines.some((l) => /^#{1,6}\s+\S/.test(l)) || tables.length > 0 || codeBlocks.length > 0;

  const resource: ConvertedResource = {
    resourceUri: input.resourceUri,
    mimeType: hasMarkdownSyntax && mimeType === 'text/plain' ? 'text/markdown' : mimeType,
    type: input.defaultType || (hasMarkdownSyntax ? 'markdown_document' : 'structured_text'),
    title: detectedHeading,
    sections,
    ...(tables.length > 0 ? { tables } : {}),
    ...(codeBlocks.length > 0 ? { codeBlocks } : {}),
  };

  return {
    uri: input.resourceUri,
    mimeType: resource.mimeType,
    detectedFormat: hasMarkdownSyntax ? 'markdown' : 'text',
    resource,
    schema: buildConvertedResourceSchema(resource),
  };
}

/**
 * Store em memoria com limite fixo para servir resources/list, resources/templates/list e resources/read.
 */
export class ConvertedResourceMemoryStore {
  private readonly maxItems: number;
  private readonly items = new Map<string, ConversionOutput>();

  constructor(maxItems = 128) {
    this.maxItems = maxItems;
  }

  put(output: ConversionOutput): void {
    if (!this.items.has(output.uri) && this.items.size >= this.maxItems) {
      const oldest = this.items.keys().next().value;
      if (oldest) this.items.delete(oldest);
    }
    this.items.set(output.uri, output);
  }

  get(uri: string): ConversionOutput | undefined {
    return this.items.get(uri);
  }

  listResources(): McpResourceDefinition[] {
    return Array.from(this.items.values()).map((entry) => ({
      uri: entry.uri,
      name: entry.resource.title,
      title: entry.resource.title,
      description: `ConvertedResource (${entry.resource.sections.length} secoes, formato ${entry.detectedFormat})`,
      mimeType: 'application/json',
    }));
  }

  listResourceTemplates(): McpResourceTemplateDefinition[] {
    return [
      {
        uriTemplate: 'autum://resource/{slug}',
        name: 'Autum ConvertedResource',
        description: 'Leitura direta em JSON estruturado de um ConvertedResource pelo slug ou ID.',
        mimeType: 'application/json',
      },
      {
        uriTemplate: 'autum://cliente/{clienteSlug}',
        name: 'Autum Cliente & Licenca',
        description: 'Recurso comercial estruturado de cliente e licenca ativa.',
        mimeType: 'application/json',
      },
    ];
  }

  readResource(uri: string): McpResourceReadResult | null {
    const found = this.items.get(uri);
    if (!found) return null;
    return {
      contents: [
        {
          uri: found.uri,
          mimeType: 'application/json',
          text: JSON.stringify(
            {
              resource: found.resource,
              schema: found.schema,
            },
            null,
            2,
          ),
        },
      ],
    };
  }
}
