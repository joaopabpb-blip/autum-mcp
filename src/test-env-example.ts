// F1: o .env.example documenta toda variável de ambiente lida em src/, e só elas (sem servidor, banco ou rede).
// Rodar: "/Users/administrador/Library/Application Support/Antigravity/bin/agy-node" src/test-env-example.ts

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const srcDir = path.dirname(fileURLToPath(import.meta.url));
const examplePath = path.resolve(srcDir, '..', '.env.example');

/** Código de produção: todo .ts de src/ (subpastas inclusive), menos os testes. */
function productionSources(dir: string): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) return productionSources(full);
    return entry.name.endsWith('.ts') && !entry.name.startsWith('test-') ? [full] : [];
  });
}

// As três formas de leitura do código: process.env.X ou env.X (parâmetro NodeJS.ProcessEnv),
// env['X'] e o getVar('X') de core/config.ts.
const READ_PATTERNS = [
  /\benv\.([A-Z][A-Z0-9_]*)\b/g,
  /\benv\[\s*['"`]([A-Z][A-Z0-9_]*)['"`]\s*\]/g,
  /\bgetVar\(\s*['"`]([A-Z][A-Z0-9_]*)['"`]/g,
];

/** Variável → arquivos (relativos a src/) que a leem. */
function keysReadInSource(): Map<string, string[]> {
  const found = new Map<string, string[]>();
  for (const file of productionSources(srcDir)) {
    const text = fs.readFileSync(file, 'utf8');
    for (const pattern of READ_PATTERNS) {
      for (const match of text.matchAll(pattern)) {
        const files = found.get(match[1]) ?? [];
        const rel = path.relative(srcDir, file);
        if (!files.includes(rel)) files.push(rel);
        found.set(match[1], files);
      }
    }
  }
  return found;
}

interface ExampleEntry {
  value: string;
  commented: boolean;
}

/** Linhas CHAVE=valor do exemplo, ativas ou comentadas (# CHAVE=valor), e as chaves repetidas. */
function exampleEntries(): { entries: Map<string, ExampleEntry>; duplicates: string[] } {
  const entries = new Map<string, ExampleEntry>();
  const duplicates: string[] = [];
  for (const line of fs.readFileSync(examplePath, 'utf8').split(/\r?\n/)) {
    const match = /^\s*(#\s*)?([A-Z][A-Z0-9_]*)=(.*)$/.exec(line);
    if (!match) continue;
    if (entries.has(match[2])) duplicates.push(match[2]);
    entries.set(match[2], { value: match[3].trim(), commented: Boolean(match[1]) });
  }
  return { entries, duplicates };
}

const read = keysReadInSource();
const { entries: example, duplicates } = exampleEntries();

// Segredos: o exemplo nunca traz valor, nem em linha comentada.
const SECRET_NAME = /(_KEY|_SECRET|_PASSWORD|_TOKEN|_KEYS_PREVIOUS)$/;
// E-mails só de domínios fictícios (o exemplo vai para o Git).
const PLACEHOLDER_EMAIL_DOMAINS = ['seu-dominio.com.br', 'empresa.dev'];

const tests: Array<[string, () => void]> = [
  ['o extrator acha as leituras conhecidas (não passa vazio)', () => {
    for (const key of ['DATABASE_URL', 'ENCRYPTION_KEY', 'JWT_SIGNING_SECRET', 'MCP_PUBLIC_BASE_URL', 'HOST', 'PORT',
      'PGSSLMODE', 'MODEL_A_API_KEY', 'EMAIL_OAUTH_TOKEN_URL', 'MCP_ADMIN_PASSWORD', 'OAUTH_PG_APP_HTML']) {
      assert.ok(read.has(key), `${key} deveria ser encontrada em src/`);
    }
    assert.ok(read.size >= 40, `só ${read.size} variáveis encontradas: o extrator perdeu alguma forma de leitura?`);
  }],
  ['toda variável lida em src/ está no .env.example', () => {
    const missing = [...read.keys()].filter((key) => !example.has(key)).sort();
    assert.deepEqual(
      missing,
      [],
      `faltam no .env.example:\n${missing.map((key) => `  ${key} (${read.get(key)!.join(', ')})`).join('\n')}`,
    );
  }],
  ['cada variável aparece uma vez (sem valor ativo e comentado divergentes)', () => {
    assert.deepEqual(duplicates, [], `repetidas no .env.example: ${duplicates.join(', ')}`);
  }],
  ['o .env.example não cita variável que o código não lê', () => {
    const stale = [...example.keys()].filter((key) => !read.has(key)).sort();
    assert.deepEqual(stale, [], `variáveis sem leitor em src/: ${stale.join(', ')}`);
  }],
  ['obrigatórias de produção ficam ativas; e-mail v1.1 fica comentado', () => {
    for (const key of ['NODE_ENV', 'HOST', 'PORT', 'MCP_PUBLIC_BASE_URL', 'OAUTH_REDIRECT_URI', 'DATABASE_URL',
      'ENCRYPTION_KEY', 'JWT_SIGNING_SECRET']) {
      assert.equal(example.get(key)?.commented, false, `${key} precisa ser linha ativa`);
    }
    for (const [key, entry] of example) {
      if (key.startsWith('EMAIL_')) assert.equal(entry.commented, true, `${key} é do conector v1.1: deixe comentada`);
    }
  }],
  ['nenhum segredo, credencial ou e-mail real no exemplo', () => {
    for (const [key, entry] of example) {
      if (SECRET_NAME.test(key)) assert.equal(entry.value, '', `${key} não pode trazer valor no exemplo`);
      assert.equal(/:\/\/[^\s/@:]+:[^\s/@]+@/.test(entry.value), false, `${key} traz usuário:senha numa URL`);
    }
    const text = fs.readFileSync(examplePath, 'utf8');
    assert.equal(/\beyJ[A-Za-z0-9_-]{8,}/.test(text), false, 'JWT no exemplo');
    assert.equal(/\bsk-[A-Za-z0-9_-]{10,}/.test(text), false, 'API key no exemplo');
    const foreign = [...text.matchAll(/[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/g)]
      .filter((match) => !PLACEHOLDER_EMAIL_DOMAINS.includes(match[1].toLowerCase()))
      .map((match) => match[0]);
    assert.deepEqual(foreign, [], 'e-mail fora dos domínios fictícios');
  }],
];

let failed = 0;
for (const [name, run] of tests) {
  try {
    run();
    console.log(`ok   - ${name}`);
  } catch (error) {
    failed += 1;
    console.log(`FAIL - ${name}\n       ${(error as Error).message}`);
  }
}
console.log(`\ntest-env-example: ${tests.length - failed}/${tests.length} passaram (${read.size} variáveis lidas em src/)`);
if (failed > 0) process.exit(1);
