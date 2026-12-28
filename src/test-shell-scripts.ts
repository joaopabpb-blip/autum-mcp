// F2/F6: regras de Bash blindado para todo .sh do projeto (scripts/ e deploy/), sem executar nenhum deles.
// Rodar: "/Users/administrador/Library/Application Support/Antigravity/bin/agy-node" src/test-shell-scripts.ts

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SCRIPT_DIRS = ['scripts', 'deploy'];

function shellFiles(): string[] {
  return SCRIPT_DIRS.flatMap((dir) => {
    const full = path.join(root, dir);
    if (!fs.existsSync(full)) return [];
    return fs
      .readdirSync(full)
      .filter((name) => name.endsWith('.sh'))
      .map((name) => path.join(dir, name));
  }).sort();
}

/** Linhas de código: sem linhas vazias nem comentários de linha inteira (o shebang também sai). */
function codeLines(text: string): string[] {
  return text.split(/\r?\n/).filter((line) => line.trim() !== '' && !/^\s*#/.test(line));
}

const files = shellFiles();
// Biblioteca (_nome.sh) é carregada com `source`: herda set/trap de quem a chama e não tem shebang próprio.
const entrypoints = files.filter((file) => !path.basename(file).startsWith('_'));

const tests: Array<[string, () => void]> = [
  ['há scripts para checar (check.sh e run-local.sh no mínimo)', () => {
    for (const must of ['scripts/check.sh', 'scripts/run-local.sh']) assert.ok(files.includes(must), `${must} sumiu`);
  }],
  ['bash -n aceita todos', () => {
    for (const file of files) {
      const res = spawnSync('bash', ['-n', path.join(root, file)], { encoding: 'utf8' });
      assert.equal(res.status, 0, `${file}: ${res.stderr.trim()}`);
    }
  }],
  ['nenhum usa eval', () => {
    for (const file of files) {
      const hits = codeLines(fs.readFileSync(path.join(root, file), 'utf8')).filter((line) =>
        /(^|[\s;&|(`])eval(\s|$)/.test(line),
      );
      assert.deepEqual(hits, [], `${file} usa eval`);
    }
  }],
  ['entrypoints: shebang bash, set -Eeuo pipefail como primeira instrução e trap', () => {
    for (const file of entrypoints) {
      const text = fs.readFileSync(path.join(root, file), 'utf8');
      assert.ok(text.startsWith('#!/usr/bin/env bash\n'), `${file}: shebang deve ser #!/usr/bin/env bash`);
      assert.equal(codeLines(text)[0]?.trim(), 'set -Eeuo pipefail', `${file}: set -Eeuo pipefail antes de qualquer comando`);
      assert.ok(/^\s*trap\s/m.test(text), `${file}: sem trap`);
    }
  }],
  ['entrypoints são executáveis', () => {
    for (const file of entrypoints) {
      assert.ok((fs.statSync(path.join(root, file)).mode & 0o111) !== 0, `${file} sem permissão de execução`);
    }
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
console.log(`\ntest-shell-scripts: ${tests.length - failed}/${tests.length} passaram (${files.length} arquivos .sh)`);
if (failed > 0) process.exit(1);
