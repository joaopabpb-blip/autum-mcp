// F5/F6 (Partes 15 e 16): regras dos artefatos de deploy, checadas sem Docker (o Mac de 4 GB não roda containers).
// Rodar: "/Users/administrador/Library/Application Support/Antigravity/bin/agy-node" src/test-deploy-files.ts

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (rel: string): string => fs.readFileSync(path.join(root, rel), 'utf8');

const compose = read('docker-compose.prod.yml');
const dockerfile = read('Dockerfile');
const caddyfile = read('deploy/Caddyfile');
const caddyDockerfile = read('deploy/caddy/Dockerfile');
const dockerignore = read('.dockerignore').split(/\r?\n/).map((l) => l.trim());
const gitignore = read('.gitignore').split(/\r?\n/).map((l) => l.trim());
const prodEnvExample = read('deploy/prod.env.example');
const bootstrap = read('deploy/bootstrap-vps.sh');
const firewall = read('deploy/setup-firewall.sh');
const backupPg = read('deploy/backup-pg.sh');
const restoreCheck = read('deploy/restore-check.sh');
const backupEnv = read('deploy/_backup-env.sh');

/** Bloco YAML de um serviço: da linha `  nome:` até o próximo serviço de mesmo recuo ou seção de topo. */
function serviceBlock(name: string): string {
  const lines = compose.split(/\r?\n/);
  const start = lines.findIndex((l) => l === `  ${name}:`);
  assert.ok(start >= 0, `serviço ${name} ausente no compose`);
  const out: string[] = [];
  for (let i = start + 1; i < lines.length; i += 1) {
    if (/^ {2}\S/.test(lines[i]) || /^\S/.test(lines[i])) break;
    out.push(lines[i]);
  }
  return out.join('\n');
}

const tests: Array<[string, () => void]> = [
  ['compose: porta 5432 nunca publicada e Postgres só na rede internal', () => {
    assert.equal(/["'\s-]\d*:?5432:5432/.test(compose), false, 'mapeamento 5432 publicado');
    const pg = serviceBlock('postgres');
    assert.equal(/^\s+ports:/m.test(pg), false, 'postgres não pode ter ports');
    assert.match(pg, /networks:\s*\n\s+- internal\s*(\n\s{4}\S|$)/, 'postgres só na rede internal');
    assert.match(compose, /internal:\s*\n\s+internal: true/, 'rede internal precisa de internal: true');
  }],
  ['compose: só o Caddy publica portas, e só 80/443', () => {
    for (const svc of ['app', 'postgres']) assert.equal(/^\s+ports:/m.test(serviceBlock(svc)), false, `${svc} publica porta`);
    const published = [...serviceBlock('caddy').matchAll(/-\s*"(\d+):\d+(?:\/udp)?"/g)].map((m) => m[1]);
    assert.deepEqual([...new Set(published)].sort(), ['443', '80']);
  }],
  ['compose: app em produção com issuer e redirect https derivados do mesmo MCP_DOMAIN', () => {
    const app = serviceBlock('app');
    assert.match(app, /NODE_ENV: production/);
    assert.match(app, /HOST: 0\.0\.0\.0/, 'sem HOST=0.0.0.0 o app escuta só em 127.0.0.1 dentro do container');
    assert.match(app, /MCP_PUBLIC_BASE_URL: https:\/\/\$\{MCP_DOMAIN/);
    assert.match(app, /OAUTH_REDIRECT_URI: https:\/\/\$\{MCP_DOMAIN\}\/oauth\/callback/);
    assert.match(app, /no-new-privileges:true/);
    assert.match(app, /read_only: true/);
    assert.equal(compose.includes('DATABASE_SANDBOX_FALLBACK'), false, 'fallback para SQLite nunca no deploy');
  }],
  ['compose ↔ deploy/prod.env.example: mesmas variáveis obrigatórias', () => {
    // ${VAR:-padrão} é opcional; ${VAR}, ${VAR:?msg} e ${VAR?msg} são obrigatórias.
    const used = new Set(
      [...compose.matchAll(/\$\{([A-Z_][A-Z0-9_]*)(:?-|:?\?|\})/g)].filter((m) => !m[2].endsWith('-')).map((m) => m[1]),
    );
    const declared = new Set([...prodEnvExample.matchAll(/^([A-Z_][A-Z0-9_]*)=/gm)].map((m) => m[1]));
    assert.deepEqual([...used].sort(), [...declared].sort());
    for (const line of prodEnvExample.split(/\r?\n/).filter((l) => /^[A-Z_]+=/.test(l))) {
      assert.match(line, /^[A-Z_]+=$/, `exemplo não pode trazer valor: ${line}`);
    }
  }],
  ['Dockerfile: não-root, --http-only, healthcheck em /healthz (rota existe no servidor)', () => {
    assert.match(dockerfile, /^USER node$/m);
    assert.match(dockerfile, /"--http-only"/);
    assert.match(dockerfile, /HEALTHCHECK[\s\S]*\/healthz/);
    assert.match(dockerfile, /ENV NODE_ENV=production/);
    assert.ok(read('src/oauth-server.ts').includes("'/healthz'"), 'rota /healthz sumiu do oauth-server.ts');
  }],
  ['.dockerignore e .gitignore: segredos e dados locais fora da imagem e do Git', () => {
    for (const must of ['.env', '.env.*', '.data', '*.sqlite', '.git']) assert.ok(dockerignore.includes(must), `.dockerignore sem ${must}`);
    assert.ok(gitignore.includes('deploy/prod.env'), '.gitignore sem deploy/prod.env');
  }],
  ['Caddy: TLS por domínio, rate limit em /mcp e /oauth, limite de corpo e headers', () => {
    assert.match(caddyDockerfile, /xcaddy build --with github\.com\/mholt\/caddy-ratelimit@v\d+\.\d+\.\d+\b/, 'plugin do rate limit sem versão fixa');
    assert.match(caddyfile, /^\{\$MCP_DOMAIN\} \{/m);
    assert.match(caddyfile, /order rate_limit before basic_auth/);
    assert.match(caddyfile, /zone mcp \{[\s\S]*?path \/mcp \/mcp\/\*/);
    assert.match(caddyfile, /zone oauth \{[\s\S]*?path \/oauth\/\*/);
    assert.match(caddyfile, /request_body \{\s*max_size \d+MB/);
    assert.match(caddyfile, /Strict-Transport-Security/);
    assert.match(caddyfile, /reverse_proxy app:18492/);
  }],
  ['Postgres só conta como pronto quando aceita TCP (compose e restore-check)', () => {
    // No primeiro boot a imagem oficial sobe um servidor temporário só no socket Unix para o initdb:
    // pg_isready sem -h daria "pronto" antes do servidor definitivo, e o app (TCP) cairia no boot.
    assert.match(serviceBlock('postgres'), /pg_isready -h 127\.0\.0\.1 /);
    assert.match(restoreCheck, /pg_isready -h 127\.0\.0\.1 /);
  }],
  ['bootstrap: login por senha desligado de fato', () => {
    // O sshd fica com o primeiro valor lido de cada opção; sshd_config.d entra em ordem alfabética.
    const dropin = /\/etc\/ssh\/sshd_config\.d\/([\w.-]+\.conf)/.exec(bootstrap);
    assert.ok(dropin, 'drop-in do sshd não encontrado');
    assert.ok(dropin[1] < '50-cloud-init.conf', `${dropin[1]} perde para o 50-cloud-init.conf`);
    const check = bootstrap.indexOf('sshd -T');
    assert.ok(check >= 0 && bootstrap.includes("'passwordauthentication no'"), 'sem conferência da configuração efetiva');
    assert.ok(check < bootstrap.indexOf('systemctl reload ssh'), 'conferir antes do reload');
  }],
  ['firewall: libera a porta real do SSH antes de ativar o ufw', () => {
    assert.match(firewall, /sshd -T/);
    assert.match(firewall, /SSH_CONNECTION##\* /);
    assert.ok(firewall.indexOf("comment 'ssh'") < firewall.indexOf('ufw --force enable'));
  }],
  ['backup: config (root, 600) checada antes do source; retenção off-site só nos arquivos do backup', () => {
    for (const [name, text] of [['backup-pg.sh', backupPg], ['restore-check.sh', restoreCheck]]) {
      assert.match(text, /\/_backup-env\.sh"$/m, `${name} não carrega deploy/_backup-env.sh`);
      assert.match(text, /^load_backup_conf$/m, `${name} não chama load_backup_conf`);
      assert.equal(/^\s*(\.|source)\s+"\$\{?(BACKUP_)?CONF/m.test(text), false, `${name} faz source da config sem checar`);
    }
    const loader = backupEnv.slice(backupEnv.indexOf('load_backup_conf()'));
    const check = loader.indexOf("'root 600'");
    assert.ok(check >= 0 && check < loader.indexOf('. "$BACKUP_CONF"'), 'checagem de dono/permissão depois do source');
    const deletes = backupPg.split('\n').filter((l) => /^\s*rclone delete\b/.test(l));
    assert.ok(deletes.length > 0, 'backup-pg.sh sem retenção off-site');
    for (const line of deletes) assert.match(line, /--include /, `rclone delete sem --include: ${line.trim()}`);
  }],
];

let failed = 0;
for (const [name, fn] of tests) {
  try {
    fn();
    console.log(`ok   - ${name}`);
  } catch (error) {
    failed += 1;
    console.log(`FAIL - ${name}\n       ${(error as Error).message}`);
  }
}
console.log(`\ntest-deploy-files: ${tests.length - failed}/${tests.length} passaram`);
if (failed > 0) process.exit(1);
