# Runbook — autum-mcp na VPS Hostinger (conector do claude.ai)

Ordem fixa. Cada passo diz onde roda: **[Mac]**, **[VPS root]** ou **[VPS deploy]**. Nenhum segredo passa pelo chat nem pelo Git.

## 0. Pré-requisitos (painel da Hostinger)
- VPS Ubuntu 24.04 com a chave `~/.ssh/vps_autum.pub` cadastrada; firewall do painel com só TCP 22, 80, 443 (e UDP 443).
- Registro DNS `A` de `mcp.<domínio>` → IPv4 da VPS. Conferir **[Mac]**: `dig +short mcp.<domínio>` devolve o IP.
- Bucket off-site criado (R2 recomendado) e uma chave de acesso só de escrita/leitura nesse bucket.

## 1. Preparar a VPS (uma vez) — [Mac] → [VPS root]
```bash
cd ~/Desktop/"Projeto MCP"/oauth-pg-mcp-app
scp -i ~/.ssh/vps_autum deploy/bootstrap-vps.sh deploy/setup-firewall.sh root@IP:/root/
ssh -i ~/.ssh/vps_autum root@IP 'bash /root/bootstrap-vps.sh'
```
Cria o usuário `deploy`, instala Docker/Compose/gpg/rclone, liga o ufw (porta do SSH em uso, 80, 443) e **desliga login por senha**. O script confere a configuração efetiva com `sshd -T` e para com erro se outro arquivo ainda liberar senha.
Conferir em outro terminal **[Mac]**:
```bash
ssh -i ~/.ssh/vps_autum deploy@IP 'docker ps'                                  # entra por chave
ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password root@IP   # esperado: Permission denied (publickey)
```
Plano B se o SSH travar: o console do próprio painel da Hostinger (localizar antes de rodar este passo).

## 2. Segredos do app — [VPS deploy]
```bash
sudo install -d -m 750 -o deploy -g deploy /opt/autum-mcp/shared
cd /opt/autum-mcp/shared
# Gerar os valores aqui; copiar cada um para o gerenciador de senhas.
openssl rand -hex 32   # ENCRYPTION_KEY (64 hex = 32 bytes)
openssl rand -hex 48   # JWT_SIGNING_SECRET
openssl rand -hex 24   # POSTGRES_PASSWORD (só hex: entra na URL sem escape)
```
- `prod.env` (modelo `deploy/prod.env.example`): `MCP_DOMAIN=mcp.<domínio>`, `ACME_EMAIL=<seu e-mail>`, `POSTGRES_PASSWORD=<hex>`.
- `.env` (modelo `.env.example`): `ENCRYPTION_KEY`, `JWT_SIGNING_SECRET`, `MCP_MODULE=autum`, `APP_TITLE`, e o primeiro admin `MCP_ADMIN_EMAIL` + `MCP_ADMIN_PASSWORD` (senha forte; trocar depois pelo painel). **Não** preencher `MCP_PUBLIC_BASE_URL`, `OAUTH_REDIRECT_URI`, `DATABASE_URL`, `HOST`, `PORT`, `NODE_ENV`: o compose deriva esses valores.
- `chmod 600 prod.env .env`

## 3. Deploy — [Mac]
```bash
deploy/migrate-to-vps.sh deploy@IP
```
Envia só o que está commitado (`git archive HEAD`), cria `/opt/autum-mcp/releases/<sha>`, aponta `current`, sobe Caddy + app + Postgres e espera o app ficar `healthy`. Repetir o mesmo comando em cada nova versão.

Conferir **[Mac]**:
```bash
curl -fsS https://mcp.<domínio>/healthz
curl -fsS https://mcp.<domínio>/.well-known/oauth-protected-resource
curl -s -o /dev/null -w '%{http_code}\n' -X POST https://mcp.<domínio>/mcp   # esperado: 401
```
O `401` precisa trazer `WWW-Authenticate: Bearer resource_metadata="https://mcp.<domínio>/.well-known/..."` (`curl -si ...`).

## 4. Backup off-site — [VPS root]
```bash
sudo rclone config                       # remoto "r2": tipo s3, provider Cloudflare, endpoint e chaves do R2
sudo install -m 600 /opt/autum-mcp/current/deploy/backup.env.example /etc/autum/backup.env
sudo nano /etc/autum/backup.env          # RCLONE_REMOTE=r2:autum-backups
sudo sh -c 'umask 077; openssl rand -hex 32 > /etc/autum/backup.pass'
sudo cat /etc/autum/backup.pass          # copiar para o gerenciador de senhas: sem ela nenhum backup abre
sudo /opt/autum-mcp/current/deploy/backup-pg.sh
sudo /opt/autum-mcp/current/deploy/restore-check.sh --remote   # esperado: "restore ok"
sudo install -m 644 /opt/autum-mcp/current/deploy/cron.autum-backup /etc/cron.d/autum-backup
```

## 5. Conectar o Claude (fecha a Parte 14.d)
1. claude.ai → Configurações → Conectores → **Adicionar conector personalizado** → URL `https://mcp.<domínio>/mcp`.
2. O Claude registra o cliente sozinho (DCR) e abre a tela de login do servidor: entrar com o admin do passo 2.
3. Numa conversa, pedir para listar as ferramentas: devem aparecer `autum_*`, `get_hierarchy` e `delegate_operation`.

## 6. Ingestão de e-mail no v1
O v1 não lê caixa de e-mail. Para registrar um e-mail: no claude.ai, colar o e-mail e pedir "registre este e-mail" → o Claude chama `autum_ingest_email` (exige papel `member`, `manager` ou `admin`). Depois, "converta o e-mail <id>" chama `autum_convert_to_resource`.

## Operação
- Logs: `cd /opt/autum-mcp/current && docker compose --env-file deploy/prod.env -f docker-compose.prod.yml logs -f app`
- Voltar versão: `ln -sfn /opt/autum-mcp/releases/<sha-anterior> /opt/autum-mcp/current` e repetir o `up -d` do passo 3 na VPS.
- Restaurar de verdade: parar o app, `pg_restore --clean` no container `postgres` a partir do `.dump` decifrado (mesmo `gpg -d` do `restore-check.sh`), subir o app.
- Rate limit do Caddy é por IP, e as chamadas do conector (`/mcp`, `/oauth/token`, `/oauth/register`, `.well-known`) saem dos servidores da Anthropic, não do navegador: com vários usuários, `429` nesses caminhos pede `events` maiores no `deploy/Caddyfile`.

## Checklist de go-live
- [ ] `dig` devolve o IP · [ ] `ssh deploy@IP` por chave, senha recusada · [ ] `ufw status`: só SSH/80/443
- [ ] `/healthz` 200 em https · [ ] `POST /mcp` sem token = 401 com `resource_metadata`
- [ ] backup off-site criado · [ ] `restore-check.sh --remote` = restore ok · [ ] cron instalado
- [ ] conector no claude.ai lista as tools · [ ] `audit_logs` registrou as chamadas (`docker compose exec postgres psql -U autum -d autum_mcp -c 'select tool_name,status from audit_logs order by created_at desc limit 5'`)
