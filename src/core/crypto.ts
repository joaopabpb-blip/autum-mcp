// Parte 9 — Criptografia autenticada de segredos em repouso (AES-256-GCM).
//
// Formato do texto cifrado: `<versao>:<iv>:<authTag>:<dados>` (base64url em cada campo).
//   - versao: id da chave (`v1`, `v2`...) — permite rotação sem reescrever tudo de uma vez.
//   - iv: 12 bytes aleatórios por cifragem; authTag: 16 bytes.
//   - AAD = `<versao>|<finalidade>|<dono>`: amarra o segredo à linha/finalidade de origem,
//     então um valor copiado de outra linha (ou com o prefixo trocado) é rejeitado.
//
// Sem dependências externas: apenas `node:crypto` (Node 22 LTS na Cloud, agy-node no Mac).

import crypto from 'node:crypto';

const ALGORITHM = 'aes-256-gcm';
const IV_BYTES = 12;
const TAG_BYTES = 16;
const KEY_BYTES = 32;
const VERSION_PATTERN = /^v[0-9]{1,3}$/;

/** Finalidades cifradas pelo sistema (9.c): uma única função para todos os segredos. */
export const SECRET_PURPOSES = {
  oauthRefreshToken: 'oauth_refresh_token',
  oauthAccessToken: 'oauth_access_token',
  hierarchyApiKey: 'hierarchy_api_key',
  externalDatabaseUrl: 'external_database_url',
} as const;

export type SecretPurpose = (typeof SECRET_PURPOSES)[keyof typeof SECRET_PURPOSES];

export interface SecretContext {
  purpose: SecretPurpose;
  /** Dono do segredo: id da conta de e-mail, papel `controller`/`executor` etc. */
  ownerId: string;
}

export interface Keyring {
  currentVersion: string;
  keys: ReadonlyMap<string, Buffer>;
  /** true quando a chave foi gerada só para esta execução (dev sem ENCRYPTION_KEY). */
  ephemeral: boolean;
}

/** Erro de configuração de chave: bloqueia o boot. Nunca carrega o valor da chave. */
export class EncryptionConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'EncryptionConfigError';
  }
}

/** Falha ao decifrar: mensagem genérica, sem texto cifrado nem texto puro. */
export class SecretDecryptError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SecretDecryptError';
  }
}

/**
 * Converte ENCRYPTION_KEY (64 caracteres hex ou base64/base64url de 32 bytes) em Buffer.
 * Rejeita tamanho errado e chaves triviais (todos os bytes iguais).
 */
export function parseEncryptionKey(raw: string, label = 'ENCRYPTION_KEY'): Buffer {
  const value = raw.trim();
  let key: Buffer | null = null;
  if (/^[0-9a-fA-F]{64}$/.test(value)) {
    key = Buffer.from(value, 'hex');
  } else if (/^[A-Za-z0-9+/_-]{43}={0,1}$/.test(value)) {
    const decoded = Buffer.from(value.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
    if (decoded.length === KEY_BYTES) key = decoded;
  }
  if (!key || key.length !== KEY_BYTES) {
    throw new EncryptionConfigError(
      `${label} inválida: use 32 bytes em hex (64 caracteres) ou base64 (44 caracteres). ` +
        'Gere com: node -e "console.log(require(\'node:crypto\').randomBytes(32).toString(\'hex\'))"',
    );
  }
  if (key.every((byte) => byte === key[0])) {
    throw new EncryptionConfigError(`${label} inválida: chave trivial (todos os bytes iguais).`);
  }
  return key;
}

function parseVersion(raw: string | undefined, label: string): string {
  const version = (raw ?? 'v1').trim();
  if (!VERSION_PATTERN.test(version)) {
    throw new EncryptionConfigError(`${label} inválida: use o formato v1, v2, v3...`);
  }
  return version;
}

/**
 * Monta o chaveiro a partir do ambiente (9.b):
 *   ENCRYPTION_KEY            chave atual (obrigatória em produção)
 *   ENCRYPTION_KEY_VERSION    id da chave atual (padrão `v1`)
 *   ENCRYPTION_KEYS_PREVIOUS  chaves antigas só para decifrar: `v1=<chave>,v2=<chave>`
 * Em produção, chave ausente ou inválida lança EncryptionConfigError (boot bloqueado).
 * Fora de produção, sem chave, gera uma chave efêmera e avisa (dados somem ao reiniciar).
 */
export function loadKeyring(env: NodeJS.ProcessEnv = process.env): Keyring {
  const isProduction = env.NODE_ENV === 'production';
  const currentVersion = parseVersion(env.ENCRYPTION_KEY_VERSION, 'ENCRYPTION_KEY_VERSION');
  const keys = new Map<string, Buffer>();
  const rawKey = env.ENCRYPTION_KEY;

  if (rawKey === undefined || rawKey.trim() === '') {
    if (isProduction) {
      throw new EncryptionConfigError(
        'ENCRYPTION_KEY ausente em produção: boot bloqueado para não gravar segredos sem cifra.',
      );
    }
    keys.set(currentVersion, crypto.randomBytes(KEY_BYTES));
    console.warn(
      '[crypto] ENCRYPTION_KEY ausente (dev): usando chave efêmera; segredos cifrados não sobrevivem a um reinício.',
    );
    return { currentVersion, keys, ephemeral: true };
  }

  keys.set(currentVersion, parseEncryptionKey(rawKey));

  const previous = env.ENCRYPTION_KEYS_PREVIOUS?.trim();
  if (previous) {
    for (const entry of previous.split(',')) {
      const separator = entry.indexOf('=');
      if (separator <= 0) {
        throw new EncryptionConfigError('ENCRYPTION_KEYS_PREVIOUS inválida: use v1=<chave>,v2=<chave>.');
      }
      const version = parseVersion(entry.slice(0, separator), 'ENCRYPTION_KEYS_PREVIOUS');
      if (keys.has(version)) {
        throw new EncryptionConfigError(`ENCRYPTION_KEYS_PREVIOUS repete a versão ${version}.`);
      }
      keys.set(version, parseEncryptionKey(entry.slice(separator + 1), `ENCRYPTION_KEYS_PREVIOUS[${version}]`));
    }
  }

  return { currentVersion, keys, ephemeral: false };
}

/** Constrói um chaveiro explícito (testes e scripts de rotação). */
export function createKeyring(currentVersion: string, keys: Record<string, string | Buffer>): Keyring {
  const version = parseVersion(currentVersion, 'versão atual');
  const map = new Map<string, Buffer>();
  for (const [id, value] of Object.entries(keys)) {
    map.set(parseVersion(id, 'versão'), Buffer.isBuffer(value) ? Buffer.from(value) : parseEncryptionKey(value, `chave ${id}`));
  }
  if (!map.has(version)) throw new EncryptionConfigError(`Chave atual ${version} ausente no chaveiro.`);
  return { currentVersion: version, keys: map, ephemeral: false };
}

let defaultKeyring: Keyring | null = null;

/** Chaveiro do processo, carregado uma vez. Chame no boot para falhar cedo em produção. */
export function getDefaultKeyring(): Keyring {
  if (!defaultKeyring) defaultKeyring = loadKeyring();
  return defaultKeyring;
}

/** Valida a configuração no boot (9.b). Lança EncryptionConfigError se insegura. */
export function assertEncryptionReady(env: NodeJS.ProcessEnv = process.env): Keyring {
  const keyring = loadKeyring(env);
  if (env === process.env) defaultKeyring = keyring;
  return keyring;
}

/** Só para testes: descarta o chaveiro em cache. */
export function resetDefaultKeyringForTests(): void {
  defaultKeyring = null;
}

function buildAad(version: string, context: SecretContext): Buffer {
  if (!context.ownerId || context.ownerId.includes('|')) {
    throw new TypeError('ownerId do segredo é obrigatório e não pode conter "|".');
  }
  return Buffer.from(`${version}|${context.purpose}|${context.ownerId}`, 'utf8');
}

/** Cifra um segredo com a chave atual (9.a). */
export function encryptSecret(plaintext: string, context: SecretContext, keyring: Keyring = getDefaultKeyring()): string {
  if (typeof plaintext !== 'string' || plaintext.length === 0) {
    throw new TypeError('Segredo vazio não pode ser cifrado.');
  }
  const version = keyring.currentVersion;
  const key = keyring.keys.get(version);
  if (!key) throw new EncryptionConfigError(`Chave atual ${version} ausente no chaveiro.`);

  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv, { authTagLength: TAG_BYTES });
  cipher.setAAD(buildAad(version, context));
  const data = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return [version, iv.toString('base64url'), tag.toString('base64url'), data.toString('base64url')].join(':');
}

/** Decifra; qualquer adulteração (iv, tag, dados, prefixo ou contexto) é rejeitada (9.a / 9.d). */
export function decryptSecret(token: string, context: SecretContext, keyring: Keyring = getDefaultKeyring()): string {
  const parts = typeof token === 'string' ? token.split(':') : [];
  if (parts.length !== 4) throw new SecretDecryptError('Segredo cifrado em formato inválido.');
  const [version, ivPart, tagPart, dataPart] = parts;
  if (!VERSION_PATTERN.test(version)) throw new SecretDecryptError('Versão de chave inválida no segredo.');
  const key = keyring.keys.get(version);
  if (!key) throw new SecretDecryptError(`Chave ${version} indisponível para decifrar este segredo.`);

  const iv = Buffer.from(ivPart, 'base64url');
  const tag = Buffer.from(tagPart, 'base64url');
  const data = Buffer.from(dataPart, 'base64url');
  if (iv.length !== IV_BYTES || tag.length !== TAG_BYTES) {
    throw new SecretDecryptError('Segredo cifrado com iv ou authTag de tamanho inválido.');
  }
  try {
    const decipher = crypto.createDecipheriv(ALGORITHM, key, iv, { authTagLength: TAG_BYTES });
    decipher.setAAD(buildAad(version, context));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
  } catch {
    throw new SecretDecryptError('Falha de autenticação ao decifrar o segredo (dado adulterado ou contexto errado).');
  }
}

/** true quando o segredo foi cifrado com uma chave que não é a atual. */
export function needsReencryption(token: string, keyring: Keyring = getDefaultKeyring()): boolean {
  const version = typeof token === 'string' ? token.split(':', 1)[0] : '';
  return version !== keyring.currentVersion;
}

/** Rotação: decifra com a chave antiga e cifra de novo com a atual (mesmo contexto). */
export function reencryptSecret(token: string, context: SecretContext, keyring: Keyring = getDefaultKeyring()): string {
  if (!needsReencryption(token, keyring)) return token;
  return encryptSecret(decryptSecret(token, context, keyring), context, keyring);
}

/** true se o valor tem o formato de um segredo cifrado por este módulo. */
export function isEncryptedSecret(value: unknown): value is string {
  return typeof value === 'string' && /^v[0-9]{1,3}:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+:[A-Za-z0-9_-]*$/.test(value);
}
