// Parte 9.d — Testes isolados de src/core/crypto.ts (sem servidor, sem banco, sem rede).
// Rodar: "/Users/administrador/Library/Application Support/Antigravity/bin/agy-node" src/test-crypto.ts

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  SECRET_PURPOSES,
  EncryptionConfigError,
  SecretDecryptError,
  createKeyring,
  decryptSecret,
  encryptSecret,
  isEncryptedSecret,
  loadKeyring,
  needsReencryption,
  parseEncryptionKey,
  reencryptSecret,
} from './core/crypto.ts';
import type { SecretContext } from './core/crypto.ts';

const KEY_V1 = crypto.randomBytes(32).toString('hex');
const KEY_V2 = crypto.randomBytes(32).toString('base64');
const ring = createKeyring('v1', { v1: KEY_V1 });
const refreshCtx: SecretContext = { purpose: SECRET_PURPOSES.oauthRefreshToken, ownerId: 'conta-jujuba' };
const apiKeyCtx: SecretContext = { purpose: SECRET_PURPOSES.hierarchyApiKey, ownerId: 'controller' };
const SECRET = 'refresh-token-super-secreto-123';

function swapField(token: string, index: number, mutate: (buf: Buffer) => void): string {
  const parts = token.split(':');
  const buf = Buffer.from(parts[index], 'base64url');
  mutate(buf);
  parts[index] = buf.toString('base64url');
  return parts.join(':');
}

const tests: Array<[string, () => void]> = [
  ['ida e volta preserva o texto (inclui unicode)', () => {
    for (const value of [SECRET, 'sk-ant-çãõ-🔐-ключ', 'x']) {
      assert.equal(decryptSecret(encryptSecret(value, refreshCtx, ring), refreshCtx, ring), value);
    }
  }],
  ['formato v1:iv:tag:dados com iv de 12 e tag de 16 bytes', () => {
    const token = encryptSecret(SECRET, refreshCtx, ring);
    const [version, iv, tag] = token.split(':');
    assert.equal(version, 'v1');
    assert.equal(Buffer.from(iv, 'base64url').length, 12);
    assert.equal(Buffer.from(tag, 'base64url').length, 16);
    assert.ok(isEncryptedSecret(token));
    assert.ok(!token.includes(SECRET));
  }],
  ['iv novo a cada cifragem', () => {
    assert.notEqual(encryptSecret(SECRET, refreshCtx, ring), encryptSecret(SECRET, refreshCtx, ring));
  }],
  ['authTag adulterada é rejeitada na hora', () => {
    const token = swapField(encryptSecret(SECRET, refreshCtx, ring), 2, (b) => { b[0] ^= 0x01; });
    assert.throws(() => decryptSecret(token, refreshCtx, ring), SecretDecryptError);
  }],
  ['dados ou iv adulterados são rejeitados', () => {
    const base = encryptSecret(SECRET, refreshCtx, ring);
    assert.throws(() => decryptSecret(swapField(base, 3, (b) => { b[0] ^= 0x80; }), refreshCtx, ring), SecretDecryptError);
    assert.throws(() => decryptSecret(swapField(base, 1, (b) => { b[5] ^= 0x10; }), refreshCtx, ring), SecretDecryptError);
  }],
  ['segredo de outra finalidade ou outro dono não decifra (AAD)', () => {
    const token = encryptSecret(SECRET, refreshCtx, ring);
    assert.throws(() => decryptSecret(token, apiKeyCtx, ring), SecretDecryptError);
    assert.throws(() => decryptSecret(token, { ...refreshCtx, ownerId: 'outra-conta' }, ring), SecretDecryptError);
  }],
  ['erro de decifragem não vaza texto puro nem cifrado', () => {
    const token = swapField(encryptSecret(SECRET, refreshCtx, ring), 2, (b) => { b[3] ^= 0xff; });
    try {
      decryptSecret(token, refreshCtx, ring);
      assert.fail('deveria ter lançado');
    } catch (error) {
      const message = String((error as Error).message);
      assert.ok(!message.includes(SECRET));
      assert.ok(!message.includes(token.split(':')[3]));
    }
  }],
  ['rotação de prefixo: v1 antigo decifra com chaveiro v2 e é recifrado em v2', () => {
    const oldToken = encryptSecret(SECRET, apiKeyCtx, ring);
    const rotated = createKeyring('v2', { v2: KEY_V2, v1: KEY_V1 });
    assert.equal(decryptSecret(oldToken, apiKeyCtx, rotated), SECRET);
    assert.ok(needsReencryption(oldToken, rotated));
    const newToken = reencryptSecret(oldToken, apiKeyCtx, rotated);
    assert.ok(newToken.startsWith('v2:'));
    assert.ok(!needsReencryption(newToken, rotated));
    assert.equal(decryptSecret(newToken, apiKeyCtx, rotated), SECRET);
    assert.throws(() => decryptSecret(newToken, apiKeyCtx, ring), SecretDecryptError, 'v2 não pode decifrar com chaveiro só v1');
  }],
  ['trocar o prefixo de versão invalida o segredo', () => {
    const both = createKeyring('v1', { v1: KEY_V1, v2: KEY_V1 });
    const token = encryptSecret(SECRET, refreshCtx, both);
    const forged = token.replace(/^v1:/, 'v2:');
    assert.throws(() => decryptSecret(forged, refreshCtx, both), SecretDecryptError);
  }],
  ['formatos e versões desconhecidas são rejeitados', () => {
    assert.throws(() => decryptSecret('lixo', refreshCtx, ring), SecretDecryptError);
    assert.throws(() => decryptSecret('v9:aa:bb:cc', refreshCtx, ring), SecretDecryptError);
    assert.throws(() => decryptSecret('x1:aa:bb:cc', refreshCtx, ring), SecretDecryptError);
  }],
  ['ENCRYPTION_KEY: aceita hex/base64 de 32 bytes, rejeita curta, longa e trivial', () => {
    assert.equal(parseEncryptionKey(KEY_V1).length, 32);
    assert.equal(parseEncryptionKey(KEY_V2).length, 32);
    assert.equal(parseEncryptionKey(crypto.randomBytes(32).toString('base64url')).length, 32);
    assert.throws(() => parseEncryptionKey('abc123'), EncryptionConfigError);
    assert.throws(() => parseEncryptionKey(crypto.randomBytes(48).toString('hex')), EncryptionConfigError);
    assert.throws(() => parseEncryptionKey('0'.repeat(64)), EncryptionConfigError);
  }],
  ['produção sem ENCRYPTION_KEY ou com chave inválida bloqueia o boot', () => {
    assert.throws(() => loadKeyring({ NODE_ENV: 'production' }), EncryptionConfigError);
    assert.throws(() => loadKeyring({ NODE_ENV: 'production', ENCRYPTION_KEY: 'curta' }), EncryptionConfigError);
    assert.throws(() => loadKeyring({ NODE_ENV: 'production', ENCRYPTION_KEY: KEY_V1, ENCRYPTION_KEY_VERSION: 'atual' }), EncryptionConfigError);
    const ok = loadKeyring({ NODE_ENV: 'production', ENCRYPTION_KEY: KEY_V1 });
    assert.equal(ok.ephemeral, false);
    assert.equal(ok.currentVersion, 'v1');
  }],
  ['dev sem ENCRYPTION_KEY usa chave efêmera e continua funcionando', () => {
    const originalWarn = console.warn;
    console.warn = () => {};
    try {
      const dev = loadKeyring({ NODE_ENV: 'development' });
      assert.equal(dev.ephemeral, true);
      assert.equal(decryptSecret(encryptSecret(SECRET, refreshCtx, dev), refreshCtx, dev), SECRET);
    } finally {
      console.warn = originalWarn;
    }
  }],
  ['ENCRYPTION_KEYS_PREVIOUS carrega chaves antigas só para decifrar', () => {
    const old = loadKeyring({ ENCRYPTION_KEY: KEY_V1, ENCRYPTION_KEY_VERSION: 'v1' });
    const token = encryptSecret(SECRET, apiKeyCtx, old);
    const env = { ENCRYPTION_KEY: KEY_V2, ENCRYPTION_KEY_VERSION: 'v2', ENCRYPTION_KEYS_PREVIOUS: `v1=${KEY_V1}` };
    const current = loadKeyring(env);
    assert.equal(current.currentVersion, 'v2');
    assert.equal(decryptSecret(token, apiKeyCtx, current), SECRET);
    assert.throws(() => loadKeyring({ ...env, ENCRYPTION_KEYS_PREVIOUS: 'v1' }), EncryptionConfigError);
    assert.throws(() => loadKeyring({ ...env, ENCRYPTION_KEYS_PREVIOUS: `v2=${KEY_V1}` }), EncryptionConfigError);
  }],
  ['segredo vazio e ownerId inválido são recusados', () => {
    assert.throws(() => encryptSecret('', refreshCtx, ring), TypeError);
    assert.throws(() => encryptSecret(SECRET, { ...refreshCtx, ownerId: '' }, ring), TypeError);
    assert.throws(() => encryptSecret(SECRET, { ...refreshCtx, ownerId: 'a|b' }, ring), TypeError);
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
console.log(`\ntest-crypto: ${tests.length - failed}/${tests.length} passaram`);
if (failed > 0) process.exit(1);
