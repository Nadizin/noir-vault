'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const MAGIC = Buffer.from('NOIR1', 'ascii'); // 5 bytes
const IV_LEN = 12;
const TAG_LEN = 16;

/**
 * Atomically writes data to disk via a temporary sibling file + rename.
 */
function atomicWriteFile(filePath, data, mode) {
  const dir = path.dirname(filePath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  const suffix = `${process.pid}.${crypto.randomBytes(4).toString('hex')}`;
  const tmpPath = `${filePath}.tmp.${suffix}`;
  const opts = mode !== undefined ? { mode } : undefined;
  fs.writeFileSync(tmpPath, data, opts);
  fs.renameSync(tmpPath, filePath);
}

/**
 * Loads or generates a 32-byte AES-256 master key inside dataDir/.vault.key.
 */
function ensureMasterKey(dataDir) {
  if (!fs.existsSync(dataDir)) {
    fs.mkdirSync(dataDir, { recursive: true });
  }
  const keyPath = path.join(dataDir, '.vault.key');
  if (fs.existsSync(keyPath)) {
    const raw = fs.readFileSync(keyPath);
    if (raw.length === 32) {
      return raw;
    }
    const hex = raw.toString('utf8').trim();
    if (/^[0-9a-fA-F]{64}$/.test(hex)) {
      return Buffer.from(hex, 'hex');
    }
    throw new Error('Invalid master key file format');
  }
  const key = crypto.randomBytes(32);
  atomicWriteFile(keyPath, key, 0o600);
  try {
    fs.chmodSync(keyPath, 0o600);
  } catch {
    // Ignore chmod failures on filesystems that don't support POSIX modes
  }
  return key;
}

/**
 * Encrypts a JSON-serializable value using AES-256-GCM.
 * Layout: [NOIR1 (5B)] [IV (12B)] [AuthTag (16B)] [Ciphertext]
 */
function encryptJSON(obj, key) {
  const iv = crypto.randomBytes(IV_LEN);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const plaintext = Buffer.from(JSON.stringify(obj), 'utf8');
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([MAGIC, iv, tag, encrypted]);
}

/**
 * Decrypts a buffer written by encryptJSON.
 */
function decryptJSON(buf, key) {
  const minLen = MAGIC.length + IV_LEN + TAG_LEN;
  if (!Buffer.isBuffer(buf) || buf.length < minLen) {
    throw new Error('Corrupted vault payload (too short)');
  }
  const header = buf.subarray(0, MAGIC.length);
  if (!header.equals(MAGIC)) {
    throw new Error('Invalid vault file magic header');
  }
  const ivStart = MAGIC.length;
  const tagStart = ivStart + IV_LEN;
  const dataStart = tagStart + TAG_LEN;

  const iv = buf.subarray(ivStart, tagStart);
  const tag = buf.subarray(tagStart, dataStart);
  const ciphertext = buf.subarray(dataStart);

  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return JSON.parse(decrypted.toString('utf8'));
}

/**
 * Hashes a password with scrypt + 16-byte random salt.
 */
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

/**
 * Constant-time verification of a password against a stored scrypt hash.
 */
function verifyPassword(password, stored) {
  if (typeof stored !== 'string') return false;
  const parts = stored.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, expectedHex] = parts;
  if (!salt || !expectedHex) return false;
  try {
    const derived = crypto.scryptSync(String(password), salt, 64);
    const expected = Buffer.from(expectedHex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

module.exports = {
  atomicWriteFile,
  ensureMasterKey,
  encryptJSON,
  decryptJSON,
  hashPassword,
  verifyPassword,
};
