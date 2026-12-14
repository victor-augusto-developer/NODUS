import crypto from 'node:crypto';
import argon2 from 'argon2';

export async function hashPassword(password) {
  return argon2.hash(password, { type: argon2.argon2id });
}

export async function verifyPassword(hash, password) {
  return argon2.verify(hash, password);
}

export function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url');
}

export function getKeySecret(db) {
  const existing = db.prepare('SELECT value FROM settings WHERE key = ?').get('credential_hmac_secret');
  if (existing) return Buffer.from(existing.value, 'base64');
  const secret = crypto.randomBytes(32);
  db.prepare('INSERT INTO settings (key, value, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)').run(
    'credential_hmac_secret',
    secret.toString('base64'),
  );
  return secret;
}

export function hashCredential(db, credential) {
  return crypto.createHmac('sha256', getKeySecret(db)).update(credential).digest('hex');
}

export function apiKeyPrefix(key) {
  return key.slice(0, 12);
}
