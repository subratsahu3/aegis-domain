import crypto from 'node:crypto';
import type { SqliteDb } from '../db/database.js';

export type UserScope =
  | 'domains:read'
  | 'domains:write'
  | 'dns:write'
  | 'verify:run'
  | 'keys:manage'
  | 'audit:read';

export type Scope = UserScope | 'admin';

export const ALL_USER_SCOPES: ReadonlyArray<UserScope> = [
  'domains:read',
  'domains:write',
  'dns:write',
  'verify:run',
  'keys:manage',
  'audit:read',
];

export interface AuthActor {
  userId: string;
  email: string;
  role: 'user' | 'admin';
  actorType: 'user' | 'api_key';
  scopes: string[];
  apiKeyId?: string;
}

interface SessionPayload {
  sub: string;
  email: string;
  role: 'user' | 'admin';
  iat: number;
  exp: number;
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
  return `scrypt$${salt}$${derived.toString('hex')}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const salt = parts[1] ?? '';
  const expectedHex = parts[2] ?? '';
  if (!salt || !expectedHex) return false;

  const expectedBuf = Buffer.from(expectedHex, 'hex');
  const actualBuf = crypto.scryptSync(password, salt, expectedBuf.length, {
    N: 16384,
    r: 8,
    p: 1,
  });
  if (actualBuf.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

function base64UrlEncode(input: Buffer | string): string {
  return Buffer.from(input).toString('base64url');
}

function base64UrlDecode(input: string): Buffer {
  return Buffer.from(input, 'base64url');
}

export function signSessionToken(
  user: { id: string; email: string; role: 'user' | 'admin' },
  secret: string,
  ttlSeconds = 60 * 60 * 12
): string {
  const now = Math.floor(Date.now() / 1000);
  const payload: SessionPayload = {
    sub: user.id,
    email: user.email,
    role: user.role,
    iat: now,
    exp: now + ttlSeconds,
  };
  const body = base64UrlEncode(JSON.stringify(payload));
  const sig = crypto.createHmac('sha256', secret).update(`v1.${body}`).digest('base64url');
  return `v1.${body}.${sig}`;
}

export function verifySessionToken(token: string, secret: string): SessionPayload | null {
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== 'v1') return null;
  const body = parts[1] ?? '';
  const sig = parts[2] ?? '';
  if (!body || !sig) return null;

  const expectedSig = crypto
    .createHmac('sha256', secret)
    .update(`v1.${body}`)
    .digest('base64url');

  const sigBuf = Buffer.from(sig);
  const expectedBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expectedBuf.length) return null;
  if (!crypto.timingSafeEqual(sigBuf, expectedBuf)) return null;

  try {
    const parsed = JSON.parse(base64UrlDecode(body).toString('utf8')) as SessionPayload;
    const now = Math.floor(Date.now() / 1000);
    if (!parsed.sub || !parsed.email || typeof parsed.exp !== 'number' || parsed.exp <= now) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function generateApiKey(): { rawKey: string; prefix: string; keyHash: string } {
  const secretPart = crypto.randomBytes(24).toString('hex');
  const rawKey = `aegis_live_${secretPart}`;
  const prefix = rawKey.slice(0, 18);
  const keyHash = hashApiKey(rawKey);
  return { rawKey, prefix, keyHash };
}

export function hashApiKey(rawKey: string): string {
  return crypto.createHash('sha256').update(rawKey).digest('hex');
}

export function hasScope(actor: AuthActor, scope: Scope): boolean {
  if (actor.role === 'admin' && actor.actorType === 'user') return true;
  if (actor.scopes.includes('admin') && actor.role === 'admin') return true;
  return actor.scopes.includes(scope);
}

export function authenticateAuthorizationHeader(
  db: SqliteDb,
  sessionSecret: string,
  authHeader: string | undefined
): AuthActor | null {
  if (!authHeader) return null;
  const trimmed = authHeader.trim();
  const bearerMatch = /^Bearer\s+(.+)$/i.exec(trimmed);
  if (!bearerMatch) return null;
  const token = (bearerMatch[1] ?? '').trim();
  if (!token) return null;

  if (token.startsWith('aegis_live_')) {
    const keyHash = hashApiKey(token);
    const row = db
      .prepare(
        `SELECT ak.id AS key_id, ak.user_id, ak.scopes, ak.expires_at, ak.revoked_at,
                u.email, u.role, u.is_active
         FROM api_keys ak
         JOIN users u ON u.id = ak.user_id
         WHERE ak.key_hash = ?`
      )
      .get(keyHash) as
      | {
          key_id: string;
          user_id: string;
          scopes: string;
          expires_at: string | null;
          revoked_at: string | null;
          email: string;
          role: 'user' | 'admin';
          is_active: number;
        }
      | undefined;

    if (!row || row.is_active !== 1 || row.revoked_at !== null) return null;
    if (row.expires_at && new Date(row.expires_at).getTime() <= Date.now()) return null;

    db.prepare('UPDATE api_keys SET last_used_at = ? WHERE id = ?').run(
      new Date().toISOString(),
      row.key_id
    );

    const scopes = row.scopes
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

    return {
      userId: row.user_id,
      email: row.email,
      role: row.role,
      actorType: 'api_key',
      scopes,
      apiKeyId: row.key_id,
    };
  }

  const payload = verifySessionToken(token, sessionSecret);
  if (!payload) return null;

  const user = db
    .prepare('SELECT id, email, role, is_active FROM users WHERE id = ?')
    .get(payload.sub) as
    | { id: string; email: string; role: 'user' | 'admin'; is_active: number }
    | undefined;
  if (!user || user.is_active !== 1) return null;

  return {
    userId: user.id,
    email: user.email,
    role: user.role,
    actorType: 'user',
    scopes: user.role === 'admin' ? [...ALL_USER_SCOPES, 'admin'] : [...ALL_USER_SCOPES],
  };
}
