import crypto from 'node:crypto';
import type { SqliteDb } from '../db/database.js';

export interface AuditEntryInput {
  actorUserId?: string | null;
  actorType: 'user' | 'api_key' | 'system' | 'anonymous';
  ipAddress: string;
  action: string;
  targetType: string;
  targetId?: string | null;
  outcome: 'success' | 'denied' | 'error';
  metadata?: Record<string, unknown>;
}

export interface AuditLogRow {
  id: string;
  actor_user_id: string | null;
  actor_type: string;
  ip_address: string;
  action: string;
  target_type: string;
  target_id: string | null;
  outcome: string;
  metadata_json: string;
  created_at: string;
}

export class AuditService {
  constructor(private readonly db: SqliteDb) {}

  record(entry: AuditEntryInput): void {
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    const safeMetadata = entry.metadata ? JSON.stringify(entry.metadata) : '{}';
    this.db
      .prepare(
        `INSERT INTO audit_logs
         (id, actor_user_id, actor_type, ip_address, action, target_type, target_id, outcome, metadata_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        entry.actorUserId ?? null,
        entry.actorType,
        entry.ipAddress,
        entry.action,
        entry.targetType,
        entry.targetId ?? null,
        entry.outcome,
        safeMetadata,
        now
      );
  }

  listForUser(userId: string, limit = 50): AuditLogRow[] {
    const bounded = Math.max(1, Math.min(200, Math.trunc(limit)));
    return this.db
      .prepare(
        `SELECT id, actor_user_id, actor_type, ip_address, action, target_type, target_id, outcome, metadata_json, created_at
         FROM audit_logs
         WHERE actor_user_id = ?
         ORDER BY created_at DESC
         LIMIT ?`
      )
      .all(userId, bounded) as unknown as AuditLogRow[];
  }

  listAll(limit = 100): AuditLogRow[] {
    const bounded = Math.max(1, Math.min(500, Math.trunc(limit)));
    return this.db
      .prepare(
        `SELECT id, actor_user_id, actor_type, ip_address, action, target_type, target_id, outcome, metadata_json, created_at
         FROM audit_logs
         ORDER BY created_at DESC
         LIMIT ?`
      )
      .all(bounded) as unknown as AuditLogRow[];
  }
}
