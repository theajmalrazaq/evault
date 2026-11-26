import crypto from "node:crypto";
import { getDb } from "./db";
import { computeAuditEntryHash } from "./crypto-server";

export type AuditStatus = "SUCCESS" | "DENIED" | "FAILURE";

export interface AuditEventInput {
  actorId?: string | null;
  actorEmail?: string | null;
  action: string;
  targetType?: string | null;
  targetId?: string | null;
  status: AuditStatus;
  ipAddress?: string;
  metadata?: Record<string, unknown>;
}

export interface AuditLogRow {
  seq: number;
  id: string;
  timestamp: string;
  actor_id: string | null;
  actor_email: string | null;
  action: string;
  target_type: string | null;
  target_id: string | null;
  status: AuditStatus;
  ip_address: string;
  metadata: string;
  prev_hash: string;
  entry_hash: string;
}

export interface AuditVerificationResult {
  valid: boolean;
  totalRecords: number;
  brokenAtSeq?: number;
  brokenRecordId?: string;
  reason?: string;
}

export function recordAuditEvent(event: AuditEventInput): AuditLogRow {
  const db = getDb();
  const id = crypto.randomUUID();
  const timestamp = new Date().toISOString();
  const actorId = event.actorId ?? null;
  const actorEmail = event.actorEmail ?? null;
  const targetType = event.targetType ?? null;
  const targetId = event.targetId ?? null;
  const ipAddress = event.ipAddress ?? "unknown";
  const metadata = JSON.stringify(event.metadata ?? {});

  db.exec("BEGIN IMMEDIATE");
  try {
    const lastRow = db
      .prepare("SELECT entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1")
      .get() as { entry_hash: string } | undefined;

    const prevHash = lastRow ? lastRow.entry_hash : "GENESIS";
    const entryHash = computeAuditEntryHash({
      id,
      timestamp,
      actorId,
      actorEmail,
      action: event.action,
      targetType,
      targetId,
      status: event.status,
      ipAddress,
      metadata,
      prevHash,
    });

    const stmt = db.prepare(`
      INSERT INTO audit_logs (
        id, timestamp, actor_id, actor_email, action,
        target_type, target_id, status, ip_address, metadata,
        prev_hash, entry_hash
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    stmt.run(
      id,
      timestamp,
      actorId,
      actorEmail,
      event.action,
      targetType,
      targetId,
      event.status,
      ipAddress,
      metadata,
      prevHash,
      entryHash
    );

    const inserted = db
      .prepare("SELECT * FROM audit_logs WHERE id = ?")
      .get(id) as unknown as AuditLogRow;

    db.exec("COMMIT");
    return inserted;
  } catch (err) {
    db.exec("ROLLBACK");
    throw err;
  }
}

export function verifyAuditChain(): AuditVerificationResult {
  const db = getDb();
  const rows = db
    .prepare("SELECT * FROM audit_logs ORDER BY seq ASC")
    .all() as unknown as AuditLogRow[];

  let expectedPrevHash = "GENESIS";
  for (let i = 0; i < rows.length; i++) {
    const row = rows[i];

    // Check sequence continuity (detects deleted rows in the middle)
    const expectedSeq = i + 1;
    if (row.seq !== expectedSeq && i === 0 && row.prev_hash !== "GENESIS") {
      return {
        valid: false,
        totalRecords: rows.length,
        brokenAtSeq: row.seq,
        brokenRecordId: row.id,
        reason: "First audit record does not link to GENESIS (possible head deletion)",
      };
    }

    if (row.prev_hash !== expectedPrevHash) {
      return {
        valid: false,
        totalRecords: rows.length,
        brokenAtSeq: row.seq,
        brokenRecordId: row.id,
        reason: `Broken chain link at seq=${row.seq}: expected prev_hash ${expectedPrevHash.slice(0, 12)}..., got ${row.prev_hash.slice(0, 12)}... (possible deletion or reordering)`,
      };
    }

    const recomputed = computeAuditEntryHash({
      id: row.id,
      timestamp: row.timestamp,
      actorId: row.actor_id,
      actorEmail: row.actor_email,
      action: row.action,
      targetType: row.target_type,
      targetId: row.target_id,
      status: row.status,
      ipAddress: row.ip_address,
      metadata: row.metadata,
      prevHash: row.prev_hash,
    });

    if (recomputed !== row.entry_hash) {
      return {
        valid: false,
        totalRecords: rows.length,
        brokenAtSeq: row.seq,
        brokenRecordId: row.id,
        reason: `Hash mismatch at seq=${row.seq}: record content was altered after creation`,
      };
    }

    expectedPrevHash = row.entry_hash;
  }

  return {
    valid: true,
    totalRecords: rows.length,
  };
}

export function getAuditLogs(limit = 100): AuditLogRow[] {
  const db = getDb();
  return db
    .prepare("SELECT * FROM audit_logs ORDER BY seq DESC LIMIT ?")
    .all(limit) as unknown as AuditLogRow[];
}
