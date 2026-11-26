import crypto from "node:crypto";
import { NextResponse } from "next/server";
import { getCurrentUser, getClientIp } from "@/lib/auth";
import { checkDocumentAccess } from "@/lib/access-control";
import { getDb } from "@/lib/db";
import { recordAuditEvent } from "@/lib/audit";

export async function GET(
  request: Request,
  { params }: { params: Promise<{ id: string }> }
) {
  const user = await getCurrentUser(request);
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const { id } = await params;
  const access = checkDocumentAccess(id, user.id, "OWNER");
  if (!access.allowed || !access.document) {
    return NextResponse.json(
      { error: access.reason ?? "Forbidden" },
      { status: access.document ? 403 : 404 }
    );
  }

  const db = getDb();
  const permissions = db
    .prepare(
      `SELECT p.id, p.user_id, u.name, u.email, p.permission,
              p.expires_at, p.revoked_at, p.created_at
       FROM document_permissions p
       JOIN users u ON u.id = p.user_id
       WHERE p.document_id = ?
       ORDER BY p.created_at DESC`
    )
    .all(id);

  return NextResponse.json({
    ownerWrappedDek: access.document.owner_wrapped_dek,
    permissions,
  });
}

export async function POST(
  request: Request,
  { params }: { params: Promise<{ id: string }> }
) {
  const user = await getCurrentUser(request);
  const ipAddress = getClientIp(request);
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const { id } = await params;
  const access = checkDocumentAccess(id, user.id, "OWNER");
  if (!access.allowed || !access.document) {
    recordAuditEvent({
      actorId: user.id,
      actorEmail: user.email,
      action: "ACCESS_DENIED",
      targetType: "DOCUMENT",
      targetId: id,
      status: "DENIED",
      ipAddress,
      metadata: { operation: "SHARE", reason: access.reason ?? "Forbidden" },
    });
    return NextResponse.json(
      { error: access.reason ?? "Forbidden" },
      { status: access.document ? 403 : 404 }
    );
  }

  const body = await request.json();
  const { recipientId, permission, wrappedDek, expiresAt } = body as {
    recipientId?: string;
    permission?: "VIEWER" | "EDITOR";
    wrappedDek?: string;
    expiresAt?: string | null;
  };

  if (
    !recipientId ||
    !wrappedDek ||
    (permission !== "VIEWER" && permission !== "EDITOR")
  ) {
    return NextResponse.json(
      { error: "recipientId, valid permission, and wrappedDek are required" },
      { status: 400 }
    );
  }

  if (recipientId === user.id) {
    return NextResponse.json(
      { error: "Cannot share a document with yourself" },
      { status: 400 }
    );
  }

  const db = getDb();
  const recipient = db
    .prepare("SELECT id, email FROM users WHERE id = ?")
    .get(recipientId) as { id: string; email: string } | undefined;

  if (!recipient) {
    return NextResponse.json({ error: "Recipient not found" }, { status: 404 });
  }

  const permId = crypto.randomUUID();
  const nowIso = new Date().toISOString();

  db.prepare(
    `INSERT INTO document_permissions (
      id, document_id, user_id, permission, wrapped_dek, granted_by, expires_at, revoked_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)
    ON CONFLICT(document_id, user_id) DO UPDATE SET
      permission = excluded.permission,
      wrapped_dek = excluded.wrapped_dek,
      granted_by = excluded.granted_by,
      expires_at = excluded.expires_at,
      revoked_at = NULL`
  ).run(
    permId,
    id,
    recipientId,
    permission,
    wrappedDek,
    user.id,
    expiresAt || null,
    nowIso
  );

  recordAuditEvent({
    actorId: user.id,
    actorEmail: user.email,
    action: "DOC_SHARE",
    targetType: "DOCUMENT",
    targetId: id,
    status: "SUCCESS",
    ipAddress,
    metadata: {
      recipientId,
      recipientEmail: recipient.email,
      permission,
      expiresAt: expiresAt || null,
    },
  });

  return NextResponse.json({ ok: true });
}

export async function DELETE(
  request: Request,
  { params }: { params: Promise<{ id: string }> }
) {
  const user = await getCurrentUser(request);
  const ipAddress = getClientIp(request);
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const { id } = await params;
  const access = checkDocumentAccess(id, user.id, "OWNER");
  if (!access.allowed || !access.document) {
    recordAuditEvent({
      actorId: user.id,
      actorEmail: user.email,
      action: "ACCESS_DENIED",
      targetType: "DOCUMENT",
      targetId: id,
      status: "DENIED",
      ipAddress,
      metadata: { operation: "REVOKE", reason: access.reason ?? "Forbidden" },
    });
    return NextResponse.json(
      { error: access.reason ?? "Forbidden" },
      { status: access.document ? 403 : 404 }
    );
  }

  const url = new URL(request.url);
  let targetUserId = url.searchParams.get("userId");
  if (!targetUserId) {
    try {
      const body = await request.json();
      targetUserId = body.userId;
    } catch {
      // ignore empty body
    }
  }

  if (!targetUserId) {
    return NextResponse.json({ error: "userId is required" }, { status: 400 });
  }

  const db = getDb();
  const nowIso = new Date().toISOString();

  // Revoke permission AND wipe the wrapped DEK
  const result = db
    .prepare(
      `UPDATE document_permissions
       SET revoked_at = ?, wrapped_dek = ''
       WHERE document_id = ? AND user_id = ? AND revoked_at IS NULL`
    )
    .run(nowIso, id, targetUserId);

  if (result.changes === 0) {
    return NextResponse.json(
      { error: "Active permission not found for user" },
      { status: 404 }
    );
  }

  recordAuditEvent({
    actorId: user.id,
    actorEmail: user.email,
    action: "DOC_REVOKE",
    targetType: "DOCUMENT",
    targetId: id,
    status: "SUCCESS",
    ipAddress,
    metadata: { revokedUserId: targetUserId },
  });

  return NextResponse.json({ ok: true });
}
