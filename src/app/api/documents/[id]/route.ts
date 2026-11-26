import { NextResponse } from "next/server";
import { getCurrentUser, getClientIp } from "@/lib/auth";
import { checkDocumentAccess } from "@/lib/access-control";
import {
  deleteEncryptedBlob,
  readEncryptedBlob,
  writeEncryptedBlob,
} from "@/lib/storage";
import { sha256Hex } from "@/lib/crypto-server";
import { getDb } from "@/lib/db";
import { recordAuditEvent } from "@/lib/audit";

export async function GET(
  request: Request,
  { params }: { params: Promise<{ id: string }> }
) {
  const user = await getCurrentUser(request);
  const ipAddress = getClientIp(request);
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const { id } = await params;
  const access = checkDocumentAccess(id, user.id, "VIEWER");

  if (!access.allowed || !access.document || !access.wrappedDek) {
    recordAuditEvent({
      actorId: user.id,
      actorEmail: user.email,
      action: "ACCESS_DENIED",
      targetType: "DOCUMENT",
      targetId: id,
      status: "DENIED",
      ipAddress,
      metadata: { operation: "READ", reason: access.reason ?? "Forbidden" },
    });
    return NextResponse.json(
      { error: access.reason ?? "Forbidden" },
      { status: access.document ? 403 : 404 }
    );
  }

  const doc = access.document;
  let blob: Buffer;
  try {
    blob = await readEncryptedBlob(doc.blob_id);
  } catch {
    recordAuditEvent({
      actorId: user.id,
      actorEmail: user.email,
      action: "INTEGRITY_FAILURE",
      targetType: "DOCUMENT",
      targetId: doc.id,
      status: "FAILURE",
      ipAddress,
      metadata: { reason: "Encrypted blob missing from storage" },
    });
    return NextResponse.json(
      { error: "Encrypted document blob missing from storage" },
      { status: 500 }
    );
  }

  const actualCipherHash = sha256Hex(blob);
  if (actualCipherHash !== doc.ciphertext_sha256) {
    recordAuditEvent({
      actorId: user.id,
      actorEmail: user.email,
      action: "INTEGRITY_FAILURE",
      targetType: "DOCUMENT",
      targetId: doc.id,
      status: "FAILURE",
      ipAddress,
      metadata: {
        reason: "Ciphertext SHA-256 mismatch (storage tampering detected)",
        expected: doc.ciphertext_sha256,
        actual: actualCipherHash,
      },
    });
    return NextResponse.json(
      {
        error:
          "Integrity check failed: stored ciphertext was modified outside normal workflow",
        code: "INTEGRITY_FAILURE",
      },
      { status: 409 }
    );
  }

  recordAuditEvent({
    actorId: user.id,
    actorEmail: user.email,
    action: "DOC_DOWNLOAD",
    targetType: "DOCUMENT",
    targetId: doc.id,
    status: "SUCCESS",
    ipAddress,
    metadata: { accessLevel: access.accessLevel, version: doc.version },
  });

  return NextResponse.json({
    document: {
      id: doc.id,
      ownerId: doc.owner_id,
      title: doc.title,
      originalFilename: doc.original_filename,
      mimeType: doc.mime_type,
      sizeBytes: doc.size_bytes,
      iv: doc.iv,
      plaintextSha256: doc.plaintext_sha256,
      ciphertextSha256: doc.ciphertext_sha256,
      version: doc.version,
      createdAt: doc.created_at,
      updatedAt: doc.updated_at,
      accessLevel: access.accessLevel,
    },
    wrappedDek: access.wrappedDek,
    ciphertextB64: blob.toString("base64"),
  });
}

export async function PUT(
  request: Request,
  { params }: { params: Promise<{ id: string }> }
) {
  const user = await getCurrentUser(request);
  const ipAddress = getClientIp(request);
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const { id } = await params;
  const access = checkDocumentAccess(id, user.id, "EDITOR");

  if (!access.allowed || !access.document) {
    recordAuditEvent({
      actorId: user.id,
      actorEmail: user.email,
      action: "ACCESS_DENIED",
      targetType: "DOCUMENT",
      targetId: id,
      status: "DENIED",
      ipAddress,
      metadata: { operation: "UPDATE", reason: access.reason ?? "Forbidden" },
    });
    return NextResponse.json(
      { error: access.reason ?? "Forbidden" },
      { status: access.document ? 403 : 404 }
    );
  }

  const body = await request.json();
  const {
    title,
    ciphertextB64,
    ivB64,
    plaintextSha256,
    ciphertextSha256,
    sizeBytes,
  } = body as {
    title?: string;
    ciphertextB64?: string;
    ivB64?: string;
    plaintextSha256?: string;
    ciphertextSha256?: string;
    sizeBytes?: number;
  };

  const doc = access.document;
  const db = getDb();
  const nowIso = new Date().toISOString();

  if (ciphertextB64 && ivB64 && plaintextSha256 && ciphertextSha256) {
    const buf = Buffer.from(ciphertextB64, "base64");
    if (sha256Hex(buf) !== ciphertextSha256) {
      return NextResponse.json(
        { error: "Ciphertext integrity mismatch" },
        { status: 400 }
      );
    }
    await writeEncryptedBlob(doc.blob_id, buf);
    db.prepare(
      `UPDATE documents
       SET title = ?, iv = ?, plaintext_sha256 = ?, ciphertext_sha256 = ?,
           size_bytes = ?, version = version + 1, updated_at = ?
       WHERE id = ?`
    ).run(
      title?.trim() || doc.title,
      ivB64,
      plaintextSha256,
      ciphertextSha256,
      Number(sizeBytes) || buf.length,
      nowIso,
      doc.id
    );
  } else if (title?.trim()) {
    db.prepare(
      "UPDATE documents SET title = ?, updated_at = ? WHERE id = ?"
    ).run(title.trim(), nowIso, doc.id);
  } else {
    return NextResponse.json(
      { error: "No valid update fields provided" },
      { status: 400 }
    );
  }

  recordAuditEvent({
    actorId: user.id,
    actorEmail: user.email,
    action: "DOC_UPDATE",
    targetType: "DOCUMENT",
    targetId: doc.id,
    status: "SUCCESS",
    ipAddress,
    metadata: { accessLevel: access.accessLevel, newVersion: doc.version + 1 },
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
      metadata: { operation: "DELETE", reason: access.reason ?? "Forbidden" },
    });
    return NextResponse.json(
      { error: access.reason ?? "Forbidden" },
      { status: access.document ? 403 : 404 }
    );
  }

  const doc = access.document;
  await deleteEncryptedBlob(doc.blob_id);

  const db = getDb();
  db.prepare("DELETE FROM documents WHERE id = ?").run(doc.id);

  recordAuditEvent({
    actorId: user.id,
    actorEmail: user.email,
    action: "DOC_DELETE",
    targetType: "DOCUMENT",
    targetId: doc.id,
    status: "SUCCESS",
    ipAddress,
    metadata: { title: doc.title },
  });

  return NextResponse.json({ ok: true });
}
