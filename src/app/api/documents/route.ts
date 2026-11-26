import crypto from "node:crypto";
import { NextResponse } from "next/server";
import { getCurrentUser, getClientIp } from "@/lib/auth";
import { getDb } from "@/lib/db";
import { sha256Hex } from "@/lib/crypto-server";
import { writeEncryptedBlob } from "@/lib/storage";
import { recordAuditEvent } from "@/lib/audit";

export async function GET(request: Request) {
  const user = await getCurrentUser(request);
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const db = getDb();
  const nowIso = new Date().toISOString();

  // Owned documents
  const owned = db
    .prepare(
      `SELECT d.id, d.owner_id, u.name AS owner_name, u.email AS owner_email,
              d.title, d.original_filename, d.mime_type, d.size_bytes,
              d.plaintext_sha256, d.ciphertext_sha256, d.version,
              d.created_at, d.updated_at, 'OWNER' AS access_level
       FROM documents d
       JOIN users u ON u.id = d.owner_id
       WHERE d.owner_id = ?
       ORDER BY d.updated_at DESC`
    )
    .all(user.id);

  // Shared documents (active, non-revoked, non-expired)
  const shared = db
    .prepare(
      `SELECT d.id, d.owner_id, u.name AS owner_name, u.email AS owner_email,
              d.title, d.original_filename, d.mime_type, d.size_bytes,
              d.plaintext_sha256, d.ciphertext_sha256, d.version,
              d.created_at, d.updated_at, p.permission AS access_level,
              p.expires_at
       FROM document_permissions p
       JOIN documents d ON d.id = p.document_id
       JOIN users u ON u.id = d.owner_id
       WHERE p.user_id = ?
         AND p.revoked_at IS NULL
         AND (p.expires_at IS NULL OR p.expires_at > ?)
       ORDER BY d.updated_at DESC`
    )
    .all(user.id, nowIso);

  return NextResponse.json({ owned, shared });
}

export async function POST(request: Request) {
  const user = await getCurrentUser(request);
  const ipAddress = getClientIp(request);
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  try {
    const body = await request.json();
    const {
      title,
      originalFilename,
      mimeType,
      sizeBytes,
      ciphertextB64,
      ivB64,
      ownerWrappedDekB64,
      plaintextSha256,
      ciphertextSha256,
    } = body as {
      title?: string;
      originalFilename?: string;
      mimeType?: string;
      sizeBytes?: number;
      ciphertextB64?: string;
      ivB64?: string;
      ownerWrappedDekB64?: string;
      plaintextSha256?: string;
      ciphertextSha256?: string;
    };

    if (
      !title ||
      !originalFilename ||
      !ciphertextB64 ||
      !ivB64 ||
      !ownerWrappedDekB64 ||
      !plaintextSha256 ||
      !ciphertextSha256
    ) {
      return NextResponse.json(
        { error: "Missing required encrypted document fields" },
        { status: 400 }
      );
    }

    const ciphertextBuf = Buffer.from(ciphertextB64, "base64");
    const actualCipherHash = sha256Hex(ciphertextBuf);
    if (actualCipherHash !== ciphertextSha256) {
      recordAuditEvent({
        actorId: user.id,
        actorEmail: user.email,
        action: "DOC_UPLOAD",
        targetType: "DOCUMENT",
        status: "FAILURE",
        ipAddress,
        metadata: { reason: "Ciphertext SHA-256 mismatch on upload" },
      });
      return NextResponse.json(
        { error: "Ciphertext integrity verification failed" },
        { status: 400 }
      );
    }

    const docId = crypto.randomUUID();
    const blobId = crypto.randomUUID();
    const nowIso = new Date().toISOString();

    await writeEncryptedBlob(blobId, ciphertextBuf);

    const db = getDb();
    db.prepare(
      `INSERT INTO documents (
        id, owner_id, title, original_filename, mime_type, size_bytes,
        blob_id, iv, owner_wrapped_dek, plaintext_sha256, ciphertext_sha256,
        version, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`
    ).run(
      docId,
      user.id,
      title.trim(),
      originalFilename,
      mimeType || "application/octet-stream",
      Number(sizeBytes) || ciphertextBuf.length,
      blobId,
      ivB64,
      ownerWrappedDekB64,
      plaintextSha256,
      ciphertextSha256,
      nowIso,
      nowIso
    );

    recordAuditEvent({
      actorId: user.id,
      actorEmail: user.email,
      action: "DOC_UPLOAD",
      targetType: "DOCUMENT",
      targetId: docId,
      status: "SUCCESS",
      ipAddress,
      metadata: {
        title: title.trim(),
        sizeBytes: Number(sizeBytes) || ciphertextBuf.length,
        blobId,
      },
    });

    return NextResponse.json(
      {
        document: {
          id: docId,
          title: title.trim(),
          originalFilename,
          mimeType: mimeType || "application/octet-stream",
          sizeBytes: Number(sizeBytes) || ciphertextBuf.length,
          plaintextSha256,
          ciphertextSha256,
          version: 1,
          createdAt: nowIso,
        },
      },
      { status: 201 }
    );
  } catch (err) {
    console.error("Document upload error:", err);
    return NextResponse.json(
      { error: "Failed to store encrypted document" },
      { status: 500 }
    );
  }
}
