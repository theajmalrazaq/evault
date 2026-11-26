import { getDb } from "./db";
import { UUID_V4_REGEX } from "./crypto-server";

export type EffectiveAccess = "OWNER" | "EDITOR" | "VIEWER" | "NONE";

export interface DocumentRow {
  id: string;
  owner_id: string;
  title: string;
  original_filename: string;
  mime_type: string;
  size_bytes: number;
  blob_id: string;
  iv: string;
  owner_wrapped_dek: string;
  plaintext_sha256: string;
  ciphertext_sha256: string;
  version: number;
  created_at: string;
  updated_at: string;
}

export interface DocumentAccessResult {
  allowed: boolean;
  accessLevel: EffectiveAccess;
  document?: DocumentRow;
  wrappedDek?: string;
  reason?: string;
}

/**
 * Enforces Discretionary Access Control (DAC) on every document operation.
 * Note: ADMIN role does NOT grant automatic read/write access to confidential
 * user documents (Principle of Least Privilege).
 */
export function checkDocumentAccess(
  documentId: string,
  userId: string,
  requiredLevel: "VIEWER" | "EDITOR" | "OWNER"
): DocumentAccessResult {
  if (!UUID_V4_REGEX.test(documentId)) {
    return {
      allowed: false,
      accessLevel: "NONE",
      reason: "Invalid document identifier format",
    };
  }

  const db = getDb();
  const doc = db
    .prepare("SELECT * FROM documents WHERE id = ?")
    .get(documentId) as unknown as DocumentRow | undefined;

  if (!doc) {
    return {
      allowed: false,
      accessLevel: "NONE",
      reason: "Document not found",
    };
  }

  if (doc.owner_id === userId) {
    return {
      allowed: true,
      accessLevel: "OWNER",
      document: doc,
      wrappedDek: doc.owner_wrapped_dek,
    };
  }

  if (requiredLevel === "OWNER") {
    return {
      allowed: false,
      accessLevel: "NONE",
      document: doc,
      reason: "Only the document owner can perform this operation",
    };
  }

  const perm = db
    .prepare(
      `SELECT permission, wrapped_dek, expires_at, revoked_at
       FROM document_permissions
       WHERE document_id = ? AND user_id = ?`
    )
    .get(documentId, userId) as
    | {
        permission: "VIEWER" | "EDITOR";
        wrapped_dek: string;
        expires_at: string | null;
        revoked_at: string | null;
      }
    | undefined;

  if (!perm) {
    return {
      allowed: false,
      accessLevel: "NONE",
      document: doc,
      reason: "No permission granted for this document",
    };
  }

  if (perm.revoked_at !== null) {
    return {
      allowed: false,
      accessLevel: "NONE",
      document: doc,
      reason: "Access permission has been revoked",
    };
  }

  if (perm.expires_at && new Date(perm.expires_at) <= new Date()) {
    return {
      allowed: false,
      accessLevel: "NONE",
      document: doc,
      reason: "Access permission has expired",
    };
  }

  if (requiredLevel === "EDITOR" && perm.permission !== "EDITOR") {
    return {
      allowed: false,
      accessLevel: perm.permission,
      document: doc,
      reason: "Insufficient privileges: EDITOR role required",
    };
  }

  return {
    allowed: true,
    accessLevel: perm.permission,
    document: doc,
    wrappedDek: perm.wrapped_dek,
  };
}
