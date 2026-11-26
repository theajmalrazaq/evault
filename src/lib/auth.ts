import crypto from "node:crypto";
import { cookies } from "next/headers";
import { getDb } from "./db";
import { generateSessionToken, sha256Hex } from "./crypto-server";

export const SESSION_COOKIE_NAME = "sdms_session";
const SESSION_TTL_HOURS = 12;

export interface AuthUser {
  id: string;
  email: string;
  name: string;
  role: "ADMIN" | "USER";
  publicKey: string;
}

export function createSessionRecord(userId: string): {
  token: string;
  expiresAt: Date;
} {
  const db = getDb();
  const id = crypto.randomUUID();
  const { token, tokenHash } = generateSessionToken();
  const now = new Date();
  const expiresAt = new Date(now.getTime() + SESSION_TTL_HOURS * 60 * 60 * 1000);

  db.prepare(
    `INSERT INTO sessions (id, user_id, token_hash, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?)`
  ).run(id, userId, tokenHash, expiresAt.toISOString(), now.toISOString());

  return { token, expiresAt };
}

export function deleteSessionByToken(token: string): void {
  const db = getDb();
  const tokenHash = sha256Hex(token);
  db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(tokenHash);
}

export function getUserFromToken(token: string | undefined): AuthUser | null {
  if (!token) return null;
  const db = getDb();
  const tokenHash = sha256Hex(token);
  const nowIso = new Date().toISOString();

  const row = db
    .prepare(
      `SELECT u.id, u.email, u.name, u.role, u.public_key
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ? AND s.expires_at > ?`
    )
    .get(tokenHash, nowIso) as
    | {
        id: string;
        email: string;
        name: string;
        role: "ADMIN" | "USER";
        public_key: string;
      }
    | undefined;

  if (!row) return null;
  return {
    id: row.id,
    email: row.email,
    name: row.name,
    role: row.role,
    publicKey: row.public_key,
  };
}

export async function getCurrentUser(request?: Request): Promise<AuthUser | null> {
  if (request) {
    const cookieHeader = request.headers.get("cookie") || "";
    const match = cookieHeader
      .split(";")
      .map((c) => c.trim())
      .find((c) => c.startsWith(`${SESSION_COOKIE_NAME}=`));
    if (match) {
      const token = decodeURIComponent(match.slice(SESSION_COOKIE_NAME.length + 1));
      return getUserFromToken(token);
    }
    return null;
  }

  const cookieStore = await cookies();
  const token = cookieStore.get(SESSION_COOKIE_NAME)?.value;
  return getUserFromToken(token);
}

export function getClientIp(request: Request): string {
  return (
    request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ||
    request.headers.get("x-real-ip") ||
    "127.0.0.1"
  );
}
