import crypto from "node:crypto";
import { NextResponse } from "next/server";
import { getDb } from "@/lib/db";
import { hashPassword } from "@/lib/crypto-server";
import {
  createSessionRecord,
  getClientIp,
  SESSION_COOKIE_NAME,
} from "@/lib/auth";
import { recordAuditEvent } from "@/lib/audit";

export async function POST(request: Request) {
  const ipAddress = getClientIp(request);
  try {
    const body = await request.json();
    const {
      email,
      name,
      password,
      publicKey,
      encryptedPrivateKey,
      keySalt,
      keyIv,
    } = body as {
      email?: string;
      name?: string;
      password?: string;
      publicKey?: string;
      encryptedPrivateKey?: string;
      keySalt?: string;
      keyIv?: string;
    };

    if (
      !email ||
      !name ||
      !password ||
      !publicKey ||
      !encryptedPrivateKey ||
      !keySalt ||
      !keyIv
    ) {
      return NextResponse.json(
        { error: "All registration and cryptographic key fields are required" },
        { status: 400 }
      );
    }

    if (password.length < 8) {
      return NextResponse.json(
        { error: "Password must be at least 8 characters" },
        { status: 400 }
      );
    }

    const normalizedEmail = email.trim().toLowerCase();
    const db = getDb();

    const existing = db
      .prepare("SELECT id FROM users WHERE email = ?")
      .get(normalizedEmail);
    if (existing) {
      return NextResponse.json(
        { error: "An account with this email already exists" },
        { status: 409 }
      );
    }

    // First user in the system becomes ADMIN; subsequent users are USER
    const countRow = db
      .prepare("SELECT COUNT(*) as cnt FROM users")
      .get() as { cnt: number };
    const role: "ADMIN" | "USER" = countRow.cnt === 0 ? "ADMIN" : "USER";

    const userId = crypto.randomUUID();
    const passwordHash = hashPassword(password);
    const createdAt = new Date().toISOString();

    db.prepare(
      `INSERT INTO users (
        id, email, name, role, password_hash,
        public_key, encrypted_private_key, key_salt, key_iv, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      userId,
      normalizedEmail,
      name.trim(),
      role,
      passwordHash,
      publicKey,
      encryptedPrivateKey,
      keySalt,
      keyIv,
      createdAt
    );

    const { token, expiresAt } = createSessionRecord(userId);

    recordAuditEvent({
      actorId: userId,
      actorEmail: normalizedEmail,
      action: "USER_REGISTER",
      targetType: "USER",
      targetId: userId,
      status: "SUCCESS",
      ipAddress,
      metadata: { role },
    });

    const response = NextResponse.json(
      {
        user: {
          id: userId,
          email: normalizedEmail,
          name: name.trim(),
          role,
          publicKey,
        },
      },
      { status: 201 }
    );

    response.cookies.set(SESSION_COOKIE_NAME, token, {
      httpOnly: true,
      sameSite: "lax",
      secure: process.env.NODE_ENV === "production",
      path: "/",
      expires: expiresAt,
    });

    return response;
  } catch (err) {
    console.error("Register error:", err);
    return NextResponse.json(
      { error: "Registration failed" },
      { status: 500 }
    );
  }
}
