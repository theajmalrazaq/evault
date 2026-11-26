import { NextResponse } from "next/server";
import { getDb } from "@/lib/db";
import { verifyPassword } from "@/lib/crypto-server";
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
    const { email, password } = body as { email?: string; password?: string };

    if (!email || !password) {
      return NextResponse.json(
        { error: "Email and password are required" },
        { status: 400 }
      );
    }

    const normalizedEmail = email.trim().toLowerCase();
    const db = getDb();

    const user = db
      .prepare("SELECT * FROM users WHERE email = ?")
      .get(normalizedEmail) as
      | {
          id: string;
          email: string;
          name: string;
          role: "ADMIN" | "USER";
          password_hash: string;
          public_key: string;
          encrypted_private_key: string;
          key_salt: string;
          key_iv: string;
        }
      | undefined;

    if (!user || !verifyPassword(password, user.password_hash)) {
      recordAuditEvent({
        actorId: user?.id ?? null,
        actorEmail: normalizedEmail,
        action: "LOGIN_FAILED",
        targetType: "SESSION",
        status: "DENIED",
        ipAddress,
        metadata: { reason: "Invalid credentials" },
      });
      return NextResponse.json(
        { error: "Invalid email or password" },
        { status: 401 }
      );
    }

    const { token, expiresAt } = createSessionRecord(user.id);

    recordAuditEvent({
      actorId: user.id,
      actorEmail: user.email,
      action: "USER_LOGIN",
      targetType: "SESSION",
      targetId: user.id,
      status: "SUCCESS",
      ipAddress,
    });

    const response = NextResponse.json({
      user: {
        id: user.id,
        email: user.email,
        name: user.name,
        role: user.role,
        publicKey: user.public_key,
      },
      keyBundle: {
        encryptedPrivateKey: user.encrypted_private_key,
        keySalt: user.key_salt,
        keyIv: user.key_iv,
      },
    });

    response.cookies.set(SESSION_COOKIE_NAME, token, {
      httpOnly: true,
      sameSite: "lax",
      secure: process.env.NODE_ENV === "production",
      path: "/",
      expires: expiresAt,
    });

    return response;
  } catch (err) {
    console.error("Login error:", err);
    return NextResponse.json({ error: "Login failed" }, { status: 500 });
  }
}
