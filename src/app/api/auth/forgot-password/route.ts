import crypto from "node:crypto";
import { NextResponse } from "next/server";
import { getDb } from "@/lib/db";
import { hashPassword, sha256Hex } from "@/lib/crypto-server";
import { getClientIp } from "@/lib/auth";
import { recordAuditEvent } from "@/lib/audit";

export async function POST(request: Request) {
  const ipAddress = getClientIp(request);
  try {
    const body = await request.json();
    const { action } = body as { action?: "request" | "reset" };

    const db = getDb();

    if (action === "request") {
      const { email } = body as { email?: string };
      if (!email) {
        return NextResponse.json(
          { error: "Email is required" },
          { status: 400 }
        );
      }

      const normalizedEmail = email.trim().toLowerCase();
      const user = db
        .prepare("SELECT id, email FROM users WHERE email = ?")
        .get(normalizedEmail) as { id: string; email: string } | undefined;

      if (!user) {
        // Return generic success to prevent email enumeration
        return NextResponse.json({
          ok: true,
          message:
            "If an account exists for this email, a reset token has been issued.",
        });
      }

      const rawToken = crypto.randomBytes(16).toString("hex");
      const tokenHash = sha256Hex(rawToken);
      const now = new Date();
      const expiresAt = new Date(now.getTime() + 15 * 60 * 1000);

      db.prepare(
        `INSERT INTO password_resets (id, user_id, token_hash, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?)`
      ).run(
        crypto.randomUUID(),
        user.id,
        tokenHash,
        expiresAt.toISOString(),
        now.toISOString()
      );

      recordAuditEvent({
        actorId: user.id,
        actorEmail: user.email,
        action: "PASSWORD_RESET_REQUEST",
        targetType: "USER",
        targetId: user.id,
        status: "SUCCESS",
        ipAddress,
      });

      return NextResponse.json({
        ok: true,
        message: "Reset token generated (valid for 15 minutes).",
        demoResetToken: rawToken,
      });
    }

    if (action === "reset") {
      const {
        email,
        token,
        newPassword,
        publicKey,
        encryptedPrivateKey,
        keySalt,
        keyIv,
      } = body as {
        email?: string;
        token?: string;
        newPassword?: string;
        publicKey?: string;
        encryptedPrivateKey?: string;
        keySalt?: string;
        keyIv?: string;
      };

      if (
        !email ||
        !token ||
        !newPassword ||
        !publicKey ||
        !encryptedPrivateKey ||
        !keySalt ||
        !keyIv
      ) {
        return NextResponse.json(
          { error: "All reset and cryptographic key fields are required" },
          { status: 400 }
        );
      }

      if (newPassword.length < 8) {
        return NextResponse.json(
          { error: "New password must be at least 8 characters" },
          { status: 400 }
        );
      }

      const normalizedEmail = email.trim().toLowerCase();
      const user = db
        .prepare("SELECT id, email FROM users WHERE email = ?")
        .get(normalizedEmail) as { id: string; email: string } | undefined;

      if (!user) {
        return NextResponse.json(
          { error: "Invalid reset token or email" },
          { status: 400 }
        );
      }

      const tokenHash = sha256Hex(token.trim());
      const nowIso = new Date().toISOString();

      const resetRow = db
        .prepare(
          `SELECT id FROM password_resets
           WHERE user_id = ? AND token_hash = ? AND used_at IS NULL AND expires_at > ?`
        )
        .get(user.id, tokenHash, nowIso) as { id: string } | undefined;

      if (!resetRow) {
        recordAuditEvent({
          actorId: user.id,
          actorEmail: user.email,
          action: "PASSWORD_RESET_FAILED",
          targetType: "USER",
          targetId: user.id,
          status: "DENIED",
          ipAddress,
          metadata: { reason: "Invalid or expired reset token" },
        });
        return NextResponse.json(
          { error: "Invalid or expired reset token" },
          { status: 400 }
        );
      }

      const newPasswordHash = hashPassword(newPassword);

      db.prepare(
        `UPDATE users
         SET password_hash = ?, public_key = ?, encrypted_private_key = ?, key_salt = ?, key_iv = ?
         WHERE id = ?`
      ).run(
        newPasswordHash,
        publicKey,
        encryptedPrivateKey,
        keySalt,
        keyIv,
        user.id
      );

      db.prepare("UPDATE password_resets SET used_at = ? WHERE id = ?").run(
        nowIso,
        resetRow.id
      );

      // Invalidate all existing sessions on password reset
      db.prepare("DELETE FROM sessions WHERE user_id = ?").run(user.id);

      recordAuditEvent({
        actorId: user.id,
        actorEmail: user.email,
        action: "PASSWORD_RESET_COMPLETE",
        targetType: "USER",
        targetId: user.id,
        status: "SUCCESS",
        ipAddress,
        metadata: { keypairRotated: true },
      });

      return NextResponse.json({
        ok: true,
        message: "Password and RSA-2048 keypair reset successfully.",
      });
    }

    return NextResponse.json({ error: "Invalid action" }, { status: 400 });
  } catch (err) {
    console.error("Forgot password error:", err);
    return NextResponse.json(
      { error: "Password reset failed" },
      { status: 500 }
    );
  }
}
