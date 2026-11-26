import { NextResponse } from "next/server";
import { getCurrentUser } from "@/lib/auth";
import { getDb } from "@/lib/db";

export async function GET(request: Request) {
  const user = await getCurrentUser(request);
  if (!user) {
    return NextResponse.json({ user: null }, { status: 401 });
  }

  const db = getDb();
  const keyBundle = db
    .prepare(
      "SELECT encrypted_private_key, key_salt, key_iv FROM users WHERE id = ?"
    )
    .get(user.id) as
    | {
        encrypted_private_key: string;
        key_salt: string;
        key_iv: string;
      }
    | undefined;

  return NextResponse.json({
    user,
    keyBundle: keyBundle
      ? {
          encryptedPrivateKey: keyBundle.encrypted_private_key,
          keySalt: keyBundle.key_salt,
          keyIv: keyBundle.key_iv,
        }
      : null,
  });
}
