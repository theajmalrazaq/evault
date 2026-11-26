import { NextResponse } from "next/server";
import { getCurrentUser } from "@/lib/auth";
import { getDb } from "@/lib/db";

export async function GET(request: Request) {
  const user = await getCurrentUser(request);
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const db = getDb();
  const users = db
    .prepare(
      "SELECT id, email, name, role, public_key, created_at FROM users ORDER BY created_at ASC"
    )
    .all() as Array<{
    id: string;
    email: string;
    name: string;
    role: "ADMIN" | "USER";
    public_key: string;
    created_at: string;
  }>;

  return NextResponse.json({
    users: users.map((u) => ({
      id: u.id,
      email: u.email,
      name: u.name,
      role: u.role,
      publicKey: u.public_key,
      createdAt: u.created_at,
    })),
  });
}
