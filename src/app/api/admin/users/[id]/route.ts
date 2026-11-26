import { NextResponse } from "next/server";
import { getCurrentUser, getClientIp } from "@/lib/auth";
import { getDb } from "@/lib/db";
import { recordAuditEvent } from "@/lib/audit";

export async function PATCH(
  request: Request,
  { params }: { params: Promise<{ id: string }> }
) {
  const user = await getCurrentUser(request);
  const ipAddress = getClientIp(request);

  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  if (user.role !== "ADMIN") {
    recordAuditEvent({
      actorId: user.id,
      actorEmail: user.email,
      action: "ACCESS_DENIED",
      targetType: "USER",
      status: "DENIED",
      ipAddress,
      metadata: { reason: "Non-admin attempted role change" },
    });
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  const { id } = await params;
  const body = await request.json();
  const { role } = body as { role?: "ADMIN" | "USER" };

  if (role !== "ADMIN" && role !== "USER") {
    return NextResponse.json({ error: "Invalid role" }, { status: 400 });
  }

  const db = getDb();
  const res = db
    .prepare("UPDATE users SET role = ? WHERE id = ?")
    .run(role, id);
  if (res.changes === 0) {
    return NextResponse.json({ error: "User not found" }, { status: 404 });
  }

  recordAuditEvent({
    actorId: user.id,
    actorEmail: user.email,
    action: "USER_ROLE_UPDATE",
    targetType: "USER",
    targetId: id,
    status: "SUCCESS",
    ipAddress,
    metadata: { newRole: role },
  });

  return NextResponse.json({ ok: true });
}
