import { NextResponse } from "next/server";
import { getCurrentUser, getClientIp } from "@/lib/auth";
import {
  getAuditLogs,
  recordAuditEvent,
  verifyAuditChain,
} from "@/lib/audit";

export async function GET(request: Request) {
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
      targetType: "AUDIT_LOG",
      status: "DENIED",
      ipAddress,
      metadata: { reason: "Non-admin attempted to inspect audit logs" },
    });
    return NextResponse.json(
      { error: "Forbidden: ADMIN role required" },
      { status: 403 }
    );
  }

  const verification = verifyAuditChain();
  const logs = getAuditLogs(200);

  return NextResponse.json({ logs, verification });
}

export async function POST(request: Request) {
  const user = await getCurrentUser(request);
  const ipAddress = getClientIp(request);

  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  if (user.role !== "ADMIN") {
    return NextResponse.json(
      { error: "Forbidden: ADMIN role required" },
      { status: 403 }
    );
  }

  const verification = verifyAuditChain();

  recordAuditEvent({
    actorId: user.id,
    actorEmail: user.email,
    action: "AUDIT_VERIFY",
    targetType: "AUDIT_LOG",
    status: verification.valid ? "SUCCESS" : "FAILURE",
    ipAddress,
    metadata: {
      valid: verification.valid,
      totalRecords: verification.totalRecords,
      brokenAtSeq: verification.brokenAtSeq ?? null,
    },
  });

  return NextResponse.json({ verification });
}
