import { NextResponse } from "next/server";
import { cookies } from "next/headers";
import {
  deleteSessionByToken,
  getClientIp,
  getCurrentUser,
  SESSION_COOKIE_NAME,
} from "@/lib/auth";
import { recordAuditEvent } from "@/lib/audit";

export async function POST(request: Request) {
  const user = await getCurrentUser(request);
  const cookieStore = await cookies();
  const token = cookieStore.get(SESSION_COOKIE_NAME)?.value;

  if (token) {
    deleteSessionByToken(token);
  }

  if (user) {
    recordAuditEvent({
      actorId: user.id,
      actorEmail: user.email,
      action: "USER_LOGOUT",
      targetType: "SESSION",
      targetId: user.id,
      status: "SUCCESS",
      ipAddress: getClientIp(request),
    });
  }

  const response = NextResponse.json({ ok: true });
  response.cookies.delete(SESSION_COOKIE_NAME);
  return response;
}
