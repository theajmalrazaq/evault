import { describe, it, expect, beforeAll, afterAll } from "vitest";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import crypto from "node:crypto";

import { getDb, resetDbForTests } from "@/lib/db";
import { verifyAuditChain } from "@/lib/audit";
import { POST as registerPost } from "@/app/api/auth/register/route";
import { POST as docsPost } from "@/app/api/documents/route";
import {
  GET as docGet,
  PUT as docPut,
  DELETE as docDelete,
} from "@/app/api/documents/[id]/route";
import {
  POST as sharePost,
  DELETE as shareDelete,
} from "@/app/api/documents/[id]/share/route";

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "sdms-sec-test-"));

function extractCookie(res: Response): string {
  const setCookie = res.headers.get("set-cookie") || "";
  return setCookie.split(";")[0];
}

function makeFakeKeyBundle(password: string) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "der" },
    privateKeyEncoding: { type: "pkcs8", format: "der" },
  });
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const kek = crypto.pbkdf2Sync(password, salt, 1000, 32, "sha256");
  const cipher = crypto.createCipheriv("aes-256-gcm", kek, iv);
  const encPriv = Buffer.concat([cipher.update(privateKey), cipher.final(), cipher.getAuthTag()]);

  return {
    publicKeyObj: crypto.createPublicKey({ key: publicKey, format: "der", type: "spki" }),
    publicKey: publicKey.toString("base64"),
    encryptedPrivateKey: encPriv.toString("base64"),
    keySalt: salt.toString("base64"),
    keyIv: iv.toString("base64"),
  };
}

describe("CS3002 Part 3: Adversarial Security Scenarios", () => {
  let adminCookie = "";
  let aliceCookie = "";
  let bobCookie = "";
  let aliceId = "";
  let bobId = "";
  let aliceDocId = "";
  const secretPlaintext = "TOP_SECRET_FINANCIAL_LEDGER_2026";
  let aliceKeys: ReturnType<typeof makeFakeKeyBundle>;
  let bobKeys: ReturnType<typeof makeFakeKeyBundle>;

  beforeAll(async () => {
    process.env.SDMS_DB_PATH = path.join(tmpRoot, "test.db");
    process.env.SDMS_STORAGE_DIR = path.join(tmpRoot, "blobs");
    resetDbForTests();

    const adminKeys = makeFakeKeyBundle("AdminPass123!");
    aliceKeys = makeFakeKeyBundle("AlicePass123!");
    bobKeys = makeFakeKeyBundle("BobPass123!");

    // 1. Register Admin (first user)
    const rAdmin = await registerPost(
      new Request("http://localhost/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: "admin@sdms.test",
          name: "Admin",
          password: "AdminPass123!",
          publicKey: adminKeys.publicKey,
          encryptedPrivateKey: adminKeys.encryptedPrivateKey,
          keySalt: adminKeys.keySalt,
          keyIv: adminKeys.keyIv,
        }),
      })
    );
    expect(rAdmin.status).toBe(201);
    adminCookie = extractCookie(rAdmin);

    // 2. Register Alice
    const rAlice = await registerPost(
      new Request("http://localhost/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: "alice@sdms.test",
          name: "Alice",
          password: "AlicePass123!",
          publicKey: aliceKeys.publicKey,
          encryptedPrivateKey: aliceKeys.encryptedPrivateKey,
          keySalt: aliceKeys.keySalt,
          keyIv: aliceKeys.keyIv,
        }),
      })
    );
    expect(rAlice.status).toBe(201);
    aliceCookie = extractCookie(rAlice);
    aliceId = (await rAlice.json()).user.id;

    // 3. Register Bob
    const rBob = await registerPost(
      new Request("http://localhost/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: "bob@sdms.test",
          name: "Bob",
          password: "BobPass123!",
          publicKey: bobKeys.publicKey,
          encryptedPrivateKey: bobKeys.encryptedPrivateKey,
          keySalt: bobKeys.keySalt,
          keyIv: bobKeys.keyIv,
        }),
      })
    );
    expect(rBob.status).toBe(201);
    bobCookie = extractCookie(rBob);
    bobId = (await rBob.json()).user.id;

    // 4. Alice uploads an AES-256-GCM encrypted document
    const dek = crypto.randomBytes(32);
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", dek, iv);
    const ciphertext = Buffer.concat([
      cipher.update(Buffer.from(secretPlaintext, "utf8")),
      cipher.final(),
      cipher.getAuthTag(),
    ]);
    const wrappedDek = crypto.publicEncrypt(
      { key: aliceKeys.publicKeyObj, oaepHash: "sha256" },
      dek
    );
    const plaintextSha256 = crypto
      .createHash("sha256")
      .update(secretPlaintext)
      .digest("hex");
    const ciphertextSha256 = crypto
      .createHash("sha256")
      .update(ciphertext)
      .digest("hex");

    const uploadRes = await docsPost(
      new Request("http://localhost/api/documents", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          cookie: aliceCookie,
        },
        body: JSON.stringify({
          title: "Confidential Ledger",
          originalFilename: "ledger.txt",
          mimeType: "text/plain",
          sizeBytes: secretPlaintext.length,
          ciphertextB64: ciphertext.toString("base64"),
          ivB64: iv.toString("base64"),
          ownerWrappedDekB64: wrappedDek.toString("base64"),
          plaintextSha256,
          ciphertextSha256,
        }),
      })
    );
    expect(uploadRes.status).toBe(201);
    aliceDocId = (await uploadRes.json()).document.id;
    expect(aliceId).toBeTruthy();
  });

  afterAll(() => {
    resetDbForTests();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it("Scenario 1: Unauthorized document access is blocked and logged", async () => {
    const res = await docGet(
      new Request(`http://localhost/api/documents/${aliceDocId}`, {
        headers: { cookie: bobCookie },
      }),
      { params: Promise.resolve({ id: aliceDocId }) }
    );
    expect(res.status).toBe(403);

    const deniedEvent = getDb()
      .prepare(
        `SELECT action, status FROM audit_logs
         WHERE actor_id = ? AND target_id = ? AND action = 'ACCESS_DENIED'
         ORDER BY seq DESC LIMIT 1`
      )
      .get(bobId, aliceDocId) as { action: string; status: string } | undefined;
    expect(deniedEvent).toEqual({ action: "ACCESS_DENIED", status: "DENIED" });
  });

  it("Scenario 2: Identifier manipulation (IDOR) is blocked", async () => {
    const fakeUuid = crypto.randomUUID();
    const res = await docGet(
      new Request(`http://localhost/api/documents/${fakeUuid}`, {
        headers: { cookie: bobCookie },
      }),
      { params: Promise.resolve({ id: fakeUuid }) }
    );
    expect(res.status).toBe(404);

    // Even ADMIN cannot read Alice's confidential document (Least Privilege)
    const adminRes = await docGet(
      new Request(`http://localhost/api/documents/${aliceDocId}`, {
        headers: { cookie: adminCookie },
      }),
      { params: Promise.resolve({ id: aliceDocId }) }
    );
    expect(adminRes.status).toBe(403);
  });

  it("Scenario 3: Storage exposure reveals no plaintext", async () => {
    const db = getDb();
    const row = db
      .prepare("SELECT blob_id FROM documents WHERE id = ?")
      .get(aliceDocId) as { blob_id: string };
    const blobBytes = fs.readFileSync(
      path.join(tmpRoot, "blobs", `${row.blob_id}.enc`)
    );
    expect(blobBytes.toString("utf8")).not.toContain(secretPlaintext);
  });

  it("Scenario 5: Privilege misuse (VIEWER attempting PUT/DELETE/SHARE) is blocked", async () => {
    const fakeWrappedForBob = crypto
      .publicEncrypt(
        { key: bobKeys.publicKeyObj, oaepHash: "sha256" },
        crypto.randomBytes(32)
      )
      .toString("base64");

    const shareRes = await sharePost(
      new Request(`http://localhost/api/documents/${aliceDocId}/share`, {
        method: "POST",
        headers: { "Content-Type": "application/json", cookie: aliceCookie },
        body: JSON.stringify({
          recipientId: bobId,
          permission: "VIEWER",
          wrappedDek: fakeWrappedForBob,
        }),
      }),
      { params: Promise.resolve({ id: aliceDocId }) }
    );
    expect(shareRes.status).toBe(200);

    // Bob (VIEWER) tries to update document
    const putRes = await docPut(
      new Request(`http://localhost/api/documents/${aliceDocId}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", cookie: bobCookie },
        body: JSON.stringify({ title: "Hacked Title" }),
      }),
      { params: Promise.resolve({ id: aliceDocId }) }
    );
    expect(putRes.status).toBe(403);

    // Bob (VIEWER) tries to delete document
    const delRes = await docDelete(
      new Request(`http://localhost/api/documents/${aliceDocId}`, {
        method: "DELETE",
        headers: { cookie: bobCookie },
      }),
      { params: Promise.resolve({ id: aliceDocId }) }
    );
    expect(delRes.status).toBe(403);

    const viewerShareRes = await sharePost(
      new Request(`http://localhost/api/documents/${aliceDocId}/share`, {
        method: "POST",
        headers: { "Content-Type": "application/json", cookie: bobCookie },
        body: JSON.stringify({
          recipientId: aliceId,
          permission: "VIEWER",
          wrappedDek: "controlled-test-value",
        }),
      }),
      { params: Promise.resolve({ id: aliceDocId }) }
    );
    expect(viewerShareRes.status).toBe(403);
  });

  it("Scenario 6: Permission revocation immediately blocks access and wipes wrapped DEK", async () => {
    const revokeRes = await shareDelete(
      new Request(
        `http://localhost/api/documents/${aliceDocId}/share?userId=${bobId}`,
        {
          method: "DELETE",
          headers: { cookie: aliceCookie },
        }
      ),
      { params: Promise.resolve({ id: aliceDocId }) }
    );
    expect(revokeRes.status).toBe(200);

    const db = getDb();
    const permRow = db
      .prepare(
        "SELECT wrapped_dek, revoked_at FROM document_permissions WHERE document_id = ? AND user_id = ?"
      )
      .get(aliceDocId, bobId) as { wrapped_dek: string; revoked_at: string };
    expect(permRow.revoked_at).toBeTruthy();
    expect(permRow.wrapped_dek).toBe("");

    const bobReadAfterRevoke = await docGet(
      new Request(`http://localhost/api/documents/${aliceDocId}`, {
        headers: { cookie: bobCookie },
      }),
      { params: Promise.resolve({ id: aliceDocId }) }
    );
    expect(bobReadAfterRevoke.status).toBe(403);
  });

  it("Scenario 4: Document modification outside workflow is detected", async () => {
    const db = getDb();
    const row = db
      .prepare("SELECT blob_id FROM documents WHERE id = ?")
      .get(aliceDocId) as { blob_id: string };
    const blobPath = path.join(tmpRoot, "blobs", `${row.blob_id}.enc`);
    const original = fs.readFileSync(blobPath);
    const tampered = Buffer.from(original);
    tampered[0] = tampered[0] ^ 0xff; // Flip bits in ciphertext
    fs.writeFileSync(blobPath, tampered);

    const res = await docGet(
      new Request(`http://localhost/api/documents/${aliceDocId}`, {
        headers: { cookie: aliceCookie },
      }),
      { params: Promise.resolve({ id: aliceDocId }) }
    );
    expect(res.status).toBe(409);
    const body = await res.json();
    expect(body.code).toBe("INTEGRITY_FAILURE");
  });

  it("Scenario 7: Audit tampering is detected by hash-chain verification", () => {
    // Chain should be valid before tampering
    const before = verifyAuditChain();
    expect(before.valid).toBe(true);
    expect(before.totalRecords).toBeGreaterThan(5);

    // Tamper directly with SQLite audit_logs
    const db = getDb();
    db.prepare("UPDATE audit_logs SET action = 'TAMPERED_ACTION' WHERE seq = 2").run();

    const after = verifyAuditChain();
    expect(after.valid).toBe(false);
    expect(after.brokenAtSeq).toBe(2);

    db.prepare("DELETE FROM audit_logs WHERE seq = 2").run();

    const afterDeletion = verifyAuditChain();
    expect(afterDeletion.valid).toBe(false);
    expect(afterDeletion.brokenAtSeq).toBe(3);
  });
});
