# eVault

Document management system built with Next.js 16, TypeScript, Tailwind CSS, and Node.js `node:sqlite` for the CS3002 Information Security project.

## How it works

### Encryption and storage
Each file is encrypted in the browser with a random 256-bit AES-256-GCM key and a 96-bit IV before it leaves the device. The encrypted bytes are saved under `storage/blobs/<uuid>.enc` with random UUIDv4 filenames, while metadata lives separately in `data/sdms.db`.

### Keys and access control
Every user gets an RSA-OAEP-2048 keypair generated in the browser via WebCrypto. The private key is encrypted with a key derived from the user's password using PBKDF2-SHA256 (600,000 iterations) before being stored. Because the server never sees plaintext passwords or private keys, even an `ADMIN` cannot decrypt another user's files. Resetting a forgotten password issues a new keypair and clears all active sessions.

Passwords are hashed on the server with `crypto.scryptSync` and checked with `crypto.timingSafeEqual`. Sessions use 256-bit random tokens hashed with SHA-256 and stored in `HttpOnly`, `SameSite=Lax` cookies. Document routes check `OWNER`, `EDITOR`, and `VIEWER` permissions on every request. Revoking a share marks `revoked_at` and wipes the recipient's wrapped key.

### Integrity and audit logs
Both AES-GCM authentication tags and SHA-256 hashes (for plaintext and ciphertext) are checked to catch file tampering (`409 INTEGRITY_FAILURE`). Security events (`USER_REGISTER`, `USER_LOGIN`, `LOGIN_FAILED`, `DOC_UPLOAD`, `DOC_DOWNLOAD`, `DOC_SHARE`, `DOC_REVOKE`, `ACCESS_DENIED`, `INTEGRITY_FAILURE`, `PASSWORD_RESET_*`) are written to a SHA-256 hash chain (`prev_hash` to `entry_hash`) so modified or deleted rows are caught during verification.

## Setup

```bash
bun install
bun run dev
```

Open `http://localhost:3000`. The first account registered becomes `ADMIN`.

## Security tests

Run the Vitest suite covering unauthorized access, IDOR, storage exposure, ciphertext tampering, privilege misuse, permission revocation, and audit-log tampering:

```bash
bun run test:security
```
