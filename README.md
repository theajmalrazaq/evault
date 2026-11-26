# eVault — Secure Document Management System

**CS3002 Information Security Semester Project**

eVault is a zero-knowledge, envelope-encrypted document management system built with **Next.js 16 (App Router)**, **TypeScript**, **Tailwind CSS**, and **Node.js `node:sqlite`**.

## Security Architecture

- **Client-Side Envelope Encryption**: Every document is encrypted in the browser with a fresh 256-bit **AES-256-GCM** Data Encryption Key (DEK) and 96-bit random IV.
- **Zero-Knowledge Key Management**: Each user owns an **RSA-OAEP-2048 (SHA-256)** keypair; the private key is wrapped client-side using **PBKDF2-SHA256** (600,000 iterations) + AES-256-GCM.
- **Storage Separation**: Encrypted blobs are stored as random UUID files in `storage/blobs/<uuid>.enc`, separated from SQLite metadata in `data/sdms.db`.
- **Hybrid RBAC + DAC & Least Privilege**: Server-side session verification (`scrypt` + SHA-256-hashed `HttpOnly` cookies) and per-document `OWNER` / `EDITOR` / `VIEWER` checks. Admins cannot decrypt other users' confidential documents.
- **Permission Revocation & Key Wipe**: Revoking access sets `revoked_at` and destroys the recipient's wrapped DEK.
- **Tamper-Evident Audit Trail**: Security events are hash-chained (`prev_hash -> entry_hash` via SHA-256) and verifiable from the Admin Audit console.

## Setup & Running

```bash
bun install
bun run dev
```

Open `http://localhost:3000`. The first registered account is automatically assigned the `ADMIN` role.

## Security Testing

Run the automated adversarial test suite covering all 7 Part 3 scenarios (unauthorized access, IDOR, storage exposure, outside ciphertext modification, privilege misuse, permission revocation, and SQLite audit tampering):

```bash
bun run test:security
```
