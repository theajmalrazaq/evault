# eVault

A secure document management system prototype for the CS3002 Information Security semester project. eVault uses Next.js 16, TypeScript, React, SQLite, and the browser Web Crypto API.

## Features

- Encrypt documents in the browser with a per-document AES-256-GCM key before upload.
- Wrap document keys for owners and authorized recipients with RSA-OAEP-2048.
- Store SQLite metadata separately from UUID-named encrypted files.
- Authenticate users with scrypt password hashes and hashed, expiring session tokens.
- Enforce OWNER, EDITOR, and VIEWER permissions in document API routes.
- Share documents with named users, optional expiry, and revocation.
- Verify document hashes and record security events in a SHA-256-linked audit log.

## Requirements

- Node.js 20.9.0 or later
- npm

## Run locally

```bash
npm install
npm run dev
```

Open <http://localhost:3000>. The first account registered in a fresh database is assigned the `ADMIN` role.

For a production build:

```bash
npm run build
npm start
```

Run the linter with `npm run lint`.

## Runtime data

By default, eVault creates its SQLite database at `data/sdms.db` and encrypted document files under `storage/blobs/`. Set `SDMS_DB_PATH` or `SDMS_STORAGE_DIR` to use other locations. These folders and local build/dependency files are excluded by `.gitignore` and are not part of the application ZIP.

## Source layout

- `src/app/api/auth/` — registration, login, logout, session lookup, and password reset
- `src/app/api/documents/` — document upload, retrieval, update, deletion, sharing, and revocation
- `src/app/api/admin/` — administrator audit and user-role endpoints
- `src/components/` — authentication and vault interface
- `src/lib/` — authentication, cryptography, access control, database, storage, and audit logic
- `public/` — static assets

The project report is submitted separately from the source ZIP. The ZIP includes the source code, configuration, static assets, lockfile, and this setup guide; it excludes ignored files and local runtime data.
