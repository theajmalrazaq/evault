# Test data

This is the data we used for the Part 3 security tests on 27–28 November 2026.

## Test document

| File | Details |
|---|---|
| `Vorcove_Overview.pdf` | 2-page PDF, 468,168 bytes. SHA-256 starts with `eec334be7a4f51`, the same hash eVault showed for the uploaded document. |

Each test account uploaded this PDF through **Encrypt & Upload**. A PDF starts with `%PDF`, which is why Scenario 3 (storage exposure) can show that the stored `.enc` blob has no such header.

## Test accounts

| Role in the tests | Account | Notes |
|---|---|---|
| ADMIN | `umer123@gmail.com` | Registered first, so it became ADMIN. Uses the **Audit & Integrity** page. |
| Document owner | `waleed123@gmail.com` | Owner of the *Vorcove* document that was shared, revoked and tampered with. |
| Second user | `umar123@gmail.com` | Had no permission at first; later VIEWER, then revoked. |

Passwords are not stored in this repository. Register the accounts in this order on a fresh install, because the first account becomes ADMIN.

## Identifiers from our test run

| Item | Value |
|---|---|
| Waleed’s document ID | `b3d93313-a7e8-4df9-85b6-ec3bbd7f9f00` |
| Umar’s document ID | `0c3267fe-2b20-4c67-87ee-49770050fd1c` |
| Waleed’s encrypted file | `storage/blobs/025b5734-ff14-4cfd-a090-11153c42060d.enc` |
| Audit record edited and deleted in Scenario 7 | `seq = 96` (Umar’s `ACCESS_DENIED` after revocation) |

These IDs are random UUIDs created at upload time, so a new install gets different ones. To find the current ID, open DevTools (F12) → Network, click **View** on a document and read it from the `/api/documents/<id>` request.

## Resetting

All runtime data lives in `data/sdms.db` and `storage/blobs/`. Both are git-ignored. To start clean, stop the server and delete both folders; they are created again on the next start.

The step-by-step test procedure for all seven scenarios is in Section 4 of the project report (`23F-0524_23F-0506_23I-0818_IS_Project.docx`).
