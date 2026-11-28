# Test data

Everything in this folder is fake. It holds no real names, passwords, keys or confidential content, so it is safe to keep in the repository.

| File | Use it for |
|---|---|
| `Vorcove_Overview_TEST.pdf` | Main Part 3 test document. A real PDF starts with `%PDF`, so Scenario 3 (storage exposure) can show that the stored `.enc` blob has no such header. |
| `sample-board-memo.txt` | A second owner's document, for the IDOR and unauthorized-access tests. |
| `sample-salary-sheet.csv` | Extra "confidential" file to share, revoke and download. |

## Test accounts

Create these accounts yourself on a fresh install. The **first account registered becomes ADMIN**, so register them in this order. Pick your own passwords (at least 8 characters) and don't commit them anywhere.

| Order | Role in the tests | Suggested e-mail |
|---|---|---|
| 1 | ADMIN (audit and integrity page) | `admin@evault.test` |
| 2 | Document owner | `owner@evault.test` |
| 3 | Second user (attacker / recipient) | `user2@evault.test` |

The Part 3 report used `umer123@gmail.com` (admin), `waleed123@gmail.com` (owner) and `umar123@gmail.com` (second user). Those were local test accounts only.

## Resetting test data

All runtime data lives in `data/sdms.db` and `storage/blobs/`. Both are git-ignored. To start clean, stop the server and delete both folders. They are created again on the next start.

The step-by-step test procedure for all seven scenarios is in Section 4 of the project report (`23F-0524_23F-0506_23I-0818_IS_Project.docx`).
