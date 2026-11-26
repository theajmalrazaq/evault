import fs from "node:fs/promises";
import path from "node:path";

const UUID_V4_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export function getStorageDir(): string {
  return (
    process.env.SDMS_STORAGE_DIR ||
    path.join(process.cwd(), "storage", "blobs")
  );
}

function resolveBlobPath(blobId: string): string {
  if (!UUID_V4_RE.test(blobId)) {
    throw new Error("Invalid blob identifier");
  }
  const dir = getStorageDir();
  return path.join(dir, `${blobId}.enc`);
}

export async function writeEncryptedBlob(
  blobId: string,
  data: Buffer
): Promise<void> {
  const filePath = resolveBlobPath(blobId);
  await fs.mkdir(path.dirname(filePath), { recursive: true });
  await fs.writeFile(filePath, data, { mode: 0o600 });
}

export async function readEncryptedBlob(blobId: string): Promise<Buffer> {
  const filePath = resolveBlobPath(blobId);
  return fs.readFile(filePath);
}

export async function deleteEncryptedBlob(blobId: string): Promise<void> {
  const filePath = resolveBlobPath(blobId);
  try {
    await fs.unlink(filePath);
  } catch (err: unknown) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      throw err;
    }
  }
}
