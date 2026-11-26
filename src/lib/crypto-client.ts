"use client";

// Client-side WebCrypto primitives for Zero-Knowledge / Envelope Encryption:
// - RSA-OAEP (2048-bit, SHA-256) for asymmetric DEK wrapping
// - PBKDF2 (SHA-256, 600,000 iterations) for deriving KEK from user password
// - AES-256-GCM for authenticated encryption of documents and user private keys
// - SHA-256 for plaintext & ciphertext integrity verification

const PBKDF2_ITERATIONS = 600_000;

export function toBase64(bytes: Uint8Array | ArrayBuffer): string {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < arr.length; i += chunkSize) {
    binary += String.fromCharCode(...arr.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

export function fromBase64(b64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(b64);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export async function sha256HexClient(data: ArrayBuffer | Uint8Array): Promise<string> {
  const buf = data instanceof Uint8Array ? (data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer) : data;
  const hash = await crypto.subtle.digest("SHA-256", buf);
  return Array.from(new Uint8Array(hash))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function deriveKekFromPassword(
  password: string,
  salt: Uint8Array<ArrayBuffer>
): Promise<CryptoKey> {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256",
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export interface GeneratedUserKeys {
  publicKeyB64: string;
  encryptedPrivateKeyB64: string;
  keySaltB64: string;
  keyIvB64: string;
  privateKey: CryptoKey;
}

export async function generateUserKeypairAndWrap(
  password: string
): Promise<GeneratedUserKeys> {
  const keyPair = await crypto.subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["encrypt", "decrypt", "wrapKey", "unwrapKey"]
  );

  const spki = await crypto.subtle.exportKey("spki", keyPair.publicKey);
  const pkcs8 = await crypto.subtle.exportKey("pkcs8", keyPair.privateKey);

  const keySalt = crypto.getRandomValues(new Uint8Array(new ArrayBuffer(16)));
  const keyIv = crypto.getRandomValues(new Uint8Array(new ArrayBuffer(12)));
  const kek = await deriveKekFromPassword(password, keySalt);

  const encryptedPriv = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: keyIv },
    kek,
    pkcs8
  );

  // Re-import private key as non-extractable for in-memory session use
  const nonExtractablePriv = await crypto.subtle.importKey(
    "pkcs8",
    pkcs8,
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["decrypt", "unwrapKey"]
  );

  return {
    publicKeyB64: toBase64(spki),
    encryptedPrivateKeyB64: toBase64(encryptedPriv),
    keySaltB64: toBase64(keySalt),
    keyIvB64: toBase64(keyIv),
    privateKey: nonExtractablePriv,
  };
}

export async function unwrapUserPrivateKey(
  password: string,
  encryptedPrivateKeyB64: string,
  keySaltB64: string,
  keyIvB64: string
): Promise<CryptoKey> {
  const kek = await deriveKekFromPassword(password, fromBase64(keySaltB64));
  const pkcs8 = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromBase64(keyIvB64) },
    kek,
    fromBase64(encryptedPrivateKeyB64)
  );
  return crypto.subtle.importKey(
    "pkcs8",
    pkcs8,
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["decrypt", "unwrapKey"]
  );
}

export async function importPublicKey(publicKeyB64: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "spki",
    fromBase64(publicKeyB64),
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["encrypt", "wrapKey"]
  );
}

export interface EncryptedUploadPayload {
  ciphertextB64: string;
  ivB64: string;
  ownerWrappedDekB64: string;
  plaintextSha256: string;
  ciphertextSha256: string;
}

export async function encryptDocumentForUpload(
  plaintextBuffer: ArrayBuffer,
  ownerPublicKeyB64: string
): Promise<EncryptedUploadPayload> {
  const plaintextSha256 = await sha256HexClient(plaintextBuffer);

  // Generate fresh 256-bit DEK per document
  const dek = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );
  const iv = crypto.getRandomValues(new Uint8Array(new ArrayBuffer(12)));

  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    dek,
    plaintextBuffer
  );

  const ciphertextSha256 = await sha256HexClient(ciphertext);
  const ownerPubKey = await importPublicKey(ownerPublicKeyB64);
  const wrappedDek = await crypto.subtle.wrapKey("raw", dek, ownerPubKey, {
    name: "RSA-OAEP",
  });

  return {
    ciphertextB64: toBase64(ciphertext),
    ivB64: toBase64(iv),
    ownerWrappedDekB64: toBase64(wrappedDek),
    plaintextSha256,
    ciphertextSha256,
  };
}

export async function decryptDocument(
  ciphertextB64: string,
  ivB64: string,
  wrappedDekB64: string,
  userPrivateKey: CryptoKey,
  expectedPlaintextSha256: string
): Promise<ArrayBuffer> {
  const dek = await crypto.subtle.unwrapKey(
    "raw",
    fromBase64(wrappedDekB64),
    userPrivateKey,
    { name: "RSA-OAEP" },
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );

  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromBase64(ivB64) },
    dek,
    fromBase64(ciphertextB64)
  );

  const actualHash = await sha256HexClient(plaintext);
  if (actualHash !== expectedPlaintextSha256) {
    throw new Error(
      `Integrity verification failed: SHA-256 mismatch (expected ${expectedPlaintextSha256.slice(0, 12)}..., got ${actualHash.slice(0, 12)}...)`
    );
  }

  return plaintext;
}

export async function rewrapDekForRecipient(
  ownerWrappedDekB64: string,
  ownerPrivateKey: CryptoKey,
  recipientPublicKeyB64: string
): Promise<string> {
  const dek = await crypto.subtle.unwrapKey(
    "raw",
    fromBase64(ownerWrappedDekB64),
    ownerPrivateKey,
    { name: "RSA-OAEP" },
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );

  const recipientPubKey = await importPublicKey(recipientPublicKeyB64);
  const wrappedForRecipient = await crypto.subtle.wrapKey(
    "raw",
    dek,
    recipientPubKey,
    { name: "RSA-OAEP" }
  );

  return toBase64(wrappedForRecipient);
}
