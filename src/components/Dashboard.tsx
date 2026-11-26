"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  Upload,
  Share2,
  Trash2,
  Eye,
  Download,
  FileCheck2,
  AlertTriangle,
  KeyRound,
  RefreshCw,
  FileLock2,
  Users,
  ShieldCheck,
  Activity,
  X,
  Lock,
  Unlock,
} from "lucide-react";
import { VaultSidebar, type VaultSection } from "@/components/VaultSidebar";
import { Toast } from "@/components/Toast";
import { Loader } from "@/components/Loader";
import { GlassSelect } from "@/components/GlassSelect";
import { useVault } from "./vault-context";
import {
  decryptDocument,
  encryptDocumentForUpload,
  rewrapDekForRecipient,
} from "@/lib/crypto-client";

interface DocItem {
  id: string;
  owner_id: string;
  owner_name: string;
  owner_email: string;
  title: string;
  original_filename: string;
  mime_type: string;
  size_bytes: number;
  plaintext_sha256: string;
  ciphertext_sha256: string;
  version: number;
  created_at: string;
  updated_at: string;
  access_level: "OWNER" | "EDITOR" | "VIEWER";
  expires_at?: string | null;
}

interface UserOption {
  id: string;
  email: string;
  name: string;
  role: "ADMIN" | "USER";
  publicKey: string;
}

interface PermissionRow {
  id: string;
  user_id: string;
  name: string;
  email: string;
  permission: "VIEWER" | "EDITOR";
  expires_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

interface AuditLogItem {
  seq: number;
  id: string;
  timestamp: string;
  actor_email: string | null;
  action: string;
  target_type: string | null;
  target_id: string | null;
  status: "SUCCESS" | "DENIED" | "FAILURE";
  ip_address: string;
  metadata: string;
  prev_hash: string;
  entry_hash: string;
}

interface AuditVerification {
  valid: boolean;
  totalRecords: number;
  brokenAtSeq?: number;
  reason?: string;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

const SECTION_TITLES: Record<VaultSection, string> = {
  vault: "My Encrypted Vault",
  shared: "Shared With Me",
  audit: "Audit Trail & Integrity",
  architecture: "Security Architecture",
};

export function Dashboard() {
  const { user, privateKey, unlockKey, logout } = useVault();

  const [section, setSection] = useState<VaultSection>("vault");
  const [ownedDocs, setOwnedDocs] = useState<DocItem[]>([]);
  const [sharedDocs, setSharedDocs] = useState<DocItem[]>([]);
  const [users, setUsers] = useState<UserOption[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogItem[]>([]);
  const [auditVerification, setAuditVerification] =
    useState<AuditVerification | null>(null);

  const [toast, setToast] = useState<{
    visible: boolean;
    message: string;
    type: "success" | "error" | "updating";
  }>({ visible: false, message: "", type: "success" });

  const showToast = useCallback(
    (message: string, type: "success" | "error" | "updating" = "success") => {
      setToast({ visible: true, message, type });
      if (type !== "updating") {
        setTimeout(() => {
          setToast((prev) => ({ ...prev, visible: false }));
        }, 4000);
      }
    },
    []
  );

  const [unlockPassword, setUnlockPassword] = useState("");
  const [unlockError, setUnlockError] = useState<string | null>(null);

  const [uploadOpen, setUploadOpen] = useState(false);
  const [uploadTitle, setUploadTitle] = useState("");
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [uploading, setUploading] = useState(false);

  const [shareDoc, setShareDoc] = useState<DocItem | null>(null);
  const [sharePermissions, setSharePermissions] = useState<PermissionRow[]>([]);
  const [ownerWrappedDek, setOwnerWrappedDek] = useState<string>("");
  const [selectedRecipientId, setSelectedRecipientId] = useState("");
  const [selectedPerm, setSelectedPerm] = useState<"VIEWER" | "EDITOR">(
    "VIEWER"
  );
  const [shareExpiryHours, setShareExpiryHours] = useState<string>("");
  const [sharingBusy, setSharingBusy] = useState(false);

  const [previewDoc, setPreviewDoc] = useState<{
    doc: DocItem;
    textContent: string | null;
    rawBuffer: ArrayBuffer;
  } | null>(null);

  const loadDocuments = useCallback(async () => {
    const res = await fetch("/api/documents");
    if (res.ok) {
      const data = await res.json();
      setOwnedDocs(data.owned || []);
      setSharedDocs(data.shared || []);
    }
  }, []);

  const loadUsers = useCallback(async () => {
    const res = await fetch("/api/users");
    if (res.ok) {
      const data = await res.json();
      setUsers(data.users || []);
    }
  }, []);

  const loadAudit = useCallback(async () => {
    if (user?.role !== "ADMIN") return;
    const res = await fetch("/api/admin/audit");
    if (res.ok) {
      const data = await res.json();
      setAuditLogs(data.logs || []);
      setAuditVerification(data.verification || null);
    }
  }, [user?.role]);

  useEffect(() => {
    let active = true;
    void (async () => {
      if (!active) return;
      await Promise.all([loadDocuments(), loadUsers(), loadAudit()]);
    })();
    return () => {
      active = false;
    };
  }, [loadDocuments, loadUsers, loadAudit]);

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    setUnlockError(null);
    try {
      await unlockKey(unlockPassword);
      setUnlockPassword("");
      showToast("RSA-2048 private key unlocked in memory", "success");
    } catch {
      setUnlockError("Incorrect password — failed to unwrap private key.");
    }
  };

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!uploadFile || !user) return;
    setUploading(true);
    try {
      const buf = await uploadFile.arrayBuffer();
      const encrypted = await encryptDocumentForUpload(buf, user.publicKey);
      const res = await fetch("/api/documents", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title: uploadTitle.trim() || uploadFile.name,
          originalFilename: uploadFile.name,
          mimeType: uploadFile.type || "application/octet-stream",
          sizeBytes: uploadFile.size,
          ...encrypted,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Upload failed");

      setUploadOpen(false);
      setUploadTitle("");
      setUploadFile(null);
      showToast(
        `Encrypted "${data.document.title}" with AES-256-GCM`,
        "success"
      );
      await loadDocuments();
      await loadAudit();
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Upload failed", "error");
    } finally {
      setUploading(false);
    }
  };

  const handleDecryptAndView = async (doc: DocItem, downloadOnly = false) => {
    if (!privateKey) {
      showToast(
        "Private key is locked. Unlock your key first to decrypt.",
        "error"
      );
      return;
    }
    try {
      const res = await fetch(`/api/documents/${doc.id}`);
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || "Failed to fetch encrypted document");
      }

      const plaintext = await decryptDocument(
        data.ciphertextB64,
        data.document.iv,
        data.wrappedDek,
        privateKey,
        data.document.plaintextSha256
      );

      if (downloadOnly) {
        const blob = new Blob([plaintext], { type: doc.mime_type });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = doc.original_filename;
        a.click();
        URL.revokeObjectURL(url);
        showToast(`Decrypted & verified SHA-256 for "${doc.title}"`, "success");
      } else {
        const isText =
          doc.mime_type.startsWith("text/") ||
          /\.(txt|md|json|csv|xml|log|ts|js|py)$/i.test(doc.original_filename);
        const textContent = isText
          ? new TextDecoder().decode(plaintext)
          : null;
        setPreviewDoc({ doc, textContent, rawBuffer: plaintext });
      }
      await loadAudit();
    } catch (err) {
      showToast(
        err instanceof Error ? err.message : "Decryption failed",
        "error"
      );
      await loadAudit();
    }
  };

  const handleDelete = async (doc: DocItem) => {
    const res = await fetch(`/api/documents/${doc.id}`, { method: "DELETE" });
    if (res.ok) {
      showToast(`Deleted "${doc.title}" and wiped encrypted blob`, "success");
      await loadDocuments();
      await loadAudit();
    } else {
      const data = await res.json();
      showToast(data.error || "Delete failed", "error");
    }
  };

  const openShareDialog = async (doc: DocItem) => {
    setShareDoc(doc);
    setSelectedRecipientId("");
    setSelectedPerm("VIEWER");
    setShareExpiryHours("");
    const res = await fetch(`/api/documents/${doc.id}/share`);
    if (res.ok) {
      const data = await res.json();
      setSharePermissions(data.permissions || []);
      setOwnerWrappedDek(data.ownerWrappedDek || "");
    }
  };

  const handleShareSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!shareDoc || !privateKey || !selectedRecipientId || !ownerWrappedDek)
      return;
    const recipient = users.find((u) => u.id === selectedRecipientId);
    if (!recipient) return;

    setSharingBusy(true);
    try {
      const recipientWrappedDek = await rewrapDekForRecipient(
        ownerWrappedDek,
        privateKey,
        recipient.publicKey
      );

      const expiresAt = shareExpiryHours
        ? new Date(
            Date.now() + Number(shareExpiryHours) * 60 * 60 * 1000
          ).toISOString()
        : null;

      const res = await fetch(`/api/documents/${shareDoc.id}/share`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          recipientId: recipient.id,
          permission: selectedPerm,
          wrappedDek: recipientWrappedDek,
          expiresAt,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Share failed");

      await openShareDialog(shareDoc);
      await loadAudit();
      showToast(
        `Shared "${shareDoc.title}" with ${recipient.email} (${selectedPerm})`,
        "success"
      );
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Share failed", "error");
    } finally {
      setSharingBusy(false);
    }
  };

  const handleRevoke = async (targetUserId: string) => {
    if (!shareDoc) return;
    const res = await fetch(
      `/api/documents/${shareDoc.id}/share?userId=${encodeURIComponent(targetUserId)}`,
      { method: "DELETE" }
    );
    if (res.ok) {
      await openShareDialog(shareDoc);
      await loadAudit();
      showToast(
        "Permission revoked and recipient's wrapped DEK destroyed",
        "success"
      );
    }
  };

  const handleVerifyChain = async () => {
    const res = await fetch("/api/admin/audit", { method: "POST" });
    if (res.ok) {
      await loadAudit();
      showToast("Audit hash-chain verification complete", "success");
    }
  };

  const otherUsers = users.filter((u) => u.id !== user?.id);

  if (!user) return null;

  return (
    <div
      className="min-h-screen bg-[#0A0A0B] text-white"
      style={{
        backgroundImage: "url(/overlay.png)",
        backgroundSize: "cover",
        backgroundPosition: "center",
        backgroundAttachment: "fixed",
      }}
    >
      <VaultSidebar
        user={user}
        privateKeyUnlocked={!!privateKey}
        activeSection={section}
        onSelectSection={setSection}
        ownedCount={ownedDocs.length}
        sharedCount={sharedDocs.length}
        onLogout={logout}
      />

      <main className="lg:pl-64 pt-16 lg:pt-0 min-h-screen">
        <div className="max-w-7xl mx-auto p-6 md:p-8 flex flex-col gap-6">
          {/* Top Header */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div>
              <h1 className="text-2xl md:text-3xl font-bold tracking-tight">
                {SECTION_TITLES[section]}
              </h1>
              <p className="text-sm text-white/60 mt-1">
                Zero-knowledge AES-256-GCM &amp; RSA-OAEP-2048 document vault
              </p>
            </div>
            <button
              onClick={() => setUploadOpen(true)}
              className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-[#7C5DF9] hover:bg-[#7C5DF9]/85 text-white font-medium text-sm cursor-pointer"
            >
              <Upload size={18} />
              Encrypt &amp; Upload
            </button>
          </div>

          {/* Stat Cards (ZOGStore AdminPage style) */}
          <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
            <div className="bg-white/5 backdrop-blur-md border border-white/10 rounded-2xl p-5 flex items-center justify-between">
              <div>
                <p className="text-xs text-white/60 uppercase tracking-wider">
                  Owned Documents
                </p>
                <p className="text-3xl font-bold mt-1">{ownedDocs.length}</p>
                <p className="text-xs text-white/50 mt-1">AES-256-GCM DEKs</p>
              </div>
              <div className="w-12 h-12 rounded-2xl bg-[#7C5DF9]/20 border border-[#7C5DF9]/30 flex items-center justify-center text-[#7C5DF9]">
                <FileLock2 size={22} />
              </div>
            </div>

            <div className="bg-white/5 backdrop-blur-md border border-white/10 rounded-2xl p-5 flex items-center justify-between">
              <div>
                <p className="text-xs text-white/60 uppercase tracking-wider">
                  Shared With You
                </p>
                <p className="text-3xl font-bold mt-1">{sharedDocs.length}</p>
                <p className="text-xs text-white/50 mt-1">DAC Access Control</p>
              </div>
              <div className="w-12 h-12 rounded-2xl bg-[#7C5DF9]/20 border border-[#7C5DF9]/30 flex items-center justify-center text-[#7C5DF9]">
                <Users size={22} />
              </div>
            </div>

            <div className="bg-white/5 backdrop-blur-md border border-white/10 rounded-2xl p-5 flex items-center justify-between">
              <div>
                <p className="text-xs text-white/60 uppercase tracking-wider">
                  RSA-2048 Key
                </p>
                <p className="text-2xl font-bold mt-1">
                  {privateKey ? "Unlocked" : "Locked"}
                </p>
                <p className="text-xs text-white/50 mt-1">PBKDF2-SHA256</p>
              </div>
              <div
                className={`w-12 h-12 rounded-2xl border flex items-center justify-center ${
                  privateKey
                    ? "bg-emerald-500/15 border-emerald-500/30 text-emerald-400"
                    : "bg-amber-500/15 border-amber-500/30 text-amber-400"
                }`}
              >
                {privateKey ? <Unlock size={22} /> : <Lock size={22} />}
              </div>
            </div>

            <div className="bg-white/5 backdrop-blur-md border border-white/10 rounded-2xl p-5 flex items-center justify-between">
              <div>
                <p className="text-xs text-white/60 uppercase tracking-wider">
                  {user.role === "ADMIN" ? "Audit Chain" : "Account Role"}
                </p>
                <p className="text-2xl font-bold mt-1">
                  {user.role === "ADMIN"
                    ? auditVerification?.valid === false
                      ? "Tampered"
                      : `${auditVerification?.totalRecords ?? auditLogs.length} Logs`
                    : user.role}
                </p>
                <p className="text-xs text-white/50 mt-1">
                  {user.role === "ADMIN"
                    ? "SHA-256 Hash Chain"
                    : "Least Privilege"}
                </p>
              </div>
              <div className="w-12 h-12 rounded-2xl bg-[#7C5DF9]/20 border border-[#7C5DF9]/30 flex items-center justify-center text-[#7C5DF9]">
                {user.role === "ADMIN" ? (
                  <Activity size={22} />
                ) : (
                  <ShieldCheck size={22} />
                )}
              </div>
            </div>
          </div>

          {/* Key Locked Banner */}
          {!privateKey && (
            <div className="bg-amber-500/10 backdrop-blur-md border border-amber-500/30 rounded-2xl p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
              <div className="flex items-start gap-3">
                <KeyRound className="text-amber-400 shrink-0 mt-0.5" size={20} />
                <div>
                  <h3 className="font-semibold text-amber-300">
                    Private Key Locked in Memory
                  </h3>
                  <p className="text-xs text-white/70 mt-0.5">
                    Your session is active, but your RSA-2048 private key is not
                    cached in memory. Enter your password to unwrap it.
                  </p>
                  {unlockError && (
                    <p className="text-xs text-red-400 mt-1.5">{unlockError}</p>
                  )}
                </div>
              </div>
              <form onSubmit={handleUnlock} className="flex gap-2 shrink-0">
                <input
                  type="password"
                  placeholder="Account password"
                  value={unlockPassword}
                  onChange={(e) => setUnlockPassword(e.target.value)}
                  className="px-3.5 py-2 bg-white/5 border border-white/15 rounded-xl text-sm text-white placeholder-white/40 focus:outline-none focus:ring-2 focus:ring-[#7C5DF9]/60"
                  required
                />
                <button
                  type="submit"
                  className="px-4 py-2 rounded-xl bg-[#7C5DF9] hover:bg-[#7C5DF9]/85 text-sm font-medium text-white cursor-pointer"
                >
                  Unlock Key
                </button>
              </form>
            </div>
          )}

          {/* Section: My Vault */}
          {section === "vault" && (
            <div className="bg-white/5 backdrop-blur-md border border-white/10 rounded-2xl overflow-hidden">
              <div className="p-5 border-b border-white/10 flex items-center justify-between">
                <div>
                  <h2 className="font-semibold text-lg">
                    Owned Encrypted Documents
                  </h2>
                  <p className="text-xs text-white/60 mt-0.5">
                    Stored as random UUID blobs in{" "}
                    <code className="text-[#7C5DF9]">storage/blobs/</code>,
                    separated from SQLite metadata.
                  </p>
                </div>
              </div>

              {ownedDocs.length === 0 ? (
                <div className="p-12 text-center flex flex-col items-center gap-3">
                  <div className="w-14 h-14 rounded-2xl bg-white/5 border border-white/10 flex items-center justify-center text-white/40">
                    <FileLock2 size={26} />
                  </div>
                  <h3 className="font-medium text-white">
                    No encrypted documents yet
                  </h3>
                  <p className="text-sm text-white/50 max-w-sm">
                    Upload a file to encrypt it in your browser with AES-256-GCM
                    before it leaves your device.
                  </p>
                  <button
                    onClick={() => setUploadOpen(true)}
                    className="mt-2 inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-[#7C5DF9] hover:bg-[#7C5DF9]/85 text-sm font-medium cursor-pointer"
                  >
                    <Upload size={16} />
                    Encrypt &amp; Upload
                  </button>
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead className="bg-white/5 text-white/60 text-xs uppercase">
                      <tr>
                        <th className="px-5 py-3.5">Title</th>
                        <th className="px-5 py-3.5">Filename</th>
                        <th className="px-5 py-3.5">Size</th>
                        <th className="px-5 py-3.5">SHA-256</th>
                        <th className="px-5 py-3.5">Ver</th>
                        <th className="px-5 py-3.5 text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/10">
                      {ownedDocs.map((doc) => (
                        <tr
                          key={doc.id}
                          className="hover:bg-white/5 transition-colors"
                        >
                          <td className="px-5 py-3.5 font-medium">
                            {doc.title}
                          </td>
                          <td className="px-5 py-3.5 font-mono text-xs text-white/60">
                            {doc.original_filename}
                          </td>
                          <td className="px-5 py-3.5 text-white/80">
                            {formatBytes(doc.size_bytes)}
                          </td>
                          <td className="px-5 py-3.5 font-mono text-xs text-white/50">
                            {doc.plaintext_sha256.slice(0, 14)}...
                          </td>
                          <td className="px-5 py-3.5">
                            <span className="px-2 py-0.5 rounded-lg bg-white/10 text-xs font-mono">
                              v{doc.version}
                            </span>
                          </td>
                          <td className="px-5 py-3.5 text-right">
                            <div className="inline-flex items-center gap-1.5">
                              <button
                                onClick={() => handleDecryptAndView(doc, false)}
                                title="Decrypt & View"
                                className="p-2 rounded-xl bg-white/5 hover:bg-white/10 border border-white/10 text-white/80 hover:text-white cursor-pointer"
                              >
                                <Eye size={16} />
                              </button>
                              <button
                                onClick={() => handleDecryptAndView(doc, true)}
                                title="Decrypt & Download"
                                className="p-2 rounded-xl bg-white/5 hover:bg-white/10 border border-white/10 text-white/80 hover:text-white cursor-pointer"
                              >
                                <Download size={16} />
                              </button>
                              <button
                                onClick={() => openShareDialog(doc)}
                                title="Share / Revoke"
                                className="p-2 rounded-xl bg-[#7C5DF9]/15 hover:bg-[#7C5DF9]/30 border border-[#7C5DF9]/30 text-[#7C5DF9] cursor-pointer"
                              >
                                <Share2 size={16} />
                              </button>
                              <button
                                onClick={() => handleDelete(doc)}
                                title="Delete"
                                className="p-2 rounded-xl bg-red-500/10 hover:bg-red-500/20 border border-red-500/20 text-red-400 cursor-pointer"
                              >
                                <Trash2 size={16} />
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {/* Section: Shared With Me */}
          {section === "shared" && (
            <div className="bg-white/5 backdrop-blur-md border border-white/10 rounded-2xl overflow-hidden">
              <div className="p-5 border-b border-white/10">
                <h2 className="font-semibold text-lg">
                  Documents Shared With You
                </h2>
                <p className="text-xs text-white/60 mt-0.5">
                  Enforced server-side via DAC and cryptographically via your
                  RSA-wrapped DEK.
                </p>
              </div>

              {sharedDocs.length === 0 ? (
                <div className="p-12 text-center flex flex-col items-center gap-3">
                  <div className="w-14 h-14 rounded-2xl bg-white/5 border border-white/10 flex items-center justify-center text-white/40">
                    <Users size={26} />
                  </div>
                  <h3 className="font-medium text-white">No shared documents</h3>
                  <p className="text-sm text-white/50 max-w-sm">
                    Documents shared with your account by other users will
                    appear here.
                  </p>
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead className="bg-white/5 text-white/60 text-xs uppercase">
                      <tr>
                        <th className="px-5 py-3.5">Title</th>
                        <th className="px-5 py-3.5">Owner</th>
                        <th className="px-5 py-3.5">Permission</th>
                        <th className="px-5 py-3.5">Expires</th>
                        <th className="px-5 py-3.5 text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/10">
                      {sharedDocs.map((doc) => (
                        <tr
                          key={doc.id}
                          className="hover:bg-white/5 transition-colors"
                        >
                          <td className="px-5 py-3.5 font-medium">
                            {doc.title}
                          </td>
                          <td className="px-5 py-3.5 text-white/70">
                            {doc.owner_email}
                          </td>
                          <td className="px-5 py-3.5">
                            <span className="px-2.5 py-0.5 rounded-lg bg-[#7C5DF9]/20 border border-[#7C5DF9]/30 text-[#7C5DF9] text-xs font-mono">
                              {doc.access_level}
                            </span>
                          </td>
                          <td className="px-5 py-3.5 text-xs text-white/60">
                            {doc.expires_at
                              ? new Date(doc.expires_at).toLocaleString()
                              : "Never"}
                          </td>
                          <td className="px-5 py-3.5 text-right">
                            <div className="inline-flex items-center gap-2">
                              <button
                                onClick={() => handleDecryptAndView(doc, false)}
                                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-white/5 hover:bg-white/10 border border-white/10 text-xs cursor-pointer"
                              >
                                <Eye size={14} /> View
                              </button>
                              <button
                                onClick={() => handleDecryptAndView(doc, true)}
                                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[#7C5DF9]/20 hover:bg-[#7C5DF9]/30 border border-[#7C5DF9]/30 text-[#7C5DF9] text-xs cursor-pointer"
                              >
                                <Download size={14} /> Download
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {/* Section: Audit & Integrity (Admin) */}
          {section === "audit" && user.role === "ADMIN" && (
            <div className="bg-white/5 backdrop-blur-md border border-white/10 rounded-2xl overflow-hidden">
              <div className="p-5 border-b border-white/10 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <h2 className="font-semibold text-lg">
                    Hash-Chained Audit Trail
                  </h2>
                  <p className="text-xs text-white/60 mt-0.5">
                    Every record is linked via SHA-256(record || prev_hash).
                    Admins cannot read user document contents.
                  </p>
                </div>
                <button
                  onClick={handleVerifyChain}
                  className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-[#7C5DF9]/20 hover:bg-[#7C5DF9]/30 border border-[#7C5DF9]/40 text-[#7C5DF9] text-sm font-medium cursor-pointer"
                >
                  <RefreshCw size={16} />
                  Verify Audit Chain
                </button>
              </div>

              {auditVerification && (
                <div className="p-5 pb-0">
                  <div
                    className={`p-4 rounded-xl border flex items-start gap-3 ${
                      auditVerification.valid
                        ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300"
                        : "bg-red-500/10 border-red-500/30 text-red-300"
                    }`}
                  >
                    {auditVerification.valid ? (
                      <FileCheck2 size={20} className="shrink-0 mt-0.5" />
                    ) : (
                      <AlertTriangle size={20} className="shrink-0 mt-0.5" />
                    )}
                    <div>
                      <p className="font-semibold text-sm">
                        {auditVerification.valid
                          ? `Audit Chain Verified (${auditVerification.totalRecords} records intact)`
                          : `TAMPERING DETECTED at seq=${auditVerification.brokenAtSeq}`}
                      </p>
                      {auditVerification.reason && (
                        <p className="text-xs opacity-80 mt-0.5">
                          {auditVerification.reason}
                        </p>
                      )}
                    </div>
                  </div>
                </div>
              )}

              <div className="overflow-x-auto mt-4">
                <table className="w-full text-left text-sm">
                  <thead className="bg-white/5 text-white/60 text-xs uppercase">
                    <tr>
                      <th className="px-5 py-3">Seq</th>
                      <th className="px-5 py-3">Time</th>
                      <th className="px-5 py-3">Actor</th>
                      <th className="px-5 py-3">Action</th>
                      <th className="px-5 py-3">Status</th>
                      <th className="px-5 py-3">Entry Hash</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/10">
                    {auditLogs.map((log) => (
                      <tr key={log.id} className="hover:bg-white/5">
                        <td className="px-5 py-3 font-mono text-xs text-white/60">
                          #{log.seq}
                        </td>
                        <td className="px-5 py-3 text-xs text-white/60">
                          {new Date(log.timestamp).toLocaleTimeString()}
                        </td>
                        <td className="px-5 py-3 text-xs">
                          {log.actor_email || "anonymous"}
                        </td>
                        <td className="px-5 py-3 font-mono text-xs font-medium">
                          {log.action}
                        </td>
                        <td className="px-5 py-3">
                          <span
                            className={`px-2 py-0.5 rounded-lg text-xs font-mono ${
                              log.status === "SUCCESS"
                                ? "bg-emerald-500/15 text-emerald-400 border border-emerald-500/30"
                                : "bg-red-500/15 text-red-400 border border-red-500/30"
                            }`}
                          >
                            {log.status}
                          </span>
                        </td>
                        <td className="px-5 py-3 font-mono text-xs text-white/50">
                          {log.entry_hash.slice(0, 16)}...
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Section: Security Architecture */}
          {section === "architecture" && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="bg-white/5 backdrop-blur-md border border-white/10 rounded-2xl p-6">
                <h3 className="font-semibold text-base text-white mb-2">
                  1. Envelope Encryption &amp; Storage Separation
                </h3>
                <p className="text-sm text-white/70 leading-relaxed">
                  Each document is encrypted in the browser using a fresh
                  256-bit <strong>AES-256-GCM</strong> Data Encryption Key (DEK)
                  and 96-bit random IV. Ciphertext blobs are stored in{" "}
                  <code className="text-[#7C5DF9]">
                    storage/blobs/&lt;uuid&gt;.enc
                  </code>{" "}
                  with random UUIDv4 filenames, separated from SQLite metadata.
                </p>
              </div>
              <div className="bg-white/5 backdrop-blur-md border border-white/10 rounded-2xl p-6">
                <h3 className="font-semibold text-base text-white mb-2">
                  2. Zero-Knowledge Key Management
                </h3>
                <p className="text-sm text-white/70 leading-relaxed">
                  Each user owns an <strong>RSA-OAEP-2048</strong> keypair.
                  Their private key is wrapped client-side via{" "}
                  <strong>PBKDF2-SHA256</strong> (600,000 iterations). Even an{" "}
                  <strong>ADMIN</strong> cannot read confidential user
                  documents (Principle of Least Privilege).
                </p>
              </div>
              <div className="bg-white/5 backdrop-blur-md border border-white/10 rounded-2xl p-6">
                <h3 className="font-semibold text-base text-white mb-2">
                  3. Hybrid RBAC + DAC &amp; Revocation
                </h3>
                <p className="text-sm text-white/70 leading-relaxed">
                  Every API route validates HttpOnly SHA-256-hashed sessions and
                  enforces document-level <strong>OWNER</strong> /{" "}
                  <strong>EDITOR</strong> / <strong>VIEWER</strong> checks.
                  Revoking access sets <code className="text-[#7C5DF9]">revoked_at</code>{" "}
                  and destroys the recipient&apos;s wrapped DEK.
                </p>
              </div>
              <div className="bg-white/5 backdrop-blur-md border border-white/10 rounded-2xl p-6">
                <h3 className="font-semibold text-base text-white mb-2">
                  4. Integrity &amp; Tamper-Evident Audit Chain
                </h3>
                <p className="text-sm text-white/70 leading-relaxed">
                  Both <strong>AES-GCM auth tags</strong> and{" "}
                  <strong>SHA-256</strong> hashes detect any storage
                  modification before decryption. Audit logs form a
                  cryptographic hash chain (
                  <code className="text-[#7C5DF9]">prev_hash → entry_hash</code>
                  ) to detect SQLite tampering or row deletion.
                </p>
              </div>
            </div>
          )}
        </div>
      </main>

      {/* Upload Modal (ZOGStore modal style) */}
      {uploadOpen && (
        <div
          className="fixed inset-0 z-50 bg-black/80 backdrop-blur-md flex items-center justify-center p-4"
          onClick={() => setUploadOpen(false)}
        >
          <div
            className="w-full max-w-md bg-[#1A1A1C] border border-white/10 rounded-3xl p-6 animate-slideDown"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-lg font-semibold">
                Encrypt &amp; Upload Document
              </h3>
              <button
                onClick={() => setUploadOpen(false)}
                className="text-white/50 hover:text-white cursor-pointer"
              >
                <X size={20} />
              </button>
            </div>
            <p className="text-xs text-white/60 mb-5">
              Encrypted with AES-256-GCM inside your browser before upload.
            </p>
            <form onSubmit={handleUpload} className="flex flex-col gap-4">
              <div>
                <label className="block text-sm font-medium text-white/80 mb-1.5">
                  Document Title
                </label>
                <input
                  type="text"
                  placeholder="Q4 Financial Audit Report"
                  value={uploadTitle}
                  onChange={(e) => setUploadTitle(e.target.value)}
                  className="w-full px-3.5 py-2.5 bg-white/5 border border-white/15 rounded-xl text-sm text-white placeholder-white/40 focus:outline-none focus:ring-2 focus:ring-[#7C5DF9]/60"
                  required
                />
              </div>
              <div>
                <label className="block text-sm font-medium text-white/80 mb-1.5">
                  Select File
                </label>
                <input
                  type="file"
                  onChange={(e) => setUploadFile(e.target.files?.[0] || null)}
                  className="w-full px-3.5 py-2 bg-white/5 border border-white/15 rounded-xl text-sm text-white/80 file:mr-3 file:py-1 file:px-3 file:rounded-lg file:border-0 file:bg-[#7C5DF9]/20 file:text-[#7C5DF9] file:text-xs file:font-medium cursor-pointer"
                  required
                />
              </div>
              <div className="flex justify-end gap-2 mt-2">
                <button
                  type="button"
                  onClick={() => setUploadOpen(false)}
                  className="px-4 py-2 rounded-xl bg-white/5 hover:bg-white/10 border border-white/10 text-sm cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={uploading || !uploadFile}
                  className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-[#7C5DF9] hover:bg-[#7C5DF9]/85 text-sm font-medium text-white disabled:opacity-50 cursor-pointer"
                >
                  {uploading ? (
                    <>
                      <Loader size="small" /> Encrypting...
                    </>
                  ) : (
                    <>
                      <Upload size={16} /> Encrypt &amp; Upload
                    </>
                  )}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Share / Revoke Modal */}
      {shareDoc && (
        <div
          className="fixed inset-0 z-50 bg-black/80 backdrop-blur-md flex items-center justify-center p-4"
          onClick={() => setShareDoc(null)}
        >
          <div
            className="w-full max-w-lg bg-[#1A1A1C] border border-white/10 rounded-3xl p-6 animate-slideDown"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-lg font-semibold truncate pr-4">
                Share &ldquo;{shareDoc.title}&rdquo;
              </h3>
              <button
                onClick={() => setShareDoc(null)}
                className="text-white/50 hover:text-white cursor-pointer"
              >
                <X size={20} />
              </button>
            </div>
            <p className="text-xs text-white/60 mb-4">
              Re-wraps the document&apos;s DEK with the recipient&apos;s
              RSA-OAEP public key.
            </p>

            <form onSubmit={handleShareSubmit} className="flex flex-col gap-3">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs text-white/70 mb-1">
                    Recipient
                  </label>
                  <GlassSelect
                    value={selectedRecipientId}
                    onChange={setSelectedRecipientId}
                    placeholder="Select user..."
                    emptyText="No other registered users yet"
                    options={otherUsers.map((u) => ({
                      value: u.id,
                      label: u.name,
                      sublabel: u.email,
                    }))}
                  />
                </div>
                <div>
                  <label className="block text-xs text-white/70 mb-1">
                    Permission
                  </label>
                  <GlassSelect
                    value={selectedPerm}
                    onChange={(val) =>
                      setSelectedPerm(val as "VIEWER" | "EDITOR")
                    }
                    options={[
                      {
                        value: "VIEWER",
                        label: "VIEWER",
                        sublabel: "Read-only decrypt & download",
                      },
                      {
                        value: "EDITOR",
                        label: "EDITOR",
                        sublabel: "Read, download & update",
                      },
                    ]}
                  />
                </div>
              </div>
              <div>
                <label className="block text-xs text-white/70 mb-1">
                  Expiry (hours, optional)
                </label>
                <input
                  type="number"
                  min="1"
                  placeholder="Leave blank for no expiry"
                  value={shareExpiryHours}
                  onChange={(e) => setShareExpiryHours(e.target.value)}
                  className="w-full px-3 py-2 bg-white/5 border border-white/15 rounded-xl text-sm text-white placeholder-white/40 focus:outline-none focus:ring-2 focus:ring-[#7C5DF9]/60"
                />
              </div>
              <button
                type="submit"
                disabled={sharingBusy || !selectedRecipientId || !privateKey}
                className="w-full py-2.5 rounded-xl bg-[#7C5DF9] hover:bg-[#7C5DF9]/85 text-sm font-medium text-white disabled:opacity-50 cursor-pointer"
              >
                {sharingBusy ? "Wrapping DEK..." : "Grant Access"}
              </button>
            </form>

            <div className="border-t border-white/10 my-4 pt-4">
              <h4 className="text-sm font-medium mb-2">Access Control List</h4>
              {sharePermissions.length === 0 ? (
                <p className="text-xs text-white/50">
                  Not shared with anyone yet.
                </p>
              ) : (
                <div className="flex flex-col gap-2 max-h-44 overflow-y-auto">
                  {sharePermissions.map((p) => (
                    <div
                      key={p.id}
                      className="flex items-center justify-between text-xs bg-white/5 border border-white/10 rounded-xl p-2.5"
                    >
                      <div className="flex items-center gap-2">
                        <span className="font-medium">{p.email}</span>
                        <span className="px-2 py-0.5 rounded-md bg-white/10 font-mono text-[10px]">
                          {p.permission}
                        </span>
                        {p.revoked_at && (
                          <span className="px-2 py-0.5 rounded-md bg-red-500/20 text-red-400 font-mono text-[10px]">
                            REVOKED
                          </span>
                        )}
                      </div>
                      {!p.revoked_at && (
                        <button
                          onClick={() => handleRevoke(p.user_id)}
                          className="px-2.5 py-1 rounded-lg bg-red-500/15 hover:bg-red-500/30 text-red-400 border border-red-500/20 cursor-pointer"
                        >
                          Revoke
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Decrypt & Preview Modal */}
      {previewDoc && (
        <div
          className="fixed inset-0 z-50 bg-black/80 backdrop-blur-md flex items-center justify-center p-4"
          onClick={() => setPreviewDoc(null)}
        >
          <div
            className="w-full max-w-2xl bg-[#1A1A1C] border border-white/10 rounded-3xl p-6 animate-slideDown"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between mb-2">
              <div className="flex items-center gap-2">
                <FileCheck2 className="text-emerald-400" size={20} />
                <h3 className="text-lg font-semibold">{previewDoc.doc.title}</h3>
              </div>
              <button
                onClick={() => setPreviewDoc(null)}
                className="text-white/50 hover:text-white cursor-pointer"
              >
                <X size={20} />
              </button>
            </div>
            <p className="text-xs text-emerald-400 mb-4">
              AES-256-GCM Auth Tag &amp; SHA-256 Integrity Verified ✓
            </p>

            {previewDoc.textContent !== null ? (
              <textarea
                readOnly
                value={previewDoc.textContent}
                className="w-full min-h-[260px] p-3.5 bg-black/50 border border-white/10 rounded-xl font-mono text-xs text-white/90 focus:outline-none"
              />
            ) : (
              <p className="text-sm text-white/70 py-6">
                Binary file ({previewDoc.doc.mime_type}) decrypted and verified
                in memory. Click Download to save it.
              </p>
            )}

            <div className="flex justify-end gap-2 mt-4">
              <button
                onClick={() => setPreviewDoc(null)}
                className="px-4 py-2 rounded-xl bg-white/5 hover:bg-white/10 border border-white/10 text-sm cursor-pointer"
              >
                Close
              </button>
              <button
                onClick={() => {
                  const blob = new Blob([previewDoc.rawBuffer], {
                    type: previewDoc.doc.mime_type,
                  });
                  const url = URL.createObjectURL(blob);
                  const a = document.createElement("a");
                  a.href = url;
                  a.download = previewDoc.doc.original_filename;
                  a.click();
                  URL.revokeObjectURL(url);
                }}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-[#7C5DF9] hover:bg-[#7C5DF9]/85 text-sm font-medium text-white cursor-pointer"
              >
                <Download size={16} />
                Download Decrypted
              </button>
            </div>
          </div>
        </div>
      )}

      <Toast
        visible={toast.visible}
        message={toast.message}
        type={toast.type}
        onClose={() => setToast((prev) => ({ ...prev, visible: false }))}
      />
    </div>
  );
}
