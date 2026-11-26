"use client";

import React, { createContext, useContext, useEffect, useState } from "react";
import { unwrapUserPrivateKey } from "@/lib/crypto-client";

export interface VaultUser {
  id: string;
  email: string;
  name: string;
  role: "ADMIN" | "USER";
  publicKey: string;
}

export interface KeyBundle {
  encryptedPrivateKey: string;
  keySalt: string;
  keyIv: string;
}

interface VaultContextValue {
  user: VaultUser | null;
  keyBundle: KeyBundle | null;
  privateKey: CryptoKey | null;
  loading: boolean;
  setSession: (
    user: VaultUser,
    keyBundle: KeyBundle | null,
    privateKey: CryptoKey | null
  ) => void;
  unlockKey: (password: string) => Promise<void>;
  logout: () => Promise<void>;
}

const VaultContext = createContext<VaultContextValue | null>(null);

export function VaultProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<VaultUser | null>(null);
  const [keyBundle, setKeyBundle] = useState<KeyBundle | null>(null);
  const [privateKey, setPrivateKey] = useState<CryptoKey | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const res = await fetch("/api/auth/me");
        if (res.ok && active) {
          const data = await res.json();
          setUser(data.user);
          setKeyBundle(data.keyBundle);
        }
      } catch {
        // ignore network error on initial check
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  const setSession = (
    nextUser: VaultUser,
    nextBundle: KeyBundle | null,
    nextKey: CryptoKey | null
  ) => {
    setUser(nextUser);
    setKeyBundle(nextBundle);
    setPrivateKey(nextKey);
  };

  const unlockKey = async (password: string) => {
    if (!keyBundle) {
      throw new Error("No encrypted key bundle available");
    }
    const unwrapped = await unwrapUserPrivateKey(
      password,
      keyBundle.encryptedPrivateKey,
      keyBundle.keySalt,
      keyBundle.keyIv
    );
    setPrivateKey(unwrapped);
  };

  const logout = async () => {
    await fetch("/api/auth/logout", { method: "POST" });
    setUser(null);
    setKeyBundle(null);
    setPrivateKey(null);
  };

  return (
    <VaultContext.Provider
      value={{
        user,
        keyBundle,
        privateKey,
        loading,
        setSession,
        unlockKey,
        logout,
      }}
    >
      {children}
    </VaultContext.Provider>
  );
}

export function useVault() {
  const ctx = useContext(VaultContext);
  if (!ctx) throw new Error("useVault must be used within VaultProvider");
  return ctx;
}
