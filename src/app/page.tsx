"use client";

import React from "react";
import { VaultProvider, useVault } from "@/components/vault-context";
import { AuthScreen } from "@/components/AuthScreen";
import { Dashboard } from "@/components/Dashboard";
import { Loader } from "@/components/Loader";

function MainApp() {
  const { user, loading } = useVault();

  if (loading) {
    return (
      <div
        className="min-h-screen bg-[#0A0A0B] flex items-center justify-center"
        style={{
          backgroundImage: "url(/overlay.png)",
          backgroundSize: "cover",
        }}
      >
        <Loader text="Loading eVault..." />
      </div>
    );
  }

  return user ? <Dashboard /> : <AuthScreen />;
}

export default function HomePage() {
  return (
    <VaultProvider>
      <MainApp />
    </VaultProvider>
  );
}
