"use client";

import React, { useState } from "react";
import {
  FileLock2,
  Users,
  Activity,
  ShieldCheck,
  LogOut,
  Menu,
  X,
  Lock,
  Unlock,
} from "lucide-react";

export type VaultSection = "vault" | "shared" | "audit" | "architecture";

interface VaultSidebarProps {
  user: {
    name: string;
    email: string;
    role: "ADMIN" | "USER";
  };
  privateKeyUnlocked: boolean;
  activeSection: VaultSection;
  onSelectSection: (section: VaultSection) => void;
  ownedCount: number;
  sharedCount: number;
  onLogout: () => void;
}

export function VaultSidebar({
  user,
  privateKeyUnlocked,
  activeSection,
  onSelectSection,
  ownedCount,
  sharedCount,
  onLogout,
}: VaultSidebarProps) {
  const [mobileOpen, setMobileOpen] = useState(false);

  const menuItems: Array<{
    id: VaultSection;
    name: string;
    icon: React.ReactNode;
    badge?: number;
    adminOnly?: boolean;
  }> = [
    {
      id: "vault",
      name: "My Vault",
      icon: <FileLock2 size={20} />,
      badge: ownedCount,
    },
    {
      id: "shared",
      name: "Shared With Me",
      icon: <Users size={20} />,
      badge: sharedCount,
    },
    {
      id: "audit",
      name: "Audit & Integrity",
      icon: <Activity size={20} />,
      adminOnly: true,
    },
    {
      id: "architecture",
      name: "Security Design",
      icon: <ShieldCheck size={20} />,
    },
  ];

  const visibleItems = menuItems.filter(
    (item) => !item.adminOnly || user.role === "ADMIN"
  );

  return (
    <>
      {/* Mobile Header Toggle */}
      <div className="lg:hidden fixed top-0 left-0 right-0 z-40 flex items-center justify-between px-4 py-3 bg-black/80 backdrop-blur-md border-b border-white/10">
        <div className="flex items-center gap-2.5">
          <img src="/logo.svg" alt="eVault" className="h-7 w-auto" />
          <span className="font-bold text-lg text-white">eVault</span>
        </div>
        <button
          onClick={() => setMobileOpen(!mobileOpen)}
          className="h-9 w-9 flex items-center justify-center rounded-xl bg-white/5 border border-white/10 text-white cursor-pointer"
        >
          {mobileOpen ? <X size={18} /> : <Menu size={18} />}
        </button>
      </div>

      {/* Sidebar matching ZOGStore AdminSidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-50 w-64 backdrop-blur-md text-white transform transition-transform duration-300 ease-in-out ${
          mobileOpen ? "translate-x-0" : "-translate-x-full"
        } lg:translate-x-0 border-r border-white/10 bg-[#0A0A0B]/90`}
        style={{
          backgroundImage: "url(/overlay.png)",
          backgroundSize: "cover",
          backgroundPosition: "center",
          backgroundBlendMode: "overlay",
        }}
      >
        {/* Brand Header */}
        <div className="p-4 flex justify-between items-center border-b border-white/10">
          <div className="flex items-center gap-3">
            <img src="/logo.svg" alt="eVault" className="h-8 w-auto" />
            <div>
              <span className="font-bold text-lg tracking-tight">eVault</span>
              <span className="block text-[10px] text-white/50 -mt-1">
                SDMS · CS3002
              </span>
            </div>
          </div>
          <button
            onClick={() => setMobileOpen(false)}
            className="lg:hidden text-white/60 hover:text-white cursor-pointer"
          >
            <X size={18} />
          </button>
        </div>

        {/* User Info */}
        <div className="p-4 border-b border-white/10">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-full bg-[#7C5DF9]/20 border border-[#7C5DF9]/30 flex items-center justify-center text-[#7C5DF9] font-bold shrink-0">
              {user.name.charAt(0).toUpperCase() || "U"}
            </div>
            <div className="min-w-0">
              <div className="font-medium truncate">{user.name}</div>
              <div className="text-xs text-white/60 truncate">{user.email}</div>
            </div>
          </div>
          <div className="mt-3 flex items-center justify-between text-xs">
            <span className="px-2 py-0.5 rounded-lg bg-white/5 border border-white/10 text-white/70 font-mono">
              {user.role}
            </span>
            <span
              className={`flex items-center gap-1 px-2 py-0.5 rounded-lg border font-mono ${
                privateKeyUnlocked
                  ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-400"
                  : "bg-amber-500/10 border-amber-500/30 text-amber-400"
              }`}
            >
              {privateKeyUnlocked ? <Unlock size={12} /> : <Lock size={12} />}
              {privateKeyUnlocked ? "Unlocked" : "Locked"}
            </span>
          </div>
        </div>

        {/* Navigation Links */}
        <nav className="p-4">
          <ul className="flex flex-col gap-2">
            {visibleItems.map((item) => {
              const active = activeSection === item.id;
              return (
                <li key={item.id}>
                  <button
                    onClick={() => {
                      onSelectSection(item.id);
                      setMobileOpen(false);
                    }}
                    className={`w-full flex items-center justify-between px-3 py-2.5 rounded-xl transition-colors cursor-pointer ${
                      active
                        ? "bg-[#7C5DF9]/20 text-[#7C5DF9] border border-[#7C5DF9]/30 font-medium"
                        : "text-white/70 hover:bg-white/5 hover:text-white border border-transparent"
                    }`}
                  >
                    <span className="flex items-center gap-3">
                      {item.icon}
                      <span>{item.name}</span>
                    </span>
                    {typeof item.badge === "number" && (
                      <span
                        className={`text-xs px-2 py-0.5 rounded-full ${
                          active
                            ? "bg-[#7C5DF9]/30 text-white"
                            : "bg-white/10 text-white/70"
                        }`}
                      >
                        {item.badge}
                      </span>
                    )}
                  </button>
                </li>
              );
            })}
          </ul>
        </nav>

        {/* Logout Button */}
        <div className="absolute bottom-0 left-0 right-0 p-4 border-t border-white/10">
          <button
            onClick={onLogout}
            className="flex items-center gap-3 px-3 py-2.5 w-full rounded-xl text-red-400 hover:bg-red-500/10 transition-colors border border-transparent hover:border-red-500/20 cursor-pointer"
          >
            <LogOut size={20} />
            <span>Logout</span>
          </button>
        </div>
      </aside>
    </>
  );
}
