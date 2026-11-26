"use client";

import React from "react";
import { AlertCircle, Check, X } from "lucide-react";

interface ToastProps {
  visible: boolean;
  message: string;
  type?: "success" | "error" | "updating";
  onClose: () => void;
}

export function Toast({
  visible,
  message,
  type = "success",
  onClose,
}: ToastProps) {
  if (!visible) return null;

  return (
    <div
      className="fixed bottom-4 right-4 z-50 p-4 rounded-xl flex items-center gap-3 animate-fadeIn
      bg-black/85 backdrop-blur-md border border-white/10 max-w-md"
    >
      {type === "success" ? (
        <Check className="h-5 w-5 text-[#7C5DF9] shrink-0" />
      ) : type === "updating" ? (
        <div className="h-5 w-5 border-2 border-[#7C5DF9] border-t-transparent rounded-full animate-spin shrink-0" />
      ) : (
        <AlertCircle className="h-5 w-5 text-red-400 shrink-0" />
      )}

      <span className="text-white text-sm">{message}</span>

      <button
        onClick={onClose}
        className="ml-2 text-white/50 hover:text-white transition-colors cursor-pointer"
      >
        <X size={16} />
      </button>
    </div>
  );
}
