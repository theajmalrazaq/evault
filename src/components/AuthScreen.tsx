"use client";

import React, { useState } from "react";
import { Lock, Mail, User, KeyRound, Loader as LoaderIcon } from "lucide-react";
import {
  generateUserKeypairAndWrap,
  unwrapUserPrivateKey,
} from "@/lib/crypto-client";
import { useVault } from "./vault-context";

export function AuthScreen() {
  const { setSession } = useVault();
  const [mode, setMode] = useState<"login" | "register" | "forgot">("login");
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");

  // Forgot password state
  const [resetStep, setResetStep] = useState<"request" | "confirm">("request");
  const [resetToken, setResetToken] = useState("");
  const [demoTokenNotice, setDemoTokenNotice] = useState("");
  const [successMsg, setSuccessMsg] = useState("");

  const [error, setError] = useState("");
  const [isLoading, setIsLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setSuccessMsg("");
    setIsLoading(true);
    try {
      if (mode === "login") {
        const res = await fetch("/api/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email, password }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "Login failed");

        const privKey = await unwrapUserPrivateKey(
          password,
          data.keyBundle.encryptedPrivateKey,
          data.keyBundle.keySalt,
          data.keyBundle.keyIv
        );
        setSession(data.user, data.keyBundle, privKey);
      } else if (mode === "register") {
        const keys = await generateUserKeypairAndWrap(password);
        const res = await fetch("/api/auth/register", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            email,
            name,
            password,
            publicKey: keys.publicKeyB64,
            encryptedPrivateKey: keys.encryptedPrivateKeyB64,
            keySalt: keys.keySaltB64,
            keyIv: keys.keyIvB64,
          }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "Registration failed");

        setSession(
          data.user,
          {
            encryptedPrivateKey: keys.encryptedPrivateKeyB64,
            keySalt: keys.keySaltB64,
            keyIv: keys.keyIvB64,
          },
          keys.privateKey
        );
      } else if (mode === "forgot") {
        if (resetStep === "request") {
          const res = await fetch("/api/auth/forgot-password", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ action: "request", email }),
          });
          const data = await res.json();
          if (!res.ok) throw new Error(data.error || "Reset request failed");

          if (data.demoResetToken) {
            setDemoTokenNotice(data.demoResetToken);
            setResetToken(data.demoResetToken);
          }
          setSuccessMsg(data.message);
          setResetStep("confirm");
        } else {
          const keys = await generateUserKeypairAndWrap(password);
          const res = await fetch("/api/auth/forgot-password", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              action: "reset",
              email,
              token: resetToken,
              newPassword: password,
              publicKey: keys.publicKeyB64,
              encryptedPrivateKey: keys.encryptedPrivateKeyB64,
              keySalt: keys.keySaltB64,
              keyIv: keys.keyIvB64,
            }),
          });
          const data = await res.json();
          if (!res.ok) throw new Error(data.error || "Password reset failed");

          setSuccessMsg(
            "Password and RSA-2048 keypair reset. You can now sign in."
          );
          setMode("login");
          setResetStep("request");
          setPassword("");
          setResetToken("");
          setDemoTokenNotice("");
        }
      }
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Authentication failed. Try again."
      );
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div
      className="bg-black min-h-screen flex items-center justify-center p-4"
      style={{
        backgroundImage: "url(/overlay.png)",
        backgroundSize: "cover",
        backgroundPosition: "center",
      }}
    >
      <div className="w-full max-w-md bg-white/5 backdrop-blur-md rounded-[40px] overflow-hidden flex flex-col justify-center items-center p-7 border border-white/10">
        <div className="p-4 flex justify-center items-center">
          <img src="/logo.svg" alt="eVault" className="h-16 w-auto" />
        </div>

        <div className="flex flex-col justify-center items-center w-full">
          <h1 className="text-2xl font-bold text-white mb-1">
            {mode === "login"
              ? "Welcome Back"
              : mode === "register"
                ? "Create eVault Account"
                : "Reset Password"}
          </h1>
          <p className="text-gray-400 mb-6 text-sm text-center">
            {mode === "login"
              ? "Sign in to unlock your RSA-2048 private key"
              : mode === "register"
                ? "Generates an AES-256-GCM + RSA-OAEP-2048 vault"
                : "Rotates your password & RSA-2048 keypair"}
          </p>

          <form onSubmit={handleSubmit} className="flex flex-col gap-5 w-full">
            {mode === "register" && (
              <div>
                <label
                  htmlFor="name"
                  className="block text-sm font-medium text-gray-300 mb-2"
                >
                  Full Name
                </label>
                <div className="relative">
                  <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none">
                    <User className="h-5 w-5 text-gray-400" />
                  </div>
                  <input
                    id="name"
                    type="text"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    className="appearance-none block w-full pl-10 px-3 py-3 bg-white/5 border border-white/15 rounded-xl
                      placeholder-gray-500 text-white focus:outline-none focus:ring-2 focus:ring-[#7C5DF9]/60 focus:border-[#7C5DF9]"
                    placeholder="Alice Khan"
                    required
                  />
                </div>
              </div>
            )}

            <div>
              <label
                htmlFor="email"
                className="block text-sm font-medium text-gray-300 mb-2"
              >
                Email Address
              </label>
              <div className="relative">
                <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none">
                  <Mail className="h-5 w-5 text-gray-400" />
                </div>
                <input
                  id="email"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="appearance-none block w-full pl-10 px-3 py-3 bg-white/5 border border-white/15 rounded-xl
                    placeholder-gray-500 text-white focus:outline-none focus:ring-2 focus:ring-[#7C5DF9]/60 focus:border-[#7C5DF9]"
                  placeholder="name@example.com"
                  required
                />
              </div>
            </div>

            {mode === "forgot" && resetStep === "confirm" && (
              <div>
                <label
                  htmlFor="reset-token"
                  className="block text-sm font-medium text-gray-300 mb-2"
                >
                  Reset Token
                </label>
                <div className="relative">
                  <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none">
                    <KeyRound className="h-5 w-5 text-gray-400" />
                  </div>
                  <input
                    id="reset-token"
                    type="text"
                    value={resetToken}
                    onChange={(e) => setResetToken(e.target.value)}
                    className="appearance-none block w-full pl-10 px-3 py-3 bg-white/5 border border-white/15 rounded-xl
                      placeholder-gray-500 text-white font-mono text-sm focus:outline-none focus:ring-2 focus:ring-[#7C5DF9]/60 focus:border-[#7C5DF9]"
                    placeholder="Enter reset token"
                    required
                  />
                </div>
                {demoTokenNotice && (
                  <p className="text-[11px] text-[#C97DFF] mt-1.5 font-mono">
                    Local demo token: {demoTokenNotice}
                  </p>
                )}
              </div>
            )}

            {(mode !== "forgot" || resetStep === "confirm") && (
              <div>
                <div className="flex items-center justify-between mb-2">
                  <label
                    htmlFor="password"
                    className="block text-sm font-medium text-gray-300"
                  >
                    {mode === "login"
                      ? "Password"
                      : mode === "register"
                        ? "Password (min 8 chars)"
                        : "New Password (min 8 chars)"}
                  </label>
                  {mode === "login" && (
                    <button
                      type="button"
                      onClick={() => {
                        setMode("forgot");
                        setResetStep("request");
                        setError("");
                        setSuccessMsg("");
                      }}
                      className="text-xs text-[#7C5DF9] hover:text-[#C97DFF] cursor-pointer"
                    >
                      Forgot password?
                    </button>
                  )}
                </div>
                <div className="relative">
                  <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none">
                    <Lock className="h-5 w-5 text-gray-400" />
                  </div>
                  <input
                    id="password"
                    type="password"
                    value={password}
                    minLength={mode !== "login" ? 8 : undefined}
                    onChange={(e) => setPassword(e.target.value)}
                    className="appearance-none block w-full pl-10 px-3 py-3 bg-white/5 border border-white/15 rounded-xl
                      placeholder-gray-500 text-white focus:outline-none focus:ring-2 focus:ring-[#7C5DF9]/60 focus:border-[#7C5DF9]"
                    placeholder="••••••••"
                    required
                  />
                </div>
              </div>
            )}

            {mode === "forgot" && (
              <p className="text-[11px] text-amber-300/80 bg-amber-500/10 border border-amber-500/20 rounded-xl p-2.5 leading-relaxed">
                Zero-knowledge note: Resetting a forgotten password rotates your
                RSA-2048 keypair. Files encrypted under a lost key cannot be
                recovered by the server.
              </p>
            )}

            {successMsg && (
              <div className="text-emerald-400 text-sm text-center bg-emerald-500/10 border border-emerald-500/20 rounded-xl py-2 px-3">
                {successMsg}
              </div>
            )}

            {error && (
              <div className="text-red-400 text-sm text-center bg-red-500/10 border border-red-500/20 rounded-xl py-2 px-3">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={isLoading}
              className="w-full flex justify-center items-center py-3 px-4 rounded-xl text-sm font-medium text-white bg-[#7C5DF9] hover:bg-[#7C5DF9]/85 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
            >
              {isLoading ? (
                <div className="flex items-center">
                  <LoaderIcon className="animate-spin h-4 w-4 mr-2 text-white" />
                  <span>
                    {mode === "login"
                      ? "Unlocking Vault..."
                      : mode === "register"
                        ? "Generating RSA-2048 Keys..."
                        : "Processing Reset..."}
                  </span>
                </div>
              ) : mode === "login" ? (
                "Sign In & Unlock Vault"
              ) : mode === "register" ? (
                "Create Account"
              ) : resetStep === "request" ? (
                "Request Reset Token"
              ) : (
                "Reset Password & Keypair"
              )}
            </button>
          </form>

          <div className="mt-6 text-center text-sm">
            {mode === "forgot" ? (
              <button
                type="button"
                onClick={() => {
                  setMode("login");
                  setResetStep("request");
                  setError("");
                  setSuccessMsg("");
                }}
                className="font-medium text-[#7C5DF9] hover:text-[#9b84fb] cursor-pointer"
              >
                Back to Sign in
              </button>
            ) : (
              <>
                <span className="text-gray-400">
                  {mode === "login"
                    ? "Don't have an account?"
                    : "Already have an account?"}
                </span>
                <button
                  type="button"
                  onClick={() => {
                    setMode(mode === "login" ? "register" : "login");
                    setError("");
                    setSuccessMsg("");
                  }}
                  className="ml-1.5 font-medium text-[#7C5DF9] hover:text-[#9b84fb] cursor-pointer"
                >
                  {mode === "login" ? "Sign up" : "Sign in"}
                </button>
              </>
            )}
          </div>

          <p className="mt-3 text-[11px] text-white/40 text-center">
            First registered user is automatically assigned ADMIN.
          </p>
        </div>
      </div>
    </div>
  );
}
