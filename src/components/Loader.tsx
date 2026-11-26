"use client";

import { Loader as LoaderIcon } from "lucide-react";

export function Loader({
  size = "default",
  text,
}: {
  size?: "small" | "medium" | "large" | "default";
  text?: string;
}) {
  const sizeClasses = {
    small: "h-4 w-4",
    medium: "h-6 w-6",
    large: "h-8 w-8",
    default: "h-12 w-12",
  };

  return (
    <div className="flex flex-col items-center justify-center gap-3 w-full h-full">
      <LoaderIcon className={`${sizeClasses[size]} text-[#7C5DF9] animate-spin`} />
      {text && <p className="text-sm text-white/60">{text}</p>}
    </div>
  );
}
