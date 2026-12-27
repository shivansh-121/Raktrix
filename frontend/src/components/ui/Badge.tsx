import type { HTMLAttributes } from "react";
import { cn } from "@/lib/utils";

export type BadgeTone =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "resolved"
  | "info"
  | "neutral";

interface BadgeProps extends HTMLAttributes<HTMLSpanElement> {
  tone?: BadgeTone;
}

const TONE_CLASSES: Record<BadgeTone, string> = {
  critical: "border-[#FF4D5A]/40 bg-[#FF4D5A]/12 text-[#FF4D5A]",
  high: "border-[#FF4D5A]/40 bg-[#FF4D5A]/12 text-[#FF4D5A]",
  medium: "border-[#FF4D5A]/40 bg-[#FF4D5A]/12 text-[#FF4D5A]",
  low: "border-[#22E06A]/40 bg-[#22E06A]/12 text-[#22E06A]",
  resolved: "border-[#22E06A]/40 bg-[#22E06A]/12 text-[#22E06A]",
  info: "border-[#22E06A]/40 bg-[#22E06A]/12 text-[#22E06A]",
  neutral: "border-[#2A2A2A] bg-[#191919] text-[#A0A0A0]",
};

export function Badge({ tone = "neutral", className, children, ...props }: BadgeProps) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] font-medium tracking-wide",
        TONE_CLASSES[tone],
        className
      )}
      {...props}
    >
      {children}
    </span>
  );
}
