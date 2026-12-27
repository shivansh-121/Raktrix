import { cn } from "@/lib/utils";

export function Skeleton({ className }: { className?: string }) {
  return (
    <div
      className={cn(
        "animate-pulse rounded-md bg-[#191919] border border-[#2A2A2A]/60",
        className
      )}
    />
  );
}
