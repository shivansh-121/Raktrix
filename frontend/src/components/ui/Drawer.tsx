import { useId, useRef, type MouseEvent, type ReactNode } from "react";
import { X } from "lucide-react";
import { useDialogA11y } from "@/lib/useDialogA11y";

interface DrawerProps {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  children: ReactNode;
}

export function Drawer({ open, onClose, title, subtitle, children }: DrawerProps) {
  const titleId = useId();
  const subtitleId = useId();
  const dialogRef = useRef<HTMLDivElement>(null);
  useDialogA11y({ open, onClose, dialogRef });

  if (!open) return null;

  const handleBackdropMouseDown = (event: MouseEvent<HTMLDivElement>) => {
    if (event.target === event.currentTarget) {
      onClose();
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/65"
      onMouseDown={handleBackdropMouseDown}
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={subtitle ? subtitleId : undefined}
        tabIndex={-1}
        className="flex h-full w-full max-w-xl flex-col border-l border-[#2A2A2A] bg-[#0A0A0A] shadow-2xl focus:outline-none"
      >
        <div className="flex items-start justify-between border-b border-[#2A2A2A] px-6 py-4">
          <div className="min-w-0 pr-4">
            <h2 id={titleId} className="truncate text-base font-semibold text-[#F5F5F5]">
              {title}
            </h2>
            {subtitle && (
              <p id={subtitleId} className="mt-0.5 truncate font-mono text-xs text-[#747474]">
                {subtitle}
              </p>
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded p-1 text-[#747474] transition hover:bg-[#191919] hover:text-[#F5F5F5]"
            aria-label="Close drawer"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>
        <div className="flex-1 overflow-y-auto p-6">{children}</div>
      </div>
    </div>
  );
}
