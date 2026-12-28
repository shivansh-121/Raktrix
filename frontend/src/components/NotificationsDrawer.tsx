import { useCallback, useEffect, useState } from "react";
import { Bell, CheckCheck, ScrollText } from "lucide-react";
import { Badge, type BadgeTone } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Drawer } from "@/components/ui/Drawer";
import { useAuth } from "@/context/AuthContext";
import { useToast } from "@/context/ToastContext";
import { ApiError, api } from "@/lib/api";
import { canViewAuditLogs, formatRelativeTime } from "@/lib/utils";
import type { NotificationItem } from "@/types/api";

interface NotificationsDrawerProps {
  open: boolean;
  onClose: () => void;
  onOpenAuditLogs: () => void;
  onUpdated: () => void;
}

const SEV_TONE: Record<string, BadgeTone> = {
  critical: "critical",
  high: "high",
  medium: "medium",
  low: "low",
};

export function NotificationsDrawer({
  open,
  onClose,
  onOpenAuditLogs,
  onUpdated,
}: NotificationsDrawerProps) {
  const { activeOrg } = useAuth();
  const { pushToast } = useToast();
  const [items, setItems] = useState<NotificationItem[]>([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const [loading, setLoading] = useState(false);

  const loadNotifications = useCallback(async () => {
    if (!activeOrg || !open) return;
    setLoading(true);
    try {
      const data = await api.listNotifications(activeOrg.id);
      setItems(data.items);
      setUnreadCount(data.unread_count);
    } catch {
      // Ignore silent background load error
    } finally {
      setLoading(false);
    }
  }, [activeOrg, open]);

  useEffect(() => {
    void loadNotifications();
  }, [loadNotifications]);

  const handleMarkRead = async (item: NotificationItem) => {
    if (!activeOrg) return;
    try {
      const updated = await api.markNotificationRead(activeOrg.id, item.id);
      setItems((prev) => prev.map((n) => (n.id === updated.id ? updated : n)));
      setUnreadCount((c) => Math.max(0, c - 1));
      onUpdated();
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Could not mark notification as read",
        description: err instanceof ApiError ? err.message : undefined,
      });
    }
  };

  return (
    <Drawer
      open={open}
      onClose={onClose}
      title="Security Notifications & Alerts"
      subtitle={`${unreadCount} unread policy/security alert(s)`}
    >
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <span className="flex items-center gap-1.5 text-xs text-[#A0A0A0]">
            <Bell className="h-3.5 w-3.5 text-[#22E06A]" />
            Workspace Alert Feed
          </span>
          {canViewAuditLogs(activeOrg?.role) && (
            <Button
              size="sm"
              variant="secondary"
              onClick={() => {
                onClose();
                onOpenAuditLogs();
              }}
            >
              <ScrollText className="h-3.5 w-3.5" />
              View Audit Logs
            </Button>
          )}
        </div>

        {loading ? (
          <p className="py-8 text-center text-xs text-[#747474]">Loading alerts...</p>
        ) : items.length === 0 ? (
          <div className="rounded-md border border-[#2A2A2A] bg-[#111111] p-6 text-center text-xs text-[#A0A0A0]">
            No security notifications yet. Evaluate deterministic policies in Security Policies
            or inspect Audit Logs for denied access attempts.
          </div>
        ) : (
          <div className="space-y-2.5">
            {items.map((item) => (
              <div
                key={item.id}
                className={`rounded-md border p-3.5 text-xs ${
                  item.is_read
                    ? "border-[#2A2A2A] bg-[#111111]/60 opacity-75"
                    : "border-[#2A2A2A] bg-[#191919]"
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <Badge tone={SEV_TONE[item.severity] || "neutral"}>
                        {item.severity.toUpperCase()}
                      </Badge>
                      <span className="font-mono text-[10px] text-[#747474]">
                        {formatRelativeTime(item.created_at)}
                      </span>
                    </div>
                    <p className="font-semibold text-[#F5F5F5]">{item.title}</p>
                    <p className="text-[#A0A0A0]">{item.message}</p>
                  </div>
                  {!item.is_read && (
                    <button
                      type="button"
                      onClick={() => void handleMarkRead(item)}
                      className="shrink-0 rounded p-1 text-[#22E06A] hover:bg-[#111111] cursor-pointer"
                      title="Mark as read"
                    >
                      <CheckCheck className="h-4 w-4" />
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </Drawer>
  );
}
