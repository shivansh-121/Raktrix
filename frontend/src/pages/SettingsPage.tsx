import { useEffect, useState } from "react";
import { Bell, Lock, Shield, Smartphone, User as UserIcon } from "lucide-react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardHeader } from "@/components/ui/Card";
import { Input } from "@/components/ui/Input";
import { useAuth } from "@/context/AuthContext";
import { useToast } from "@/context/ToastContext";
import { api } from "@/lib/api";
import {
  disablePushNotifications,
  enablePushNotifications,
  pushEnabled,
  pushSupported,
} from "@/lib/push";
import { formatUtcDate, ROLE_LABELS } from "@/lib/utils";
import type { HealthResponse } from "@/types/api";

export function SettingsPage({ health }: { health: HealthResponse | null }) {
  const { user, activeOrg, signOut, refreshProfile } = useAuth();
  const { pushToast } = useToast();
  const [pushBusy, setPushBusy] = useState(false);
  const [pushActive, setPushActive] = useState(false);
  const [installPrompt, setInstallPrompt] = useState<BeforeInstallPromptEvent | null>(null);
  const [twoFactorPassword, setTwoFactorPassword] = useState("");
  const [twoFactorBusy, setTwoFactorBusy] = useState(false);

  useEffect(() => {
    if (!activeOrg || !pushSupported()) return;
    void pushEnabled().then(setPushActive);
  }, [activeOrg]);

  useEffect(() => {
    const capturePrompt = (event: Event) => {
      event.preventDefault();
      setInstallPrompt(event as BeforeInstallPromptEvent);
    };
    window.addEventListener("beforeinstallprompt", capturePrompt);
    return () => window.removeEventListener("beforeinstallprompt", capturePrompt);
  }, []);

  const togglePush = async () => {
    if (!activeOrg) return;
    setPushBusy(true);
    try {
      if (pushActive) {
        await disablePushNotifications(activeOrg.id);
        setPushActive(false);
        pushToast({ kind: "info", title: "Phone notifications disabled" });
      } else {
        await enablePushNotifications(activeOrg.id);
        setPushActive(true);
        pushToast({ kind: "success", title: "Phone notifications enabled" });
      }
    } catch (error) {
      pushToast({
        kind: "error",
        title: error instanceof Error ? error.message : "Could not update notifications",
      });
    } finally {
      setPushBusy(false);
    }
  };

  const installApp = async () => {
    if (!installPrompt) return;
    await installPrompt.prompt();
    const choice = await installPrompt.userChoice;
    if (choice.outcome === "accepted") {
      setInstallPrompt(null);
      pushToast({ kind: "success", title: "Raktrix app installed" });
    }
  };

  const toggleTwoFactor = async () => {
    if (!user || !twoFactorPassword) return;
    const enabling = !user.two_factor_enabled;
    setTwoFactorBusy(true);
    try {
      await api.updateTwoFactor(enabling, twoFactorPassword);
      await refreshProfile();
      setTwoFactorPassword("");
      pushToast({
        kind: "success",
        title: enabling
          ? "Email two-factor authentication enabled"
          : "Email two-factor authentication disabled",
      });
    } catch (error) {
      pushToast({
        kind: "error",
        title: error instanceof Error ? error.message : "Could not update two-factor authentication",
      });
    } finally {
      setTwoFactorBusy(false);
    }
  };

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <UserIcon className="h-4 w-4 text-[#22E06A]" />
            <h2 className="text-sm font-semibold text-[#F5F5F5]">Identity & Session</h2>
          </div>
          <Badge tone={user?.is_active ? "resolved" : "critical"}>
            {user?.is_active ? "Active Account" : "Inactive"}
          </Badge>
        </CardHeader>
        <CardContent className="space-y-3 text-xs">
          <div className="flex justify-between">
            <span className="text-[#747474]">Full Name</span>
            <span className="text-[#F5F5F5]">{user?.full_name || "—"}</span>
          </div>
          <div className="flex justify-between">
            <span className="text-[#747474]">Email</span>
            <span className="font-mono text-[#F5F5F5]">{user?.email}</span>
          </div>
          <div className="flex justify-between gap-4">
            <span className="text-[#747474]">User UUID</span>
            <span className="truncate font-mono text-[#22E06A]">{user?.id}</span>
          </div>
          <div className="flex justify-between">
            <span className="text-[#747474]">Last Authenticated</span>
            <span className="font-mono text-[#A0A0A0]">
              {formatUtcDate(user?.last_login_at)}
            </span>
          </div>
          <div className="border-t border-[#2A2A2A] pt-3 flex justify-end">
            <Button variant="danger" size="sm" onClick={() => void signOut()}>
              Revoke Session & Sign Out
            </Button>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <Lock className="h-4 w-4 text-[#22E06A]" />
            <h2 className="text-sm font-semibold text-[#F5F5F5]">
              Email Two-Factor Authentication
            </h2>
          </div>
          <Badge tone={user?.two_factor_enabled ? "resolved" : "neutral"}>
            {user?.two_factor_enabled ? "2FA Enabled" : "2FA Disabled"}
          </Badge>
        </CardHeader>
        <CardContent className="space-y-4 text-xs">
          <p className="leading-5 text-[#A0A0A0]">
            Require a short-lived 6-digit code sent to your email after your password.
          </p>
          <Input
            type="password"
            placeholder="Confirm your current password"
            value={twoFactorPassword}
            onChange={(event) => setTwoFactorPassword(event.target.value)}
          />
          <Button
            size="sm"
            loading={twoFactorBusy}
            disabled={!twoFactorPassword}
            onClick={() => void toggleTwoFactor()}
          >
            {user?.two_factor_enabled ? "Disable Email 2FA" : "Enable Email 2FA"}
          </Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <Shield className="h-4 w-4 text-[#22E06A]" />
            <h2 className="text-sm font-semibold text-[#F5F5F5]">
              Control Plane Environment
            </h2>
          </div>
        </CardHeader>
        <CardContent className="space-y-3 text-xs">
          <div className="flex justify-between">
            <span className="text-[#747474]">Active Workspace</span>
            <span className="text-[#F5F5F5]">{activeOrg?.name || "None"}</span>
          </div>
          <div className="flex justify-between">
            <span className="text-[#747474]">Workspace Role</span>
            <span className="font-mono text-[#22E06A]">
              {activeOrg ? ROLE_LABELS[activeOrg.role] : "—"}
            </span>
          </div>
          <div className="flex justify-between">
            <span className="text-[#747474]">API Environment</span>
            <span className="font-mono text-[#A0A0A0]">
              {health?.environment || "unknown"}
            </span>
          </div>
          <div className="flex justify-between">
            <span className="text-[#747474]">Database Connectivity</span>
            <Badge tone={health?.database === "connected" ? "resolved" : "high"}>
              {health?.database || "checking"}
            </Badge>
          </div>
          <div className="flex justify-between">
            <span className="text-[#747474]">Redis Queue / Limiter</span>
            <Badge tone={health?.redis === "connected" ? "resolved" : "neutral"}>
              {health?.redis || "not_configured"}
            </Badge>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <Smartphone className="h-4 w-4 text-[#22E06A]" />
            <h2 className="text-sm font-semibold text-[#F5F5F5]">Mobile App & Alerts</h2>
          </div>
          <Badge tone={pushActive ? "resolved" : "neutral"}>
            {pushActive ? "Notifications On" : "Notifications Off"}
          </Badge>
        </CardHeader>
        <CardContent className="space-y-4 text-xs">
          <p className="leading-5 text-[#A0A0A0]">
            Install Raktrix as a mobile app and receive security alerts when the app is closed.
          </p>
          <div className="flex flex-wrap gap-2">
            <Button
              size="sm"
              loading={pushBusy}
              disabled={!activeOrg || !pushSupported()}
              onClick={() => void togglePush()}
            >
              <Bell className="h-3.5 w-3.5" />
              {pushActive ? "Disable Phone Alerts" : "Enable Phone Alerts"}
            </Button>
            {installPrompt && (
              <Button variant="secondary" size="sm" onClick={() => void installApp()}>
                <Smartphone className="h-3.5 w-3.5" />
                Install App
              </Button>
            )}
          </div>
          {!pushSupported() && (
            <p className="text-[#FF4D5A]">
              This browser does not support installable web push notifications.
            </p>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

interface BeforeInstallPromptEvent extends Event {
  prompt(): Promise<void>;
  userChoice: Promise<{ outcome: "accepted" | "dismissed" }>;
}
