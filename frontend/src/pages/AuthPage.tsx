import { useEffect, useState, type FormEvent } from "react";
import { Lock, Mail, ShieldCheck, User as UserIcon } from "lucide-react";
import { Button } from "@/components/ui/Button";
import { Card, CardContent } from "@/components/ui/Card";
import { Input } from "@/components/ui/Input";
import { useAuth } from "@/context/AuthContext";
import { useToast } from "@/context/ToastContext";
import { ApiError, api } from "@/lib/api";
import type { PasswordEvaluation } from "@/types/api";

const STRENGTH_COLORS: Record<string, string> = {
  weak: "#FF4D5A",
  fair: "#F5A524",
  good: "#22D3EE",
  strong: "#22E06A",
};

export function AuthPage() {
  const { signIn, registerAndSignIn, verifyTwoFactor } = useAuth();
  const { pushToast } = useToast();

  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [challengeId, setChallengeId] = useState<string | null>(null);
  const [otpCode, setOtpCode] = useState("");
  const [passwordEval, setPasswordEval] = useState<PasswordEvaluation | null>(null);

  useEffect(() => {
    if (mode !== "register" || !password) {
      setPasswordEval(null);
      return;
    }
    let cancelled = false;
    const timer = window.setTimeout(() => {
      void api
        .evaluatePassword(password)
        .then((result) => {
          if (!cancelled) setPasswordEval(result);
        })
        .catch(() => {
          if (!cancelled) setPasswordEval(null);
        });
    }, 250);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [mode, password]);

  const resetChallenge = () => {
    setChallengeId(null);
    setOtpCode("");
    setError(null);
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      if (challengeId) {
        await verifyTwoFactor(challengeId, otpCode);
        pushToast({ kind: "success", title: "Two-factor authentication verified" });
      } else if (mode === "login") {
        const pendingChallenge = await signIn(email, password);
        if (pendingChallenge) {
          setChallengeId(pendingChallenge);
          setOtpCode("");
          pushToast({
            kind: "info",
            title: "Verification code sent",
            description: "Enter the 6-digit code sent to your email.",
          });
          return;
        }
        pushToast({ kind: "success", title: "Authenticated to Raktrix Control Plane" });
      } else {
        await registerAndSignIn({
          email,
          password,
          full_name: fullName.trim() || undefined,
        });
        pushToast({ kind: "success", title: "Account created and signed in" });
      }
    } catch (err) {
      const msg =
        err instanceof ApiError
          ? err.message
          : "Unable to complete authentication request";
      setError(msg);
    } finally {
      setSubmitting(false);
    }
  };

  const handleResendCode = async () => {
    setError(null);
    setSubmitting(true);
    try {
      const pendingChallenge = await signIn(email, password);
      if (pendingChallenge) {
        setChallengeId(pendingChallenge);
        setOtpCode("");
        pushToast({ kind: "info", title: "A new verification code was sent" });
      } else {
        pushToast({ kind: "success", title: "Authenticated to Raktrix Control Plane" });
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Unable to resend verification code");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="relative flex min-h-screen items-center justify-center bg-[#050505] px-4 py-12">
      <div
        className="pointer-events-none absolute inset-0 opacity-[0.04]"
        style={{
          backgroundImage:
            "linear-gradient(#22E06A 1px, transparent 1px), linear-gradient(90deg, #22E06A 1px, transparent 1px)",
          backgroundSize: "40px 40px",
        }}
      />

      <div className="relative w-full max-w-md space-y-6">
        <div className="flex flex-col items-center text-center">
          <div className="mb-4 flex h-11 w-11 items-center justify-center rounded-lg border border-[#22E06A]/35 bg-[#111111]">
            <ShieldCheck className="h-5 w-5 text-[#22E06A]" />
          </div>
          <h1 className="text-xl font-semibold tracking-tight text-[#F5F5F5]">
            Raktrix Security Command Center
          </h1>
          <p className="mt-1.5 text-sm text-[#A0A0A0]">
            Unified control plane for repositories, databases, APIs, and AI agents.
          </p>
        </div>

        <Card>
          <CardContent className="space-y-5">
            <div className="grid grid-cols-2 rounded-md border border-[#2A2A2A] bg-[#0A0A0A] p-1">
              <button
                type="button"
                onClick={() => {
                  resetChallenge();
                  setMode("login");
                }}
                className={`rounded py-1.5 text-xs font-medium transition cursor-pointer ${
                  mode === "login"
                    ? "bg-[#191919] text-[#F5F5F5]"
                    : "text-[#A0A0A0] hover:text-[#F5F5F5]"
                }`}
              >
                Sign In
              </button>
              <button
                type="button"
                onClick={() => {
                  resetChallenge();
                  setMode("register");
                }}
                className={`rounded py-1.5 text-xs font-medium transition cursor-pointer ${
                  mode === "register"
                    ? "bg-[#191919] text-[#F5F5F5]"
                    : "text-[#A0A0A0] hover:text-[#F5F5F5]"
                }`}
              >
                Create Account
              </button>
            </div>

            {error && (
              <div className="rounded-md border border-[#FF4D5A]/40 bg-[#FF4D5A]/10 px-3 py-2.5 text-xs text-[#FF4D5A]">
                {error}
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-4">
              {challengeId && (
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-[#A0A0A0]">
                    Email Verification Code
                  </label>
                  <Input
                    type="text"
                    inputMode="numeric"
                    pattern="[0-9]{6}"
                    maxLength={6}
                    required
                    autoComplete="one-time-code"
                    placeholder="000000"
                    value={otpCode}
                    onChange={(e) => setOtpCode(e.target.value.replace(/\D/g, ""))}
                  />
                  <p className="text-[11px] text-[#747474]">
                    Enter the 6-digit code sent to {email}.
                  </p>
                </div>
              )}

              {mode === "register" && !challengeId && (
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-[#A0A0A0]">
                    Full Name
                  </label>
                  <div className="relative">
                    <UserIcon className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-[#747474]" />
                    <Input
                      type="text"
                      placeholder="Alex Mercer"
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      className="pl-9"
                    />
                  </div>
                </div>
              )}

              {!challengeId && (
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-[#A0A0A0]">
                    Work Email
                  </label>
                  <div className="relative">
                    <Mail className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-[#747474]" />
                    <Input
                      type="email"
                      required
                      placeholder="security@company.com"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      className="pl-9"
                    />
                  </div>
                </div>
              )}

              {!challengeId && (
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-[#A0A0A0]">
                    Password
                  </label>
                  <div className="relative">
                    <Lock className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-[#747474]" />
                    <Input
                      type="password"
                      required
                      minLength={mode === "register" ? 8 : undefined}
                      autoComplete={mode === "register" ? "new-password" : "current-password"}
                      placeholder="••••••••••••"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      className="pl-9"
                    />
                  </div>
                  {mode === "register" && (
                    <p className="text-[11px] text-[#747474]">
                      Minimum 8 characters with uppercase, lowercase, and numeric digit.
                    </p>
                  )}
                  {mode === "register" && passwordEval && (
                    <div className="space-y-1.5 pt-1" aria-live="polite">
                      <div className="flex items-center gap-1.5">
                        {Array.from({ length: passwordEval.max_score }).map((_, index) => (
                          <span
                            key={index}
                            className="h-1 flex-1 rounded-full transition-colors"
                            style={{
                              backgroundColor:
                                index < passwordEval.score
                                  ? STRENGTH_COLORS[passwordEval.label] || "#22E06A"
                                  : "#2A2A2A",
                            }}
                          />
                        ))}
                        <span
                          className="ml-1 w-12 text-right text-[10px] font-semibold uppercase tracking-wide"
                          style={{
                            color: STRENGTH_COLORS[passwordEval.label] || "#A0A0A0",
                          }}
                        >
                          {passwordEval.label}
                        </span>
                      </div>
                      {passwordEval.suggestions.length > 0 && (
                        <p className="text-[11px] text-[#747474]">
                          {passwordEval.suggestions.slice(0, 2).join(" · ")}
                        </p>
                      )}
                    </div>
                  )}
                </div>
              )}

              <Button
                type="submit"
                loading={submitting}
                className="w-full"
                size="lg"
              >
                {challengeId
                  ? "Verify & Sign In"
                  : mode === "login"
                    ? "Sign In to Command Center"
                    : "Create Account"}
              </Button>
              {challengeId && (
                <div className="flex items-center justify-between gap-3 text-[11px]">
                  <button
                    type="button"
                    disabled={submitting}
                    onClick={() => void handleResendCode()}
                    className="text-[#747474] transition hover:text-[#F5F5F5] disabled:opacity-50 cursor-pointer"
                  >
                    Resend code
                  </button>
                  <button
                    type="button"
                    onClick={resetChallenge}
                    className="text-[#747474] transition hover:text-[#F5F5F5] cursor-pointer"
                  >
                    Use a different account
                  </button>
                </div>
              )}
            </form>
          </CardContent>
        </Card>

        <p className="text-center font-mono text-[11px] text-[#747474]">
          Argon2id • Rotating JWT Sessions • Email 2FA • Tenant RBAC
        </p>
      </div>
    </div>
  );
}
