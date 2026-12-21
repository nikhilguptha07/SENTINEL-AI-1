import { useEffect, useRef, useState, type FormEvent } from "react";
import { ArrowLeft, CheckCircle2, Lock, Shield, ShieldAlert, Sparkles } from "lucide-react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { SecureGatewayCanvas, type GatewayAuthState } from "@/animations/gateway/SecureGatewayCanvas";
import { AdaptiveCanvas } from "@/components/shared/AdaptiveCanvas";
import { BrandMarkStatic } from "@/components/shared/BrandMarkStatic";
import { StatusIndicator } from "@/components/shared/StatusIndicator";
import { ThemeToggle } from "@/components/shared/ThemeToggle";
import { Alert, Badge, Button, Card, CardContent, CardDescription, CardHeader, CardTitle, Input } from "@/components/ui";
import { useSentinelStore } from "@/hooks/useSentinelStore";
import {
  getPublicConfigSummary,
  isDemoAuthAllowed,
  sanitizeRedirectPath,
} from "@/lib/supabase";
import { soundEngine } from "@/services/soundEngine";

const STATE_LABELS: Record<GatewayAuthState, { label: string; tone: "online" | "warning" | "critical" | "offline" }> = {
  idle: { label: "Vault doors locked", tone: "offline" },
  focus: { label: "Credentials focused", tone: "offline" },
  submitting: { label: "Submitting session request", tone: "warning" },
  verifying: { label: "Verifying Supabase identity", tone: "warning" },
  two_factor_unavailable: { label: "2FA backend verification pending", tone: "warning" },
  success: { label: "Vault unlocked · Authenticated", tone: "online" },
  failed: { label: "Authentication denied", tone: "critical" },
  expired: { label: "Session expired", tone: "critical" },
};

function GatewayFallback2D({ authState }: { authState: GatewayAuthState }) {
  const unlocked = authState === "success";
  const failed = authState === "failed" || authState === "expired";
  return (
    <div className="flex h-full w-full flex-col items-center justify-center gap-4 p-6 text-center">
      <div
        className={`flex h-20 w-20 items-center justify-center rounded-2xl border ${
          unlocked
            ? "border-emerald-500/45 bg-emerald-500/10 text-emerald-400"
            : failed
              ? "border-rose-500/45 bg-rose-500/10 text-rose-400"
              : "border-[#30333A] bg-[#202228] text-[#818CF8]"
        }`}
      >
        {unlocked ? <Shield className="h-9 w-9" /> : failed ? <ShieldAlert className="h-9 w-9" /> : <Lock className="h-9 w-9" />}
      </div>
      <div className="space-y-1">
        <p className="font-mono text-xs uppercase tracking-wider text-[#B8BEC9]">
          {STATE_LABELS[authState].label}
        </p>
        <p className="text-xs text-secondary">
          Real-time vault doors animate during credential verification.
        </p>
      </div>
    </div>
  );
}

/**
 * Standalone Vault Portal (`/auth`) rendered cleanly outside the Operations Console `<AppShell>`.
 * Never exposes navigation sidebars or internal telemetry to unauthenticated visitors.
 */
export function AuthPage() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const redirectTarget = sanitizeRedirectPath(searchParams.get("redirect"), "/dashboard");
  const initialInviteToken = searchParams.get("invite")?.trim() || undefined;
  const [inviteTokenParam] = useState<string | undefined>(initialInviteToken);
  const initialMode = searchParams.get("mode") === "signup" ? "signup" : "signin";
  const { user, signInWithEmail, signUpWithEmail, continueInDemoMode, signOut, authError, sessionExpired } =
    useSentinelStore();

  // Remove plaintext invite token from URL query string immediately after capturing it in memory.
  useEffect(() => {
    if (typeof window === "undefined" || !window.history?.replaceState) return;
    const params = new URLSearchParams(window.location.search);
    if (params.has("invite")) {
      params.delete("invite");
      const query = params.toString();
      window.history.replaceState({}, "", `${window.location.pathname}${query ? `?${query}` : ""}`);
    }
  }, []);

  const isExpiredRedirect = searchParams.get("reason") === "session_expired" || sessionExpired;
  const [mode, setMode] = useState<"signin" | "signup">(initialMode);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [organizationName, setOrganizationName] = useState("");
  const [role, setRole] = useState<"Security Analyst" | "Admin">("Security Analyst");
  const [authState, setAuthState] = useState<GatewayAuthState>(
    user ? "success" : isExpiredRedirect ? "expired" : "idle",
  );
  const [localError, setLocalError] = useState<string | null>(null);
  const navTimerRef = useRef<number | null>(null);
  const demoVerifyTimerRef = useRef<number | null>(null);
  const submittingRef = useRef(false);

  const publicConfig = getPublicConfigSummary();
  const demoAuthAllowed = isDemoAuthAllowed();

  useEffect(() => {
    return () => {
      if (navTimerRef.current) window.clearTimeout(navTimerRef.current);
      if (demoVerifyTimerRef.current) window.clearTimeout(demoVerifyTimerRef.current);
    };
  }, []);

  useEffect(() => {
    if (user && (authState === "idle" || authState === "expired")) {
      setAuthState("success");
    } else if (!user && authState === "success") {
      setAuthState(isExpiredRedirect ? "expired" : "idle");
    } else if (!user && isExpiredRedirect && authState === "idle") {
      setAuthState("expired");
    }
  }, [authState, isExpiredRedirect, user]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (submittingRef.current || authState === "submitting" || authState === "verifying") {
      return;
    }
    setLocalError(null);
    if (!email.trim() || !password) {
      setLocalError("Email and password are required.");
      setAuthState("failed");
      soundEngine.play("authFailure");
      return;
    }

    submittingRef.current = true;
    setAuthState("submitting");
    const timer = window.setTimeout(() => setAuthState("verifying"), 140);
    try {
      const ok =
        mode === "signin"
          ? await signInWithEmail(email.trim(), password)
          : await signUpWithEmail(
              email.trim(),
              password,
              fullName.trim() || "Operator",
              inviteTokenParam ? undefined : organizationName.trim() || undefined,
              undefined,
              inviteTokenParam,
            );
      window.clearTimeout(timer);

      if (ok) {
        setAuthState("success");
        soundEngine.play("authSuccess");
        navTimerRef.current = window.setTimeout(
          () => navigate(redirectTarget, { replace: true }),
          950,
        );
      } else {
        setAuthState("failed");
        soundEngine.play("authFailure");
      }
    } finally {
      window.clearTimeout(timer);
      submittingRef.current = false;
    }
  };

  const handleDemoAccess = () => {
    if (submittingRef.current || authState === "verifying") return;
    submittingRef.current = true;
    setLocalError(null);
    setAuthState("verifying");
    const demoEmail =
      role === "Admin"
        ? "admin.ops@sentinel-ai.local"
        : "analyst.ops@sentinel-ai.local";
    const ok = continueInDemoMode(demoEmail, role);
    if (!ok) {
      submittingRef.current = false;
      setAuthState("failed");
      soundEngine.play("authFailure");
      return;
    }
    demoVerifyTimerRef.current = window.setTimeout(() => {
      setAuthState("success");
      soundEngine.play("authSuccess");
      navTimerRef.current = window.setTimeout(() => {
        submittingRef.current = false;
        navigate(redirectTarget, { replace: true });
      }, 750);
    }, 320);
  };

  return (
    <div className="min-h-screen bg-[var(--bg-canvas)] text-primary">
      {/* Standalone Top Header — no console sidebar */}
      <header className="border-b border-[var(--border-subtle)] bg-[var(--bg-secondary)]">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between px-4 sm:px-6">
          <Link to="/" className="flex items-center gap-3 focus-visible:outline-none">
            <BrandMarkStatic size="sm" showWordmark />
          </Link>
          <div className="flex items-center gap-2.5">
            <ThemeToggle />
            <Link
              to="/"
              className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5 text-xs font-medium text-secondary hover:text-primary"
            >
              <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Overview</span>
            </Link>
          </div>
        </div>
      </header>

      <main className="mx-auto grid max-w-6xl items-center gap-8 px-4 py-10 sm:px-6 lg:grid-cols-12 lg:py-16">
        {/* Left: Mechanical Chevron Vault Doors (Blender secure_gateway.glb) */}
        <div className="lg:col-span-6">
          <div className="overflow-hidden rounded-xl border border-[var(--border-subtle)] bg-[#0E1014]">
            <div className="flex items-center justify-between border-b border-[#252830] px-4 py-3">
              <span className="font-mono text-xs text-[#B8BEC9]">
                SENTINEL Secure Gateway
              </span>
              <StatusIndicator
                tone={STATE_LABELS[authState].tone}
                label={STATE_LABELS[authState].label}
              />
            </div>

            <div className="h-[340px] w-full sm:h-[420px]">
              <AdaptiveCanvas
                fallback={<GatewayFallback2D authState={authState} />}
                cameraPosition={[0, 0.05, 5.45]}
                fov={40}
                ariaLabel="Interactive 3D SENTINEL Vault Gateway Doors"
                loadingLabel="Loading Titanium Bulkhead Doors..."
              >
                <SecureGatewayCanvas authState={authState} />
              </AdaptiveCanvas>
            </div>

            <div className="flex items-center justify-between border-t border-[#252830] px-4 py-2.5 font-mono text-[11px] text-[#858B97]">
              <span>Supabase Public Auth</span>
              <span>
                {publicConfig.supabaseConfigured
                  ? "Connected"
                  : demoAuthAllowed
                    ? "Local Development Mode"
                    : "Configuration Required"}
              </span>
            </div>
          </div>
        </div>

        {/* Right: Clean Matte Auth Surface */}
        <div className="lg:col-span-6">
          <Card className="mx-auto max-w-md border-[var(--border-subtle)] bg-[var(--bg-surface)]">
            <CardHeader className="space-y-2 pb-4">
              <div className="flex items-center justify-between">
                <CardTitle className="font-display text-2xl font-semibold text-primary">
                  {mode === "signin" ? "Sign in to SENTINEL" : "Create operator account"}
                </CardTitle>
                <Badge variant={user ? "emerald" : "neutral"}>
                  {user ? "Active Session" : "Locked"}
                </Badge>
              </div>
              <CardDescription className="text-sm text-secondary">
                Operator Identity Verification — access incident investigation, Hindsight memory
                comparisons, and response approvals.
              </CardDescription>
            </CardHeader>

            <CardContent className="space-y-5">
              {user ? (
                <div className="space-y-4 rounded-lg border border-emerald-500/35 bg-emerald-500/10 p-4 text-xs">
                  <div className="flex items-center gap-2 font-medium text-emerald-700 dark:text-emerald-300">
                    <CheckCircle2 className="h-4 w-4 shrink-0" />
                    <span>Signed in as {user.email}</span>
                  </div>
                  <p className="font-mono text-[11px] text-secondary">
                    Organization:{" "}
                    {user.organizationId
                      ? user.organizationName
                      : "No verified organization membership"}{" "}
                    · Mode: {user.authSource}
                  </p>
                  <div className="flex flex-wrap gap-2">
                    <Button size="sm" onClick={() => navigate(redirectTarget)}>
                      Open console
                    </Button>
                    <Button size="sm" variant="outline" onClick={() => void signOut()}>
                      Sign out
                    </Button>
                  </div>
                </div>
              ) : null}

              <div className="grid grid-cols-2 gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-secondary)] p-1">
                <button
                  type="button"
                  onClick={() => setMode("signin")}
                  className={`rounded-md py-1.5 text-xs font-medium transition-colors ${
                    mode === "signin"
                      ? "bg-[var(--bg-surface)] text-primary shadow-sm"
                      : "text-secondary hover:text-primary"
                  }`}
                >
                  Sign In
                </button>
                <button
                  type="button"
                  onClick={() => setMode("signup")}
                  className={`rounded-md py-1.5 text-xs font-medium transition-colors ${
                    mode === "signup"
                      ? "bg-[var(--bg-surface)] text-primary shadow-sm"
                      : "text-secondary hover:text-primary"
                  }`}
                >
                  Create Account
                </button>
              </div>

              {localError || authError ? (
                <Alert variant="error" title="Authentication Failed">
                  {localError ?? authError}
                </Alert>
              ) : null}

              <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
                <div className="space-y-1.5">
                  <label htmlFor="auth-email" className="text-xs font-medium text-secondary">
                    Work email
                  </label>
                  <Input
                    id="auth-email"
                    type="email"
                    autoComplete="email"
                    placeholder="sre@organization.io"
                    value={email}
                    onFocus={() => setAuthState("focus")}
                    onChange={(e) => setEmail(e.target.value)}
                  />
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="auth-password" className="text-xs font-medium text-secondary">
                    Password
                  </label>
                  <Input
                    id="auth-password"
                    type="password"
                    autoComplete={mode === "signin" ? "current-password" : "new-password"}
                    placeholder="Enter your password"
                    value={password}
                    onFocus={() => setAuthState("focus")}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                </div>

                {mode === "signup" ? (
                  <>
                    <div className="space-y-1.5">
                      <label htmlFor="auth-fullname" className="text-xs font-medium text-secondary">
                        Full name
                      </label>
                      <Input
                        id="auth-fullname"
                        value={fullName}
                        onChange={(e) => setFullName(e.target.value)}
                        placeholder="Elena Vance"
                      />
                    </div>
                    {inviteTokenParam ? (
                      <Alert variant="info" title="Joining Invited Organization">
                        Creating your account with the invited email will join the existing
                        organization without creating a separate workspace.
                      </Alert>
                    ) : (
                      <div className="space-y-1.5">
                        <label
                          htmlFor="auth-organization"
                          className="text-xs font-medium text-secondary"
                        >
                          Organization name (optional)
                        </label>
                        <Input
                          id="auth-organization"
                          value={organizationName}
                          onChange={(e) => setOrganizationName(e.target.value)}
                          placeholder="Leave blank for personal workspace"
                        />
                      </div>
                    )}
                  </>
                ) : null}

                <Button
                  type="submit"
                  className="w-full"
                  size="lg"
                  disabled={authState === "submitting" || authState === "verifying"}
                >
                  {authState === "submitting" || authState === "verifying"
                    ? "Verifying..."
                    : mode === "signin"
                      ? "Authenticate"
                      : "Create Operator Account"}
                </Button>
              </form>

              {demoAuthAllowed ? (
                <div className="space-y-3 border-t border-[var(--border-subtle)] pt-4">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-medium text-secondary">Local Demo Access (Explicit Mock)</span>
                    <div className="flex gap-1">
                      {(["Security Analyst", "Admin"] as const).map((r) => (
                        <button
                          key={r}
                          type="button"
                          onClick={() => setRole(r)}
                          className={`rounded px-2 py-0.5 text-[11px] font-medium ${
                            role === r
                              ? "bg-[var(--accent-primary)]/15 text-[var(--accent-primary)]"
                              : "text-muted hover:text-primary"
                          }`}
                        >
                          {r === "Security Analyst" ? "Analyst" : "Admin"}
                        </button>
                      ))}
                    </div>
                  </div>
                  <Button
                    type="button"
                    variant="outline"
                    className="w-full"
                    onClick={handleDemoAccess}
                  >
                    <Sparkles className="h-3.5 w-3.5 text-accent" aria-hidden="true" />
                    <span>Continue in Local Demo Mode ({role})</span>
                  </Button>
                </div>
              ) : null}
            </CardContent>
          </Card>
        </div>
      </main>
    </div>
  );
}
