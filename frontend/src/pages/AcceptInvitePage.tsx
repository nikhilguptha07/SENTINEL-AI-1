import { useRef, useState } from "react";
import { CheckCircle2, MailCheck, ShieldAlert, UserPlus } from "lucide-react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { BrandMarkStatic } from "@/components/shared/BrandMarkStatic";
import { ThemeToggle } from "@/components/shared/ThemeToggle";
import {
  Alert,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui";
import { useSentinelStore } from "@/hooks/useSentinelStore";
import type { AcceptInvitationResponse } from "@/types/api";

export function AcceptInvitePage() {
  const { token = "" } = useParams<{ token: string }>();
  const navigate = useNavigate();
  const { user, authLoading, actionLoading, actionError, acceptInvitation, clearActionError } =
    useSentinelStore();

  const [accepted, setAccepted] = useState<AcceptInvitationResponse | null>(null);
  const [localError, setLocalError] = useState<string | null>(null);
  const submittingRef = useRef(false);

  const cleanedToken = token.trim();
  const encodedRedirect = encodeURIComponent(`/invite/${cleanedToken}`);
  const encodedInvite = encodeURIComponent(cleanedToken);

  const handleAccept = async () => {
    if (submittingRef.current || actionLoading) return;
    if (!cleanedToken || cleanedToken.length < 20) {
      setLocalError("Invitation link is invalid or incomplete.");
      return;
    }
    submittingRef.current = true;
    setLocalError(null);
    clearActionError();
    try {
      const res = await acceptInvitation(cleanedToken);
      if (res) {
        setAccepted(res);
        // Strip plaintext invite token from browser address bar / session history once consumed.
        if (typeof window !== "undefined" && window.history?.replaceState) {
          window.history.replaceState({}, "", "/invite/accepted");
        }
      }
    } finally {
      submittingRef.current = false;
    }
  };

  return (
    <div className="min-h-screen bg-[var(--bg-canvas)] text-primary">
      <header className="flex items-center justify-between border-b border-[var(--border-subtle)] px-6 py-4">
        <Link to="/" className="flex items-center gap-2.5">
          <BrandMarkStatic showWordmark />
        </Link>
        <ThemeToggle />
      </header>

      <main className="mx-auto flex max-w-xl flex-col gap-5 px-4 py-12">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <UserPlus className="h-5 w-5 text-accent" aria-hidden="true" />
              <span>Organization Invitation</span>
            </CardTitle>
            <CardDescription>
              Accepting this invitation adds your verified account directly to the inviting
              organization without creating a new workspace.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {!cleanedToken || cleanedToken.length < 20 ? (
              <Alert variant="error" title="Invalid Invitation Link">
                <div className="flex items-center gap-2">
                  <ShieldAlert className="h-4 w-4 shrink-0" />
                  <span>This invitation link appears malformed or truncated.</span>
                </div>
              </Alert>
            ) : authLoading ? (
              <p className="text-sm text-secondary">Checking authentication session...</p>
            ) : accepted ? (
              <div className="space-y-4">
                <Alert variant="success" title="Invitation Accepted">
                  <div className="space-y-1 text-xs">
                    <p className="flex items-center gap-1.5 font-medium">
                      <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                      <span>
                        {accepted.replayed
                          ? "You already accepted this invitation and remain a member of "
                          : "You have joined "}
                        <strong>{accepted.organization_name || accepted.organization_id}</strong> as{" "}
                        <strong>{accepted.role}</strong>.
                      </span>
                    </p>
                    <p className="font-mono text-[11px] text-secondary">
                      Scoped Hindsight Bank: {accepted.hindsight_bank_id}
                    </p>
                  </div>
                </Alert>
                <div className="flex flex-wrap gap-2">
                  <Button onClick={() => navigate("/team", { replace: true })}>
                    Open Team & Access
                  </Button>
                  <Button variant="outline" onClick={() => navigate("/dashboard", { replace: true })}>
                    Go to Dashboard
                  </Button>
                </div>
              </div>
            ) : !user ? (
              <div className="space-y-4">
                <Alert variant="info" title="Sign In Required">
                  Sign in with the invited email address, or create a new account using that email.
                  New accounts created via this invite link join the existing organization directly.
                </Alert>
                <div className="flex flex-wrap gap-2">
                  <Button
                    onClick={() =>
                      navigate(`/auth?mode=signin&redirect=${encodedRedirect}&invite=${encodedInvite}`)
                    }
                  >
                    Sign In to Accept
                  </Button>
                  <Button
                    variant="outline"
                    onClick={() =>
                      navigate(`/auth?mode=signup&redirect=${encodedRedirect}&invite=${encodedInvite}`)
                    }
                  >
                    Create Account to Accept
                  </Button>
                </div>
              </div>
            ) : (
              <div className="space-y-4">
                <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3 text-xs">
                  <p className="flex items-center gap-2 text-primary">
                    <MailCheck className="h-4 w-4 text-accent" />
                    <span>
                      Signed in as <strong>{user.email}</strong>
                    </span>
                  </p>
                  <p className="mt-1 text-secondary">
                    The backend verifies that your email matches the invitation before granting
                    membership.
                  </p>
                </div>

                {localError || actionError ? (
                  <Alert variant="error" title="Could Not Accept Invitation">
                    <div className="space-y-2">
                      <p>{localError ?? actionError}</p>
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => navigate("/team")}
                      >
                        Go to Team & Access / Workspace Recovery
                      </Button>
                    </div>
                  </Alert>
                ) : null}

                <div className="flex flex-wrap gap-2">
                  <Button loading={actionLoading} onClick={() => void handleAccept()}>
                    Accept Invitation
                  </Button>
                  <Button variant="outline" onClick={() => navigate("/dashboard")}>
                    Cancel
                  </Button>
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      </main>
    </div>
  );
}
