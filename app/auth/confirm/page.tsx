"use client";

import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { emailFromAccessToken } from "@/lib/auth/token-email";
import { safeNextPath } from "@/lib/auth/redirect";
import { Loading } from "@/components/widgets";

type PendingSession = {
  next: string | null;
  accessToken: string | null;
  refreshToken: string | null;
  type: string | null;
  bind: string | null;
  error: string | null;
};

function readPendingSession(): { pending: PendingSession | null; error: string | null } {
  if (typeof window === "undefined") return { pending: null, error: null };
  try {
    const raw = sessionStorage.getItem("sscb_pending_session");
    if (!raw) return { pending: null, error: "That link expired or could not be verified. Request a new one." };
    const parsed = JSON.parse(raw) as PendingSession;
    if (!parsed.accessToken || !parsed.refreshToken) {
      return { pending: null, error: "That link expired or could not be verified. Request a new one." };
    }
    return { pending: parsed, error: null };
  } catch {
    return { pending: null, error: "That link expired or could not be verified. Request a new one." };
  }
}

export default function ConfirmAuthPage() {
  return (
    <Suspense fallback={<Loading label="Checking this sign-in…" />}>
      <ConfirmAuthPanel />
    </Suspense>
  );
}

function ConfirmAuthPanel() {
  const search = useSearchParams();
  const nextPath = safeNextPath(search.get("next"));
  const [pending, setPending] = useState<PendingSession | null>(null);
  const [email, setEmail] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [loaded, setLoaded] = useState(false);

  useEffect(() => {
    void Promise.resolve().then(() => {
      const result = readPendingSession();
      setPending(result.pending);
      setEmail(result.pending?.accessToken ? emailFromAccessToken(result.pending.accessToken) : null);
      setError(result.error);
      setLoaded(true);
    });
  }, []);

  async function confirm() {
    if (!pending) return;
    setBusy(true);
    setError(null);
    try {
      const response = await fetch("/auth/callback", {
        method: "POST",
        headers: { "content-type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify({ ...pending, next: pending.next ?? nextPath, confirmed: true }),
      });
      const data = (await response.json()) as { path?: unknown };
      const path = typeof data.path === "string" ? data.path : "";
      sessionStorage.removeItem("sscb_pending_session");
      window.location.replace(path.startsWith("/") && !path.startsWith("//") ? path : "/login?error=auth");
    } catch {
      setBusy(false);
      setError("That link expired or could not be verified. Request a new one.");
    }
  }

  function cancel() {
    sessionStorage.removeItem("sscb_pending_session");
    window.location.replace("/login");
  }

  if (!loaded) return <Loading label="Checking this sign-in…" />;

  return (
    <main className="auth">
      <section className="auth-card">
        <p className="micro">Security Service Catalog</p>
        <h1>Confirm this sign-in</h1>
        <p className="lede">
          {email
            ? `Continue only if you meant to sign in as ${email}.`
            : "Continue only if you started this sign-in from this browser or opened a link from your email."}
        </p>
        {error ? (
          <p className="field-error" role="alert">
            {error}
          </p>
        ) : null}
        <div className="auth-actions">
          <button type="button" className="btn btn-primary" disabled={!pending || busy} onClick={() => void confirm()}>
            Continue
          </button>
          <button type="button" className="btn btn-secondary" onClick={cancel}>
            Cancel
          </button>
        </div>
      </section>
    </main>
  );
}
