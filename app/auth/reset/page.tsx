"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState, type FormEvent } from "react";
import { passwordRecoveryReadyAction } from "@/app/actions/catalog";
import { useCatalog } from "@/components/catalog-provider";
import { PasswordField } from "@/components/password-field";
import { Loading } from "@/components/widgets";

export default function ResetPasswordPage() {
  const api = useCatalog();
  const router = useRouter();
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [localError, setLocalError] = useState<string | null>(null);
  const [recoveryReady, setRecoveryReady] = useState<boolean | null>(null);

  useEffect(() => {
    void passwordRecoveryReadyAction().then((ready) => setRecoveryReady(ready));
  }, []);

  if (!api.ready || recoveryReady === null) return <Loading label="Checking the reset link…" />;
  if (!recoveryReady) {
    return (
      <main className="auth">
        <section className="auth-card">
          <p className="micro">Security Service Catalog</p>
          <h1>Reset link required</h1>
          <p className="lede">Open the reset link from your email, then choose a new password. A signed-in session is not enough.</p>
        </section>
      </main>
    );
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    setLocalError(null);
    if (password !== confirm) {
      setLocalError("Those passwords do not match.");
      return;
    }
    try {
      await api.updatePassword(password);
      router.replace("/catalog");
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : "Could not update the password.");
    }
  }

  return (
    <main className="auth">
      <section className="auth-card">
        <p className="micro">Security Service Catalog</p>
        <h1>Choose a new password</h1>
        <p className="lede">Use at least 8 characters. You will go straight to the catalog after it is saved.</p>
        <form className="stack" onSubmit={(event) => void submit(event)}>
          <PasswordField
            id="password"
            label="New password"
            autoComplete="new-password"
            value={password}
            onChange={setPassword}
          />
          <PasswordField
            id="confirm"
            label="Confirm password"
            autoComplete="new-password"
            value={confirm}
            onChange={setConfirm}
          />
          {localError ? (
            <p className="field-error" role="alert">
              {localError}
            </p>
          ) : null}
          <button type="submit" className="btn btn-primary">
            Save password
          </button>
        </form>
      </section>
    </main>
  );
}
