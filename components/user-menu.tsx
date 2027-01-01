"use client";

import { AppLink } from "@/components/app-path";
import { useCallback, useLayoutEffect, useRef, useState, type CSSProperties, type FormEvent } from "react";
import { createPortal } from "react-dom";
import { accountMenuLabel, avatarInitials, fullName } from "@/lib/auth/profile";
import { roleLabel } from "@/lib/catalog/access";
import { placeAnchoredPanel } from "@/lib/catalog/popup-placement";
import { useCatalog } from "@/components/catalog-provider";
import { ProfileForm } from "@/components/profile-form";
import { PasswordField } from "@/components/password-field";
import { useDismiss } from "@/components/widgets";

export function UserMenu() {
  const api = useCatalog();
  const session = api.session;
  const [open, setOpen] = useState(false);
  const [draft, setDraft] = useState<{ firstName: string; lastName: string } | null>(null);
  const [currentPassword, setCurrentPassword] = useState("");
  const [nextPassword, setNextPassword] = useState("");
  const [passwordError, setPasswordError] = useState<string | null>(null);
  const [passwordNotice, setPasswordNotice] = useState<string | null>(null);
  const [panelStyle, setPanelStyle] = useState<CSSProperties>({});
  const buttonRef = useRef<HTMLButtonElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);
  const closeMenu = useCallback(() => {
    setOpen(false);
    setDraft(null);
  }, []);
  const ref = useDismiss(open, closeMenu, panelRef);

  useLayoutEffect(() => {
    if (!open) return;
    const place = () => {
      const node = buttonRef.current;
      if (!node) return;
      const rect = node.getBoundingClientRect();
      const placement = placeAnchoredPanel(
        { top: rect.top, left: rect.left, width: rect.width, height: rect.height },
        { width: window.innerWidth, height: window.innerHeight },
        320,
        "end",
      );
      setPanelStyle({
        top: placement.top,
        left: placement.left,
        width: placement.width,
        maxHeight: placement.maxHeight,
      });
    };
    place();
    window.addEventListener("resize", place);
    window.addEventListener("scroll", place, true);
    return () => {
      window.removeEventListener("resize", place);
      window.removeEventListener("scroll", place, true);
    };
  }, [open]);

  if (!session) return null;

  const shown = {
    email: session.email,
    firstName: draft ? draft.firstName : session.firstName,
    lastName: draft ? draft.lastName : session.lastName,
  };
  const role = api.role ? roleLabel(api.role) : "";
  const name = fullName(shown);
  const accessible = accountMenuLabel(shown, role);

  function onProfileInput(event: FormEvent<HTMLDivElement>) {
    const target = event.target;
    if (!(target instanceof HTMLInputElement)) return;
    if (target.name !== "firstName" && target.name !== "lastName") return;
    const form = target.form;
    if (!form) return;
    const firstField = form.elements.namedItem("firstName");
    const lastField = form.elements.namedItem("lastName");
    setDraft({
      firstName: firstField instanceof HTMLInputElement ? firstField.value : "",
      lastName: lastField instanceof HTMLInputElement ? lastField.value : "",
    });
  }

  return (
    <div className="user-menu" ref={ref}>
      <button
        ref={buttonRef}
        type="button"
        className="btn user-trigger"
        aria-expanded={open}
        aria-haspopup="dialog"
        aria-controls="account-menu"
        aria-label={accessible}
        title={accessible}
        onClick={() => {
          setOpen((value) => !value);
          setDraft(null);
        }}
      >
        {avatarInitials(shown)}
      </button>
      {open && typeof document !== "undefined"
        ? createPortal(
            <div
              id="account-menu"
              className="switcher-panel user-panel"
              ref={panelRef}
              role="dialog"
              aria-label="Profile"
              style={panelStyle}
            >
              <p className="micro">Profile</p>
              <div className="account-head">
                {name || role ? (
                  <div className="account-name-row">
                    {name ? <strong>{name}</strong> : null}
                    {role ? <span className="badge badge-neutral">{role}</span> : null}
                  </div>
                ) : null}
                <p className="hint">{session.email}</p>
              </div>
              {api.canAdmin ? (
                <AppLink href="/admin/owners" onClick={closeMenu}>
                  Service Owners
                </AppLink>
              ) : null}
              {api.role === "platform_owner" ? (
                <AppLink href="/admin/users" onClick={closeMenu}>
                  Site Admin
                </AppLink>
              ) : null}
              <div onInput={onProfileInput}>
                <ProfileForm
                  key={`${session.userId}:${session.firstName ?? ""}:${session.lastName ?? ""}:${session.company ?? ""}`}
                  idPrefix="account"
                  initial={{
                    firstName: session.firstName ?? "",
                    lastName: session.lastName ?? "",
                    company: session.company ?? "",
                  }}
                  submitLabel="Save profile"
                  onSubmit={async (profile) => {
                    await api.saveProfile(profile);
                    closeMenu();
                  }}
                />
              </div>
              <form
                className="stack"
                onSubmit={(event) => {
                  event.preventDefault();
                  setPasswordError(null);
                  setPasswordNotice(null);
                  void api
                    .changePassword(currentPassword, nextPassword)
                    .then(() => {
                      setCurrentPassword("");
                      setNextPassword("");
                      setPasswordNotice("Password updated.");
                    })
                    .catch((error: unknown) => {
                      setPasswordError(error instanceof Error ? error.message : "Could not update the password.");
                    });
                }}
              >
                <p className="micro">Change password</p>
                <PasswordField
                  id="account-current-password"
                  label="Current password"
                  autoComplete="current-password"
                  required
                  value={currentPassword}
                  onChange={setCurrentPassword}
                />
                <PasswordField
                  id="account-new-password"
                  label="New password"
                  autoComplete="new-password"
                  required
                  value={nextPassword}
                  onChange={setNextPassword}
                />
                {passwordError ? (
                  <p className="field-error" role="alert">
                    {passwordError}
                  </p>
                ) : null}
                {passwordNotice ? (
                  <p className="hint" role="status">
                    {passwordNotice}
                  </p>
                ) : null}
                <button type="submit" className="btn btn-secondary">
                  Update password
                </button>
              </form>
            </div>,
            document.body,
          )
        : null}
    </div>
  );
}
