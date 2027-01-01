import React, { useEffect, useRef, useState } from "react";

export interface IdentityProof {
  confirm_password: string;
  confirm_totp_code?: string;
}

interface Props {
  title: string;
  detail: string;
  submit: string;
  busy: boolean;
  problem: string | null;
  onConfirm: (proof: IdentityProof) => void;
  onClose: () => void;
}

export function ConfirmIdentity({ title, detail, submit, busy, problem, onConfirm, onClose }: Props) {
  const dialog = useRef<HTMLDialogElement>(null);
  const passwordInput = useRef<HTMLInputElement>(null);
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");

  useEffect(() => {
    const element = dialog.current;
    element?.showModal();
    return () => element?.close();
  }, []);
  useEffect(() => {
    if (problem) passwordInput.current?.focus();
  }, [problem]);

  return (
    <dialog ref={dialog} className="card mission-confirm" aria-labelledby="mission-confirm-title" aria-describedby="mission-confirm-detail" onCancel={(event) => { event.preventDefault(); if (!busy) onClose(); }}>
      <form onSubmit={(event) => { event.preventDefault(); if (!busy) onConfirm({ confirm_password: password, confirm_totp_code: code || undefined }); }}>
        <h2 id="mission-confirm-title">{title}</h2>
        <p id="mission-confirm-detail" className="mission-muted">{detail} Enter your password so a tool using this browser session cannot do it for you.</p>
        <label className="mission-field">
          Your password
          {/* "new-password" keeps password managers from filling it in, which would defeat the check. */}
          <input ref={passwordInput} className="input" type="password" autoComplete="new-password" required autoFocus value={password} aria-invalid={problem ? true : undefined} aria-describedby={problem ? "mission-confirm-problem" : undefined} onChange={(event) => setPassword(event.target.value)} />
        </label>
        <label className="mission-field">
          Authenticator code, if your account uses one
          <input className="input mono" inputMode="numeric" autoComplete="off" maxLength={6} value={code} onChange={(event) => setCode(event.target.value)} />
        </label>
        {problem && <p id="mission-confirm-problem" className="mission-note mission-error" role="alert">{problem}</p>}
        <div className="mission-actions">
          <button type="button" className="btn" disabled={busy} onClick={onClose}>Go back</button>
          <button type="submit" className="btn primary" disabled={busy || !password}>{busy ? "Checking…" : submit}</button>
        </div>
      </form>
    </dialog>
  );
}
