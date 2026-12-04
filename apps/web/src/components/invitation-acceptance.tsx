"use client";

import { useState } from "react";

export default function InvitationAcceptance({ token }: { token: string }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [accepted, setAccepted] = useState<{ name: string; slug: string } | null>(null);

  async function accept() {
    setBusy(true); setError("");
    try {
      const response = await fetch("/api/invitations/accept", {
        method: "POST", credentials: "same-origin",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ token })
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "Unable to accept invitation");
      setAccepted(data.organization);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to accept invitation");
    } finally { setBusy(false); }
  }

  if (accepted) return <div className="org-message success" role="status">You joined <strong>{accepted.name}</strong> ({accepted.slug}). <a href="/">Open your dashboard</a>.</div>;
  return <div className="invite-actions"><button className="org-submit" type="button" disabled={busy} onClick={() => void accept()}>{busy ? "Verifying invitation…" : "Accept invitation"}</button>{error && <p className="org-message error" role="alert">{error}</p>}<p className="invite-note">The invitation can only be accepted once, expires after seven days, and is valid only for its intended email address.</p></div>;
}
