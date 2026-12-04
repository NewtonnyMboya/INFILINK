"use client";

import { FormEvent, useEffect, useState } from "react";

type Organization = {
  id: string;
  name: string;
  slug: string;
  status: string;
  role: string;
  created_at?: string;
};

export default function OrganizationOnboarding() {
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  async function refresh() {
    setLoading(true);
    try {
      const response = await fetch("/api/organizations", { credentials: "same-origin", cache: "no-store" });
      if (response.status === 401) {
        setError("Sign in with Keycloak to manage organizations.");
        return;
      }
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "Unable to load organizations");
      setOrganizations(data.organizations ?? []);
      setError("");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to load organizations");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { void refresh(); }, []);

  async function createOrganization(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaving(true);
    setError("");
    setNotice("");
    try {
      const response = await fetch("/api/organizations", {
        method: "POST",
        credentials: "same-origin",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ name, slug: slug.trim() || undefined })
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "Organization creation failed");
      setOrganizations((current) => [ { ...data.organization, role: "owner" }, ...current ]);
      setName("");
      setSlug("");
      setNotice("Organization created. Your account is its owner.");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Organization creation failed");
    } finally {
      setSaving(false);
    }
  }

  return (
    <section className="org-onboarding" id="organizations">
      <div className="org-onboarding-heading">
        <div><span className="org-eyebrow">TENANT WORKSPACES</span><h2>Your organizations</h2><p>Create a workspace and manage its membership separately.</p></div>
        <span className="org-count">{organizations.length} ACTIVE</span>
      </div>
      <div className="org-onboarding-grid">
        <form className="org-create-form" onSubmit={createOrganization}>
          <strong>Create an organization</strong>
          <label>Organization name<input value={name} onChange={(event) => setName(event.target.value)} minLength={2} maxLength={120} required placeholder="e.g. Acme Limited" /></label>
          <label>Workspace slug <small>Optional; generated from the name if left blank.</small><input value={slug} onChange={(event) => setSlug(event.target.value)} maxLength={63} pattern="[a-z0-9]+(-[a-z0-9]+)*" placeholder="acme-limited" /></label>
          <button className="org-submit" type="submit" disabled={saving}>{saving ? "Creating…" : "Create organization"}</button>
        </form>
        <div className="org-list">
          <strong>Available workspaces</strong>
          {loading ? <p className="org-empty">Loading organizations…</p> : organizations.length === 0 ? <p className="org-empty">No organizations yet. Create your first workspace to begin.</p> : organizations.map((organization) => (
            <article className="org-list-item" key={organization.id}>
              <span className="org-avatar">{organization.name.slice(0, 1).toUpperCase()}</span>
              <div><strong>{organization.name}</strong><small>{organization.slug} · {organization.status}</small></div>
              <span className="org-role">{organization.role}</span>
            </article>
          ))}
        </div>
      </div>
      {error && <p className="org-message error" role="alert">{error}</p>}
      {notice && <p className="org-message success" role="status">{notice}</p>}
    </section>
  );
}
