"use client";

import { useEffect, useState } from "react";

type Organization = { id: string; name: string; slug: string; role: string };
type Member = { id: string; display_name: string | null; role: string; status: string; created_at: string };
const assignableRoles = ["admin", "operator", "member", "viewer"];

export default function OrganizationMembers() {
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [organizationId, setOrganizationId] = useState("");
  const [members, setMembers] = useState<Member[]>([]);
  const [viewerRole, setViewerRole] = useState("");
  const [email, setEmail] = useState("");
  const [inviteRole, setInviteRole] = useState("member");
  const [inviteToken, setInviteToken] = useState("");
  const [loading, setLoading] = useState(false);
  const [busyId, setBusyId] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const selected = organizations.find((item) => item.id === organizationId);
  const canManage = viewerRole === "owner" || viewerRole === "admin";

  useEffect(() => {
    let active = true;
    fetch("/api/organizations", { credentials: "same-origin", cache: "no-store" })
      .then(async (response) => {
        const data = await response.json();
        if (!response.ok) throw new Error(data.error || "Unable to load organizations");
        if (!active) return;
        const items = (data.organizations ?? []) as Organization[];
        setOrganizations(items);
        if (items.length) setOrganizationId(items[0].id);
      })
      .catch((cause) => { if (active) setError(cause instanceof Error ? cause.message : "Unable to load organizations"); });
    return () => { active = false; };
  }, []);

  async function loadMembers(id: string) {
    if (!id) return;
    setLoading(true); setError(""); setNotice(""); setInviteToken("");
    try {
      const response = await fetch(`/api/organizations/${id}/members`, { credentials: "same-origin", cache: "no-store" });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "Unable to load members");
      setMembers(data.members ?? []);
      setViewerRole(data.viewerRole ?? "");
    } catch (cause) {
      setMembers([]); setViewerRole("");
      setError(cause instanceof Error ? cause.message : "Unable to load members");
    } finally { setLoading(false); }
  }

  useEffect(() => { if (organizationId) void loadMembers(organizationId); }, [organizationId]);

  async function updateMember(member: Member, changes: { role?: string; status?: string }) {
    setBusyId(member.id); setError(""); setNotice("");
    try {
      const response = await fetch(`/api/organizations/${organizationId}/members/${member.id}`, {
        method: "PATCH", credentials: "same-origin",
        headers: { "content-type": "application/json" }, body: JSON.stringify(changes)
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "Membership update failed");
      setMembers((current) => current.map((item) => item.id === member.id ? { ...item, ...data.member } : item));
      setNotice("Membership updated and recorded in the organization audit log.");
    } catch (cause) { setError(cause instanceof Error ? cause.message : "Membership update failed"); }
    finally { setBusyId(""); }
  }

  async function createInvitation(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault(); setBusyId("invite"); setError(""); setNotice(""); setInviteToken("");
    try {
      const response = await fetch(`/api/organizations/${organizationId}/invitations`, {
        method: "POST", credentials: "same-origin",
        headers: { "content-type": "application/json" }, body: JSON.stringify({ email, role: inviteRole })
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "Invitation creation failed");
      setInviteToken(data.token);
      setEmail("");
      setNotice("Invitation record created. Email delivery is not configured; securely share this one-time token with the intended recipient.");
    } catch (cause) { setError(cause instanceof Error ? cause.message : "Invitation creation failed"); }
    finally { setBusyId(""); }
  }

  async function copyToken() {
    try {
      const acceptanceUrl = `${window.location.origin}/invite/accept?token=${encodeURIComponent(inviteToken)}`;
      await navigator.clipboard.writeText(acceptanceUrl);
      setNotice("Invitation link copied. Share it only with the intended recipient; it expires in seven days.");
    } catch { setError("Clipboard access was blocked. Copy the token manually and append it to /invite/accept?token= on this site."); }
  }

  return (
    <section className="org-members-panel" id="organization-members">
      <div className="org-members-heading">
        <div><span className="org-eyebrow">ACCESS CONTROL</span><h2>Members & invitations</h2><p>Manage membership within an organization you belong to.</p></div>
        <span className="org-count">{members.length} MEMBERS</span>
      </div>
      {organizations.length > 0 ? <label className="org-select-label">Organization
        <select value={organizationId} onChange={(event) => setOrganizationId(event.target.value)}>
          {organizations.map((item) => <option key={item.id} value={item.id}>{item.name} · {item.role}</option>)}
        </select>
      </label> : <p className="org-empty">Create or join an organization before managing members.</p>}
      {selected && <div className="org-members-content">
        <div className="org-member-list">
          <div className="org-subheading"><strong>Member directory</strong><span>{viewerRole ? `Your role: ${viewerRole}` : ""}</span></div>
          {loading ? <p className="org-empty">Loading members…</p> : members.length === 0 ? <p className="org-empty">No members are available.</p> : members.map((member) => (
            <article className="org-member-row" key={member.id}>
              <span className="org-avatar">{(member.display_name || "M").slice(0, 1).toUpperCase()}</span>
              <div className="org-member-name"><strong>{member.display_name || "Organization member"}</strong><small>{member.status}</small></div>
              {member.role === "owner" ? <span className="org-role">OWNER</span> : canManage ? <div className="org-member-actions">
                <select aria-label={`Role for ${member.display_name || "member"}`} value={member.role} disabled={busyId === member.id || (viewerRole === "admin" && member.role === "admin")} onChange={(event) => void updateMember(member, { role: event.target.value })}>
                  {assignableRoles.filter((role) => viewerRole === "owner" || role !== "admin").map((role) => <option key={role} value={role}>{role}</option>)}
                </select>
                <button type="button" className="org-action" disabled={busyId === member.id || (viewerRole === "admin" && member.role === "admin")} onClick={() => void updateMember(member, { status: member.status === "active" ? "suspended" : "active" })}>{member.status === "active" ? "Suspend" : "Reactivate"}</button>
              </div> : <span className="org-role">{member.role}</span>}
            </article>
          ))}
        </div>
        {canManage && <form className="org-invite-form" onSubmit={createInvitation}>
          <strong>Invite a member</strong>
          <label>Email address<input type="email" required maxLength={320} value={email} onChange={(event) => setEmail(event.target.value)} placeholder="person@example.com" /></label>
          <label>Organization role<select value={inviteRole} onChange={(event) => setInviteRole(event.target.value)}>{assignableRoles.filter((role) => viewerRole === "owner" || role !== "admin").map((role) => <option key={role} value={role}>{role}</option>)}</select></label>
          <button className="org-submit" type="submit" disabled={busyId === "invite"}>{busyId === "invite" ? "Creating invitation…" : "Create invitation"}</button>
          {inviteToken && <div className="org-token"><small>ONE-TIME INVITATION TOKEN · EXPIRES IN 7 DAYS</small><code>{inviteToken}</code><button type="button" className="org-action" onClick={() => void copyToken()}>Copy acceptance link</button></div>}
        </form>}
      </div>}
      {error && <p className="org-message error" role="alert">{error}</p>}
      {notice && <p className="org-message success" role="status">{notice}</p>}
    </section>
  );
}
