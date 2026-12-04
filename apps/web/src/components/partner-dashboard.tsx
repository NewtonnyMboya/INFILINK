"use client";

import { useCallback, useEffect, useState } from "react";

type Partner = { partner_id: string; display_name: string; status: string; created_at: string; revoked_at?: string | null };
type Peer = { gateway_id: string; display_name: string; status: string; created_at: string; updated_at?: string };
type AuditEvent = { id: number; partner_id?: string | null; event_type: string; outcome: string; detail: string; created_at: string };
type Destination = { destination_key: string; allowed_message_types: string[]; enabled: boolean | number; updated_at?: string };
type IssuedCredential = { label: string; token: string; warning: string };
type Tab = "partners" | "federation" | "audit";

async function api<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, { ...init, cache: "no-store", headers: { ...(init?.body ? { "content-type": "application/json" } : {}), ...init?.headers } });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.detail || body.error || `Request failed (${response.status})`);
  return body as T;
}

export default function PartnerDashboard() {
  const [tab, setTab] = useState<Tab>("partners");
  const [partners, setPartners] = useState<Partner[]>([]);
  const [peers, setPeers] = useState<Peer[]>([]);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [selected, setSelected] = useState("");
  const [destinations, setDestinations] = useState<Destination[]>([]);
  const [credential, setCredential] = useState<IssuedCredential | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [partnerId, setPartnerId] = useState("");
  const [partnerName, setPartnerName] = useState("");
  const [rate, setRate] = useState("60");
  const [quota, setQuota] = useState("10000");
  const [gatewayId, setGatewayId] = useState("");
  const [gatewayName, setGatewayName] = useState("");
  const [destinationKey, setDestinationKey] = useState("");
  const [messageTypes, setMessageTypes] = useState("message.created,message.updated");

  const refresh = useCallback(async () => {
    setError("");
    try {
      const [p, f, a] = await Promise.all([
        api<{ partners: Partner[] }>("/api/admin/iilp/partners"),
        api<{ peers: Peer[] }>("/api/admin/iilp/federation/peers"),
        api<{ events: AuditEvent[] }>("/api/admin/iilp/audit")
      ]);
      setPartners(p.partners); setPeers(f.peers); setEvents(a.events);
    } catch (e) { setError(e instanceof Error ? e.message : "Could not load IILP administration data."); }
  }, []);
  useEffect(() => { void refresh(); }, [refresh]);

  async function run(action: () => Promise<void>, success?: string) {
    setBusy(true); setError(""); setNotice("");
    try { await action(); if (success) setNotice(success); await refresh(); }
    catch (e) { setError(e instanceof Error ? e.message : "The operation failed."); }
    finally { setBusy(false); }
  }

  async function createPartner(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    await run(async () => {
      const result = await api<{ partner_id: string; api_token: string; warning: string }>("/api/admin/iilp/partners", { method: "POST", body: JSON.stringify({ partner_id: partnerId.trim(), display_name: partnerName.trim(), rate_limit_per_minute: Number(rate), daily_quota: Number(quota) }) });
      setCredential({ label: `Partner ${result.partner_id}`, token: result.api_token, warning: result.warning });
      setPartnerId(""); setPartnerName("");
    }, "Partner registered.");
  }
  async function createPeer(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    await run(async () => {
      const result = await api<{ gateway_id: string; api_token: string; warning: string }>("/api/admin/iilp/federation/peers", { method: "POST", body: JSON.stringify({ gateway_id: gatewayId.trim(), display_name: gatewayName.trim() }) });
      setCredential({ label: `Federation peer ${result.gateway_id}`, token: result.api_token, warning: result.warning });
      setGatewayId(""); setGatewayName("");
    }, "Federation peer registered in pending state.");
  }
  async function loadDestinations(id: string) {
    setSelected(id); setError("");
    try { const result = await api<{ destinations: Destination[] }>(`/api/admin/iilp/partners/${encodeURIComponent(id)}/destinations`); setDestinations(result.destinations); }
    catch (e) { setError(e instanceof Error ? e.message : "Could not load destination policies."); }
  }
  async function saveDestination(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault(); if (!selected) return;
    const types = messageTypes.split(",").map(x => x.trim()).filter(Boolean);
    await run(async () => {
      await api(`/api/admin/iilp/partners/${encodeURIComponent(selected)}/destinations`, { method: "POST", body: JSON.stringify({ destination_key: destinationKey.trim(), allowed_message_types: types, enabled: true }) });
      const result = await api<{ destinations: Destination[] }>(`/api/admin/iilp/partners/${encodeURIComponent(selected)}/destinations`); setDestinations(result.destinations); setDestinationKey("");
    }, "Destination policy saved.");
  }
  async function revokePartner(id: string) {
    if (!window.confirm(`Revoke all credentials for partner ${id}? This cannot be undone.`)) return;
    await run(async () => { await api(`/api/admin/iilp/partners/${encodeURIComponent(id)}/revoke`, { method: "POST" }); if (selected === id) { setSelected(""); setDestinations([]); } }, `Partner ${id} revoked.`);
  }
  async function peerAction(id: string, action: "activate" | "revoke") {
    const verb = action === "activate" ? "activate" : "revoke";
    if (!window.confirm(`${verb[0].toUpperCase()}${verb.slice(1)} federation peer ${id}?`)) return;
    await run(async () => { await api(`/api/admin/iilp/federation/peers/${encodeURIComponent(id)}/${action}`, { method: "POST" }); }, `Peer ${id} ${action === "activate" ? "activated" : "revoked"}.`);
  }

  return <main className="partner-admin">
    <header className="pa-header"><a href="/" className="pa-brand"><span>in</span> INFILINK <small>ADMINISTRATION</small></a><a href="/">← Workspace</a></header>
    <div className="pa-content">
      <div className="pa-intro"><div><div className="pa-eyebrow">IILP CONTROL PLANE</div><h1>Partner management</h1><p>Register trusted integrations, control federation access and review administrative events.</p></div><button className="pa-secondary" onClick={() => void refresh()} disabled={busy}>↻ Refresh data</button></div>
      <div className="pa-summary"><div><small>REGISTERED PARTNERS</small><strong>{partners.length}</strong></div><div><small>ACTIVE PARTNERS</small><strong>{partners.filter(p => p.status === "active").length}</strong></div><div><small>FEDERATION PEERS</small><strong>{peers.length}</strong></div><div><small>AUDIT EVENTS</small><strong>{events.length}</strong></div></div>
      {error && <div className="pa-alert pa-error" role="alert">{error}</div>}{notice && <div className="pa-alert pa-success" role="status">{notice}</div>}
      {credential && <section className="pa-credential"><div><strong>One-time credential · {credential.label}</strong><p>{credential.warning} Copy it now and store it in a secrets manager.</p></div><code>{credential.token}</code><div className="pa-credential-actions"><button onClick={() => void navigator.clipboard.writeText(credential.token).then(() => setNotice("Credential copied to clipboard."))}>Copy credential</button><button onClick={() => setCredential(null)}>I saved it · Close</button></div></section>}
      <div className="pa-tabs" role="tablist" aria-label="IILP administration sections">{([ ["partners","Partners"], ["federation","Federation"], ["audit","Audit history"] ] as [Tab,string][]).map(([key,label]) => <button key={key} role="tab" aria-selected={tab === key} className={tab === key ? "selected" : ""} onClick={() => setTab(key)}>{label}</button>)}</div>
      {tab === "partners" && <div className="pa-grid"><section className="pa-card"><div className="pa-card-heading"><div><h2>Register a partner</h2><p>Issue a new partner API credential.</p></div><span>PARTNER API</span></div><form className="pa-form" onSubmit={createPartner}><label>Partner ID<input required minLength={3} maxLength={64} pattern="[A-Za-z0-9][A-Za-z0-9._-]{2,63}" value={partnerId} onChange={e => setPartnerId(e.target.value)} placeholder="acme-integration" /></label><label>Display name<input required minLength={2} maxLength={120} value={partnerName} onChange={e => setPartnerName(e.target.value)} placeholder="Acme Integration" /></label><div className="pa-form-two"><label>Requests / minute<input type="number" min="1" max="10000" value={rate} onChange={e => setRate(e.target.value)} required /></label><label>Daily message quota<input type="number" min="1" max="10000000" value={quota} onChange={e => setQuota(e.target.value)} required /></label></div><button className="pa-primary" disabled={busy}>＋ Register partner</button></form></section>
      <section className="pa-card"><div className="pa-card-heading"><div><h2>Partner registry</h2><p>Credential status and destination policies.</p></div><span>{partners.length} RECORDS</span></div>{partners.length ? <div className="pa-table-wrap"><table className="pa-table"><thead><tr><th>Partner</th><th>Status</th><th>Created</th><th>Actions</th></tr></thead><tbody>{partners.map(p => <tr key={p.partner_id}><td><strong>{p.display_name}</strong><small>{p.partner_id}</small></td><td><span className={`pa-status ${p.status}`}>{p.status}</span></td><td>{new Date(p.created_at).toLocaleDateString()}</td><td><div className="pa-actions"><button onClick={() => void loadDestinations(p.partner_id)}>Policies</button>{p.status === "active" && <button className="danger" disabled={busy} onClick={() => void revokePartner(p.partner_id)}>Revoke</button>}</div></td></tr>)}</tbody></table></div> : <div className="pa-empty">No partners registered yet. Create the first partner using the form.</div>}</section>
      {selected && <section className="pa-card pa-policy"><div className="pa-card-heading"><div><h2>Destination policies · {selected}</h2><p>Allowlist destinations and message types for this partner.</p></div><button className="pa-secondary" onClick={() => { setSelected(""); setDestinations([]); }}>Close</button></div><form className="pa-form pa-policy-form" onSubmit={saveDestination}><label>Destination key<input required minLength={2} maxLength={128} pattern="[A-Za-z0-9][A-Za-z0-9._-]{1,127}" value={destinationKey} onChange={e => setDestinationKey(e.target.value)} placeholder="orders.created" /></label><label>Allowed message types <input required value={messageTypes} onChange={e => setMessageTypes(e.target.value)} placeholder="message.created,message.updated" /><small>Comma-separated. Use * only when intentionally allowing every message type.</small></label><button className="pa-primary" disabled={busy}>Save destination policy</button></form>{destinations.length > 0 && <div className="pa-policy-list">{destinations.map(d => <div key={d.destination_key}><strong>{d.destination_key}</strong><span>{d.allowed_message_types.join(", ")}</span><em>{d.enabled ? "ENABLED" : "DISABLED"}</em></div>)}</div>}</section>}</div>}
      {tab === "federation" && <div className="pa-grid"><section className="pa-card"><div className="pa-card-heading"><div><h2>Register federation peer</h2><p>Issue a peer credential; approval is a separate step.</p></div><span>GATEWAY TRUST</span></div><form className="pa-form" onSubmit={createPeer}><label>Gateway ID<input required minLength={3} maxLength={64} pattern="[A-Za-z0-9][A-Za-z0-9._-]{2,63}" value={gatewayId} onChange={e => setGatewayId(e.target.value)} placeholder="regional-gateway-01" /></label><label>Display name<input required minLength={2} maxLength={120} value={gatewayName} onChange={e => setGatewayName(e.target.value)} placeholder="Regional Gateway 01" /></label><button className="pa-primary" disabled={busy}>＋ Register peer</button></form></section><section className="pa-card"><div className="pa-card-heading"><div><h2>Federation peers</h2><p>Explicitly activate or revoke trusted gateways.</p></div><span>{peers.length} RECORDS</span></div>{peers.length ? <div className="pa-table-wrap"><table className="pa-table"><thead><tr><th>Gateway</th><th>Status</th><th>Actions</th></tr></thead><tbody>{peers.map(p => <tr key={p.gateway_id}><td><strong>{p.display_name}</strong><small>{p.gateway_id}</small></td><td><span className={`pa-status ${p.status}`}>{p.status}</span></td><td><div className="pa-actions">{p.status === "pending" && <button onClick={() => void peerAction(p.gateway_id,"activate")} disabled={busy}>Activate</button>}{p.status === "active" && <button className="danger" onClick={() => void peerAction(p.gateway_id,"revoke")} disabled={busy}>Revoke</button>}</div></td></tr>)}</tbody></table></div> : <div className="pa-empty">No federation peers registered.</div>}</section></div>}
      {tab === "audit" && <section className="pa-card"><div className="pa-card-heading"><div><h2>Administrative audit history</h2><p>Latest 100 events returned by the gateway.</p></div><span>{events.length} EVENTS</span></div>{events.length ? <div className="pa-table-wrap"><table className="pa-table"><thead><tr><th>Timestamp</th><th>Event</th><th>Partner</th><th>Outcome</th><th>Detail</th></tr></thead><tbody>{events.map(e => <tr key={e.id}><td>{new Date(e.created_at).toLocaleString()}</td><td><strong>{e.event_type}</strong></td><td>{e.partner_id || "—"}</td><td><span className={`pa-status ${e.outcome === "success" ? "active" : "pending"}`}>{e.outcome}</span></td><td>{e.detail}</td></tr>)}</tbody></table></div> : <div className="pa-empty">No audit events returned.</div>}</section>}
      <footer className="pa-footer">INFILINK IILP · Administrative actions are recorded by the gateway. Partner credentials are never retrievable after issuance.</footer>
    </div>
  </main>;
}
