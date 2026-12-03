"use client";

import { useMemo, useState } from "react";
import type { FormEvent } from "react";
import { parseBrowserAddress } from "@/lib/browser-address";

type Tab = { id: number; title: string; address: string };

const starterTabs: Tab[] = [{ id: 1, title: "New tab", address: "" }];

export function BrowserWorkspace({ standalone = false }: { standalone?: boolean }) {
  const [tabs, setTabs] = useState<Tab[]>(starterTabs);
  const [activeId, setActiveId] = useState(1);
  const [address, setAddress] = useState("");
  const [message, setMessage] = useState("Enter a website, search phrase or IILP address.");
  const [bookmarks, setBookmarks] = useState<string[]>([]);
  const [pendingDestination, setPendingDestination] = useState<{ name: string; href: string; hostname: string } | null>(null);
  const [resolving, setResolving] = useState(false);
  const activeTab = tabs.find((tab) => tab.id === activeId) ?? tabs[0];
  const parsed = useMemo(() => parseBrowserAddress(address), [address]);

  function updateActive(patch: Partial<Tab>) {
    setTabs((current) => current.map((tab) => tab.id === activeId ? { ...tab, ...patch } : tab));
  }

  function addTab() {
    const id = Math.max(0, ...tabs.map((tab) => tab.id)) + 1;
    setTabs((current) => [...current, { id, title: "New tab", address: "" }]);
    setActiveId(id);
    setAddress("");
    setMessage("New tab ready.");
  }

  function selectTab(tab: Tab) {
    setActiveId(tab.id);
    setAddress(tab.address);
    setMessage(tab.address || "New tab ready.");
  }

  async function navigate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setPendingDestination(null);
    const result = parseBrowserAddress(address);
    if (result.kind === "invalid") {
      setMessage(result.reason);
      return;
    }
    if (result.kind === "iilp") {
      updateActive({ title: result.name, address: result.canonical });
      setResolving(true);
      setMessage(`Resolving ${result.canonical} through the INFILINK gateway…`);
      const controller = new AbortController();
      const timeout = window.setTimeout(() => controller.abort(), 5000);
      try {
        const response = await fetch(`/api/iilp/resolve/${encodeURIComponent(result.name)}`, {
          method: "GET",
          cache: "no-store",
          signal: controller.signal,
          headers: { Accept: "application/json" }
        });
        const data: unknown = await response.json();
        if (!response.ok || !data || typeof data !== "object") {
          const payload = data && typeof data === "object" ? data as Record<string, unknown> : {};
          const detail = typeof payload.error === "string" ? payload.error : "IILP resolution is unavailable.";
          setMessage(detail);
          return;
        }
        if (!("status" in data) || data.status !== "resolved" ||
            !("canonical" in data) || data.canonical !== result.name ||
            !("destination" in data) || typeof data.destination !== "string") {
          setMessage("The IILP resolver returned an invalid or mismatched result.");
          return;
        }
        const destination = new URL(data.destination);
        if (destination.protocol !== "https:" || destination.username || destination.password ||
            (destination.port && destination.port !== "443") || !destination.hostname) {
          setMessage("The resolved destination failed browser security checks.");
          return;
        }
        setPendingDestination({ name: result.canonical, href: destination.toString(), hostname: destination.hostname });
        setMessage(`${result.canonical} resolved to ${destination.hostname}. Review the destination before opening it.`);
      } catch {
        setMessage("IILP resolution failed or timed out. No destination was opened.");
      } finally {
        window.clearTimeout(timeout);
        setResolving(false);
      }
      return;
    }
    updateActive({ title: new URL(result.href).hostname, address: result.href });
    setMessage(result.secure ? "Opening HTTPS destination in a new browser tab." : "Warning: this HTTP destination is not encrypted. Opening in a new browser tab.");
    window.open(result.href, "_blank", "noopener,noreferrer");
  }

  function confirmIilpNavigation() {
    if (!pendingDestination) return;
    window.open(pendingDestination.href, "_blank", "noopener,noreferrer");
    setMessage(`Opened ${pendingDestination.hostname} in a separate browser tab.`);
    setPendingDestination(null);
  }

  function bookmark() {
    if (!activeTab.address) {
      setMessage("Navigate to an address before bookmarking it.");
      return;
    }
    setBookmarks((current) => current.includes(activeTab.address) ? current : [...current, activeTab.address]);
    setMessage("Saved to this session's bookmarks. Bookmarks are not synced or persisted yet.");
  }

  return (
    <main className={standalone ? "browser-page standalone-browser" : "browser-page"}>
      <header className="browser-header">
        <a className="browser-brand" href="/"><span className="browser-brand-mark">in</span><span>INFILINK <small>BROWSER</small></span></a>
        <span className="browser-mode">{standalone ? "STANDALONE PREVIEW" : "DASHBOARD WORKSPACE"}</span>
      </header>
      <section className="browser-panel" aria-label="INFILINK browser workspace">
        <div className="browser-tabs">
          {tabs.map((tab) => <div key={tab.id} className={tab.id === activeId ? "browser-tab selected" : "browser-tab"}>
            <button type="button" className="browser-tab-select" onClick={() => selectTab(tab)}>{tab.title || "New tab"}</button>
            {tabs.length > 1 && <button type="button" className="browser-tab-close" aria-label={`Close ${tab.title || "tab"}`} onClick={() => { const remaining = tabs.filter((item) => item.id !== tab.id); const next = remaining[0] ?? starterTabs[0]; setTabs(remaining.length ? remaining : starterTabs); if (activeId === tab.id) { setActiveId(next.id); setAddress(next.address); } }}>×</button>}
          </div>)}
          <button className="new-browser-tab" onClick={addTab} aria-label="New tab" type="button">＋</button>
        </div>
        <form className="browser-toolbar" onSubmit={navigate}>
          <button type="button" className="browser-control" aria-label="Back" onClick={() => setMessage("Back navigation is available in the destination browser tab.")}>‹</button>
          <button type="button" className="browser-control" aria-label="Forward" onClick={() => setMessage("Forward navigation is available in the destination browser tab.")}>›</button>
          <button type="button" className="browser-control" aria-label="Reload" onClick={() => setMessage("Reload the destination in its opened browser tab.")}>↻</button>
          <label className="browser-address-wrap"><span>⌕</span><input value={address} onChange={(event) => setAddress(event.target.value)} placeholder="Search or enter a web address · iilp://infilink/name" aria-label="Address and search" autoComplete="off" spellCheck={false}/><button type="button" className="bookmark-button" onClick={bookmark} aria-label="Bookmark current address">☆</button></label>
          <button className="go-button" type="submit">Go</button>
        </form>
        <div className="browser-content">
          <div className="browser-welcome">
            <div className="browser-orbit"><span>in</span></div>
            <p className="browser-kicker">ONE GATEWAY. CONNECTED EXPERIENCES.</p>
            <h1>Explore with INFILINK.</h1>
            <p className="browser-description">Browse public websites or prepare an IILP address for resolution through the INFILINK network.</p>
            <form className="browser-search" onSubmit={navigate}><input value={address} onChange={(event) => setAddress(event.target.value)} placeholder="Search the web or enter iilp://infilink/name" aria-label="Search the web"/><button type="submit">Explore</button></form>
            <div className="browser-message" role="status">{message}</div>
            {resolving && <p aria-live="polite">Checking the IILP registry…</p>}
            {pendingDestination && <div className="browser-message" role="group" aria-label="IILP destination confirmation">
              <strong>Destination:</strong> {pendingDestination.hostname}
              <button type="button" onClick={confirmIilpNavigation}>Open resolved destination</button>
              <button type="button" onClick={() => setPendingDestination(null)}>Cancel</button>
            </div>}
            <div className="browser-shortcuts">
              <div><span className="shortcut-icon">↗</span><strong>Public web</strong><small>HTTP / HTTPS destinations open in a separate browser tab.</small></div>
              <div><span className="shortcut-icon">⌘</span><strong>IILP addresses</strong><small>Registry lookup is server-mediated and remains disabled until verification passes.</small></div>
              <div><span className="shortcut-icon">◇</span><strong>Private by design</strong><small>Gateway administrator credentials never enter browser code.</small></div>
            </div>
          </div>
        </div>
        <footer className="browser-footer"><span>INFILINK BROWSER · FOUNDATION BUILD</span><span>{bookmarks.length} session bookmark{bookmarks.length === 1 ? "" : "s"}</span><span>{parsed.kind === "invalid" ? "READY" : parsed.kind.toUpperCase()}</span></footer>
        {bookmarks.length > 0 && <div className="browser-bookmarks"><strong>Session bookmarks</strong>{bookmarks.map((item) => <button key={item} onClick={() => setAddress(item)}>{item}</button>)}</div>}
      </section>
      <p className="browser-disclaimer">This foundation is a navigation interface, not a full embedded rendering engine. External sites open in a separate browser tab. IILP destinations remain unavailable until the protected resolver is enabled after verification.</p>
    </main>
  );
}
