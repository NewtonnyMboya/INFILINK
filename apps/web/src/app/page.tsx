const navigation = [
  { label: "Overview", icon: "◫", active: true },
  { label: "Organizations", icon: "▦" },
  { label: "IILP partners", icon: "⇄" },
  { label: "Messages", icon: "▤" },
  { label: "Integrations", icon: "⌘" },
  { label: "Usage & billing", icon: "◷" },
  { label: "Sentinel security", icon: "⬡" }
];

const metrics = [
  { label: "Organizations", value: "—", note: "Connect your organization", icon: "▦" },
  { label: "Active partners", value: "—", note: "Partner registry", icon: "⇄" },
  { label: "Messages processed", value: "—", note: "IILP gateway metrics", icon: "▤" },
  { label: "Security events", value: "—", note: "Sentinel monitoring", icon: "⬡" }
];

export default function Home() {
  return (
    <main className="app-shell">
      <aside className="sidebar">
        <a className="brand" href="/" aria-label="INFILINK home">
          <span className="brand-mark">in</span>
          <span>INFILINK<small>CONNECTED INFRASTRUCTURE</small></span>
        </a>
        <div className="workspace-label">WORKSPACE</div>
        <div className="workspace-switch"><span className="workspace-avatar">I</span><span>My workspace<small>Setup required</small></span><span className="chevron">⌄</span></div>
        <nav aria-label="Main navigation">
          {navigation.map((item) => (
            <a key={item.label} href={item.active ? "#overview" : "#modules"} className={item.active ? "nav-item active" : "nav-item"}>
              <span className="nav-icon">{item.icon}</span>{item.label}
              {item.label === "Sentinel security" && <span className="nav-tag">SECURE</span>}
            </a>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <a className="nav-item" href="#settings"><span className="nav-icon">⚙</span>Settings</a>
          <div className="help-card"><div className="help-icon">?</div><strong>Need a hand?</strong><p>Explore the platform setup guide and integration documentation.</p><a href="https://github.com/NewtonnyMboya/INFILINK/tree/main/docs">View documentation ↗</a></div>
          <div className="profile"><div className="profile-avatar">U</div><div><strong>Platform user</strong><small>Authentication pending</small></div><span className="profile-menu">•••</span></div>
        </div>
      </aside>

      <section className="main-panel" id="overview">
        <header className="topbar">
          <div className="breadcrumb">Workspace <span>/</span> <strong>Overview</strong></div>
          <div className="top-actions"><span className="environment"><i /> DEVELOPMENT</span><button className="icon-button" aria-label="Notifications">♧</button><div className="top-avatar">U</div></div>
        </header>
        <div className="content">
          <div className="welcome-row">
            <div><div className="eyebrow">YOUR CONTROL CENTER</div><h1>Good to see you.</h1><p className="subtitle">Your connected business infrastructure starts here.</p></div>
            <button className="primary-button" disabled title="Organization onboarding will be enabled after authentication is configured">＋ Add organization</button>
          </div>

          <div className="setup-banner">
            <div className="setup-symbol">✳</div>
            <div className="setup-copy"><strong>Complete your platform setup</strong><p>Connect identity, register your organization and configure your first IILP partner to activate your workspace.</p><div className="setup-progress"><span /></div><small>FOUNDATION PHASE · 0 OF 3 STEPS COMPLETE</small></div>
            <a href="https://github.com/NewtonnyMboya/INFILINK" className="text-link">Setup guide ↗</a>
          </div>

          <div className="section-heading"><div><h2>Platform overview</h2><p>Live metrics will appear when backend services are connected.</p></div><span className="updated">◷ &nbsp;Awaiting connection</span></div>
          <div className="metrics-grid">
            {metrics.map((metric) => <article className="metric-card" key={metric.label}><div className="metric-top"><span>{metric.label}</span><span className="metric-icon">{metric.icon}</span></div><strong className="metric-value">{metric.value}</strong><small>{metric.note}</small></article>)}
          </div>

          <div className="lower-grid" id="modules">
            <section className="panel-card">
              <div className="panel-heading"><div><h2>Get started</h2><p>Bring your INFILINK workspace online.</p></div><span className="subtle-count">03 STEPS</span></div>
              <div className="task-list">
                <div className="task"><span className="task-number">01</span><div><strong>Connect your identity provider</strong><p>Configure Keycloak OpenID Connect for secure sign-in.</p></div><span className="task-state">PENDING</span></div>
                <div className="task"><span className="task-number">02</span><div><strong>Register your organization</strong><p>Create your business workspace and assign administrators.</p></div><span className="task-state">PENDING</span></div>
                <div className="task"><span className="task-number">03</span><div><strong>Connect your first IILP partner</strong><p>Register a partner and issue credentials securely.</p></div><span className="task-state">PENDING</span></div>
              </div>
            </section>
            <section className="panel-card activity-card">
              <div className="panel-heading"><div><h2>Service status</h2><p>Connection status is not yet verified.</p></div><span className="status-dot" /></div>
              <div className="service-row"><span className="service-icon">ID</span><div><strong>Identity · Keycloak</strong><small>OIDC configuration pending</small></div><span className="status-pill">NOT CONNECTED</span></div>
              <div className="service-row"><span className="service-icon">API</span><div><strong>IILP Gateway</strong><small>Gateway URL not verified</small></div><span className="status-pill">NOT CONNECTED</span></div>
              <div className="service-row"><span className="service-icon">S</span><div><strong>Sentinel</strong><small>Monitoring integration pending</small></div><span className="status-pill">NOT CONNECTED</span></div>
              <div className="activity-foot">No live service checks have been performed.</div>
            </section>
          </div>
          <footer>© {new Date().getFullYear()} INFILINK <span>Secure infrastructure. Connected operations.</span><a href="https://github.com/NewtonnyMboya/INFILINK">GitHub repository ↗</a></footer>
        </div>
      </section>
    </main>
  );
}
