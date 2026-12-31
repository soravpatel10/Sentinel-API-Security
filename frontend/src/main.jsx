
import React, { useEffect, useMemo, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  Shield, Activity, ShieldAlert, ShieldCheck, RefreshCw,
  Zap, LayoutDashboard, FileSearch, Network, Server,
  SlidersHorizontal, BarChart3, Search, ChevronRight,
  CircleDot, Clock3, ArrowUpRight, Menu, X, LockKeyhole,
  AlertTriangle, CheckCircle2, Radio
} from "lucide-react";
import "./style.css";

const API = "https://sentinel-api-security.onrender.com";

const navigation = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "events", label: "Security events", icon: FileSearch },
  { id: "assets", label: "Protected APIs", icon: Network },
  { id: "agents", label: "Agents", icon: Server },
  { id: "policies", label: "Security policies", icon: SlidersHorizontal },
  { id: "analytics", label: "Analytics", icon: BarChart3 }
];

const presets = [
  ["Normal request", "monthly transaction report"],
  ["SQL injection", "' OR '1'='1"],
  ["XSS", "<script>alert(1)</script>"],
  ["Path traversal", "../../etc/passwd"]
];

function App() {
  const [page, setPage] = useState("overview");
  const [sample, setSample] = useState("hello");
  const [result, setResult] = useState(null);
  const [events, setEvents] = useState([]);
  const [stats, setStats] = useState({});
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState("all");
  const [mobileOpen, setMobileOpen] = useState(false);

  async function refresh() {
    try {
      const [summaryResponse, eventResponse] = await Promise.all([
        fetch(`${API}/dashboard/summary`),
        fetch(`${API}/dashboard/events?limit=100`)
      ]);

      if (!summaryResponse.ok || !eventResponse.ok) {
        throw new Error("Dashboard API returned an error");
      }

      const summaryData = await summaryResponse.json();
      const eventData = await eventResponse.json();

      setStats(summaryData);
      setEvents(eventData.events || []);
      setError("");
    } catch {
      setError("Backend unavailable. Start the Sentinel FastAPI server on port 8000.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    refresh();
    const timer = setInterval(refresh, 5000);
    return () => clearInterval(timer);
  }, []);

  async function scan() {
    setBusy(true);
    setResult(null);

    try {
      const response = await fetch(
        `${API}/demo/search?q=${encodeURIComponent(sample)}`
      );

      const data = await response.json();

      setResult({
        blocked: response.status === 403 || response.status === 429,
        status: response.status,
        data
      });

      await refresh();
    } catch {
      setError("Request failed. Check that the backend is running.");
    } finally {
      setBusy(false);
    }
  }

  const filteredEvents = useMemo(() => {
    return events.filter(event => {
      const text = [
        event.path,
        event.action,
        ...(event.findings || []).map(f => f.category)
      ].join(" ").toLowerCase();

      const matchesSearch = text.includes(search.toLowerCase());
      const matchesFilter =
        filter === "all" || event.action === filter;

      return matchesSearch && matchesFilter;
    });
  }, [events, search, filter]);

  const blocked = stats.blocked_requests || 0;
  const allowed = stats.allowed_requests || 0;
  const total = stats.total_events || 0;

  function navigate(id) {
    setPage(id);
    setMobileOpen(false);
  }

  return (
    <div className="app">

      {mobileOpen && (
        <div className="mobile-overlay" onClick={() => setMobileOpen(false)} />
      )}

      <aside className={mobileOpen ? "sidebar sidebar-open" : "sidebar"}>
        <div className="brand">
          <div className="brand-mark"><Shield size={21} /></div>
          <div>
            <strong>SENTINEL</strong>
            <span>API SECURITY PLATFORM</span>
          </div>
          <button className="mobile-close" onClick={() => setMobileOpen(false)}>
            <X size={18} />
          </button>
        </div>

        <div className="nav-label">WORKSPACE</div>

        <nav>
          {navigation.map(item => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                className={`nav-item ${page === item.id ? "active" : ""}`}
                onClick={() => navigate(item.id)}
              >
                <Icon size={17} strokeWidth={1.8} />
                <span>{item.label}</span>
                {page === item.id && <ChevronRight size={14} />}
              </button>
            );
          })}
        </nav>

        <div className="sidebar-bottom">
          <div className="engine-status">
            <span className="status-dot" />
            <span>INSPECTION ENGINE</span>
            <b>LIVE</b>
          </div>
          <div className="instance-info">
            <span>LOCAL INSTANCE</span>
            <span>v0.1.0 · DEVELOPMENT</span>
          </div>
        </div>
      </aside>

      <main className="main">

        <div className="topbar">
          <button className="mobile-menu" onClick={() => setMobileOpen(true)}>
            <Menu size={20} />
          </button>
          <div className="breadcrumb">
            SECURITY OPERATIONS <span>/</span> {page.replace("-", " ").toUpperCase()}
          </div>
          <div className="topbar-right">
            <span className="live-label"><span className="status-dot" /> LIVE</span>
            <button className="icon-button" onClick={refresh} title="Refresh data">
              <RefreshCw size={16} />
            </button>
          </div>
        </div>

        {error && <div className="error-banner"><AlertTriangle size={16} /> {error}</div>}

        {page === "overview" && (
          <Overview
            stats={stats}
            events={events}
            sample={sample}
            setSample={setSample}
            result={result}
            scan={scan}
            busy={busy}
            loading={loading}
            navigate={navigate}
          />
        )}

        {page === "events" && (
          <EventsPage
            events={filteredEvents}
            search={search}
            setSearch={setSearch}
            filter={filter}
            setFilter={setFilter}
          />
        )}

        {page === "assets" && (
          <EmptyPage
            icon={Network}
            eyebrow="ATTACK SURFACE"
            title="Protected APIs"
            description="Manage and monitor the API endpoints protected by Sentinel."
            message="API inventory is not configured yet."
            detail="The current MVP inspects requests sent to the demo search endpoint. API discovery and endpoint inventory require additional backend functionality."
          />
        )}

        {page === "agents" && (
          <EmptyPage
            icon={Server}
            eyebrow="DEPLOYMENT"
            title="Security agents"
            description="Monitor inspection agents and their deployment health."
            message="No agent registry configured."
            detail="The current Sentinel MVP runs as a single local FastAPI inspection service. Distributed agent registration and health reporting are not implemented yet."
          />
        )}

        {page === "policies" && <PoliciesPage />}

        {page === "analytics" && (
          <AnalyticsPage stats={stats} events={events} />
        )}

        <footer>
          <span>SENTINEL SECURITY OPERATIONS</span>
          <span>EDUCATIONAL SECURITY PROTOTYPE · 2026</span>
        </footer>
      </main>
    </div>
  );
}

function PageHeading({ eyebrow, title, description, children }) {
  return (
    <div className="page-heading">
      <div>
        <div className="eyebrow">{eyebrow}</div>
        <h1>{title}</h1>
        <p>{description}</p>
      </div>
      {children}
    </div>
  );
}

function Overview({ stats, events, sample, setSample, result, scan, busy, loading, navigate }) {
  const categories = [
    "SQL Injection",
    "Cross-Site Scripting",
    "Path Traversal",
    "Suspicious User Agent"
  ];

  return (
    <>
      <PageHeading
        eyebrow="OVERVIEW / SECURITY MONITORING"
        title="Security overview"
        description="Monitor incoming requests and inspect potential API threats."
      >
        <button className="secondary-button" onClick={() => navigate("events")}>
          View all events <ArrowUpRight size={15} />
        </button>
      </PageHeading>

      <div className="metrics">
        <Metric label="TOTAL EVENTS" value={stats.total_events || 0} icon={Activity} />
        <Metric label="BLOCKED REQUESTS" value={stats.blocked_requests || 0} icon={ShieldAlert} />
        <Metric label="ALLOWED REQUESTS" value={stats.allowed_requests || 0} icon={ShieldCheck} />
        <Metric label="DETECTION CATEGORIES" value="04" icon={Zap} />
      </div>

      <div className="section-title">
        <div>
          <div className="eyebrow">REQUEST ANALYSIS</div>
          <h2>Inspection workspace</h2>
        </div>
        <span className="subtle-label">LOCAL DEMONSTRATION</span>
      </div>

      <div className="overview-grid">
        <section className="content-section inspector">
          <div className="section-top">
            <div>
              <span className="eyebrow">LIVE REQUEST INSPECTOR</span>
              <h3>Test a request</h3>
            </div>
            <Shield size={20} className="muted-icon" />
          </div>

          <label>REQUEST PARAMETER · q</label>
          <textarea
            value={sample}
            onChange={e => setSample(e.target.value)}
            placeholder="Enter a request payload..."
          />

          <div className="presets">
            {presets.map(([label, value]) => (
              <button key={label} onClick={() => setSample(value)}>
                {label}
              </button>
            ))}
          </div>

          <button className="primary-button" onClick={scan} disabled={busy}>
            <Shield size={16} />
            {busy ? "Inspecting request..." : "Inspect request"}
          </button>

          {result && (
            <div className={`result-box ${result.blocked ? "result-blocked" : "result-allowed"}`}>
              <div className="result-heading">
                {result.blocked ? <ShieldAlert size={17} /> : <CheckCircle2 size={17} />}
                <b>{result.blocked ? "Request blocked" : "Request passed inspection"}</b>
                <span>HTTP {result.status}</span>
              </div>
              {result.data.event?.findings?.map((finding, i) => (
                <p key={i}>{finding.category} · {finding.severity}</p>
              ))}
              {result.status === 429 && <p>Rate limit exceeded.</p>}
            </div>
          )}

          <p className="helper-text">
            Requests are sent to the local Sentinel demo endpoint. No external websites are scanned.
          </p>
        </section>

        <section className="content-section">
          <div className="section-top">
            <div>
              <span className="eyebrow">DETECTION ENGINE</span>
              <h3>Security categories</h3>
            </div>
            <span className="count-label">04 RULES</span>
          </div>

          <div className="category-list">
            {categories.map(category => {
              const count = stats.top_categories?.find(
                item => item.category === category
              )?.count || 0;

              return (
                <div className="category-row" key={category}>
                  <span><CircleDot size={13} /> {category}</span>
                  <b>{count}</b>
                </div>
              );
            })}
          </div>

          <div className="policy-note">
            <LockKeyhole size={17} />
            <div>
              <b>Inspection is active</b>
              <p>Incoming demo requests are checked against the configured detection rules.</p>
            </div>
          </div>
        </section>
      </div>

      <div className="section-title event-heading">
        <div>
          <div className="eyebrow">MONITORING / RECENT ACTIVITY</div>
          <h2>Security events</h2>
        </div>
        <button className="text-button" onClick={() => navigate("events")}>
          Explore events <ArrowUpRight size={14} />
        </button>
      </div>

      <EventTable events={events.slice(0, 8)} />
    </>
  );
}

function Metric({ label, value, icon: Icon }) {
  return (
    <div className="metric">
      <div className="metric-label">
        <span>{label}</span>
        <Icon size={17} />
      </div>
      <strong>{value}</strong>
    </div>
  );
}

function EventTable({ events }) {
  if (!events.length) {
    return <div className="empty-table">No security events recorded yet. Inspect a request to populate this activity feed.</div>;
  }

  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>DECISION</th>
            <th>ENDPOINT</th>
            <th>DETECTION</th>
            <th>TIME</th>
          </tr>
        </thead>
        <tbody>
          {events.map((event, index) => (
            <tr key={event.id || index}>
              <td>
                <span className={`event-status ${event.action}`}>
                  {event.action}
                </span>
              </td>
              <td className="mono">{event.path}</td>
              <td>{event.findings?.map(f => f.category).join(", ") || "No threat detected"}</td>
              <td className="mono">{event.timestamp ? new Date(event.timestamp).toLocaleTimeString() : "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function EventsPage({ events, search, setSearch, filter, setFilter }) {
  return (
    <>
      <PageHeading
        eyebrow="MONITORING / EVENT LOG"
        title="Security events"
        description="Review requests inspected by the Sentinel detection engine."
      />

      <div className="event-toolbar">
        <div className="search-field">
          <Search size={16} />
          <input
            value={search}
            onChange={e => setSearch(e.target.value)}
            placeholder="Search endpoints or detections..."
          />
        </div>

        <select value={filter} onChange={e => setFilter(e.target.value)}>
          <option value="all">All decisions</option>
          <option value="blocked">Blocked</option>
          <option value="allowed">Allowed</option>
          <option value="rate_limited">Rate limited</option>
        </select>
      </div>

      <div className="event-summary">
        <span>{events.length} matching events</span>
        <span>Latest recorded activity</span>
      </div>

      <EventTable events={events} />
    </>
  );
}

function EmptyPage({ icon: Icon, eyebrow, title, description, message, detail }) {
  return (
    <>
      <PageHeading eyebrow={eyebrow} title={title} description={description} />
      <div className="empty-state">
        <Icon size={30} strokeWidth={1.4} />
        <h3>{message}</h3>
        <p>{detail}</p>
        <span>CAPABILITY NOT YET IMPLEMENTED</span>
      </div>
    </>
  );
}

function PoliciesPage() {
  return (
    <>
      <PageHeading
        eyebrow="CONFIGURATION / PROTECTION"
        title="Security policies"
        description="Current request inspection configuration in this Sentinel instance."
      />

      <div className="policy-overview">
        <div>
          <span className="eyebrow">INSPECTION MODE</span>
          <h2>Active request inspection</h2>
          <p>Incoming requests are checked before reaching the application endpoint.</p>
        </div>
        <span className="policy-active"><span className="status-dot" /> ACTIVE</span>
      </div>

      <div className="section-title">
        <div>
          <div className="eyebrow">CONFIGURED PROTECTION</div>
          <h2>Detection rules</h2>
        </div>
      </div>

      <div className="policy-list">
        {[
          ["SQL Injection", "Checks request content for SQL injection patterns."],
          ["Cross-Site Scripting", "Checks for common script injection patterns."],
          ["Path Traversal", "Checks for directory traversal patterns."],
          ["Suspicious User Agent", "Checks request user-agent strings for suspicious scanner signatures."]
        ].map(([name, description]) => (
          <div className="policy-row" key={name}>
            <ShieldCheck size={19} />
            <div><b>{name}</b><p>{description}</p></div>
            <span className="policy-active">ENABLED</span>
          </div>
        ))}
      </div>

      <div className="policy-overview rate-policy">
        <div>
          <span className="eyebrow">RATE LIMITING</span>
          <h2>30 requests / 60 seconds</h2>
          <p>Configured per client IP in the current in-memory limiter.</p>
        </div>
        <span className="policy-active"><span className="status-dot" /> ACTIVE</span>
      </div>

      <p className="helper-text">
        Policy editing and persistent policy storage are not implemented in this MVP.
      </p>
    </>
  );
}

function AnalyticsPage({ stats, events }) {
  const blocked = stats.blocked_requests || 0;
  const allowed = stats.allowed_requests || 0;
  const total = stats.total_events || 0;

  const categories = {};
  events.forEach(event => {
    (event.findings || []).forEach(finding => {
      categories[finding.category] = (categories[finding.category] || 0) + 1;
    });
  });

  const max = Math.max(1, ...Object.values(categories));

  return (
    <>
      <PageHeading
        eyebrow="INTELLIGENCE / ANALYTICS"
        title="Traffic analytics"
        description="A summary of recorded request activity in the current instance."
      />

      <div className="metrics">
        <Metric label="RECORDED EVENTS" value={total} icon={Activity} />
        <Metric label="ALLOWED" value={allowed} icon={ShieldCheck} />
        <Metric label="BLOCKED" value={blocked} icon={ShieldAlert} />
        <Metric label="BLOCK RATE" value={total ? `${Math.round(blocked / total * 100)}%` : "0%"} icon={BarChart3} />
      </div>

      <div className="section-title">
        <div>
          <div className="eyebrow">THREAT DISTRIBUTION</div>
          <h2>Detection categories</h2>
        </div>
        <span className="subtle-label">RETURNED EVENT DATA</span>
      </div>

      <div className="analytics-list">
        {Object.keys(categories).length ? (
          Object.entries(categories).sort((a, b) => b[1] - a[1]).map(([name, count]) => (
            <div className="analytics-row" key={name}>
              <div className="analytics-row-head">
                <span>{name}</span>
                <b>{count}</b>
              </div>
              <div className="bar-track">
                <div className="bar-fill" style={{ width: `${count / max * 100}%` }} />
              </div>
            </div>
          ))
        ) : (
          <div className="empty-table">No detection-category events have been recorded yet.</div>
        )}
      </div>

      <p className="helper-text">
        Analytics are based on the events currently returned by the backend. Historical aggregation and long-term trend storage are not yet implemented.
      </p>
    </>
  );
}

createRoot(document.getElementById("root")).render(<App />);
