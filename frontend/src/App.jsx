import React from 'react';
import { useCallback, useEffect, useRef, useState } from "react";

const API_BASE = (import.meta.env.PROD
  ? ""
  : import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000"
).replace(/\/$/, "");
const CVE_STAGES = [
  { id: "fetching", label: "Fetch CVEs", hint: "Querying the NVD feed" },
  { id: "analyzing", label: "Analyze", hint: "Reviewing records with the configured LLM" },
  { id: "reporting", label: "Build report", hint: "Assembling the briefing" },
];
const LOG_STAGES = [
  { id: "parsing", label: "Parse", hint: "Reading timestamps, IPs and software versions" },
  { id: "detecting", label: "Detect", hint: "Checking deterministic threat rules" },
  { id: "cross_referencing", label: "Cross-reference", hint: "Searching matching software in NVD" },
  { id: "analyzing", label: "Analyze", hint: "Explaining findings with the configured LLM" },
  { id: "reporting", label: "Build report", hint: "Assembling evidence and remediation" },
];
const SEVERITIES = ["Critical", "High", "Medium", "Low"];
const FINDING_LABELS = {
  brute_force: "Brute force",
  injection_attempt: "Injection attempt",
  outdated_software: "Outdated version",
  known_vulnerability: "Known CVE",
};

function Icon({ name, size = 18, className = "" }) {
  const shared = {
    width: size,
    height: size,
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 1.7,
    strokeLinecap: "round",
    strokeLinejoin: "round",
    className,
    "aria-hidden": true,
  };
  const paths = {
    arrow: <><path d="M7 17 17 7M7 7h10v10" /></>,
    chevron: <><path d="m7 10 5 5 5-5" /></>,
    download: <><path d="M12 3v12m-5-5 5 5 5-5" /><path d="M5 17v3h14v-3" /></>,
    file: <><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" /><path d="M14 2v6h6M8 13h8m-8 4h8" /></>,
    shield: <><path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11Z" /><path d="m9 12 2 2 4-4" /></>,
    search: <><circle cx="11" cy="11" r="7" /><path d="m20 20-4-4" /></>,
    upload: <><path d="M12 16V4m-5 5 5-5 5 5" /><path d="M20 16.5v2A1.5 1.5 0 0 1 18.5 20h-13A1.5 1.5 0 0 1 4 18.5v-2" /></>,
    pulse: <><path d="M3 12h4l3-8 4 16 3-8h4" /></>,
    check: <><path d="m5 12 4 4L19 6" /></>,
    alert: <><path d="M10.3 3.9 2.5 17.4A1.8 1.8 0 0 0 4 20h16a1.8 1.8 0 0 0 1.5-2.6L13.7 3.9a2 2 0 0 0-3.4 0Z" /><path d="M12 9v4m0 3h.01" /></>,
    close: <><path d="m18 6-12 12M6 6l12 12" /></>,
    clock: <><circle cx="12" cy="12" r="9" /><path d="M12 7v5l3 2" /></>,
    network: <><circle cx="12" cy="5" r="2" /><circle cx="5" cy="18" r="2" /><circle cx="19" cy="18" r="2" /><path d="m11 7-5 9m7-9 5 9M7 18h10" /></>,
    terminal: <><path d="m4 17 6-5-6-5m8 10h8" /></>,
    spark: <><path d="m12 3 1.9 5.8L20 11l-6.1 2.2L12 19l-1.9-5.8L4 11l6.1-2.2L12 3Z" /><path d="m19 14 1 2.5 2 1-2 1L19 21l-1-2.5-2-1 2-1 1-2.5Z" /></>,
    sun: <><circle cx="12" cy="12" r="4" /><path d="M12 2v2m0 16v2M4.93 4.93l1.42 1.42m11.3 11.3 1.42 1.42M2 12h2m16 0h2M4.93 19.07l1.42-1.42m11.3-11.3 1.42-1.42" /></>,
    moon: <><path d="M20.5 14.2A8.5 8.5 0 0 1 9.8 3.5 8.5 8.5 0 1 0 20.5 14.2Z" /></>,
  };
  return <svg {...shared}>{paths[name] || paths.pulse}</svg>;
}

function useCountUp(value, duration = 720) {
  const [count, setCount] = useState(0);
  useEffect(() => {
    const target = Number(value) || 0;
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      setCount(target);
      return undefined;
    }
    let frame = 0;
    let startTime;
    const tick = (time) => {
      if (startTime === undefined) startTime = time;
      const progress = Math.min((time - startTime) / duration, 1);
      const eased = 1 - (1 - progress) ** 3;
      setCount(Math.round(target * eased));
      if (progress < 1) frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [value, duration]);
  return count;
}

function AnimatedNumber({ value }) {
  return <>{new Intl.NumberFormat().format(useCountUp(value))}</>;
}

function SeverityBadge({ severity }) {
  const normalized = SEVERITIES.find((item) => item.toLowerCase() === String(severity || "").toLowerCase()) || "Unknown";
  return <span className={`severity-badge severity-${normalized.toLowerCase()}`}>{normalized}</span>;
}

function StageTracker({ stages, progress, elapsed }) {
  const completed = progress?.completed_stages || [];
  const current = progress?.current_stage;
  return (
    <section className="progress-panel" aria-live="polite" aria-label="Live analysis progress">
      <div className="progress-head">
        <div className="progress-intro">
          <span className="eyebrow">Pipeline activity</span>
          <p>{progress?.status === "complete" ? "Analysis complete" : stages.find((step) => step.id === current)?.hint || "Starting analysis…"}</p>
        </div>
        <span className="elapsed"><Icon name="clock" size={15} /> {elapsed}s elapsed</span>
      </div>
      <div className={`stage-list stage-count-${stages.length}`}>
        {stages.map((stage, index) => {
          const isComplete = completed.includes(stage.id);
          const isActive = current === stage.id && progress?.status === "running";
          return (
            <div className={`stage-item ${isComplete ? "is-complete" : ""} ${isActive ? "is-active" : ""}`} key={stage.id}>
              <div className="stage-track">
                <span className="stage-marker">
                  {isComplete ? <Icon name="check" size={14} /> : isActive ? <span className="stage-spinner" /> : String(index + 1).padStart(2, "0")}
                </span>
                {index < stages.length - 1 && <span className="stage-connector" />}
              </div>
              <span className="stage-label">{stage.label}</span>
            </div>
          );
        })}
      </div>
      <p className="progress-footnote">Stage changes are reported by completed backend graph nodes.</p>
    </section>
  );
}

function StatBar({ items }) {
  return (
    <div className="stat-bar">
      {items.map((item) => (
        <div className={`stat-cell ${item.tone || ""}`} key={item.label}>
          <span className="stat-value"><AnimatedNumber value={item.value} /></span>
          <span className="stat-label">{item.label}</span>
        </div>
      ))}
    </div>
  );
}

function ReportActions({ report, fileName, open, onToggle }) {
  const download = () => {
    const blob = new Blob([report.markdown_summary || "# Threat analysis report\n"], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = fileName;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  return (
    <div className="report-tools">
      <button className="button button-secondary button-small" type="button" onClick={onToggle}>
        <Icon name="file" size={15} /> {open ? "Hide report" : "View Markdown"}
      </button>
      <button className="button button-quiet button-small" type="button" onClick={download}>
        <Icon name="download" size={15} /> Download
      </button>
    </div>
  );
}

function MarkdownReport({ report, open }) {
  if (!open) return null;
  return <pre className="markdown-report">{report.markdown_summary || "No Markdown summary was returned."}</pre>;
}

function ErrorNotice({ error, onDismiss }) {
  if (!error) return null;
  return (
    <div className="error-notice" role="alert">
      <div className="error-icon"><Icon name="alert" size={19} /></div>
      <div className="error-copy">
        <strong>Analysis could not finish</strong>
        <p>{error}</p>
      </div>
      <button className="icon-button" type="button" aria-label="Dismiss error" onClick={onDismiss}><Icon name="close" size={17} /></button>
    </div>
  );
}

function formatApiError(detail) {
  const raw = typeof detail === "string" ? detail : "The backend returned an unexpected response.";
  if (/set GROQ_API_KEY and\/or GEMINI_API_KEY/i.test(raw) || /no llm provider key/i.test(raw)) {
    return import.meta.env.PROD
      ? "No model key is configured. Add GROQ_API_KEY and GEMINI_API_KEY in the Vercel project's Environment Variables, then redeploy."
      : "No model key is configured. Set GROQ_API_KEY and/or GEMINI_API_KEY in your local environment, then restart FastAPI.";
  }
  if (/fetch failed|failed to fetch|networkerror|network request failed/i.test(raw)) {
    return import.meta.env.PROD
      ? "Could not reach the analysis API. Check that the Vercel deployment completed and inspect its function logs."
      : `Could not reach the FastAPI service at ${API_BASE}. Start the backend with uvicorn main:app --reload and check the API address.`;
  }
  if (/NVD|429|rate limit/i.test(raw)) {
    return "The NVD lookup did not complete. It may be temporarily unavailable or rate-limited; wait a moment and retry.";
  }
  return raw.replace(/^Pipeline failed:\s*/i, "").replace(/^Log pipeline failed:\s*/i, "").slice(0, 460);
}

function useApiStatus() {
  const [status, setStatus] = useState("checking");
  useEffect(() => {
    let active = true;
    let timer;
    const check = async () => {
      try {
        const response = await fetch(`${API_BASE}/openapi.json`);
        if (active) setStatus(response.ok ? "online" : "offline");
      } catch {
        if (active) setStatus("offline");
      }
      if (active) timer = window.setTimeout(check, 18000);
    };
    check();
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, []);
  return status;
}

function Header({ view, onNavigate, apiStatus, theme, onToggleTheme }) {
  const links = [
    ["home", "Overview"],
    ["cve", "CVE intelligence"],
    ["logs", "Log analysis"],
  ];
  return (
    <header className="site-header">
      <a className="brand" href="#top" onClick={(event) => { event.preventDefault(); onNavigate("home"); }} aria-label="Sentinel overview">
        <span className="brand-mark"><Icon name="shield" size={20} /></span>
        <span className="brand-name">SENTINEL<span className="brand-divider">/</span><small>THREAT INTELLIGENCE</small></span>
      </a>
      <nav className="main-nav" aria-label="Main navigation">
        {links.map(([id, label]) => (
          <button key={id} className={`nav-link ${view === id ? "active" : ""}`} type="button" onClick={() => onNavigate(id)}>{label}</button>
        ))}
      </nav>
      <div className="header-tools">
        <div className="api-indicator">
          <span className={`api-light api-${apiStatus}`} />
          <span className="api-label">API {apiStatus === "checking" ? "CHECKING" : apiStatus.toUpperCase()}</span>
          <span className="api-address">127.0.0.1:8000</span>
        </div>
        <button className="theme-toggle" type="button" onClick={onToggleTheme} aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`} title={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}>
          <Icon name={theme === "dark" ? "sun" : "moon"} size={15} />
          <span>{theme === "dark" ? "LIGHT" : "DARK"}</span>
        </button>
      </div>
    </header>
  );
}

function Eyebrow({ children, number }) {
  return <div className="section-eyebrow"><span>§ {number}</span><i />{children}</div>;
}

function Landing({ onNavigate, apiStatus }) {
  return (
    <>
      <section className="hero-section" id="top">
        <div className="hero-copy">
          <div className="hero-kicker"><span className="kicker-line" /> CYBERSECURITY / INTELLIGENCE CONSOLE</div>
          <h1>Make the next<br />threat <em>visible.</em></h1>
          <p className="hero-description">Turn live vulnerability data and raw security logs into clear, actionable intelligence — in one focused workspace.</p>
          <div className="hero-actions">
            <button className="button button-primary" type="button" onClick={() => onNavigate("cve")}>Explore CVEs <Icon name="arrow" size={17} /></button>
            <button className="button button-outline" type="button" onClick={() => onNavigate("logs")}>Analyze a log <Icon name="arrow" size={17} /></button>
          </div>
          <div className="hero-footnote"><span className="tiny-dot" /> LOCAL ANALYSIS / REAL NVD DATA / TWO SIGNAL PATHS</div>
        </div>
        <div className="hero-visual" aria-label="Decorative threat signal visualization">
          <div className="visual-topline"><span>THREAT SURFACE</span><span>LIVE SIGNAL MAP <b>●</b></span></div>
          <div className="radar-wrap">
            <div className="radar-grid" />
            <div className="radar-ring ring-one" />
            <div className="radar-ring ring-two" />
            <div className="radar-ring ring-three" />
            <div className="radar-cross cross-x" />
            <div className="radar-cross cross-y" />
            <div className="radar-sweep" />
            <div className="radar-sphere" aria-hidden="true">
              <span className="sphere-orbit sphere-orbit-a" />
              <span className="sphere-orbit sphere-orbit-b" />
              <span className="sphere-highlight" />
            </div>
            <span className="radar-point point-one"><i /></span>
            <span className="radar-point point-two"><i /></span>
            <span className="radar-point point-three"><i /></span>
            <span className="radar-point point-four"><i /></span>
            <span className="radar-coord coord-a">45.4215° N</span>
            <span className="radar-coord coord-b">73.5673° W</span>
          </div>
          <div className="signal-readout">
            <div><span className="readout-label">SIGNAL CLASSES</span><strong><i className="legend-red" />Vulnerability <i className="legend-cyan" />Access log</strong></div>
            <div className="readout-pulse"><span /> ANALYSIS READY</div>
          </div>
          <div className="visual-corner corner-tl" /><div className="visual-corner corner-br" />
        </div>
      </section>

      <section className="entry-section">
        <div className="section-heading-row">
          <div><Eyebrow number="01">Choose a signal path</Eyebrow><h2>Two ways into the threat.</h2></div>
          <p className="section-side-note">A clear view from public vulnerability records to activity already inside your logs.</p>
        </div>
        <div className="entry-grid">
          <button className="entry-card entry-cve" type="button" onClick={() => onNavigate("cve")}>
            <div className="entry-card-top"><span className="entry-icon"><Icon name="search" size={22} /></span><span className="entry-number">PATH 01</span></div>
            <div className="entry-card-copy"><h3>CVE intelligence</h3><p>Search current NVD disclosures. Get a concise risk readout and a practical first action for each vulnerability.</p></div>
            <span className="entry-card-link">Open vulnerability lookup <Icon name="arrow" size={16} /></span>
            <span className="entry-card-index">01</span>
          </button>
          <button className="entry-card entry-logs" type="button" onClick={() => onNavigate("logs")}>
            <div className="entry-card-top"><span className="entry-icon"><Icon name="terminal" size={22} /></span><span className="entry-number">PATH 02</span></div>
            <div className="entry-card-copy"><h3>Log threat analysis</h3><p>Inspect access and authentication logs for repeated failures, injection attempts, old software and matching CVEs.</p></div>
            <span className="entry-card-link">Upload a log file <Icon name="arrow" size={16} /></span>
            <span className="entry-card-index">02</span>
          </button>
        </div>
      </section>

      <section className="signal-strip">
        <div><span className="strip-icon"><Icon name="network" size={18} /></span><strong>REAL-WORLD SIGNAL</strong><p>Public NVD vulnerability records</p></div>
        <div><span className="strip-icon"><Icon name="pulse" size={18} /></span><strong>DETERMINISTIC FIRST</strong><p>Rules surface evidence before analysis</p></div>
        <div><span className="strip-icon"><Icon name="spark" size={18} /></span><strong>EXPLAINABLE OUTPUT</strong><p>Risk, severity and next steps in plain English</p></div>
        <div className="strip-status"><span className={`api-light api-${apiStatus}`} /><span>LOCAL API {apiStatus === "online" ? "CONNECTED" : apiStatus === "checking" ? "CHECKING" : "NOT CONNECTED"}</span></div>
      </section>
    </>
  );
}

function ToolShell({ number, eyebrow, title, description, onBack, children }) {
  return (
    <section className="tool-page">
      <div className="tool-intro">
        <button className="back-link" type="button" onClick={onBack}>← Overview</button>
        <Eyebrow number={number}>{eyebrow}</Eyebrow>
        <h1>{title}</h1>
        <p>{description}</p>
      </div>
      {children}
    </section>
  );
}

function CVECard({ cve, index }) {
  const severity = cve.severity_classification || cve.cvss_severity || "Unknown";
  return (
    <article className="finding-card cve-result-card" style={{ animationDelay: `${Math.min(index, 10) * 45}ms` }}>
      <div className="finding-card-head">
        <div className="finding-id-row"><a className="technical-id" href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve.cve_id)}`} target="_blank" rel="noreferrer">{cve.cve_id}<Icon name="arrow" size={12} /></a><SeverityBadge severity={severity} /></div>
        <span className="published-date">PUBLISHED <b>{cve.published_at ? new Date(cve.published_at).toLocaleDateString() : "—"}</b></span>
      </div>
      <div className="cve-card-body">
        <div className="cve-score"><span>CVSS</span><strong>{cve.cvss_score ?? "—"}</strong><small>{cve.cvss_severity || "NO SCORE"}</small></div>
        <div className="cve-summary"><span className="card-label">ANALYST SUMMARY</span><h3>{cve.risk_summary || "No analyst summary returned."}</h3><p>{cve.description}</p></div>
      </div>
      <div className="recommendation"><span className="recommendation-icon"><Icon name="shield" size={16} /></span><div><span className="card-label">RECOMMENDED ACTION</span><p>{cve.recommended_action || "Review vendor guidance and assess affected assets."}</p></div><span className="provider-tag">{cve.analysis_provider || "LLM"}</span></div>
    </article>
  );
}

function CVEView({ onBack }) {
  const [keyword, setKeyword] = useState("");
  const [daysBack, setDaysBack] = useState("7");
  const [context, setContext] = useState("");
  const [report, setReport] = useState(null);
  const [progress, setProgress] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [startedAt, setStartedAt] = useState(null);
  const [elapsed, setElapsed] = useState(0);
  const [markdownOpen, setMarkdownOpen] = useState(false);

  useEffect(() => {
    if (!busy || !startedAt) return undefined;
    const timer = window.setInterval(() => setElapsed(Math.floor((Date.now() - startedAt) / 1000)), 500);
    return () => window.clearInterval(timer);
  }, [busy, startedAt]);

  const analyze = useCallback(async (event) => {
    event?.preventDefault();
    const analysisId = crypto.randomUUID();
    const controller = new AbortController();
    setBusy(true);
    setError("");
    setReport(null);
    setMarkdownOpen(false);
    setElapsed(0);
    setStartedAt(Date.now());
    setProgress({ status: "running", current_stage: CVE_STAGES[0].id, completed_stages: [] });

    const monitorProgress = async () => {
      while (!controller.signal.aborted) {
        try {
          const response = await fetch(`${API_BASE}/analyze/progress/${analysisId}`, { signal: controller.signal });
          if (response.ok) {
            const snapshot = await response.json();
            setProgress(snapshot);
            if (["complete", "error"].includes(snapshot.status)) return;
          }
        } catch (exception) {
          if (controller.signal.aborted) return;
        }
        await new Promise((resolve) => window.setTimeout(resolve, 650));
      }
    };
    const progressTask = monitorProgress();

    try {
      const params = new URLSearchParams({ days_back: daysBack });
      if (keyword.trim()) params.set("keyword", keyword.trim());
      if (context.trim()) params.set("context", context.trim());
      const response = await fetch(`${API_BASE}/analyze/cve-threats?${params.toString()}`, {
        method: "POST",
        headers: { "X-Analysis-ID": analysisId },
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(formatApiError(payload.detail || payload.message));
      setReport(payload);
      setProgress({ status: "complete", current_stage: null, completed_stages: CVE_STAGES.map((stage) => stage.id) });
    } catch (exception) {
      setError(formatApiError(exception.message));
    } finally {
      controller.abort();
      await progressTask;
      setBusy(false);
    }
  }, [context, daysBack, keyword]);

  const cves = report?.cves || [];
  const counts = report?.severity_counts || {};

  return (
    <ToolShell number="01" eyebrow="Vulnerability intelligence" title="CVE threat lookup" description="Pull recent disclosures from the National Vulnerability Database, then turn each record into a focused risk briefing." onBack={onBack}>
      <div className="tool-layout">
        <div className="tool-main-column">
          <form className="query-panel" onSubmit={analyze}>
            <div className="panel-heading"><div><span className="panel-number">01 / QUERY</span><h2>Set your search scope</h2></div><span className="panel-source"><i /> NVD API / LIVE</span></div>
            <div className="query-fields">
              <label className="field-group field-keyword"><span>Keyword <small>OPTIONAL</small></span><div className="input-wrap"><Icon name="search" size={17} /><input value={keyword} onChange={(event) => setKeyword(event.target.value)} placeholder="e.g. Apache, OpenSSH, Microsoft" /></div><small className="field-note">Search across NVD vulnerability records</small></label>
              <label className="field-group field-days"><span>Published within</span><div className="select-wrap"><select value={daysBack} onChange={(event) => setDaysBack(event.target.value)}><option value="1">Last 24 hours</option><option value="7">Last 7 days</option><option value="14">Last 14 days</option><option value="30">Last 30 days</option><option value="90">Last 90 days</option><option value="120">Last 120 days</option></select><Icon name="chevron" size={16} /></div><small className="field-note">Maximum window: 120 days</small></label>
              <label className="field-group field-context"><span>Add context about your environment — optional</span><div className="input-wrap"><Icon name="shield" size={16} /><input value={context} onChange={(event) => setContext(event.target.value)} placeholder="e.g. internal dev server, not internet-facing" /></div><small className="field-note">Helps tailor severity and recommended next steps</small></label>
            </div>
            <div className="query-footer"><span className="form-hint"><Icon name="network" size={14} /> First NVD result page · LLM analysis per CVE</span><button className="button button-primary" type="submit" disabled={busy}><Icon name={busy ? "pulse" : "search"} size={16} />{busy ? "Analyzing…" : "Run CVE analysis"}<Icon name="arrow" size={15} /></button></div>
          </form>

          {busy && <StageTracker stages={CVE_STAGES} progress={progress} elapsed={elapsed} />}
          <ErrorNotice error={error} onDismiss={() => setError("")} />
          {report && (
            <section className="results-section" aria-live="polite">
              <div className="results-heading"><div><Eyebrow number="02">Analysis output</Eyebrow><h2>Vulnerability briefing</h2><p>{report.query?.keyword ? `Results for “${report.query.keyword}”` : "Recent NVD disclosures"} <span>·</span> last {report.query?.days_back} days</p></div><ReportActions report={report} fileName="cve-threat-briefing.md" open={markdownOpen} onToggle={() => setMarkdownOpen((value) => !value)} /></div>
              <StatBar items={[
                { label: "Analyzed", value: report.cves_returned_and_analyzed || 0 },
                { label: "NVD total", value: report.total_matching_cves || 0 },
                { label: "Critical", value: counts.Critical || 0, tone: "tone-critical" },
                { label: "High", value: counts.High || 0, tone: "tone-high" },
                { label: "Medium", value: counts.Medium || 0 },
                { label: "Low", value: counts.Low || 0, tone: "tone-safe" },
              ]} />
              <MarkdownReport report={report} open={markdownOpen} />
              {cves.length ? <div className="results-grid">{cves.map((cve, index) => <CVECard cve={cve} index={index} key={cve.cve_id || index} />)}</div> : <div className="empty-state"><span className="empty-icon"><Icon name="search" size={22} /></span><h3>No CVE records in this result page</h3><p>Try widening the publication window or removing the keyword filter.</p></div>}
              <div className="report-meta"><span>Generated {report.generated_at ? new Date(report.generated_at).toLocaleString() : "just now"}</span><span>LLM providers · {(report.llm_providers_used || []).join(" → ") || "none"}</span></div>
            </section>
          )}
        </div>
        <aside className="tool-aside">
          <div className="aside-card aside-signal"><span className="aside-label">DATA SOURCE</span><div className="source-emblem"><Icon name="network" size={21} /></div><h3>National Vulnerability Database</h3><p>Live CVE 2.0 records from NIST, filtered by publication date and optional keyword.</p><a href="https://nvd.nist.gov/developers/vulnerabilities" target="_blank" rel="noreferrer">NVD API reference <Icon name="arrow" size={13} /></a></div>
          <div className="aside-card aside-note"><span className="aside-label">HOW TO READ THIS</span><div className="aside-note-row"><span className="note-index">01</span><p><b>CVSS</b> is the source score from NVD.</p></div><div className="aside-note-row"><span className="note-index">02</span><p><b>Severity</b> is the LLM's assessment for this briefing.</p></div><div className="aside-note-row"><span className="note-index">03</span><p><b>Action</b> is a practical defensive next step.</p></div></div>
          <div className="aside-provider"><span className="provider-pulse" /><span>LLM ROUTING</span><b>Groq primary <i>→</i> Gemini backup</b></div>
        </aside>
      </div>
    </ToolShell>
  );
}

function LogFindingCard({ finding, index }) {
  const severity = finding.severity_classification || "Unknown";
  const label = FINDING_LABELS[finding.type] || finding.type?.replaceAll("_", " ") || "Threat finding";
  const ips = finding.affected_ips || [];
  const lines = finding.line_numbers || [];
  return (
    <article className="finding-card log-finding-card" style={{ animationDelay: `${Math.min(index, 10) * 45}ms` }}>
      <div className="finding-card-head">
        <div className="finding-id-row"><span className={`type-indicator type-${finding.type || "generic"}`}><Icon name={finding.type === "known_vulnerability" ? "network" : finding.type === "outdated_software" ? "alert" : "pulse"} size={14} />{label}</span><SeverityBadge severity={severity} /></div>
        <span className="technical-id plain-id">{finding.finding_id || `FINDING-${index + 1}`}</span>
      </div>
      <div className="log-card-main"><div><h3>{finding.title || label}</h3><p className="finding-explanation">{finding.risk_explanation || finding.details}</p></div><div className="finding-location"><span className="card-label">AFFECTED</span>{ips.length ? ips.map((ip) => <code key={ip}>{ip}</code>) : <code>IP not extracted</code>}<span className="line-reference">LINE{lines.length === 1 ? "" : "S"} {lines.join(", ") || "—"}</span></div></div>
      <div className="recommendation"><span className="recommendation-icon"><Icon name="shield" size={16} /></span><div><span className="card-label">RECOMMENDED NEXT STEPS</span><p>{finding.recommended_next_steps || "Review the affected system and apply the appropriate mitigation."}</p></div><span className="provider-tag">{finding.analysis_provider || "RULE"}</span></div>
      <details className="evidence-details"><summary><span><Icon name="terminal" size={15} /> Evidence from source log</span><span className="evidence-count">{(finding.evidence_lines || []).length} line(s) <Icon name="chevron" size={14} /></span></summary><div className="evidence-list">{(finding.evidence_lines || []).map((line, lineIndex) => <div className="evidence-line" key={`${lineIndex}-${line}`}><span>{lines[lineIndex] ? String(lines[lineIndex]).padStart(3, "0") : "---"}</span><code>{line}</code></div>)}</div></details>
      {finding.nvd_cves?.length > 0 && <div className="related-cves"><span className="card-label">NVD MATCHES</span><div>{finding.nvd_cves.map((cve) => <a href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve.cve_id)}`} target="_blank" rel="noreferrer" key={cve.cve_id}>{cve.cve_id}<Icon name="arrow" size={11} /></a>)}</div></div>}
    </article>
  );
}

function LogView({ onBack }) {
  const [file, setFile] = useState(null);
  const [inputMode, setInputMode] = useState("file");
  const [logText, setLogText] = useState("");
  const [context, setContext] = useState("");
  const [dragging, setDragging] = useState(false);
  const [report, setReport] = useState(null);
  const [progress, setProgress] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [startedAt, setStartedAt] = useState(null);
  const [elapsed, setElapsed] = useState(0);
  const [markdownOpen, setMarkdownOpen] = useState(false);
  const inputRef = useRef(null);

  useEffect(() => {
    if (!busy || !startedAt) return undefined;
    const timer = window.setInterval(() => setElapsed(Math.floor((Date.now() - startedAt) / 1000)), 500);
    return () => window.clearInterval(timer);
  }, [busy, startedAt]);

  const chooseFile = (nextFile) => {
    if (!nextFile) return;
    setFile(nextFile);
    setInputMode("file");
    setError("");
    setReport(null);
  };

  const analyzeLog = useCallback(async (selectedFile = inputMode === "file" ? file : null) => {
    if (!selectedFile && !logText.trim()) {
      setError(inputMode === "file" ? "Choose a plain-text .log or .txt file first." : "Paste some plain-text log lines first.");
      return;
    }
    const analysisId = crypto.randomUUID();
    const controller = new AbortController();
    setBusy(true);
    setError("");
    setReport(null);
    setMarkdownOpen(false);
    setElapsed(0);
    setStartedAt(Date.now());
    setProgress({ status: "running", current_stage: LOG_STAGES[0].id, completed_stages: [] });

    const monitorProgress = async () => {
      while (!controller.signal.aborted) {
        try {
          const response = await fetch(`${API_BASE}/analyze/progress/${analysisId}`, { signal: controller.signal });
          if (response.ok) {
            const snapshot = await response.json();
            setProgress(snapshot);
            if (["complete", "error"].includes(snapshot.status)) return;
          }
        } catch {
          if (controller.signal.aborted) return;
        }
        await new Promise((resolve) => window.setTimeout(resolve, 650));
      }
    };
    const progressTask = monitorProgress();

    try {
      const formData = new FormData();
      if (selectedFile) formData.append("file", selectedFile, selectedFile.name);
      else formData.append("log_text", logText);
      if (context.trim()) formData.append("context", context.trim());
      const response = await fetch(`${API_BASE}/analyze/log-upload`, {
        method: "POST",
        headers: { "X-Analysis-ID": analysisId },
        body: formData,
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(formatApiError(payload.detail || payload.message));
      setReport(payload);
      setProgress({ status: "complete", current_stage: null, completed_stages: LOG_STAGES.map((stage) => stage.id) });
    } catch (exception) {
      setError(formatApiError(exception.message));
    } finally {
      controller.abort();
      await progressTask;
      setBusy(false);
    }
  }, [context, file, inputMode, logText]);

  const runSample = async () => {
    try {
      setError("");
      const response = await fetch(`${import.meta.env.BASE_URL}sample_security.log`);
      if (!response.ok) throw new Error("The included sample log could not be loaded. Try selecting sample_security.log from the project folder.");
      const sample = new File([await response.blob()], "sample_security.log", { type: "text/plain" });
      chooseFile(sample);
      await analyzeLog(sample);
    } catch (exception) {
      setError(formatApiError(exception.message));
    }
  };

  const onDrop = (event) => {
    event.preventDefault();
    setDragging(false);
    chooseFile(event.dataTransfer.files?.[0]);
  };
  const findings = report?.findings || [];
  const counts = report?.severity_counts || {};

  return (
    <ToolShell number="02" eyebrow="Endpoint telemetry" title="Log threat analysis" description="Bring a raw access or authentication log. Deterministic checks find suspicious activity, then NVD and LLM analysis add context." onBack={onBack}>
      <div className="tool-layout log-tool-layout">
        <div className="tool-main-column">
          <section className="query-panel upload-panel" data-input-mode={inputMode}>
            <div className="panel-heading"><div><span className="panel-number">01 / INGEST</span><h2>Bring your log into focus</h2></div><button className="sample-button" type="button" onClick={runSample} disabled={busy}><Icon name="spark" size={15} /> Run sample log</button></div>
            <div className="ingest-mode-tabs" role="tablist" aria-label="Log input mode">
              <button className={inputMode === "file" ? "is-active" : ""} type="button" role="tab" aria-selected={inputMode === "file"} onClick={() => setInputMode("file")}><Icon name="upload" size={14} /> Upload file</button>
              <button className={inputMode === "paste" ? "is-active" : ""} type="button" role="tab" aria-selected={inputMode === "paste"} onClick={() => setInputMode("paste")}><Icon name="terminal" size={14} /> Paste text</button>
            </div>
            <div className={`drop-zone ${dragging ? "is-dragging" : ""} ${file ? "has-file" : ""}`} onDragOver={(event) => { event.preventDefault(); setDragging(true); }} onDragLeave={() => setDragging(false)} onDrop={onDrop} onClick={() => inputRef.current?.click()} onKeyDown={(event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); inputRef.current?.click(); } }} role="button" tabIndex={0} aria-label="Choose a plain text log file or drop one here">
              <input ref={inputRef} type="file" accept=".log,.txt,text/plain" hidden onChange={(event) => chooseFile(event.target.files?.[0])} />
              <span className="drop-icon"><Icon name={file ? "file" : "upload"} size={22} /></span>
              <div className="drop-copy">{file ? <><strong>{file.name}</strong><span>{(file.size / 1024).toFixed(file.size < 1024 ? 0 : 1)} KB · ready · click to replace</span></> : <><strong>Drop a log file here</strong><span>or <u>browse your files</u> · plain text .log or .txt</span></>}</div>
              {file && <span className="remove-file" aria-hidden="true"><Icon name="close" size={16} /></span>}
              {!file && <span className="drop-format">TXT<br />LOG</span>}
            </div>
            {inputMode === "paste" && <label className="field-group paste-field"><span>Paste raw log lines</span><textarea className="log-textarea" value={logText} onChange={(event) => { setLogText(event.target.value); setReport(null); }} placeholder="Paste Apache, Nginx, SSH, or other plain-text logs here…" rows={8} /><small className="field-note">The same parser and detection pipeline is used for pasted text and uploaded files</small></label>}
            <label className="field-group field-context log-context-field"><span>Add context about your environment — optional</span><div className="input-wrap"><Icon name="shield" size={16} /><input value={context} onChange={(event) => setContext(event.target.value)} placeholder="e.g. production, customer-facing, handles payment data" /></div><small className="field-note">Helps tailor severity and recommended next steps</small></label>
            <div className="query-footer upload-footer"><span className="form-hint"><Icon name="shield" size={14} /> Parsed in memory · no log archive</span><button className="button button-primary" type="button" onClick={() => analyzeLog()} disabled={busy || (inputMode === "file" ? !file : !logText.trim())}><Icon name={busy ? "pulse" : "terminal"} size={16} />{busy ? "Scanning…" : "Analyze log"}<Icon name="arrow" size={15} /></button></div>
          </section>

          {busy && <StageTracker stages={LOG_STAGES} progress={progress} elapsed={elapsed} />}
          <ErrorNotice error={error} onDismiss={() => setError("")} />
          {report && (
            <section className="results-section" aria-live="polite">
              <div className="results-heading"><div><Eyebrow number="03">Analysis output</Eyebrow><h2>Threat findings</h2><p><span className="mono-inline">{report.filename}</span><span>·</span>{report.detected_format?.replaceAll("_", " ")}<span>·</span>{report.log_lines_parsed} lines parsed</p></div><ReportActions report={report} fileName="log-threat-analysis.md" open={markdownOpen} onToggle={() => setMarkdownOpen((value) => !value)} /></div>
              <StatBar items={[
                { label: "Findings", value: report.finding_count || 0 },
                { label: "Critical", value: counts.Critical || 0, tone: "tone-critical" },
                { label: "High", value: counts.High || 0, tone: "tone-high" },
                { label: "Medium", value: counts.Medium || 0 },
                { label: "Low", value: counts.Low || 0, tone: "tone-safe" },
              ]} />
              <MarkdownReport report={report} open={markdownOpen} />
              {report.software_versions?.length > 0 && <div className="software-strip"><span className="card-label">SOFTWARE OBSERVED</span><div>{report.software_versions.map((software) => <code key={`${software.product}-${software.version}`}>{software.display}</code>)}</div></div>}
              {findings.length ? <div className="results-grid">{findings.map((finding, index) => <LogFindingCard finding={finding} index={index} key={finding.finding_id || index} />)}</div> : <div className="empty-state"><span className="empty-icon"><Icon name="check" size={22} /></span><h3>No findings in this pass</h3><p>The rules and NVD cross-reference found no suspicious patterns. This is not a guarantee that the log is threat-free.</p></div>}
              <div className="report-meta"><span>Generated {report.generated_at ? new Date(report.generated_at).toLocaleString() : "just now"}</span><span>LLM providers · {(report.llm_providers_used || []).join(" → ") || "not needed"}</span></div>
            </section>
          )}
        </div>
        <aside className="tool-aside">
          <div className="aside-card aside-signal"><span className="aside-label">SUPPORTED INPUT</span><div className="source-emblem source-emblem-cyan"><Icon name="terminal" size={21} /></div><h3>Plain-text telemetry</h3><p>Apache / Nginx access logs, SSH authentication logs, and unrecognized text scanned as a generic fallback.</p><div className="format-tags"><span>ACCESS</span><span>AUTH / SSH</span><span>GENERIC</span></div></div>
          <div className="aside-card aside-note"><span className="aside-label">DETECTION PASSES</span><div className="aside-note-row"><span className="note-index">01</span><p>Repeated failures from one IP inside a configurable time window.</p></div><div className="aside-note-row"><span className="note-index">02</span><p>SQLi, XSS, traversal patterns and older version hints.</p></div><div className="aside-note-row"><span className="note-index">03</span><p>Software/version strings searched against the live NVD API.</p></div></div>
          <div className="aside-provider"><span className="provider-pulse" /><span>DEFAULT THRESHOLD</span><b>5 failures <i>·</i> 60 seconds</b></div>
        </aside>
      </div>
    </ToolShell>
  );
}

function Footer({ onNavigate }) {
  return (
    <footer className="site-footer">
      <button className="footer-brand" type="button" onClick={() => onNavigate("home")}><span className="footer-mark"><Icon name="shield" size={16} /></span> SENTINEL <span>/</span> THREAT INTELLIGENCE</button>
      <span>LOCAL PROTOTYPE <i /> NVD DATA <i /> LANGGRAPH PIPELINES</span>
      <span>BUILT FOR CLARITY. RUN LOCALLY.</span>
    </footer>
  );
}

export default function App() {
  const [view, setView] = useState("home");
  const [theme, setTheme] = useState(() => window.localStorage.getItem("sentinel-theme") === "light" ? "light" : "dark");
  const apiStatus = useApiStatus();
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    window.localStorage.setItem("sentinel-theme", theme);
  }, [theme]);
  const navigate = (nextView) => {
    setView(nextView);
    window.scrollTo({ top: 0, behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
  };

  return (
    <div className="app-shell" data-theme={theme}>
      <div className="ambient-glow glow-one" /><div className="ambient-glow glow-two" />
      <div className="page-frame">
        <Header view={view} onNavigate={navigate} apiStatus={apiStatus} theme={theme} onToggleTheme={() => setTheme((value) => value === "dark" ? "light" : "dark")} />
        <main>
          <div hidden={view !== "home"}><Landing onNavigate={navigate} apiStatus={apiStatus} /></div>
          <div hidden={view !== "cve"}><CVEView onBack={() => navigate("home")} /></div>
          <div hidden={view !== "logs"}><LogView onBack={() => navigate("home")} /></div>
        </main>
        <Footer onNavigate={navigate} />
      </div>
    </div>
  );
}
