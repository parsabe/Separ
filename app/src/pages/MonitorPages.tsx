import { useState } from "react";
import { useI18n } from "../i18n";
import { StatusBadge } from "../components/StatusBadge";
import { StoriesTable } from "./Overview";
import type { SeparApiClient } from "../api/client";
import type { AgentInfo, CatalogModelInfo, CommandVerdictCard, DaemonState, PageId, ThemeChoice, UiPrefs } from "../types";

export function Page({ title, description, children }: { title: string; description?: string; children: React.ReactNode }) {
  return <section className="page-stack"><header><h1 className="separ-page-title">{title}</h1>{description && <p className="separ-muted mt-1">{description}</p>}</header>{children}</section>;
}

function Panel({ children }: { children: React.ReactNode }) {
  return <div className="separ-card p-5 space-y-3 overflow-auto">{children}</div>;
}

function Details({ entries }: { entries: [string, string | number | boolean | null | undefined][] }) {
  return <dl className="grid gap-3 sm:grid-cols-2">{entries.map(([key, value]) => <div key={key} className="rounded-control bg-surface-2 p-3 min-w-0">
    <dt className="separ-kpi-label">{key}</dt><dd className="break-words">{value === null || value === undefined ? "—" : String(value)}</dd>
  </div>)}</dl>;
}

export function MonitorPages({ page, title, state, client, storyId, onStory, onChat, inactive, readOnly, refresh, models, agents, prefs, updatePrefs, onConnect, onSetup }: {
  page: PageId; title: string; state: DaemonState | null; client: SeparApiClient;
  storyId?: string; onStory: (id: string) => void; onChat: (id?: string) => void;
  inactive: boolean; readOnly: boolean; refresh: () => void; models: CatalogModelInfo[];
  agents: AgentInfo[]; prefs: UiPrefs; updatePrefs: (p: Partial<UiPrefs>) => void; onConnect: () => void; onSetup: () => void;
}) {
  const { t } = useI18n();
  const [filter, setFilter] = useState("all");
  const [query, setQuery] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState("");
  const [verdict, setVerdict] = useState<CommandVerdictCard>();
  const [selectedHold, setSelectedHold] = useState("");
  const [authorization, setAuthorization] = useState<File>();
  const [modelStatus, setModelStatus] = useState("");
  const noData = <p className="separ-muted">{t(state ? "common.noData" : "common.noConnection")}</p>;
  const run = async (action: () => Promise<unknown>) => {
    setError(""); setResult(""); setBusy(true);
    try { const value = await action(); if (typeof value === "string") setResult(value); refresh(); }
    catch { setError(t("common.requestFailed")); }
    finally { setBusy(false); }
  };
  const button = (label: string, action: () => Promise<unknown>) =>
    <button className="control" disabled={!state || readOnly || busy} onClick={() => void run(action)}>{label}</button>;
  let content: React.ReactNode;
  switch (page) {
    case "live-events":
    case "incidents": {
      const stories = (state?.stories || []).filter(s => (page !== "incidents" || s.decision !== "allow" || s.story_id === storyId)
        && (filter === "all" || s.decision === filter) && (!query || [s.story_id, s.attack_type, ...s.event_types, ...s.roles].some(v => v.toLowerCase().includes(query.toLowerCase()))));
      const story = state?.stories.find(s => s.story_id === storyId);
      content = <><Panel>
        <div className="flex flex-wrap gap-2">
          <input className="control" aria-label={t("common.filter")} value={query} onChange={e => setQuery(e.target.value)} />
          <select className="control" aria-label={t("overview.colDecision")} value={filter} onChange={e => setFilter(e.target.value)}>
            <option value="all">{t("common.all")}</option>{["allow", "hold", "block"].map(k => <option value={k} key={k}>{t("status." + k)}</option>)}
          </select>
        </div><StoriesTable stories={stories} onSelect={onStory} /></Panel>
        {story && <Panel><div className="flex justify-between gap-3"><h2 className="separ-card-title">{story.attack_type} · {story.story_id}</h2><StatusBadge decision={story.decision}/></div>
          <p>{story.explanation}</p><Details entries={[
            [t("overview.colTime"), story.iso_ts || story.ts], ["Events", story.event_types.join(", ")],
            [t("questions.origin"), story.origins?.join(", ")], ["Roles", story.roles.join(", ")],
            ["Log odds (nats)", story.log_odds], ["Signals", story.signals.join(", ")],
            ["Tactics", story.tactics.join(", ")], ["Fingerprints", story.fingerprints.join(", ")],
          ]}/><button className="primary-button" onClick={() => onChat(story.story_id)}>{t("common.openChat")}</button></Panel>}
      </>;
      break;
    }
    case "rootkit": {
      const scan = state?.rootkit;
      content = <Panel>{button(t("pages.rootkit"), () => client.runRootkitScan())}
        {scan ? <><div><StatusBadge decision={scan.calculus_decision} /></div><Details entries={[
          ["Kernel modules", scan.kernel_modules_checked], ["Processes", scan.own_processes_inspected], ["Interfaces", scan.net_interfaces_checked], ["Log odds (nats)", scan.log_odds],
        ]}/>{scan.findings.map((item, i) => <p key={i} className="font-mono">{item.scanner} · {item.kind} · {item.severity} · {item.subject_fingerprint}</p>)}</> : noData}</Panel>;
      break;
    }
    case "policy": {
      const policy = state?.policy;
      content = <Panel>{policy ? <><Details entries={[
        ["Mode", policy.mode.toUpperCase()], ["Signature", policy.signature_ok ? "Ed25519 ✓" : "—"],
        ["SHA-256", policy.digest], ["Decision rule", policy.decision_rule],
        ["HOLD (nats)", policy.hold_thr], ["BLOCK (nats)", policy.block_thr],
      ]}/><details><summary>{t("nav.policy")}</summary><Details entries={Object.entries(policy.contracts)}/></details>
        <details><summary>{t("questions.effect")}</summary><p>{policy.protected_assets.join(", ")}</p></details>
        {button(t("common.refresh"), () => client.reloadPolicy())}</> : noData}</Panel>;
      break;
    }
    case "proposals":
      content = <Panel>{state?.learning_proposals?.length ? state.learning_proposals.map(p => <details key={p.file}>
        <summary className="font-semibold">{p.file} · {p.changes.length}</summary>
        <p className="font-mono text-xs break-all">{p.policy_digest}</p>
        <ul className="list-disc ml-5">{p.changes.map(c => <li key={c.id}>{c.role} · {c.field} · {JSON.stringify(c.proposed)} ({c.count})</li>)}</ul>
        <code>separ approve {JSON.stringify(p.file)} --by ADMIN --only {'<change-id>'}</code>
      </details>) : noData}</Panel>;
      break;
    case "quarantine":
      content = <><Panel>{state?.holds.length ? <ul className="space-y-2">{state.holds.map(h => <li key={h.hold_id}>
        <button className="control" onClick={() => { setSelectedHold(h.hold_id); setAuthorization(undefined); }}>{h.hold_id} · {h.story_id} · {h.state}</button>
        {selectedHold === h.hold_id && <div className="p-3 space-y-2"><p>{t("pages.holdFlow")}</p>
          <code className="block whitespace-normal break-all">separ permit-hold {h.hold_id} --platform {h.platform} --answer {h.platform === "server" ? "release" : "continue"} --boot {state.hold_boot} --policy-digest {state.policy.digest} --key ADMIN_KEY --out permit.json</code>
          <label className="grid gap-1">{t("pages.authorization")} <input type="file" accept=".json,application/json" onChange={e => setAuthorization(e.target.files?.[0])} /></label>
          <button type="button" className="primary-button" disabled={!authorization || readOnly || busy} onClick={() => void run(async () => {
            if (!authorization) return;
            await client.resolveHold(JSON.parse(await authorization.text()));
            setSelectedHold(""); setAuthorization(undefined);
          })}>{t("pages.resolveHold")}</button>
        </div>}
      </li>)}</ul> : noData}</Panel>
        {state && <Panel><Details entries={[[t("nav.quarantine"), state.quarantined.join(", ") || "—"], ["Backend", state.containment.backend], ...Object.entries(state.containment.actions)]}/>
          {state.containment.recent.map((a, i) => <p key={i} className="font-mono text-xs">{a.ts} · {a.action} · {a.target} · {a.status}</p>)}</Panel>}</>;
      break;
    case "deception":
      content = <Panel>{state?.deception ? <><Details entries={[["Decoys", state.deception.decoys_running ? "✓" : "—"], ...state.deception.canaries.map(c => [c.name, c.class] as [string, string])]}/>
        <ul>{state.deception.source_proposals.map(p => <li key={p.id}>{p.canary} · {p.source_display} · {p.hits} · {p.last_seen}</li>)}</ul></> : noData}</Panel>;
      break;
    case "models":
      content = <><Panel><div className="page-heading"><h2 className="separ-card-title">{t("assistant.agentLabel")}</h2><button className="control" onClick={onSetup}>{t("assistant.setup")}</button></div>
        {agents.length ? agents.map(a => <div key={a.id} className="p-3 bg-surface-2 rounded-control"><strong>{a.title}</strong><p className="font-mono text-xs">{a.tools.join(", ")}</p></div>) : noData}</Panel>
        <Panel><h2 className="separ-card-title">{t("assistant.modelLabel")}</h2>
          {models.length ? <table className="ledger"><thead><tr><th>{t("assistant.modelLabel")}</th><th>{t("pages.modelState")}</th><th>License</th><th>RAM</th><th>SHA-256</th><th>{t("common.details")}</th></tr></thead>
          <tbody>{models.map(m => <tr key={m.id}><td className="font-mono">{m.tag}</td><td>{t("modelStates." + m.status)}</td><td>{m.license}</td><td>{m.min_ram_gb} GB</td><td className="font-mono" title={m.digest}>{m.digest.slice(0, 19)}…</td><td>{t("assistant." + ({ recommended: "badgeRecommended", suggested: "badgeSuggested", unbenchmarked: "badgeUnbenchmarked" }[m.badge]))}
          {m.status === "missing" && <button className="control mt-1" onClick={async () => { try { await navigator.clipboard.writeText("separ models pull " + m.id); setModelStatus(t("assistant.copied")); } catch { setModelStatus(t("common.requestFailed")); } }}>{t("common.copyCommand")}</button>}</td></tr>)}</tbody></table> : noData}
          {modelStatus && <p role="status">{modelStatus}</p>}</Panel></>;
      break;
    case "sensors":
      content = <Panel>{inactive && <p className="bg-hold-soft text-hold rounded-control p-3 font-semibold">{t("windows.sensorsUnavailable")}</p>}
        {state?.health ? <><Details entries={[["Heartbeat", state.health.last_heartbeat], ["Self-tests", state.health.selftest.passed], ["Notifications", state.health.notifications.sent]]}/>
          <ul>{state.health.problems.map((p, i) => <li key={i}>{typeof p === "string" ? p : [p.kind, p.detail].filter(Boolean).join(" · ")}</li>)}</ul>
          <ul>{state.sensors?.map(s => <li key={s.name}>{s.alive ? "✓" : "⏸"} {s.name} ({s.mapped}, {s.errors})</li>)}</ul></> : noData}</Panel>;
      break;
    case "audit":
      content = <Panel>{button(t("common.run"), async () => (await client.runPrivacyAudit()).summary)}
        {result && <pre className="whitespace-pre-wrap font-mono text-xs" role="status">{result}</pre>}</Panel>;
      break;
    case "lab":
      content = <Panel><form className="flex flex-wrap gap-2" onSubmit={e => {
        e.preventDefault(); setVerdict(undefined); void run(async () => setVerdict(await client.checkCommandDryRun(query)));
      }}>
        <input aria-label={t("common.checkInput")} className="control font-mono grow" value={query} onChange={e => setQuery(e.target.value)} placeholder="echo hello" />
        <button className="primary-button" disabled={!state || readOnly || busy || !query.trim()}>{t("assistant.quickCheckCmd")}</button>
      </form>{verdict && <div role="status" className="space-y-2"><StatusBadge decision={verdict.decision}/><p>{verdict.explanation}</p></div>}</Panel>;
      break;
    default:
      content = <Panel><div className="flex flex-wrap items-center gap-3">
        <label>{t("topbar.toggleTheme")} <select className="control" value={prefs.theme} onChange={e => updatePrefs({ theme: e.target.value as ThemeChoice })}>{["system", "light", "dark"].map(theme => <option key={theme} value={theme}>{t("theme." + theme)}</option>)}</select></label>
        <label>Language <select className="control" value={prefs.locale} onChange={e => updatePrefs({ locale: e.target.value as UiPrefs["locale"] })}><option value="en">English</option><option value="de">Deutsch</option></select></label>
        <button className="control" onClick={onConnect}>{t("auth.title")}</button>
        <button className="control" onClick={onSetup}>{t("assistant.setup")}</button>
      </div><p className="font-semibold">Separ Desktop {__APP_VERSION__}</p><p className="separ-muted">GPL-3.0-or-later</p></Panel>;
  }
  return <Page title={title} description={t("pages." + page) === "pages." + page ? undefined : t("pages." + page)}>
    {error && <p role="alert" className="text-block">{error}</p>}{content}
  </Page>;
}
