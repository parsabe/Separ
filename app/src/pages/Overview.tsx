import { useEffect, useRef, useState } from "react";
import { Activity, CirclePause, Download, HeartPulse, MessageSquare, ShieldX } from "lucide-react";
import { init, use } from "echarts/core";
import { LineChart, PieChart, ScatterChart } from "echarts/charts";
import { AriaComponent, GridComponent, LegendComponent, TooltipComponent } from "echarts/components";
import { CanvasRenderer } from "echarts/renderers";
import type { EChartsCoreOption } from "echarts/core";
import { StatusBadge } from "../components/StatusBadge";
import { useI18n } from "../i18n";
import type { SeparApiClient } from "../api/client";
import type { DaemonState, DecisionKind, OverviewData, RangeKey, StoryItem } from "../types";

use([LineChart, PieChart, ScatterChart, AriaComponent, GridComponent, LegendComponent, TooltipComponent, CanvasRenderer]);
const decisions: DecisionKind[] = ["allow", "hold", "block"];
const blank: OverviewData = { current: { events: 0, block: 0, hold: 0 }, previous: null, buckets: [], origins: [], retention_seconds: 0 };

function Chart({ title, options, small = false }: { title: string; options: EChartsCoreOption; small?: boolean }) {
  const node = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!node.current) return;
    const chart = init(node.current);
    const resize = new ResizeObserver(() => chart.resize());
    resize.observe(node.current);
    chart.setOption({ ...options, animation: !matchMedia("(prefers-reduced-motion: reduce)").matches });
    return () => { resize.disconnect(); chart.dispose(); };
  }, [options]);
  return <div ref={node} role="img" aria-label={title} className={`${small ? "h-48" : "h-64"} w-full min-w-0`} />;
}

export function StoriesTable({ stories, onSelect }: { stories: StoryItem[]; onSelect: (id: string) => void }) {
  const { t } = useI18n();
  if (!stories.length) return <p className="separ-muted py-5">{t("common.noData")}</p>;
  return <div className="overflow-auto"><table className="ledger">
    <thead><tr>{["colTime", "colStory", "colDecision", "colQuestions", "colAction"].map(key => <th key={key}>{t("overview." + key)}</th>)}</tr></thead>
    <tbody>{stories.map(story => <tr key={story.story_id}>
      <td className="font-mono">{story.ts}</td>
      <td><button className="text-primary text-left font-semibold" onClick={() => onSelect(story.story_id)}>{story.attack_type} <span className="text-muted font-mono text-xs">{story.story_id}</span></button></td>
      <td><StatusBadge decision={story.decision} compact /></td>
      <td>{Object.entries(story.failed).filter(([, failed]) => failed).map(([key]) => t("questions." + key)).join(", ") || "—"}</td>
      <td>{story.actions_taken.join(", ") || story.enforcement || "—"}</td>
    </tr>)}</tbody>
  </table></div>;
}

export function Overview({ client, state, theme, onChat, onStory, inactive }: {
  client: SeparApiClient; state: DaemonState | null; theme: "light" | "dark";
  onChat: () => void; onStory: (id: string) => void; inactive: boolean;
}) {
  const { t, locale } = useI18n();
  const [range, setRange] = useState<RangeKey>("24h");
  const [data, setData] = useState<OverviewData | null>(null);
  const [exportError, setExportError] = useState("");
  useEffect(() => {
    const stop = new AbortController();
    if (state) void client.getOverview(range, stop.signal).then(setData).catch(() => {
      if (!stop.signal.aborted) setData(null);
    });
    return () => stop.abort();
  }, [client, range, state?.counts.events]);
  const { current, previous, buckets, origins, retention_seconds } = state && data ? data : blank;
  const styles = getComputedStyle(document.documentElement);
  const colors = decisions.map(key => styles.getPropertyValue("--" + key).trim());
  const text = styles.getPropertyValue("--text-muted").trim();
  const border = styles.getPropertyValue("--border").trim();
  const time = new Intl.DateTimeFormat(locale, { day: range === "24h" ? undefined : "numeric", month: range === "24h" ? undefined : "short", hour: "2-digit", minute: "2-digit" });
  const nums = new Intl.NumberFormat(locale);
  const healthReason = inactive ? t("windows.sensorsUnavailable") : state?.health?.problems.map(p => typeof p === "string" ? p : p.detail || p.kind).filter(Boolean).join(" · ") || (!state?.health?.last_heartbeat ? t("common.noHeartbeat") : "");
  const health = healthReason ? t("status.degraded") : t("status.ok");
  const palette = ["1", "2", "3", "4", "5", "other"].map(key => styles.getPropertyValue("--chart-" + key).trim());
  const chartLabels = buckets.map(b => time.format(new Date(b.timestamp)));
  const capture = async (pdf: boolean) => {
    setExportError("");
    try {
      if (pdf) {
        const rows = await client.exportVerdicts(range);
        const popup = window.open("", "_blank");
        if (!popup) throw new Error();
        popup.opener = null;
        popup.document.title = "Separ";
        const heading = popup.document.createElement("h1");
        heading.textContent = t("overview.verdictsOverTime");
        popup.document.body.append(heading);
        const table = popup.document.createElement("table");
        table.setAttribute("cellpadding", "8");
        for (const values of [[t("overview.colTime"), t("overview.colStory"), t("overview.colDecision")], ...rows.map(row => [row.timestamp, row.story_id, row.decision.toUpperCase()])]) {
          const tr = table.insertRow();
          values.forEach(value => { tr.insertCell().textContent = value; });
        }
        popup.document.body.append(table);
        popup.print();
      } else {
        const csv = await client.exportVerdictsCsv(range);
        const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
        const link = document.createElement("a");
        link.href = url;
        link.download = `separ-verdicts-${range}.csv`;
        link.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      }
    } catch { setExportError(t("common.requestFailed")); }
  };
  return <div className="page-stack">
    <div className="page-heading">
      <div><h1 className="separ-page-title">{t("overview.title")}</h1><p className="separ-muted mt-1">{t("overview.subtitle")}</p></div>
      <div className="flex flex-wrap gap-2">
        <select className="control" aria-label={t("common.range")} value={range} onChange={(e) => { setData(null); setRange(e.target.value as RangeKey); }}>
          {(["24h", "7d", "30d"] as const).map(key => <option value={key} key={key}>{t("overview.range" + key)}</option>)}
        </select>
        <details className="relative">
          <summary className="primary-button cursor-pointer"><Download size={15} aria-hidden="true" />{t("overview.export")}</summary>
          <div className="separ-card absolute right-0 mt-2 p-2 z-20 w-56 grid gap-1">
            <button disabled={!state} className="control text-left" onClick={() => void capture(false)}>{t("overview.exportCsv")}</button>
            <button disabled={!state} className="control text-left" onClick={() => void capture(true)}>{t("overview.exportPrint")}</button>
          </div>
        </details>
      </div>
    </div>
    {exportError && <p role="alert" className="text-block">{exportError}</p>}
    <div className="grid gap-4 grid-cols-2 xl:grid-cols-4">
      {([
        ["overview.kpiEvents", Activity, state && data ? nums.format(current.events) : "—", previous && current.events - previous.events, ""],
        ["overview.kpiBlocked", ShieldX, state && data ? nums.format(current.block) : "—", previous && current.block - previous.block, ""],
        ["overview.kpiHeld", CirclePause, state && data ? nums.format(current.hold) : "—", previous && current.hold - previous.hold, ""],
        ["overview.kpiHealth", HeartPulse, health, null, healthReason],
      ] as const).map(([label, Icon, value, delta, reason]) => <section key={label} className="separ-card p-5 space-y-3">
        <div className="flex items-start justify-between gap-2"><span className="icon-tile"><Icon size={20} aria-hidden="true" /></span>{delta !== null && <span className="delta" title={t("overview.vsPrevPeriod")}>{new Intl.NumberFormat(locale, { signDisplay: "always" }).format(delta)}</span>}</div>
        <div><div className="separ-kpi-label">{t(label)}</div><div className="separ-kpi-value mt-1">{value}</div></div>
        {reason && <p className="separ-muted">{reason}</p>}
      </section>)}
    </div>
    {retention_seconds > 0 && <p className="separ-muted">{t("overview.retention")} {nums.format(retention_seconds / 3600)} h.</p>}
    <div className="dashboard-grid">
      <section className="separ-card p-5 min-w-0">
        <h2 className="separ-card-title">{t("overview.verdictsOverTime")}</h2><p className="separ-muted">{t("overview.verdictsSubtitle")}</p>
        <Chart title={t("overview.verdictsOverTime")} options={{
          color: colors, grid: { top: 42, left: 44, right: 16, bottom: 34 }, legend: { textStyle: { color: text }, data: decisions.map(d => d.toUpperCase()) },
          tooltip: { trigger: "axis", renderMode: "richText" },
          xAxis: { type: "category", data: chartLabels, axisLabel: { color: text }, axisLine: { lineStyle: { color: border } } },
          yAxis: { type: "value", minInterval: 1, axisLabel: { color: text }, splitLine: { lineStyle: { color: border } } },
          series: [...decisions.map(d => ({ name: d.toUpperCase(), type: "line", stack: "total", showSymbol: false, areaStyle: { opacity: 0.18 }, data: buckets.map(b => b[d]) })),
            { type: "scatter", name: "BLOCK", symbolSize: 8, itemStyle: { color: colors[2] }, data: buckets.map(b => b.block ? b.block + b.hold + b.allow : null), tooltip: { show: false } }],
        }} />
        <details><summary className="text-primary cursor-pointer">{t("common.chartTable")}</summary><table className="ledger"><thead><tr><th>{t("overview.colTime")}</th>{decisions.map(d => <th key={d}>{d.toUpperCase()}</th>)}</tr></thead><tbody>{buckets.map((b, i) => <tr key={b.timestamp}><td>{chartLabels[i]}</td>{decisions.map(d => <td key={d}>{b[d]}</td>)}</tr>)}</tbody></table></details>
      </section>
      <section className="separ-card p-5 min-w-0">
        <h2 className="separ-card-title">{t("overview.originsTitle")}</h2><p className="separ-muted">{t("overview.originsSubtitle")}</p>
        {origins.length ? <Chart small title={t("overview.originsTitle")} options={{ tooltip: { trigger: "item", renderMode: "richText" }, series: [{ type: "pie", radius: ["55%", "79%"], label: { show: false }, data: origins.map(o => ({ name: o.origin, value: o.count, itemStyle: { color: palette[["web", "mail", "download", "agent_input", "network", "other"].indexOf(o.origin)] } })) }] }} /> : <p className="separ-muted py-8">{t("common.noData")}</p>}
        {!!origins.length && <table className="ledger origin-legend" aria-label={t("common.chartTable")}><tbody>{origins.map(o => <tr key={o.origin}><th>{o.origin}</th><td className="text-right font-mono">{nums.format(o.count)}</td></tr>)}</tbody></table>}
      </section>
    </div>
    <div className="dashboard-grid">
      <section className="separ-card p-5 min-w-0"><h2 className="separ-card-title">{t("overview.recentIncidents")}</h2><StoriesTable stories={(state?.stories || []).filter(s => s.decision !== "allow").slice(0, 5)} onSelect={onStory} /></section>
      <section className="separ-card p-5 self-start space-y-3"><span className="icon-tile"><MessageSquare size={20} aria-hidden="true" /></span><h2 className="separ-card-title">{t("overview.askSepar")}</h2><p className="separ-muted">{t("overview.askSeparDesc")}</p><button className="primary-button" onClick={onChat}>{t("overview.openFullChat")}</button></section>
    </div>
  </div>;
}
