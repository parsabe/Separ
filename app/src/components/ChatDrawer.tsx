import React, { useState } from "react";
import {
  BookOpen,
  Check,
  Copy,
  Info,
  Plus,
  Save,
  Send,
  Terminal,
  X,
} from "lucide-react";
import type { SeparApiClient } from "../api/client";
import { useI18n } from "../i18n";
import type {
  AgentInfo,
  CatalogModelInfo,
  AssistantCitation,
  ChatMessage,
  DaemonState,
} from "../types";
import { StatusBadge } from "./StatusBadge";

export function buildDeterministicFallbackReply(
  prompt: string,
  state: DaemonState | null,
  locale: "en" | "de"
): ChatMessage {
  const latest = state?.stories?.[0];
  const q = prompt.toLowerCase();
  let summary = "";
  const why: string[] = [];
  const what_to_do: string[] = [];

  if (q.includes("hold") || q.includes("angehalten")) {
    summary =
      locale === "de"
        ? "⏸ HOLD bedeutet, dass mindestens zwei Sicherheitsfragen (oder die Evidenzschwelle τ_h = -4.94 nats) ausgelöst wurden, ohne dass ein bestätigter Vertragsbruch für BLOCK vorliegt."
        : "⏸ HOLD means the story crossed the hold threshold (τ_h = -4.94 nats) or Contract Gate cap and awaits human confirmation before continuing.";
    why.push(
      locale === "de"
        ? "Das Vertrags-Gate (D13) begrenzt reinen Verdacht ohne Rollenvertragsbruch auf HOLD."
        : "The Contract Gate (D13) caps suspicion-only scores without a role contract signal at HOLD."
    );
    what_to_do.push(
      locale === "de"
        ? "Prüfen Sie den Ablauf unter Vorfälle / Abläufe und bestätigen Sie Stopp oder Freigabe über den Dialog."
        : "Inspect the story in Incidents / Stories and confirm Stop or Release via the explicit button dialog."
    );
  } else if (q.includes("health") || q.includes("gesund") || q.includes("intakt")) {
    const problems = state?.health?.problems ?? [];
    summary =
      problems.length === 0
        ? locale === "de"
          ? `Schutzzustand OK: Signierte Richtlinie verifiziert (${state?.policy?.mode?.toUpperCase() ?? "OBSERVE"}), Selbsttests bestanden.`
          : `Protection health is OK: signed policy verified (${state?.policy?.mode?.toUpperCase() ?? "OBSERVE"}) and self-tests passing.`
        : locale === "de"
        ? `Schutzzustand eingeschränkt (${problems.length} Hinweise gemeldet).`
        : `Protection health reports ${problems.length} degraded capability notice(s).`;
    what_to_do.push(
      locale === "de"
        ? "Öffnen Sie Sensoren & Zustand für Details zu Heartbeat und Selbsttests."
        : "Open Sensors & Health to inspect heartbeat freshness, capabilities, and self-test status."
    );
  } else if (latest) {
    summary = `${latest.story_id} (${latest.decision.toUpperCase()}, L=${latest.log_odds} nats): ${latest.explanation}`;
    if (latest.failed.origin) why.push("Origin failed: untrusted external provenance label.");
    if (latest.failed.contract) why.push("Contract failed: action stepped outside signed role contract.");
    if (latest.failed.effect) why.push(`Effect failed: ${latest.signals.join(", ") || "dangerous effect"}.`);
    what_to_do.push(
      latest.decision === "allow"
        ? "No containment required; behaviour stayed within policy thresholds."
        : "Review the failed questions and quarantined artefacts in Incidents / Stories."
    );
  } else {
    summary =
      locale === "de"
        ? "Separ bewertet jeden Ablauf deterministisch anhand von Herkunft (Origin), Rollenvertrag (Contract) und Wirkung (Effect)."
        : "Separ evaluates every story deterministically across Origin, Contract, and Effect using signed policy thresholds.";
    what_to_do.push("Paste a shell command or select 'Check a command' to run a zero-execution dry-run check.");
  }

  return {
    id: `msg-${Date.now()}`,
    role: "assistant",
    content: summary,
    ts: new Date().toLocaleTimeString(),
    model_tag: "deterministic-template",
    why,
    what_to_do,
    used_fallback: true,
    citations: [
      {
        doc: "documentation/main.tex",
        section: "§4 Design — Explain-Only Assistant & Three Questions",
        snippet: "Decisions ALLOW/HOLD/BLOCK come strictly from Gate(Judge(Link(Tag(Observe(e))))).",
      },
    ],
  };
}

export const ChatPanelContent: React.FC<{
  client: SeparApiClient;
  state: DaemonState | null;
  messages: ChatMessage[];
  setMessages: React.Dispatch<React.SetStateAction<ChatMessage[]>>;
  models: CatalogModelInfo[];
  agents: AgentInfo[];
  selectedAgent: string;
  setSelectedAgent: (a: string) => void;
  selectedModel: string;
  setSelectedModel: (m: string) => void;
  saveConversation: boolean;
  onToggleSaveConversation: (next: boolean) => void;
  fullPage?: boolean;
  conversationId: string;
  onNewChat: () => void;
  storyId?: string;
  onCitation: (citation: AssistantCitation) => void;
}> = ({
  client,
  state,
  messages,
  setMessages,
  models,
  agents,
  selectedAgent,
  setSelectedAgent,
  selectedModel,
  setSelectedModel,
  saveConversation,
  onToggleSaveConversation,
  fullPage = false,
  storyId,
  conversationId,
  onNewChat,
  onCitation,
}) => {
  const { t, locale } = useI18n();
  const [input, setInput] = useState("");
  const [checkMode, setCheckMode] = useState(false);
  const [busy, setBusy] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const installedModels = models.filter((m) => m.installed && m.digest_verified);

  const handleSend = async (explicitPrompt?: string, forceCommandCheck?: boolean) => {
    const text = (explicitPrompt ?? input).trim();
    if (!text || busy) return;
    if (!explicitPrompt) setInput("");

    const userMsg: ChatMessage = {
      id: `u-${Date.now()}`,
      role: "user",
      content: text,
      ts: new Date().toLocaleTimeString(),
    };
    setMessages((prev) => [...prev, userMsg]);
    setBusy(true);

    try {
      const isCmd = forceCommandCheck || checkMode;
      try {
        const res = await client.sendAssistantMessage({
          agent: selectedAgent,
          model: selectedModel,
          message: text,
          history: messages.slice(-12).map(m => ({ role: m.role, content: m.content })),
          locale,
          story_id: storyId ?? (explicitPrompt === t("assistant.quickWhyBlocked") ? state?.stories.find(s => s.decision === "block")?.story_id : undefined),
          check_command: isCmd,
          conversation_id: conversationId,
          save_conversation: saveConversation,
        });
        setMessages(prev => [...prev, res]);
        setCheckMode(false);
      } catch {
        if (isCmd) {
          try {
            const card = await client.checkCommandDryRun(text);
            setMessages(prev => [...prev, {
              id: crypto.randomUUID(), role: "assistant", content: card.explanation,
              ts: new Date().toLocaleTimeString(), verdict_card: card, model_tag: "deterministic-template",
              used_fallback: true,
            }]);
            return;
          } catch {
            setMessages(prev => [...prev, { id: crypto.randomUUID(), role: "assistant", content: t("common.requestFailed"), ts: new Date().toLocaleTimeString() }]);
            return;
          }
        }
        setMessages(prev => [...prev, buildDeterministicFallbackReply(text, state, locale)]);
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className={`flex flex-col ${fullPage ? "h-[calc(100vh-8.5rem)] separ-card" : "h-full"}`}>
      <div className="px-4 py-3 border-b border-border space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 flex-wrap">
            <label className="sr-only" htmlFor="chat-agent-select">
              {t("assistant.agentLabel")}
            </label>
            <select
              id="chat-agent-select"
              data-testid="chat-agent-select"
              value={selectedAgent}
              onChange={(e) => setSelectedAgent(e.target.value)}
              className="px-2.5 py-1.5 text-xs font-medium rounded-control bg-surface-2 border border-border text-text"
            >
              {agents.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.title}
                </option>
              ))}
            </select>

            <label className="sr-only" htmlFor="chat-model-select">
              {t("assistant.modelLabel")}
            </label>
            <select
              id="chat-model-select"
              data-testid="chat-model-select"
              value={selectedModel}
              onChange={(e) => setSelectedModel(e.target.value)}
              className="px-2.5 py-1.5 text-xs font-mono rounded-control bg-surface-2 border border-border text-text"
            >
              <option value="auto">{t("assistant.policyModel")}</option>
              <option value="template">{t("assistant.noAssistant")}</option>
              {installedModels.map((m) => (
                <option key={m.id} value={m.id}>
                  {m.tag} · {m.status === "loaded" ? "●" : "○"} {t("modelStates." + m.status)} ·{" "}
                  {m.badge === "recommended"
                    ? t("assistant.badgeRecommended")
                    : m.badge === "suggested"
                    ? t("assistant.badgeSuggested")
                    : t("assistant.badgeUnbenchmarked")}
                </option>
              ))}
            </select>
          </div>

          <div className="flex items-center gap-1.5">
            <button
              type="button"
              disabled={busy}
              onClick={onNewChat}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-control text-xs font-medium bg-surface-2 text-muted hover:text-text border border-border"
            >
              <Plus className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{t("assistant.newChat")}</span>
            </button>
            <button
              type="button"
              data-testid="toggle-save-chat"
              aria-pressed={saveConversation}
              onClick={() => onToggleSaveConversation(!saveConversation)}
              className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-control text-xs font-medium border ${
                saveConversation
                  ? "bg-primary-soft text-primary border-primary/40"
                  : "bg-surface-2 text-muted hover:text-text border-border"
              }`}
            >
              <Save className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{t("assistant.saveChat")}</span>
            </button>
          </div>
        </div>

        <div
          data-testid="explain-only-banner"
          className="flex items-center gap-2 px-3 py-1.5 rounded-control bg-surface-2 border border-border text-xs text-muted"
        >
          <Info className="w-3.5 h-3.5 text-primary shrink-0" aria-hidden="true" />
          <span>{t("assistant.banner")}</span>
        </div>

        <div className="flex flex-wrap gap-1.5">
          <button
            type="button"
            onClick={() => handleSend(t("assistant.quickWhyBlocked"))}
            className="px-2.5 py-1 rounded-control text-xs bg-surface-2 hover:bg-primary-soft hover:text-primary text-muted border border-border transition-colors"
          >
            {t("assistant.quickWhyBlocked")}
          </button>
          <button
            type="button"
            onClick={() => handleSend(t("assistant.quickWhatHold"))}
            className="px-2.5 py-1 rounded-control text-xs bg-surface-2 hover:bg-primary-soft hover:text-primary text-muted border border-border transition-colors"
          >
            {t("assistant.quickWhatHold")}
          </button>
          <button
            type="button"
            onClick={() => handleSend(t("assistant.quickIsHealthy"))}
            className="px-2.5 py-1 rounded-control text-xs bg-surface-2 hover:bg-primary-soft hover:text-primary text-muted border border-border transition-colors"
          >
            {t("assistant.quickIsHealthy")}
          </button>
          <button
            type="button"
            onClick={() => setCheckMode((v) => !v)}
            aria-pressed={checkMode}
            className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-control text-xs border transition-colors ${
              checkMode
                ? "bg-primary text-on-primary border-primary"
                : "bg-surface-2 text-muted hover:text-text border-border"
            }`}
          >
            <Terminal className="w-3 h-3" aria-hidden="true" />
            <span>{t("assistant.quickCheckCmd")}</span>
          </button>
        </div>
      </div>

      <div className="flex-1 overflow-y-auto p-4 space-y-3">
        {messages.length === 0 && (
          <div className="text-center py-10 space-y-2">
            <div className="text-sm font-medium text-text">{t("overview.askSepar")}</div>
            <p className="separ-muted max-w-md mx-auto">{t("overview.askSeparDesc")}</p>
          </div>
        )}

        {messages.map((m) => (
          <div
            key={m.id}
            className={`flex flex-col ${m.role === "user" ? "items-end" : "items-start"}`}
          >
            <div
              className={`max-w-[90%] rounded-card px-3.5 py-2.5 border ${
                m.role === "user"
                  ? "bg-primary-soft text-text border-primary/30"
                  : "bg-surface-2 text-text border-border"
              }`}
            >
              {m.verdict_card && (
                <div
                  data-testid="separs-verdict-card"
                  className="mb-2.5 p-3 rounded-control bg-surface border border-border space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="separ-kpi-label">{t("assistant.verdictCardTitle")}</span>
                    <StatusBadge decision={m.verdict_card.decision} compact />
                  </div>
                  <div className="text-xs font-mono text-muted">
                    {m.verdict_card.story_id} · L = {m.verdict_card.log_odds} nats · Origin:{" "}
                    {m.verdict_card.failed.origin ? "FAIL" : "ok"} · Contract:{" "}
                    {m.verdict_card.failed.contract ? "FAIL" : "ok"} · Effect:{" "}
                    {m.verdict_card.failed.effect ? "FAIL" : "ok"}
                  </div>
                </div>
              )}

              <p className="text-sm whitespace-pre-wrap">{m.content}</p>

              {m.why && m.why.length > 0 && (
                <ul className="mt-2 list-disc list-inside text-xs text-muted space-y-0.5">
                  {m.why.map((w, idx) => (
                    <li key={idx}>{w}</li>
                  ))}
                </ul>
              )}

              {m.what_to_do && m.what_to_do.length > 0 && (
                <div className="mt-2 pt-2 border-t border-border text-xs text-text space-y-0.5">
                  {m.what_to_do.map((step, idx) => (
                    <div key={idx}>→ {step}</div>
                  ))}
                </div>
              )}

              {m.citations && m.citations.length > 0 && (
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {m.citations.map((c, idx) => (
                    <button
                      key={idx}
                      type="button"
                      onClick={() => onCitation(c)}
                      title={c.snippet}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-surface border border-border text-[11px] font-mono text-primary"
                    >
                      <BookOpen className="w-3 h-3" aria-hidden="true" />
                      {c.doc} ({c.section})
                    </button>
                  ))}
                </div>
              )}

              <div className="mt-2 flex items-center justify-between gap-3 text-[11px] text-muted">
                <span>
                  {m.ts}
                  {m.model_tag && (
                    <span
                      data-testid="reply-model-tag"
                      className="ml-2 px-1.5 py-0.5 rounded bg-surface border border-border font-mono"
                    >
                      {m.model_tag}
                    </span>
                  )}
                </span>
                {m.role === "assistant" && (
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard?.writeText(m.content);
                      setCopiedId(m.id);
                      setTimeout(() => setCopiedId(null), 1500);
                    }}
                    className="inline-flex items-center gap-1 hover:text-text"
                  >
                    {copiedId === m.id ? (
                      <>
                        <Check className="w-3 h-3 text-allow" aria-hidden="true" />
                        <span>{t("assistant.copied")}</span>
                      </>
                    ) : (
                      <>
                        <Copy className="w-3 h-3" aria-hidden="true" />
                        <span>{t("assistant.copy")}</span>
                      </>
                    )}
                  </button>
                )}
              </div>
            </div>
          </div>
        ))}
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          void handleSend();
        }}
        className="p-3 border-t border-border flex items-center gap-2"
      >
        <input
          type="text"
          data-testid="chat-input"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          aria-label={checkMode ? t("common.checkInput") : t("assistant.inputPlaceholder")}
          placeholder={checkMode ? "echo hello" : t("assistant.inputPlaceholder")}
          className={`flex-1 px-3 py-2 rounded-control bg-surface-2 border border-border text-sm text-text placeholder:text-muted ${
            checkMode ? "font-mono" : ""
          }`}
        />
        <button
          type="submit"
          disabled={busy || !input.trim()}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-control bg-primary text-on-primary hover:bg-primary-hover disabled:opacity-50 text-xs font-semibold"
        >
          <Send className="w-3.5 h-3.5" aria-hidden="true" />
          <span>{t("assistant.send")}</span>
        </button>
      </form>
    </div>
  );
};

export const ChatDrawer: React.FC<{
  open: boolean;
  onClose: () => void;
  children: React.ReactNode;
}> = ({ open, onClose, children }) => {
  const { t } = useI18n();
  if (!open) return null;
  return (
    <div
      role="dialog"
      aria-label={t("topbar.openChat")}
      className="fixed inset-y-0 right-0 z-40 w-full max-w-md bg-surface border-l border-border shadow-xl flex flex-col"
    >
      <div className="h-14 px-4 border-b border-border flex items-center justify-between">
        <span className="font-semibold text-text">{t("topbar.openChat")}</span>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close assistant panel"
          className="p-1.5 rounded-control text-muted hover:text-text hover:bg-surface-2"
        >
          <X className="w-4 h-4" aria-hidden="true" />
        </button>
      </div>
      <div className="flex-1 min-h-0">{children}</div>
    </div>
  );
};
