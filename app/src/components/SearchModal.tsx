import React, { useEffect, useMemo, useRef, useState } from "react";
import { BookOpen, FileText, Search, ShieldAlert, X } from "lucide-react";
import { useI18n } from "../i18n";
import type { AssistantCitation, DaemonState, PageId } from "../types";
import type { SeparApiClient } from "../api/client";
import { NAV_ITEMS } from "./Sidebar";
import { StatusBadge } from "./StatusBadge";

export const SearchModal: React.FC<{
  open: boolean;
  onClose: () => void;
  state: DaemonState | null;
  client: SeparApiClient;
  onCitation: (section: AssistantCitation) => void;
  onNavigate: (page: PageId, storyId?: string) => void;
}> = ({ open, onClose, state, onNavigate, client, onCitation }) => {
  const { t } = useI18n();
  const [query, setQuery] = useState("");
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      setQuery("");
      setTimeout(() => inputRef.current?.focus(), 20);
    }
  }, [open]);

  const q = query.trim().toLowerCase();

  const matchingPages = useMemo(() => {
    return NAV_ITEMS.filter((it) => {
      const label = t(it.labelKey).toLowerCase();
      return !q || label.includes(q) || it.id.includes(q);
    }).slice(0, 6);
  }, [q, t]);

  const matchingStories = useMemo(() => {
    const stories = state?.stories ?? [];
    if (!q) return stories.slice(0, 4);
    return stories
      .filter(
        (s) =>
          s.story_id.toLowerCase().includes(q) ||
          s.attack_type.toLowerCase().includes(q) ||
          s.explanation.toLowerCase().includes(q) ||
          s.decision.toLowerCase().includes(q)
      )
      .slice(0, 5);
  }, [q, state]);

  const [matchingDocs, setDocs] = useState<AssistantCitation[]>([]);
  useEffect(() => {
    const stop = new AbortController();
    if (open && q) void client.searchDocs(q, stop.signal).then(result => {
      if (!stop.signal.aborted) setDocs(result);
    }).catch(() => {});
    else setDocs([]);
    return () => stop.abort();
  }, [open, q, client]);

  if (!open) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Global search"
      className="fixed inset-0 z-50 bg-black/50 flex items-start justify-center pt-20 px-4"
      onClick={onClose}
    >
      <div
        className="separ-card w-full max-w-2xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-3 px-4 py-3 border-b border-border">
          <Search className="w-4 h-4 text-primary shrink-0" aria-hidden="true" />
          <input
            ref={inputRef}
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t("topbar.searchPlaceholder")}
            className="flex-1 bg-transparent text-text placeholder:text-muted text-sm focus:outline-none"
          />
          <button
            type="button"
            onClick={onClose}
            aria-label="Close search"
            className="p-1 rounded-control text-muted hover:text-text hover:bg-surface-2"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>

        <div className="max-h-[65vh] overflow-y-auto p-4 space-y-4">
          <div>
            <div className="separ-kpi-label mb-2">Pages</div>
            <div className="grid grid-cols-2 gap-1.5">
              {matchingPages.map((p) => {
                const Icon = p.icon;
                return (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => {
                      onNavigate(p.id);
                      onClose();
                    }}
                    className="flex items-center gap-2 px-3 py-2 rounded-control text-left text-sm bg-surface-2 hover:bg-primary-soft hover:text-primary transition-colors"
                  >
                    <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                    <span>{t(p.labelKey)}</span>
                  </button>
                );
              })}
            </div>
          </div>

          {matchingStories.length > 0 && (
            <div>
              <div className="separ-kpi-label mb-2">Stories &amp; Verdicts</div>
              <div className="space-y-1.5">
                {matchingStories.map((s) => (
                  <button
                    key={s.story_id}
                    type="button"
                    onClick={() => {
                      onNavigate("incidents", s.story_id);
                      onClose();
                    }}
                    className="w-full flex items-center justify-between gap-3 px-3 py-2 rounded-control bg-surface-2 hover:border-primary border border-transparent text-left"
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <ShieldAlert className="w-4 h-4 text-primary shrink-0" aria-hidden="true" />
                      <span className="font-mono text-xs font-semibold text-text">
                        {s.story_id}
                      </span>
                      <span className="text-sm text-muted truncate">{s.attack_type}</span>
                    </div>
                    <StatusBadge decision={s.decision} compact />
                  </button>
                ))}
              </div>
            </div>
          )}

          <div>
            <div className="separ-kpi-label mb-2">Documentation</div>
            <div className="space-y-1.5">
              {matchingDocs.map((d) => (
                <button
                  key={d.doc + d.section}
                  type="button"
                  onClick={() => {
                    onCitation(d);
                    onClose();
                  }}
                  className="w-full flex items-start gap-2.5 px-3 py-2 rounded-control bg-surface-2 hover:bg-primary-soft/50 text-left"
                >
                  <BookOpen className="w-4 h-4 text-primary mt-0.5 shrink-0" aria-hidden="true" />
                  <div>
                    <div className="text-sm font-medium text-text flex items-center gap-2">
                      <span>{d.section}</span>
                      <span className="text-xs font-mono text-muted flex items-center gap-1">
                        <FileText className="w-3 h-3" aria-hidden="true" />
                        {d.doc}
                      </span>
                    </div>
                    <div className="separ-muted mt-0.5">{d.snippet}</div>
                  </div>
                </button>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
