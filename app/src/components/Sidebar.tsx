import React from "react";
import {
  Activity,
  Bot,
  Cpu,
  FileCheck2,
  FlaskConical,
  HeartPulse,
  LayoutDashboard,
  Lock,
  MessageSquare,
  Moon,
  Radar,
  ScrollText,
  Settings,
  ShieldAlert,
  Sparkles,
  Sun,
   VenetianMask,
} from "lucide-react";
import { useI18n, type Locale } from "../i18n";
import type { PageId, ThemeChoice } from "../types";
import { SeparLogo } from "./Logo";

export interface NavItemDef {
  id: PageId;
  labelKey: string;
  simple: boolean;
  icon: React.ComponentType<{ className?: string }>;
  group: "monitor" | "protection" | "assistant" | "system";
}

export const NAV_ITEMS: NavItemDef[] = [
  { id: "overview", labelKey: "nav.overview", simple: true, icon: LayoutDashboard, group: "monitor" },
  { id: "live-events", labelKey: "nav.liveEvents", simple: true, icon: Activity, group: "monitor" },
  { id: "incidents", labelKey: "nav.incidents", simple: true, icon: ShieldAlert, group: "monitor" },
  { id: "rootkit", labelKey: "nav.rootkit", simple: false, icon: Radar, group: "monitor" },
  { id: "policy", labelKey: "nav.policy", simple: false, icon: ScrollText, group: "protection" },
  { id: "proposals", labelKey: "nav.proposals", simple: false, icon: Sparkles, group: "protection" },
  { id: "quarantine", labelKey: "nav.quarantine", simple: false, icon: Lock, group: "protection" },
  { id: "deception", labelKey: "nav.deception", simple: false, icon: VenetianMask, group: "protection" },
  { id: "chat", labelKey: "nav.chat", simple: true, icon: MessageSquare, group: "assistant" },
  { id: "models", labelKey: "nav.models", simple: false, icon: Cpu, group: "assistant" },
  { id: "sensors", labelKey: "nav.sensors", simple: false, icon: HeartPulse, group: "system" },
  { id: "audit", labelKey: "nav.audit", simple: false, icon: FileCheck2, group: "system" },
  { id: "lab", labelKey: "nav.lab", simple: false, icon: FlaskConical, group: "system" },
  { id: "settings", labelKey: "nav.settings", simple: true, icon: Settings, group: "system" },
];

const GROUPS: ("monitor" | "protection" | "assistant" | "system")[] = [
  "monitor",
  "protection",
  "assistant",
  "system",
];

export const Sidebar: React.FC<{
  activePage: PageId;
  onSelectPage: (p: PageId) => void;
  collapsed: boolean;
  showAllPages: boolean;
  onToggleShowAll: () => void;
  effectiveTheme: "light" | "dark";
  themeChoice: ThemeChoice;
  onChangeTheme: (t: ThemeChoice) => void;
}> = ({
  activePage,
  onSelectPage,
  collapsed,
  showAllPages,
  onToggleShowAll,
  effectiveTheme,
  onChangeTheme,
}) => {
  const { t, locale, setLocale } = useI18n();

  if (collapsed) {
    return (
      <aside
        aria-label="Primary navigation"
        className="w-16 shrink-0 bg-surface border-r border-border flex flex-col justify-between py-4 px-2 select-none"
      >
        <div className="flex flex-col items-center gap-4">
          <button
            type="button"
            onClick={() => onSelectPage("overview")}
            aria-label="Separ Home"
            className="p-1.5 rounded-control hover:bg-surface-2"
          >
            <SeparLogo size={28} />
          </button>
          <nav className="flex flex-col gap-1 w-full items-center">
            {NAV_ITEMS.filter((it) => showAllPages || it.simple).map((item) => {
              const Icon = item.icon;
              const active = activePage === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  data-testid={`nav-${item.id}`}
                  onClick={() => onSelectPage(item.id)}
                  title={t(item.labelKey)}
                  aria-label={t(item.labelKey)}
                  aria-current={active ? "page" : undefined}
                  className={`w-10 h-10 rounded-control flex items-center justify-center transition-colors ${
                    active
                      ? "bg-primary-soft text-primary font-semibold"
                      : "text-muted hover:text-text hover:bg-surface-2"
                  }`}
                >
                  <Icon className="w-4 h-4" aria-hidden="true" />
                </button>
              );
            })}
          </nav>
        </div>
        <div className="flex flex-col items-center gap-2">
          <button
            type="button"
            onClick={() => onChangeTheme(effectiveTheme === "dark" ? "light" : "dark")}
            aria-label={t("topbar.toggleTheme")}
            className="w-10 h-10 rounded-control flex items-center justify-center text-muted hover:text-text hover:bg-surface-2"
          >
            {effectiveTheme === "dark" ? (
              <Sun className="w-4 h-4" aria-hidden="true" />
            ) : (
              <Moon className="w-4 h-4" aria-hidden="true" />
            )}
          </button>
        </div>
      </aside>
    );
  }

  return (
    <aside
      aria-label="Primary navigation"
      className="w-64 shrink-0 bg-surface border-r border-border flex flex-col justify-between py-4 px-3.5 select-none overflow-y-auto"
    >
      <div>
        <div className="flex items-center justify-between px-2 pb-4 mb-2 border-b border-border">
          <button
            type="button"
            onClick={() => onSelectPage("overview")}
            className="flex items-center gap-2.5 text-left rounded-control focus:outline-none"
          >
            <SeparLogo size={30} />
            <div>
              <div className="text-base font-semibold tracking-tight text-text leading-none">
                {t("brand.name")}
              </div>
              <div className="text-xs text-muted mt-0.5">{t("brand.tagline")}</div>
            </div>
          </button>
          <button
            type="button"
            onClick={onToggleShowAll}
            data-testid="toggle-profile-pages"
            className="text-[11px] font-medium px-2 py-1 rounded-control bg-surface-2 text-muted hover:text-text border border-border"
          >
            {showAllPages ? t("nav.simpleMode") : t("nav.fullMode")}
          </button>
        </div>

        <nav className="space-y-4">
          {GROUPS.map((grp) => {
            const visible = NAV_ITEMS.filter(
              (it) => it.group === grp && (showAllPages || it.simple)
            );
            if (visible.length === 0) return null;
            return (
              <div key={grp}>
                <div className="px-2.5 mb-1.5 text-[11px] font-semibold tracking-[0.06em] uppercase text-muted">
                  {t(`nav.groups.${grp}`)}
                </div>
                <ul className="space-y-0.5">
                  {visible.map((item) => {
                    const Icon = item.icon;
                    const active = activePage === item.id;
                    return (
                      <li key={item.id}>
                        <button
                          type="button"
                          data-testid={`nav-${item.id}`}
                          onClick={() => onSelectPage(item.id)}
                          aria-current={active ? "page" : undefined}
                          className={`w-full flex items-center gap-2.5 px-2.5 py-2 rounded-control text-sm transition-colors ${
                            active
                              ? "bg-primary-soft text-primary font-semibold"
                              : "text-muted hover:text-text hover:bg-surface-2"
                          }`}
                        >
                          <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                          <span className="truncate">{t(item.labelKey)}</span>
                        </button>
                      </li>
                    );
                  })}
                </ul>
              </div>
            );
          })}
        </nav>
      </div>

      <div className="pt-4 mt-4 border-t border-border space-y-2.5">
        <div className="flex items-center justify-between px-1">
          <span className="text-xs font-medium text-muted">Language / Sprache</span>
          <div
            role="group"
            aria-label="Language selector"
            className="inline-flex rounded-control bg-surface-2 p-0.5 border border-border"
          >
            {(["en", "de"] as Locale[]).map((lng) => (
              <button
                key={lng}
                type="button"
                data-testid={`lang-${lng}`}
                onClick={() => setLocale(lng)}
                aria-pressed={locale === lng}
                className={`px-2 py-0.5 text-xs font-semibold uppercase rounded-[8px] transition-colors ${
                  locale === lng
                    ? "bg-primary text-on-primary"
                    : "text-muted hover:text-text"
                }`}
              >
                {lng}
              </button>
            ))}
          </div>
        </div>

        <div
          role="group"
          aria-label="Theme segmented switch"
          className="grid grid-cols-2 gap-1 p-1 rounded-control bg-surface-2 border border-border"
        >
          <button
            type="button"
            data-testid="theme-light"
            onClick={() => onChangeTheme("light")}
            aria-pressed={effectiveTheme === "light"}
            className={`flex items-center justify-center gap-1.5 py-1.5 rounded-[8px] text-xs font-semibold transition-colors ${
              effectiveTheme === "light"
                ? "bg-surface text-text shadow-sm border border-border"
                : "text-muted hover:text-text"
            }`}
          >
            <Sun className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{t("theme.light")}</span>
          </button>
          <button
            type="button"
            data-testid="theme-dark"
            onClick={() => onChangeTheme("dark")}
            aria-pressed={effectiveTheme === "dark"}
            className={`flex items-center justify-center gap-1.5 py-1.5 rounded-[8px] text-xs font-semibold transition-colors ${
              effectiveTheme === "dark"
                ? "bg-surface text-text border border-border"
                : "text-muted hover:text-text"
            }`}
          >
            <Moon className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{t("theme.dark")}</span>
          </button>
        </div>
      </div>
    </aside>
  );
};
