import React from "react";
import {
  Bell,
  Laptop,
  MessageSquare,
  Minimize2,
  Moon,
  PanelLeft,
  Search,
  Server,
  Shield,
  Sun,
} from "lucide-react";
import { isTauriRuntime } from "../api/client";
import { useI18n } from "../i18n";
import type { DaemonState, ThemeChoice } from "../types";

export const TopBar: React.FC<{
  state: DaemonState | null;
  connected: boolean;
  onToggleSidebar: () => void;
  onOpenSearch: () => void;
  onToggleChatDrawer: () => void;
  effectiveTheme: "light" | "dark";
  onChangeTheme: (t: ThemeChoice) => void;
  onOpenConnectModal: () => void;
  onOpenIncidents: () => void;
}> = ({
  state,
  connected,
  onToggleSidebar,
  onOpenSearch,
  onToggleChatDrawer,
  effectiveTheme,
  onChangeTheme,
  onOpenConnectModal,
  onOpenIncidents,
}) => {
  const { t } = useI18n();
  const mode = state?.policy?.mode ?? "observe";
  const unreadAlerts =
    (state?.counts?.pending_holds ?? 0) + (state?.counts?.blocked ?? 0);
  const hostPseudonym = state?.host_info?.device_pseudonym ?? "ps-dev-local";
  const profile = state?.host_info?.profile ?? "laptop";

  const modeClasses =
    mode === "block"
      ? "bg-block-soft text-block border-block/30"
      : mode === "warn"
      ? "bg-hold-soft text-hold border-hold/30"
      : "bg-info-soft text-info border-info/30";

  return (
    <header className="h-16 shrink-0 bg-surface border-b border-border px-5 flex items-center justify-between gap-4">
      <div className="flex items-center gap-3 flex-1 max-w-xl">
        <button
          type="button"
          onClick={onToggleSidebar}
          aria-label={t("topbar.toggleSidebar")}
          className="p-2 rounded-control text-muted hover:text-text hover:bg-surface-2 border border-transparent hover:border-border"
        >
          <PanelLeft className="w-4 h-4" aria-hidden="true" />
        </button>

        <button
          type="button"
          data-testid="topbar-search-btn"
          onClick={onOpenSearch}
          className="flex-1 flex items-center justify-between gap-2 px-3 py-2 rounded-control bg-surface-2 border border-border text-muted hover:text-text text-sm transition-colors"
        >
          <span className="flex items-center gap-2 truncate">
            <Search className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span className="truncate">{t("topbar.searchPlaceholder")}</span>
          </span>
          <kbd className="px-1.5 py-0.5 text-xs font-mono rounded bg-surface border border-border text-muted">
            /
          </kbd>
        </button>
      </div>

      <div className="flex items-center gap-2.5">
        {!connected && (
          <button
            type="button"
            onClick={onOpenConnectModal}
            className="px-2.5 py-1.5 rounded-control text-xs font-semibold bg-hold-soft text-hold border border-hold/30"
          >
            {t("topbar.disconnected")}
          </button>
        )}

        <span
          data-testid="mode-chip"
          aria-label={`Enforcement mode: ${mode.toUpperCase()}`}
          className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-control text-xs font-mono font-semibold uppercase border ${modeClasses}`}
        >
          <Shield className="w-3.5 h-3.5" aria-hidden="true" />
          <span>{mode.toUpperCase()}</span>
        </span>

        <button
          type="button"
          data-testid="topbar-chat-btn"
          onClick={onToggleChatDrawer}
          aria-label={t("topbar.openChat")}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-control bg-primary text-on-primary hover:bg-primary-hover text-xs font-semibold transition-colors"
        >
          <MessageSquare className="w-3.5 h-3.5" aria-hidden="true" />
          <span>{t("topbar.openChat")}</span>
        </button>

        <button
          type="button"
          onClick={() => onChangeTheme(effectiveTheme === "dark" ? "light" : "dark")}
          aria-label={t("topbar.toggleTheme")}
          className="p-2 rounded-control text-muted hover:text-text hover:bg-surface-2 border border-border"
        >
          {effectiveTheme === "dark" ? (
            <Sun className="w-4 h-4" aria-hidden="true" />
          ) : (
            <Moon className="w-4 h-4" aria-hidden="true" />
          )}
        </button>

        <button
          type="button"
          onClick={onOpenIncidents}
          aria-label={`${t("topbar.notifications")}: ${unreadAlerts}`}
          className="relative p-2 rounded-control text-muted hover:text-text hover:bg-surface-2 border border-border"
        >
          <Bell className="w-4 h-4" aria-hidden="true" />
          {unreadAlerts > 0 && (
            <span className="absolute -top-1 -right-1 min-w-[18px] h-[18px] px-1 rounded-full bg-block-soft text-block border border-block text-[10px] font-mono font-bold flex items-center justify-center">
              {unreadAlerts > 99 ? "99+" : unreadAlerts}
            </span>
          )}
        </button>

        {isTauriRuntime() && (
          <button
            type="button"
            onClick={() => void import("@tauri-apps/api/core").then(({ invoke }) => invoke("minimize_to_tray")).catch(console.error)}
            aria-label={t("topbar.minimizeToTray")}
            title={t("topbar.minimizeToTray")}
            className="p-2 rounded-control text-muted hover:text-text hover:bg-surface-2 border border-border"
          >
            <Minimize2 className="w-4 h-4" aria-hidden="true" />
          </button>
        )}

        <div
          data-testid="host-card"
          className="hidden sm:flex items-center gap-2 px-3 py-1.5 rounded-control bg-surface-2 border border-border"
        >
          {profile === "server" ? (
            <Server className="w-4 h-4 text-primary shrink-0" aria-hidden="true" />
          ) : (
            <Laptop className="w-4 h-4 text-primary shrink-0" aria-hidden="true" />
          )}
          <div className="leading-tight">
            <div className="text-xs font-mono font-semibold text-text">
              {hostPseudonym}
            </div>
            <div className="text-[11px] text-muted">
              {profile === "server"
                ? t("topbar.profileServer")
                : t("topbar.profileLaptop")}
            </div>
          </div>
        </div>
      </div>
    </header>
  );
};
