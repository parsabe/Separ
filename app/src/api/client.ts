import type {
  AgentInfo,
  AssistantCitation,
  OverviewData,
  CatalogModelInfo,
  ChatMessage,
  CommandVerdictCard,
  DaemonState,
  RangeKey,
  UiPrefs,
} from "../types";

export interface ConnectionConfig {
  endpoint: string;
  token: string;
  osPlatform: string;
  readOnly: boolean;
}

declare global {
  interface Window {
    __TAURI_INTERNALS__?: unknown;
    __SEPAR_TEST_PLATFORM__?: string;
  }
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && Boolean(window.__TAURI_INTERNALS__);
}

export function parseHashAuth(): { token?: string; endpoint?: string; platform?: string } {
  if (typeof window === "undefined") return {};
  const raw = window.location.hash.replace(/^#/, "");
  const params = new URLSearchParams(raw);
  const search = new URLSearchParams(window.location.search);
  return {
    token: params.get("token") || undefined,
    endpoint: params.get("endpoint") || search.get("endpoint") || undefined,
    platform: params.get("platform") || search.get("platform") || window.__SEPAR_TEST_PLATFORM__,
  };
}

export async function discoverConnection(signal?: AbortSignal): Promise<ConnectionConfig> {
  const fromHash = parseHashAuth();
  if (isTauriRuntime()) {
    try {
      const { invoke } = await import("@tauri-apps/api/core");
      type Discovery = {
        endpoint: string;
        token: string;
        workdir: string;
        os_platform: string;
      };
      let res = await invoke<Discovery>("discover_daemon");
      if (res.os_platform === "windows" && !res.token) {
        for (let attempt = 0; attempt < 30 && !res.token && !signal?.aborted; attempt++) {
          await new Promise(resolve => setTimeout(resolve, 400));
          res = await invoke<Discovery>("discover_daemon");
        }
      }
      return {
        endpoint: res.endpoint || "http://127.0.0.1:8765",
        token: res.token || "",
        osPlatform: res.os_platform || "linux",
        readOnly: false,
      };
    } catch {
      // Fall back to origin/hash discovery
    }
  }
  const defaultOrigin =
    typeof window !== "undefined" && window.location.protocol.startsWith("http")
      ? window.location.origin
      : "http://127.0.0.1:8765";
  return {
    endpoint: defaultOrigin.replace(/\/$/, ""),
    token: fromHash.token || "",
    osPlatform: fromHash.platform || "linux",
    readOnly: false,
  };
}

export class SeparApiClient {
  endpoint: string;
  token: string;
  readOnly: boolean;

  constructor(endpoint: string, token: string, readOnly = false) {
    this.endpoint = endpoint.replace(/\/$/, "");
    this.token = token.trim();
    this.readOnly = readOnly;
  }

  private headers(extra?: Record<string, string>): Record<string, string> {
    const h: Record<string, string> = {
      ...(extra || {}),
    };
    if (this.token) {
      h["X-Separ-Token"] = this.token;
    }
    return h;
  }

  async getState(signal?: AbortSignal): Promise<DaemonState> {
    const res = await fetch(`${this.endpoint}/api/${this.readOnly ? "read-only/state" : "state"}`, {
      headers: this.headers(), signal, redirect: "error",
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    return (await res.json()) as DaemonState;
  }

  async streamState(signal: AbortSignal, receive: (state: DaemonState) => void): Promise<void> {
    if (this.readOnly || !this.token) return;
    const response = await fetch(`${this.endpoint}/api/stream`, {
      signal, headers: this.headers(), redirect: "error",
    });
    if (!response.ok || !response.body) return;
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    try {
      while (!signal.aborted) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let boundary = buffer.indexOf("\n\n");
        while (boundary >= 0) {
          const frame = buffer.slice(0, boundary);
          buffer = buffer.slice(boundary + 2);
          const data = frame.split("\n").find(line => line.startsWith("data: "));
          if (data) receive(JSON.parse(data.slice(6)) as DaemonState);
          boundary = buffer.indexOf("\n\n");
        }
      }
    } finally { reader.releaseLock(); }
  }

  async getUiPrefs(signal?: AbortSignal): Promise<UiPrefs> {
    if (isTauriRuntime()) {
      try {
        const { invoke } = await import("@tauri-apps/api/core");
        return await invoke<UiPrefs>("read_local_prefs");
      } catch {
        // continue to daemon API
      }
    }
    const res = await fetch(`${this.endpoint}/api/ui-prefs`, {
      headers: this.headers(), signal,
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    return (await res.json()) as UiPrefs;
  }

  async saveUiPrefs(updates: Partial<UiPrefs>, current: UiPrefs): Promise<UiPrefs> {
    const merged: UiPrefs = { ...current, ...updates };
    if (isTauriRuntime()) {
      try {
        const { invoke } = await import("@tauri-apps/api/core");
        await invoke("write_local_prefs", { prefs: { ...merged, save_conversations: false } });
        return merged;
      } catch {
        // also persist to daemon when reachable
      }
    }
    if (this.readOnly) return merged;
    try {
      const body = JSON.stringify({ ...updates, save_conversations: false });
      const res = await fetch(`${this.endpoint}/api/ui-prefs`, {
        method: "POST",
        headers: this.headers({ "Content-Type": "application/json" }),
        body,
      });
      if (res.ok) {
        return (await res.json()) as UiPrefs;
      }
    } catch {
      // daemon may be offline when changing theme locally
    }
    return merged;
  }

  private get readPrefix(): string {
    return this.readOnly ? "/api/read-only" : "/api";
  }

  async getOverview(range: RangeKey, signal?: AbortSignal): Promise<OverviewData> {
    const res = await fetch(`${this.endpoint}${this.readPrefix}/overview?range=${range}`, { headers: this.headers(), signal, redirect: "error" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return await res.json();
  }

  async exportVerdicts(range: RangeKey): Promise<{ story_id: string; timestamp: string; decision: string }[]> {
    const res = await fetch(`${this.endpoint}${this.readPrefix}/export/verdicts?range=${range}&format=json`, { headers: this.headers(), redirect: "error" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return (await res.json()).verdicts;
  }

  async searchDocs(query: string, signal?: AbortSignal): Promise<AssistantCitation[]> {
    if (this.readOnly || !query.trim()) return [];
    const search = new URLSearchParams({ q: query });
    const res = await fetch(`${this.endpoint}/api/assistant/docs?${search}`, { headers: this.headers(), signal, redirect: "error" });
    if (!res.ok) return [];
    return (await res.json()).sections;
  }

  async exportVerdictsCsv(range: RangeKey): Promise<string> {
    const res = await fetch(
      `${this.endpoint}${this.readPrefix}/export/verdicts?range=${encodeURIComponent(range)}&format=csv`,
      { headers: this.headers() }
    );
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return await res.text();
  }

  async checkCommandDryRun(command: string): Promise<CommandVerdictCard> {
    const res = await fetch(`${this.endpoint}/api/assistant/check`, {
      method: "POST",
      headers: this.headers({ "Content-Type": "application/json" }),
      body: JSON.stringify({ command }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return (await res.json()) as CommandVerdictCard;
  }

  async runPreset(name: string): Promise<Record<string, unknown>> {
    const res = await fetch(`${this.endpoint}/api/preset`, {
      method: "POST",
      headers: this.headers({ "Content-Type": "application/json" }),
      body: JSON.stringify({ name }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return (await res.json()) as Record<string, unknown>;
  }

  async runSuite(): Promise<Record<string, unknown>> {
    const res = await fetch(`${this.endpoint}/api/run_suite`, {
      method: "POST",
      headers: this.headers({ "Content-Type": "application/json" }),
      body: JSON.stringify({}),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return (await res.json()) as Record<string, unknown>;
  }

  async replayGolden(scenario: string): Promise<Record<string, unknown>> {
    const res = await fetch(`${this.endpoint}/api/golden`, {
      method: "POST",
      headers: this.headers({ "Content-Type": "application/json" }),
      body: JSON.stringify({ scenario }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return (await res.json()) as Record<string, unknown>;
  }

  async resolveHold(authorization: object): Promise<void> {
    if (this.readOnly) throw new Error("Read-only connection");
    const res = await fetch(`${this.endpoint}/api/admin/hold`, {
      method: "POST",
      headers: this.headers({ "Content-Type": "application/json" }),
      body: JSON.stringify(authorization),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
  }

  async reloadPolicy(): Promise<Record<string, unknown>> {
    const res = await fetch(`${this.endpoint}/api/reload`, {
      method: "POST",
      headers: this.headers({ "Content-Type": "application/json" }),
      body: JSON.stringify({}),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return (await res.json()) as Record<string, unknown>;
  }

  async runRootkitScan(): Promise<Record<string, unknown>> {
    const res = await fetch(`${this.endpoint}/api/rootkit`, {
      method: "POST",
      headers: this.headers({ "Content-Type": "application/json" }),
      body: JSON.stringify({}),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return (await res.json()) as Record<string, unknown>;
  }

  async runPrivacyAudit(): Promise<{
    ok: boolean;
    strings_checked: number;
    raw_findings_count: number;
    fingerprints: number;
    reversal_attempts: number;
    reversals_count: number;
    control_reversals: number;
    reid_attempts: number;
    reid_unauthorized_count: number;
    reid_legitimate_ok: boolean;
    audit_chain_ok: boolean;
    summary: string;
  }> {
    const res = await fetch(`${this.endpoint}/api/audit`, {
      method: "POST",
      headers: this.headers({ "Content-Type": "application/json" }),
      body: JSON.stringify({}),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return await res.json();
  }

  async getAssistantCatalog(): Promise<{
    enabled: boolean;
    ollama_reachable: boolean;
    endpoint: string;
    models: CatalogModelInfo[];
    agents: AgentInfo[];
  }> {
    const res = await fetch(`${this.endpoint}/api/assistant/models`, {
      headers: this.headers(),
    });
    if (!res.ok) {
      return {
        enabled: true,
        ollama_reachable: false,
        endpoint: "http://127.0.0.1:11434",
        models: [],
        agents: [
          {
            id: "explainer",
            title: "Explainer",
            profiles: ["laptop", "server"],
            tools: ["get_verdict", "get_story", "search_docs", "check_command"],
          },
        ],
      };
    }
    return await res.json();
  }

  async sendAssistantMessage(payload: {
    agent: string;
    model: string;
    message: string;
    history: { role: string; content: string }[];
    locale: string;
    story_id?: string;
    check_command?: boolean;
    conversation_id?: string;
    save_conversation?: boolean;
  }): Promise<ChatMessage> {
    if (this.readOnly) throw new Error("Read-only connection");
    const res = await fetch(`${this.endpoint}/api/assistant/chat`, {
      method: "POST",
      headers: this.headers({ "Content-Type": "application/json" }),
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    return (await res.json()) as ChatMessage;
  }
}
