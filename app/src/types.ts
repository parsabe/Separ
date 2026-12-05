export type DecisionKind = "allow" | "hold" | "block";
export type ThemeChoice = "light" | "dark" | "system";
export type ProfileMode = "auto" | "simple" | "full";
export type RangeKey = "24h" | "7d" | "30d";

export type PageId =
  | "overview"
  | "live-events"
  | "incidents"
  | "rootkit"
  | "policy"
  | "proposals"
  | "quarantine"
  | "deception"
  | "chat"
  | "models"
  | "sensors"
  | "audit"
  | "lab"
  | "settings";

export interface StoryItem {
  story_id: string;
  ts: string;
  iso_ts?: string;
  platform: string;
  events: number;
  event_types: string[];
  roles: string[];
  origins?: string[];
  attack_type: string;
  category: string;
  expected: string | null;
  analysis_passed: boolean | null;
  enforcement: string;
  decision: DecisionKind;
  rule_decision: DecisionKind;
  prior_log_odds: number;
  log_odds: number;
  threshold_crossed: string;
  contract_gate: boolean;
  contributions: { signal: string; nats: number }[];
  failed: { origin?: boolean; contract?: boolean; effect?: boolean };
  fail_count: number;
  override: string | null;
  signals: string[];
  tactics: string[];
  actions_taken: string[];
  fingerprints: string[];
  explanation: string;
}

export interface HoldItem {
  hold_id: string;
  story_id: string;
  platform: string;
  state: string;
  can_continue: boolean;
}

export interface PresetItem {
  id: string;
  label: string;
  group: string;
  category: string;
  expected: string;
}

export interface DaemonState {
  workdir: string;
  sandbox_dir: string;
  policy_path: string;
  server_configured: boolean;
  lab: boolean;
  host_info?: {
    device_pseudonym: string;
    os_platform: string;
    profile: "laptop" | "server";
    windows_sensors: "active" | "not_available";
  };
  presets: PresetItem[];
  counts: {
    stories: number;
    events: number;
    blocked: number;
    held?: number;
    allowed?: number;
    pending_holds: number;
    evaluated: number;
    eval_passed: number;
    eval_failed: number;
  };
  policy: {
    mode: "observe" | "warn" | "block";
    signature_ok: boolean;
    digest: string;
    prior_lo: number;
    hold_thr: number | null;
    block_thr: number;
    decision_rule: string;
    origin_combination: string;
    protected_assets: string[];
    canaries: string[];
    contracts: Record<string, string>;
    scope: {
      networks: { name: string; cidr: string[] }[];
      mail_domains: string[];
      approved_apps: string[];
    };
  };
  stories: StoryItem[];
  holds: HoldItem[];
  hold_boot?: string;
  quarantined: string[];
  rootkit: {
    calculus_decision: DecisionKind;
    log_odds: number;
    findings: {
      scanner: string;
      kind: string;
      question: string;
      severity: string;
      subject_fingerprint: string;
      nats: number;
      self_tamper: boolean;
      count: number;
    }[];
    kernel_modules_checked?: number;
    own_processes_inspected?: number;
    net_interfaces_checked?: number;
  };
  containment: {
    backend: string;
    actions: Record<string, string>;
    recent: { ts?: string; action?: string; target?: string; status?: string }[];
  };
  deception?: {
    canaries: { name: string; class: string; ignore_roles: string[] }[];
    decoys_running: boolean;
    source_proposals: {
      id: string;
      kind: string;
      canary: string;
      hits: number;
      last_seen: string;
      approved: boolean;
      source_display: string;
    }[];
  };
  learning_proposals?: {
    file: string;
    policy_digest: string;
    approved_by: string | null;
    changes: {
      id: string;
      role: string;
      field: string;
      proposed: unknown;
      relax: boolean;
      count: number;
    }[];
  }[];
  sensors?: {
    name: string;
    mapped: number;
    errors: number;
    alive: boolean;
  }[];
  health: {
    beats: number;
    last_heartbeat: string | null;
    selftest: {
      ts: string | null;
      passed: number;
      failed: string[];
      skipped: number;
    };
    problems: { kind?: string; detail?: string; subject?: string }[] | string[];
    notifications: {
      sent: number;
      failed: number;
      dropped: number;
      channels: string;
      recent: { ts?: string; category?: string; title?: string; body?: string }[];
    };
  } | null;
  barrier_log: string[];
  events_log: string[];
}

export interface UiPrefs {
  theme: ThemeChoice;
  locale: "en" | "de";
  profile_mode: ProfileMode;
  sidebar_collapsed: boolean;
  save_conversations: boolean;
  assistant_setup_done: boolean;
  assistant_model: string;
}

export interface AssistantCitation {
  doc: string;
  section: string;
  snippet: string;
}

export interface CommandVerdictCard {
  story_id: string;
  decision: DecisionKind;
  log_odds: number;
  failed: { origin?: boolean; contract?: boolean; effect?: boolean };
  signals: string[];
  override: string | null;
  explanation: string;
}

export interface ChatMessage {
  id: string;
  role: "user" | "assistant";
  content: string;
  ts: string;
  model_tag?: string;
  why?: string[];
  what_to_do?: string[];
  citations?: AssistantCitation[];
  verdict_card?: CommandVerdictCard;
  used_fallback?: boolean;
}

export interface CatalogModelInfo {
  id: string;
  tag: string;
  digest: string;
  license: string;
  tiers: string[];
  min_ram_gb: number;
  installed: boolean;
  digest_verified: boolean;
  status: "loaded" | "available" | "missing" | "mismatch";
  badge: "recommended" | "suggested" | "unbenchmarked";
  composite_score?: number | null;
  p95_latency_s?: number | null;
}

export interface AgentInfo {
  id: string;
  title: string;
  profiles: string[];
  tools: string[];
  recommended_model?: string | null;
  suggested_model?: string | null;
}

export interface OverviewData {
  current: { events: number; block: number; hold: number };
  previous: { events: number; block: number; hold: number } | null;
  buckets: { timestamp: string; allow: number; hold: number; block: number }[];
  origins: { origin: string; count: number }[];
  retention_seconds: number;
}
