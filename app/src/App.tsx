import { useCallback, useEffect, useMemo, useState } from "react";
import { discoverConnection, isTauriRuntime, SeparApiClient, type ConnectionConfig } from "./api/client";
import { ChatDrawer, ChatPanelContent } from "./components/ChatDrawer";
import { SearchModal } from "./components/SearchModal";
import { NAV_ITEMS, Sidebar } from "./components/Sidebar";
import { Startup, type StartupStage } from "./components/Startup";
import { TopBar } from "./components/TopBar";
import { I18nProvider, useI18n } from "./i18n";
import { Overview } from "./pages/Overview";
import { MonitorPages, Page } from "./pages/MonitorPages";
import type { AgentInfo, AssistantCitation, CatalogModelInfo, ChatMessage, DaemonState, PageId, UiPrefs } from "./types";

const defaults: UiPrefs = { theme: "system", locale: "en", profile_mode: "auto", sidebar_collapsed: false, save_conversations: false, assistant_setup_done: false, assistant_model: "auto" };
const initial: ConnectionConfig = { endpoint: "http://127.0.0.1:8765", token: "", osPlatform: "linux", readOnly: false };
const defaultAgent: AgentInfo = { id: "explainer", title: "Explainer", profiles: ["laptop", "server"], tools: [] };
const isWindows = (platform: string) => platform === "win32" || platform === "windows";

export function App() {
  const [prefs, setPrefs] = useState(defaults);
  const [connection, setConnection] = useState(initial);
  const [startup, setStartup] = useState<StartupStage | null>("connection");
  const [leaving, setLeaving] = useState(false);
  const [initialState, setInitialState] = useState<DaemonState | null>(null);
  const client = useMemo(() => new SeparApiClient(connection.endpoint, connection.token, connection.readOnly), [connection]);

  useEffect(() => {
    const stop = new AbortController();
    const start = performance.now();

    async function initialize() {
      const found = await discoverConnection(stop.signal).catch(() => initial);
      if (stop.signal.aborted) return;
      const local = new SeparApiClient(found.endpoint, found.token, found.readOnly);
      setConnection(found);
      setStartup("preferences");

      const preferenceSignal = AbortSignal.any([stop.signal, AbortSignal.timeout(2000)]);
      const preferences = await local.getUiPrefs(preferenceSignal).catch(() => defaults);
      if (stop.signal.aborted) return;
      setPrefs({ ...defaults, ...preferences, save_conversations: false });
      setStartup("dashboard");

      const dashboardSignal = AbortSignal.any([stop.signal, AbortSignal.timeout(2500)]);
      const state = await local.getState(dashboardSignal).catch(() => null);
      if (stop.signal.aborted) return;
      setInitialState(state);
      // long enough for the bar to be seen filling, never a delay once the work took that long
      await new Promise(resolve => setTimeout(resolve, Math.max(0, 1500 - (performance.now() - start))));
      if (stop.signal.aborted) return;
      setStartup("ready");
      await new Promise(resolve => setTimeout(resolve, 550));
      if (stop.signal.aborted) return;
      setLeaving(true);
      await new Promise(resolve => setTimeout(resolve, 420));
      if (!stop.signal.aborted) setStartup(null);
    }

    void initialize();
    return () => stop.abort();
  }, []);

  function updatePrefs(update: Partial<UiPrefs>) {
    setPrefs(current => ({ ...current, ...update }));
    void client.saveUiPrefs(update, prefs).catch(() => {});
  }

  return <I18nProvider locale={prefs.locale} onChangeLocale={locale => updatePrefs({ locale })}>
    {startup ? <Startup stage={startup} leaving={leaving} /> : <Dashboard {...{ connection, setConnection, initialState, client, prefs, updatePrefs }} />}
  </I18nProvider>;
}

function Dashboard({ connection, setConnection, initialState, client, prefs, updatePrefs }: {
  connection: ConnectionConfig; setConnection: (config: ConnectionConfig) => void; initialState: DaemonState | null;
  client: SeparApiClient; prefs: UiPrefs; updatePrefs: (update: Partial<UiPrefs>) => void;
}) {
  const { t } = useI18n();
  const [state, setState] = useState<DaemonState | null>(initialState);
  const [models, setModels] = useState<CatalogModelInfo[]>([]);
  const [agents, setAgents] = useState<AgentInfo[]>([defaultAgent]);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [conversationId, setConversationId] = useState(() => crypto.randomUUID());
  const [selectedAgent, setSelectedAgent] = useState(defaultAgent.id);
  const [selectedModel, setSelectedModel] = useState(prefs.assistant_model);
  const [setupOpen, setSetupOpen] = useState(false);
  const [page, setPage] = useState<PageId>("overview");
  const [storyId, setStoryId] = useState<string>();
  const [search, setSearch] = useState(false);
  const [drawer, setDrawer] = useState(false);
  const [auth, setAuth] = useState(false);
  const [doc, setDoc] = useState<AssistantCitation>();
  const [systemDark, setSystemDark] = useState(() => matchMedia("(prefers-color-scheme: dark)").matches);
  const effectiveTheme = prefs.theme === "system" ? (systemDark ? "dark" : "light") : prefs.theme;
  const windows = isWindows(connection.osPlatform);
  const inactive = windows || state?.host_info?.windows_sensors === "not_available";

  useEffect(() => {
    const media = matchMedia("(prefers-color-scheme: dark)");
    const update = () => setSystemDark(media.matches);
    media.addEventListener("change", update);
    return () => media.removeEventListener("change", update);
  }, []);
  useEffect(() => {
    document.documentElement.dataset.theme = effectiveTheme;
    document.documentElement.lang = prefs.locale;
  }, [effectiveTheme, prefs.locale]);

  useEffect(() => {
    setSelectedModel(prefs.assistant_model);
  }, [prefs.assistant_model]);

  useEffect(() => {
    if (isTauriRuntime() && state && !connection.readOnly && !prefs.assistant_setup_done) setSetupOpen(true);
  }, [Boolean(state), connection.readOnly, prefs.assistant_setup_done]);

  const refresh = useCallback(() => {
    void client.getState().then(setState).catch(() => setState(null));
    void client.getAssistantCatalog().then(catalog => {
      setModels(catalog.models);
      setAgents(catalog.agents.length ? catalog.agents : [defaultAgent]);
    }).catch(() => { setModels([]); setAgents([defaultAgent]); });
  }, [client]);

  useEffect(() => {
    const stop = new AbortController();
    const update = () => void client.getState(stop.signal).then(result => {
      if (!stop.signal.aborted) setState(result);
    }).catch(() => { if (!stop.signal.aborted) setState(null); });
    update();
    void client.streamState(stop.signal, value => { if (!stop.signal.aborted) setState(value); }).catch(() => {});
    const timer = setInterval(update, 5000);
    return () => { clearInterval(timer); stop.abort(); };
  }, [client]);

  useEffect(() => {
    if (!state) return;
    let active = true;
    const update = () => void client.getAssistantCatalog().then(catalog => {
      if (active) {
        setModels(catalog.models);
        setAgents(catalog.agents.length ? catalog.agents : [defaultAgent]);
      }
    }).catch(() => {});
    update();
    const timer = setInterval(update, 15000);
    return () => { active = false; clearInterval(timer); };
  }, [client, Boolean(state)]);

  useEffect(() => {
    const handle = (event: KeyboardEvent) => {
      if (event.key === "Escape") { setSearch(false); setDrawer(false); setAuth(false); setDoc(undefined); setSetupOpen(false); }
      if (event.key === "/" && !event.ctrlKey && !event.metaKey && !(event.target as HTMLElement)?.closest("input,textarea,select,[contenteditable]")) {
        event.preventDefault(); setSearch(true);
      }
    };
    window.addEventListener("keydown", handle);
    return () => window.removeEventListener("keydown", handle);
  }, []);

  function navigate(next: PageId, id?: string) {
    setPage(next); setStoryId(id);
    if (next === "chat") setDrawer(false);
  }
  function showStory(id: string) { navigate("incidents", id); }
  function showChat(id?: string) { navigate("chat", id); }
  const showAllPages = windows || prefs.profile_mode === "full" || (prefs.profile_mode === "auto" && state?.host_info?.profile === "server");
  const title = t(NAV_ITEMS.find(item => item.id === page)?.labelKey || "nav.overview");
  const chat = (fullPage: boolean) => <ChatPanelContent
    {...{ client, state, messages, setMessages, models, agents, selectedAgent, setSelectedAgent, selectedModel, setSelectedModel, fullPage, storyId }}
    conversationId={conversationId} onNewChat={() => { setMessages([]); setConversationId(crypto.randomUUID()); }}
    onCitation={setDoc} saveConversation={prefs.save_conversations} onToggleSaveConversation={save_conversations => updatePrefs({ save_conversations })} />;

  return <div className="flex h-full overflow-hidden">
    <a className="sr-only focus:not-sr-only focus:absolute focus:z-50 control" href="#main">{t("common.skip")}</a>
    <Sidebar activePage={page} onSelectPage={navigate} collapsed={prefs.sidebar_collapsed} showAllPages={showAllPages}
      onToggleShowAll={() => updatePrefs({ profile_mode: showAllPages ? "simple" : "full" })}
      {...{ effectiveTheme }} themeChoice={prefs.theme} onChangeTheme={theme => updatePrefs({ theme })}/>
    <div className="min-w-0 flex flex-col grow">
      <TopBar {...{ state, effectiveTheme }} connected={Boolean(state)} onChangeTheme={theme => updatePrefs({ theme })}
        onToggleSidebar={() => updatePrefs({ sidebar_collapsed: !prefs.sidebar_collapsed })}
        onOpenSearch={() => setSearch(true)} onToggleChatDrawer={() => page === "chat" ? setDrawer(false) : setDrawer(!drawer)}
        onOpenConnectModal={() => setAuth(true)} onOpenIncidents={() => navigate("incidents")} />
      <main id="main" tabIndex={-1} className="grow overflow-y-auto p-4 lg:p-6">
        {connection.readOnly && <p className="separ-muted mb-3">{t("common.readOnly")}</p>}
        {page === "overview" ? <Overview {...{ client, state, inactive }} theme={effectiveTheme} onChat={() => showChat()} onStory={showStory} />
          : page === "chat" ? <Page title={title}>{chat(true)}</Page>
          : <MonitorPages key={page} {...{ page, title, client, state, storyId, refresh, inactive, models, agents, prefs, updatePrefs }}
              readOnly={connection.readOnly} onStory={showStory} onChat={showChat} onConnect={() => setAuth(true)} onSetup={() => setSetupOpen(true)} />}
      </main>
    </div>
    <ChatDrawer open={drawer} onClose={() => setDrawer(false)}>{drawer && chat(false)}</ChatDrawer>
    <SearchModal open={search} onClose={() => setSearch(false)} {...{ state, client }} onCitation={setDoc} onNavigate={navigate} />
    {setupOpen && <AssistantSetup models={models} agents={agents} profile={state?.host_info?.profile || "laptop"}
      close={(model) => { setSetupOpen(false); updatePrefs({ assistant_setup_done: true, assistant_model: model }); }} />}
    {auth && <ConnectDialog {...{ connection }} close={() => setAuth(false)} onConnect={next => { setState(null); setConnection(next); setAuth(false); }} />}
    {doc && <dialog open className="separ-card fixed z-50 top-[18vh] px-5 py-5 max-w-xl w-[90%] text-text space-y-3" aria-label={doc.section}>
      <div className="page-heading"><h2 className="separ-card-title">{doc.section}</h2><button className="control" onClick={() => setDoc(undefined)} autoFocus>{t("common.close")}</button></div>
      <p className="separ-muted font-mono">{doc.doc}</p><p className="whitespace-pre-wrap">{doc.snippet}</p>
    </dialog>}
  </div>;
}

function AssistantSetup({ models, agents, profile, close }: {
  models: CatalogModelInfo[]; agents: AgentInfo[]; profile: "laptop" | "server"; close: (model: string) => void;
}) {
  const { t } = useI18n();
  const installed = models.filter(model => model.installed && model.digest_verified);
  const recommended = agents.find(agent => agent.id === "explainer")?.recommended_model;
  const [choice, setChoice] = useState(installed.some(model => model.id === recommended) ? recommended! : "auto");
  return <dialog open className="separ-card fixed z-50 top-[18vh] px-5 py-5 max-w-xl w-[90%] text-text space-y-3" aria-label={t("assistant.setup")}>
    <h2 className="separ-card-title">{t("assistant.setup")}</h2>
    <p>{t("assistant.setupDesc")}</p>
    {installed.length > 0 ? <label className="grid gap-1">{t("assistant.modelLabel")}
      <select className="control" value={choice} onChange={event => setChoice(event.target.value)} autoFocus>
        <option value="auto">{t("assistant.policyModel")}</option>
        {installed.map(model => <option key={model.id} value={model.id}>{model.tag} · {t("assistant." + ({
          recommended: "badgeRecommended", suggested: "badgeSuggested", unbenchmarked: "badgeUnbenchmarked",
        }[model.badge]))}</option>)}
      </select>
    </label> : <div className="space-y-2">
      <p className="separ-muted">{t("assistant.setupAdmin")}</p>
      <code className="block rounded-control bg-surface-2 p-3">separ setup --{profile}</code>
    </div>}
    <div className="flex flex-wrap gap-2">
      <button className="primary-button" disabled={!installed.length} onClick={() => close(choice)}>{t("assistant.useModel")}</button>
      <button className="control" onClick={() => close("template")}>{t("assistant.noAssistant")}</button>
    </div>
  </dialog>;
}

function ConnectDialog({ connection, onConnect, close }: {
  connection: ConnectionConfig; onConnect: (config: ConnectionConfig) => void; close: () => void;
}) {
  const { t } = useI18n();
  const [endpoint, setEndpoint] = useState(connection.endpoint);
  const [token, setToken] = useState("");
  const [readOnly, setReadOnly] = useState(connection.readOnly);
  const [error, setError] = useState(false);
  return <dialog open className="separ-card fixed z-50 top-[18vh] p-5 max-w-lg w-[90%] text-text" aria-label={t("auth.title")}>
    <div className="page-heading"><h2 className="separ-card-title">{t("auth.title")}</h2><button className="control" onClick={close}>{t("common.close")}</button></div>
    <p className="separ-muted my-3">{t("auth.description")}</p>
    <form className="space-y-3" onSubmit={e => {
      e.preventDefault();
      try {
        const url = new URL(endpoint);
        if (url.protocol !== "http:" || !["127.0.0.1", "localhost"].includes(url.hostname) || url.username || url.password || url.pathname !== "/" || url.hash || url.search) throw new Error();
        onConnect({ ...connection, endpoint: url.origin, token, readOnly });
      } catch { setError(true); }
    }}>
      <label className="grid gap-1">{t("auth.endpoint")} <input className="control font-mono" value={endpoint} onChange={e => setEndpoint(e.target.value)} autoFocus /></label>
      <label className="grid gap-1">{t("auth.token")} <input className="control font-mono" type="password" value={token} onChange={e => setToken(e.target.value)} autoComplete="off" /></label>
      <label className="flex gap-2"><input type="checkbox" checked={readOnly} onChange={e => setReadOnly(e.target.checked)} />{t("auth.remote")}</label>
      {error && <p role="alert" className="text-block">{t("auth.error")}</p>}
      <button className="primary-button">{t("auth.connect")}</button>
    </form>
  </dialog>;
}
