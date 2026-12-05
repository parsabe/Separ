import { expect, test } from "@playwright/test";

const pages = [
  ["overview", "Protection Overview"], ["live-events", "Live Events"], ["incidents", "Incidents / Stories"],
  ["rootkit", "Rootkit Scan"], ["policy", "Policy & Contracts"], ["proposals", "Learning Proposals"],
  ["quarantine", "Quarantine & Containment"], ["deception", "Deception / Canaries"],
  ["chat", "Chat"], ["models", "Agents & Models"], ["sensors", "Sensors & Health"],
  ["audit", "Privacy Audit"], ["lab", "Attack Lab"], ["settings", "Settings / About"],
] as const;

const stories = [
  ["ST-142", "Untrusted browser input", "web", "block", "Quarantined"],
  ["ST-141", "External document inherited a label", "mail", "hold", "Awaiting review"],
  ["ST-139", "Unfamiliar downloaded input", "download", "hold", "Awaiting review"],
].map(([story_id, attack_type, origin, decision, enforcement], index) => ({
  story_id, attack_type, decision, enforcement, origins: [origin], ts: `14:${29-index}:08`,
  event_types: ["content_in", "exec"], roles: ["interactive_shell"], actions_taken: [],
  failed: { origin: true, contract: index === 0, effect: false }, explanation: enforcement,
  signals: ["origin_untrusted"], tactics: [], fingerprints: [], log_odds: -3.5,
}));
const demoState = {
  lab: false, host_info: { device_pseudonym: "ps-dev-3e94c1", os_platform: "linux", profile: "server", windows_sensors: "active" },
  counts: { events: 804, blocked: 12, pending_holds: 3 },
  policy: { mode: "block", signature_ok: true, digest: "df5b12d3193acdb5", contracts: {}, protected_assets: [], scope: {} },
  health: { last_heartbeat: "2026-12-05T13:00:00Z", selftest: { passed: 28 }, problems: [], notifications: { sent: 0 } },
  rootkit: { calculus_decision: "allow", log_odds: -14, findings: [] },
  containment: { backend: "simulated", actions: {}, recent: [] },
  holds: [], quarantined: [], stories,
};
const sample = {
  current: { events: 804, block: 12, hold: 18 }, previous: { events: 751, block: 9, hold: 17 },
  buckets: [19, 39, 62, 33, 75, 58, 84].map((allow, i) => ({
    timestamp: `2026-12-05T${String(i+7).padStart(2, "0")}:00:00Z`, allow,
    hold: [1, 0, 3, 2, 4, 3, 5][i], block: [0, 1, 0, 2, 2, 3, 4][i],
  })),
  origins: [{ origin: "web", count: 15 }, { origin: "mail", count: 8 }, { origin: "download", count: 4 }, { origin: "agent_input", count: 2 }, { origin: "other", count: 1 }],
  retention_seconds: 21600,
};

for (const theme of ["light", "dark"] as const) {
  test.describe(theme, () => {
    test.beforeEach(async ({ page }) => {
      await page.route(/^http:\/\/127\.0\.0\.1:1420\/api\//, async route => {
        const path = new URL(route.request().url()).pathname;
        const response = {
          "/api/state": demoState,
          "/api/overview": sample,
          "/api/ui-prefs": { theme, locale: "en", profile_mode: "full", sidebar_collapsed: false, save_conversations: false },
          "/api/assistant/models": { enabled: false, models: [], agents: [] },
        }[path];
        await route.fulfill({ json: response ?? {} });
      });
      await page.goto("/");
      await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
    });
    for (const [id, title] of pages) {
      test(`opens ${id}`, async ({ page }) => {
        await page.getByTestId(`nav-${id}`).click();
        await expect(page.getByRole("heading", { name: title, exact: true, level: 1 })).toBeVisible();
        if (id === "overview") {
          await expect(page.getByText("804", { exact: true })).toBeVisible();
          await expect(page.getByRole("img", { name: "Verdicts over time" })).toBeVisible();
          const dir = process.env.SEPAR_DASHBOARD_SCREENSHOTS;
          if (dir) {
            await page.evaluate(() => document.fonts.ready);
            await page.screenshot({ path: `${dir}/dashboard-${theme}.png`, animations: "disabled" });
          }
        }
      });
    }
  });
}

test("Windows health states that protection is inactive", async ({ page }) => {
  await page.route("**/api/state", async route => route.fulfill({ json: demoState }));
  await page.route("**/api/ui-prefs", async route => route.fulfill({ json: { theme: "light", locale: "en", profile_mode: "full" } }));
  await page.goto("/?platform=windows");
  await page.getByTestId("nav-sensors").click();
  await expect(page.getByText("Windows sensors: not yet available, protection inactive", { exact: true })).toBeVisible();
});
