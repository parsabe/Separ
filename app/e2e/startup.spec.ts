import { expect, test } from "@playwright/test";

test("shows the Separ artwork and waits for the dashboard to load", async ({ page }) => {
  let allowState!: () => void;
  const stateReleased = new Promise<void>(resolve => { allowState = resolve; });

  await page.route(/\/api\/ui-prefs$/, route => route.fulfill({ json: { theme: "light" } }));
  await page.route(/\/api\/state$/, async route => {
    await stateReleased;
    await route.fulfill({ status: 503 });
  });

  await page.goto("/");
  const progress = page.getByRole("progressbar", { name: "Starting Separ" });
  await expect(progress).toHaveAttribute("aria-valuenow", "75");
  const art = page.getByRole("img", { name: "Separ", exact: true });
  await expect(art).toBeVisible();
  await expect.poll(() => art.evaluate((img: HTMLImageElement) => img.naturalWidth)).toBe(2400);

  allowState();
  await expect(page.getByRole("heading", { name: "Protection Overview" })).toBeVisible();
  await expect(progress).toHaveCount(0);
});
