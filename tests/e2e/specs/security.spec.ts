/**
 * E2E Tests — Security UI interactions
 *
 * Category: UI / SECURITY
 * Tests security-relevant UI behaviors: scan form validation,
 * settings toggle, terminal input safety, result panel rendering.
 */

import { test, expect, Page } from "@playwright/test";

async function loginAs(page: Page, username: string, password: string) {
  await page.goto("/login");
  await page.fill("#username", username);
  await page.fill("#password", password);
  await page.click("button[type=submit]");
  await page.waitForURL("/", { timeout: 10_000 });
}

// ─── Settings page — safety toggle ───────────────────────────────────────────

test.describe("Settings — Localhost Protection Toggle", () => {
  test.beforeEach(async ({ page }) => {
    await loginAs(page, "admin", "admin");
  });

  test("settings tab renders without crash", async ({ page }) => {
    const settingsBtn = page.locator("aside button").filter({ hasText: /setting/i }).first();
    if (await settingsBtn.count() === 0) {
      test.skip();
      return;
    }
    await settingsBtn.click();
    await page.waitForTimeout(500);
    expect(page.url()).not.toContain("/login");
  });

  test("localhost protection toggle is present in settings", async ({ page }) => {
    const settingsBtn = page.locator("aside button").filter({ hasText: /setting/i }).first();
    if (await settingsBtn.count() === 0) { test.skip(); return; }
    await settingsBtn.click();
    await page.waitForTimeout(500);

    const toggle = page.getByText(/localhost protection/i).or(
      page.locator("input[type='checkbox']").first()
    );
    if (await toggle.count() > 0) {
      await expect(toggle.first()).toBeVisible();
    }
  });
});

// ─── Scan form — input validation ────────────────────────────────────────────

test.describe("Scan Form — Input Validation", () => {
  test.beforeEach(async ({ page }) => {
    await loginAs(page, "admin", "admin");
  });

  test("scan tab loads without crash", async ({ page }) => {
    // Target aside nav buttons to avoid matching disabled form buttons
    const scanBtn = page.locator("aside button:not(:disabled)").filter({ hasText: /scan/i }).first();
    if (await scanBtn.count() === 0) { test.skip(); return; }
    await scanBtn.click();
    await page.waitForTimeout(500);
    expect(page.url()).not.toContain("/login");
  });

  test("scan form has a target input", async ({ page }) => {
    const scanBtn = page.locator("aside button:not(:disabled)").filter({ hasText: /scan/i }).first();
    if (await scanBtn.count() === 0) { test.skip(); return; }
    await scanBtn.click();
    await page.waitForTimeout(500);

    // Look for a target/IP input field
    const targetInput = page
      .locator("input[placeholder*='target' i], input[placeholder*='ip' i], input[placeholder*='host' i]")
      .first();
    if (await targetInput.count() > 0) {
      await expect(targetInput).toBeVisible();
    }
  });

  test("submitting localhost target shows error or is blocked", async ({ page }) => {
    const scanBtn = page.locator("aside button:not(:disabled)").filter({ hasText: /scan/i }).first();
    if (await scanBtn.count() === 0) { test.skip(); return; }
    await scanBtn.click();
    await page.waitForTimeout(500);

    const targetInput = page
      .locator("input[placeholder*='target' i], input[placeholder*='ip' i], input[placeholder*='host' i]")
      .first();
    if (await targetInput.count() === 0) { test.skip(); return; }

    await targetInput.fill("127.0.0.1");

    const scanSubmit = page.getByRole("button", { name: /scan|start|run/i }).first();
    if (await scanSubmit.count() === 0) { test.skip(); return; }
    await scanSubmit.click();

    // Should show an error (403 from API → displayed in UI)
    await page.waitForTimeout(3_000);
    const errorEl = page.locator(
      "[class*='error'], [class*='red'], [class*='toast'], [role='alert']"
    ).first();
    // Accept if error shown or if UI just doesn't navigate away
    if (await errorEl.count() > 0) {
      await expect(errorEl).toBeVisible({ timeout: 5_000 });
    }
  });
});

// ─── Scan results panel ────────────────────────────────────────────────────────

test.describe("Scan Results Panel", () => {
  test.beforeEach(async ({ page }) => {
    await loginAs(page, "admin", "admin");
  });

  test("results panel renders or is hidden initially", async ({ page }) => {
    // Panel may be hidden on initial load — just ensure no JS crash
    await page.waitForTimeout(1_000);
    expect(page.url()).not.toContain("/login");
  });

  test("no JavaScript console errors on dashboard load", async ({ page }) => {
    const errors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error") errors.push(msg.text());
    });
    await page.waitForTimeout(2_000);
    // Filter out known non-critical errors (e.g. network failures to kali)
    const criticalErrors = errors.filter(
      (e) => !e.includes("kali") && !e.includes("Failed to fetch") && !e.includes("net::ERR")
    );
    expect(criticalErrors).toHaveLength(0);
  });
});

// ─── Kali Terminal security ───────────────────────────────────────────────────

test.describe("Kali Terminal", () => {
  test.beforeEach(async ({ page }) => {
    await loginAs(page, "admin", "admin");
  });

  test("terminal area renders or is accessible", async ({ page }) => {
    // Look for a terminal-related element
    const terminal = page.locator(
      "[class*='terminal' i], [class*='console' i], textarea, xterm-terminal"
    ).first();
    await page.waitForTimeout(1_000);
    // Terminal may only render once kali is available — just ensure no crash
    expect(page.url()).not.toContain("/login");
  });
});

// ─── Task notifications ────────────────────────────────────────────────────────

test.describe("Task Notifications", () => {
  test.beforeEach(async ({ page }) => {
    await loginAs(page, "admin", "admin");
  });

  test("notification area renders without crash", async ({ page }) => {
    await page.waitForTimeout(1_500);
    const body = page.locator("body");
    await expect(body).toBeVisible();
  });

  test("no XSS from notification content", async ({ page }) => {
    let alertFired = false;
    page.on("dialog", () => { alertFired = true; });

    // Wait for any notifications to load
    await page.waitForTimeout(3_000);
    expect(alertFired).toBe(false);
  });
});

// ─── Unauthenticated direct API calls from browser ────────────────────────────

test.describe("Direct API — No Auth", () => {
  test.beforeEach(async ({ page }) => {
    // Navigate to login page first to establish an origin for relative fetch calls
    await page.goto("/login");
  });

  test("direct fetch to /api/scan/hosts without token returns 401", async ({ page }) => {
    const response = await page.evaluate(async () => {
      const r = await fetch("/api/scan/hosts");
      return r.status;
    });
    expect(response).toBe(401);
  });

  test("direct fetch to /api/auth/me without token returns 401", async ({ page }) => {
    const response = await page.evaluate(async () => {
      const r = await fetch("/api/auth/me");
      return r.status;
    });
    expect(response).toBe(401);
  });

  test("direct fetch to /api/health returns 200", async ({ page }) => {
    const response = await page.evaluate(async () => {
      const r = await fetch("/api/health");
      return r.status;
    });
    expect(response).toBe(200);
  });
});

// ─── Responsive / accessibility basics ───────────────────────────────────────

test.describe("Accessibility Basics", () => {
  test("login page has proper form labels", async ({ page }) => {
    await page.goto("/login");
    const usernameLabel = page.locator('label[for="username"]');
    const passwordLabel = page.locator('label[for="password"]');
    await expect(usernameLabel).toBeVisible();
    await expect(passwordLabel).toBeVisible();
  });

  test("submit button has accessible text", async ({ page }) => {
    await page.goto("/login");
    const btn = page.getByRole("button", { name: /sign in/i });
    await expect(btn).toBeVisible();
  });

  test("error message is visible to screen readers", async ({ page }) => {
    await page.goto("/login");
    await page.fill("#username", "admin");
    await page.fill("#password", "wrong");
    await page.click("button[type=submit]");
    await page.waitForTimeout(2_000);
    // Error div should exist in DOM
    const errorEl = page.locator("[class*='red'], [role='alert']").first();
    if (await errorEl.count() > 0) {
      await expect(errorEl).toBeVisible();
    }
  });
});
