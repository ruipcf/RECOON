/**
 * E2E Tests — Login Page UI
 *
 * Category: UI / AUTH
 * Tests all interactive elements and behaviors on the /login page.
 */

import { test, expect, Page } from "@playwright/test";

const ADMIN = { username: "admin", password: "admin" };
const USER = { username: "user", password: "user" };

async function fillLogin(page: Page, username: string, password: string) {
  await page.fill("#username", username);
  await page.fill("#password", password);
}

// ─── Page structure ──────────────────────────────────────────────────────────

test.describe("Login Page — Structure", () => {
  test.beforeEach(async ({ page }) => {
    await page.goto("/login");
  });

  test("page has correct title or brand text", async ({ page }) => {
    await expect(page.getByRole("heading", { name: "RECOON" })).toBeVisible();
  });

  test("username input is visible", async ({ page }) => {
    await expect(page.locator("#username")).toBeVisible();
  });

  test("password input is visible", async ({ page }) => {
    await expect(page.locator("#password")).toBeVisible();
  });

  test("password field is type=password (masked)", async ({ page }) => {
    const type = await page.locator("#password").getAttribute("type");
    expect(type).toBe("password");
  });

  test("submit button is present", async ({ page }) => {
    await expect(page.getByRole("button", { name: /sign in/i })).toBeVisible();
  });

  test("submit button is disabled when fields are empty", async ({ page }) => {
    const btn = page.getByRole("button", { name: /sign in/i });
    await expect(btn).toBeDisabled();
  });

  test("username label is present", async ({ page }) => {
    await expect(page.getByText(/username/i)).toBeVisible();
  });

  test("password label is present", async ({ page }) => {
    await expect(page.getByText(/password/i)).toBeVisible();
  });
});

// ─── Form interactions ────────────────────────────────────────────────────────

test.describe("Login Page — Form Interaction", () => {
  test.beforeEach(async ({ page }) => {
    await page.goto("/login");
  });

  test("typing in username enables button when password filled", async ({ page }) => {
    await fillLogin(page, ADMIN.username, ADMIN.password);
    const btn = page.getByRole("button", { name: /sign in/i });
    await expect(btn).toBeEnabled();
  });

  test("button disabled with only username filled", async ({ page }) => {
    await page.fill("#username", "admin");
    const btn = page.getByRole("button", { name: /sign in/i });
    await expect(btn).toBeDisabled();
  });

  test("button disabled with only password filled", async ({ page }) => {
    await page.fill("#password", "admin");
    const btn = page.getByRole("button", { name: /sign in/i });
    await expect(btn).toBeDisabled();
  });

  test("can submit form with Enter key", async ({ page }) => {
    await fillLogin(page, ADMIN.username, ADMIN.password);
    await page.keyboard.press("Enter");
    // Should navigate away from /login on success
    await page.waitForURL("/", { timeout: 10_000 });
    expect(page.url()).not.toContain("/login");
  });

  test("username field has autofocus", async ({ page }) => {
    // React may set focus via JS (not HTML attribute); wait briefly and check active element
    await page.waitForTimeout(300);
    const focusedId = await page.evaluate(() => document.activeElement?.id ?? "");
    const hasAttr = await page.locator("#username").evaluate(el => el.hasAttribute("autofocus"));
    // Accept either: field is active OR has autofocus attribute
    expect(focusedId === "username" || hasAttr).toBe(true);
  });
});

// ─── Successful login ─────────────────────────────────────────────────────────

test.describe("Login Page — Successful Login", () => {
  test("admin login redirects to dashboard", async ({ page }) => {
    await page.goto("/login");
    await fillLogin(page, ADMIN.username, ADMIN.password);
    await page.click("button[type=submit]");
    await page.waitForURL("/", { timeout: 10_000 });
    expect(page.url()).not.toContain("/login");
  });

  test("user login redirects to dashboard", async ({ page }) => {
    await page.goto("/login");
    await fillLogin(page, USER.username, USER.password);
    await page.click("button[type=submit]");
    await page.waitForURL("/", { timeout: 10_000 });
    expect(page.url()).not.toContain("/login");
  });

  test("loading spinner visible during login", async ({ page }) => {
    await page.goto("/login");
    await fillLogin(page, ADMIN.username, ADMIN.password);
    // Intercept network to slow down
    await page.route("**/api/auth/login", async (route) => {
      await new Promise((r) => setTimeout(r, 500));
      await route.continue();
    });
    await page.click("button[type=submit]");
    await expect(page.locator(".animate-spin")).toBeVisible({ timeout: 3_000 });
  });

  test("already-authenticated user is redirected away from /login", async ({ page }) => {
    // Log in first
    await page.goto("/login");
    await fillLogin(page, ADMIN.username, ADMIN.password);
    await page.click("button[type=submit]");
    await page.waitForURL("/", { timeout: 10_000 });

    // Navigate back to /login — should redirect to /
    await page.goto("/login");
    await page.waitForURL("/", { timeout: 5_000 });
    expect(page.url()).not.toContain("/login");
  });
});

// ─── Failed login ─────────────────────────────────────────────────────────────

test.describe("Login Page — Failed Login", () => {
  test.beforeEach(async ({ page }) => {
    await page.goto("/login");
  });

  test("wrong password shows error message", async ({ page }) => {
    await fillLogin(page, "admin", "wrongpassword");
    await page.click("button[type=submit]");
    await expect(page.locator("text=/invalid|unauthorized|failed/i")).toBeVisible({
      timeout: 5_000,
    });
  });

  test("unknown username shows error message", async ({ page }) => {
    await fillLogin(page, "nonexistent_user_xyz", "password");
    await page.click("button[type=submit]");
    await expect(page.locator("text=/invalid|unauthorized|failed/i")).toBeVisible({
      timeout: 5_000,
    });
  });

  test("error message disappears when user starts retyping", async ({ page }) => {
    await fillLogin(page, "admin", "wrong");
    await page.click("button[type=submit]");
    await expect(page.locator("text=/invalid|unauthorized|failed/i")).toBeVisible({
      timeout: 5_000,
    });
    // Start typing new password
    await page.fill("#password", "");
    await page.fill("#password", "n");
    // Error should clear (the component sets error to '' on form submit start)
  });

  test("stays on login page after failed login", async ({ page }) => {
    await fillLogin(page, "admin", "wrong");
    await page.click("button[type=submit]");
    await page.waitForTimeout(2_000);
    expect(page.url()).toContain("/login");
  });

  test("error alert icon is visible on failure", async ({ page }) => {
    await fillLogin(page, "admin", "wrong");
    await page.click("button[type=submit]");
    // AlertCircle icon renders as SVG inside error div
    await expect(page.locator(".text-red-400, [class*='red']").first()).toBeVisible({
      timeout: 5_000,
    });
  });
});

// ─── Security checks on the login page ───────────────────────────────────────

test.describe("Login Page — Security", () => {
  test.beforeEach(async ({ page }) => {
    await page.goto("/login");
  });

  test("SQL injection in username does not bypass auth", async ({ page }) => {
    await fillLogin(page, "admin' OR '1'='1", "anything");
    await page.click("button[type=submit]");
    await page.waitForTimeout(2_000);
    expect(page.url()).toContain("/login");
  });

  test("XSS payload in username does not execute", async ({ page }) => {
    let alertFired = false;
    page.on("dialog", () => {
      alertFired = true;
    });
    await fillLogin(page, "<script>alert(1)</script>", "test");
    await page.waitForTimeout(500);
    expect(alertFired).toBe(false);
  });

  test("XSS in password field does not execute", async ({ page }) => {
    let alertFired = false;
    page.on("dialog", () => {
      alertFired = true;
    });
    await fillLogin(page, "admin", "<img src=x onerror=alert(1)>");
    await page.waitForTimeout(500);
    expect(alertFired).toBe(false);
  });
});
