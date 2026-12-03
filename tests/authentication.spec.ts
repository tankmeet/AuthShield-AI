
import { test, expect } from "@playwright/test";

const BASE_URL = "http://localhost:3000";
const API_URL = "";

test("Login page loads successfully", async ({ page }) => {
  await page.goto(BASE_URL);

  await expect(
    page.getByRole("heading", { name: "Welcome back" })
  ).toBeVisible();
});

test("Registration page opens", async ({ page }) => {
  await page.goto(BASE_URL);

  await page.getByRole("link", {
    name: "Create account"
  }).click();

  await expect(page).toHaveURL(/\/register$/);
});

test("Unauthorized dashboard access", async ({ page }) => {
  await page.goto(`${BASE_URL}/dashboard`);

  await expect(page).toHaveURL(
    /^http:\/\/localhost:3000\/?$/
  );
});

test("Protected APIs reject unauthorized access",
  async ({ request }) => {

    const endpoints = [
      "/api/auth/me",
      "/api/security/events",
      "/api/devices",
      "/api/mfa/status"
    ];

    for (const endpoint of endpoints) {
      const response = await request.get(
        `${API_URL}${endpoint}`
      );

      expect(response.status()).toBe(401);
    }
});
