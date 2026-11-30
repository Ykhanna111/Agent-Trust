import { expect, test } from "@playwright/test";

test("renders the AgentTrust application shell", async ({ page }) => {
  await page.goto("/");

  await expect(
    page.getByRole("heading", {
      name: "A foundation for trustworthy AI agents.",
    }),
  ).toBeVisible();
});
