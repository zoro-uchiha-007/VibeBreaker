import { test, expect } from "@playwright/test";
import path from "path";
import fs from "fs";
import os from "os";
import { execFileSync } from "child_process";

const SHOT_DIR = path.resolve(__dirname, "../../test-results/screenshots");
const REPO_ROOT = path.resolve(__dirname, "../../..");
const WIN_PY = path.join(REPO_ROOT, "backend", ".venv", "Scripts", "python.exe");
const UNIX_PY = path.join(REPO_ROOT, "backend", ".venv", "bin", "python");
const PY_EXE = process.env.PY_EXE || (fs.existsSync(WIN_PY) ? WIN_PY : fs.existsSync(UNIX_PY) ? UNIX_PY : "python3");

function makeTestZips(): { groupedZip: string; compareZip: string; emptyZip: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vb_e2e_zips_"));
  const groupedZip = path.join(dir, "grouped-demo.zip");
  const compareZip = path.join(dir, "grouped-demo-v2.zip");
  const emptyZip = path.join(dir, "empty-e2e.zip");

  const pyScript = `
import zipfile, pathlib
g = pathlib.Path(r"${groupedZip}")
with zipfile.ZipFile(g, "w", zipfile.ZIP_DEFLATED) as zf:
    zf.writestr("src/client.ts", "\\n".join([
        "export const a = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;",
        "export const b = process.env.NEXT_PUBLIC_OPENAI_API_KEY;",
        "export const c = process.env.VITE_DATABASE_URL;",
        "export const xss = '<script>alert(1)</script>' + process.env.NEXT_PUBLIC_PRIVATE_TOKEN;",
    ]))
    zf.writestr("src/config.ts", 'export const gh = "ghp_VibeBreakDemo9k2M7pQ4xR8tW3zN6bC5vL1aF";\\n')
    zf.writestr("requirements.txt", "requests\\n")
v2 = pathlib.Path(r"${compareZip}")
with zipfile.ZipFile(v2, "w", zipfile.ZIP_DEFLATED) as zf:
    # Fixed gh token + removed NEXT_PUBLIC_OPENAI_API_KEY, added VITE_ACCESS_KEY
    zf.writestr("src/client.ts", "\\n".join([
        "export const a = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;",
        "export const d = process.env.VITE_ACCESS_KEY;",
    ]))
    zf.writestr("requirements.txt", "requests==2.33.0\\n")
e = pathlib.Path(r"${emptyZip}")
with zipfile.ZipFile(e, "w", zipfile.ZIP_DEFLATED) as zf:
    pass
`;
  execFileSync(PY_EXE, ["-c", pyScript]);
  return { groupedZip, compareZip, emptyZip };
}

test.describe("VibeBreaker E2E (isolated temp DB & temp dir, headless Chromium)", () => {
  let groupedZip: string;
  let compareZip: string;
  let emptyZip: string;
  let reportUrl: string;

  test.beforeAll(() => {
    fs.mkdirSync(SHOT_DIR, { recursive: true });
    const zips = makeTestZips();
    groupedZip = zips.groupedZip;
    compareZip = zips.compareZip;
    emptyZip = zips.emptyZip;
  });

  test("1. New Scan button resets tab, file, URL and error on home page", async ({ page }) => {
    await page.goto("/");
    await expect(page.getByText(/Localhost only/i)).toBeVisible();
    await expect(page.getByText("gitleaks")).toBeVisible();

    await page.getByRole("tab", { name: "Public GitHub Repo" }).click();
    const urlInput = page.getByPlaceholder("https://github.com/owner/repository");
    await urlInput.fill("https://not-github.example.com/foo/bar");
    await page.getByRole("button", { name: "Scan public repository" }).click();
    await expect(page.getByText(/Only public GitHub/i)).toBeVisible();

    await page.getByRole("link", { name: "New Scan" }).click();
    await expect(page.getByText(/Drag & drop a \.zip archive or project folder/i)).toBeVisible();
    await expect(page.getByText(/Only public GitHub/i)).toHaveCount(0);

    await page.screenshot({ path: path.join(SHOT_DIR, "01-home-reset.png"), fullPage: true });
  });

  test("2. Upload ZIP, fix plan, exports, grouping, dismiss & restore, bulk dismiss, compare, filters, XSS plain text, mobile", async ({ page }) => {
    await page.goto("/");
    await page.locator('input[type="file"][accept=".zip,application/zip"]').setInputFiles(groupedZip);
    await expect(page.getByText("grouped-demo.zip")).toBeVisible();
    await page.getByRole("button", { name: "Run static code scan" }).click();

    await page.waitForURL(/\/scans\/[0-9a-f-]+$/);
    reportUrl = page.url();

    // Priority Fix Plan card visible immediately
    await expect(page.getByText("Priority Fix Plan (Start Here)")).toBeVisible();
    await expect(page.getByRole("button", { name: /Copy full fix plan prompt/i })).toBeVisible();

    // Export .md and .json trigger downloads
    const mdDownloadPromise = page.waitForEvent("download");
    await page.getByRole("button", { name: "Export .md" }).click();
    const mdDownload = await mdDownloadPromise;
    expect(mdDownload.suggestedFilename()).toMatch(/^vibebreaker-.*\.md$/);

    const jsonDownloadPromise = page.waitForEvent("download");
    await page.getByRole("button", { name: "Export .json" }).click();
    const jsonDownload = await jsonDownloadPromise;
    expect(jsonDownload.suggestedFilename()).toMatch(/^vibebreaker-.*\.json$/);

    // Coverage badges & score label visible
    await expect(page.getByText(/Incomplete coverage/i)).toBeVisible();
    await expect(page.getByText(/partial/i).first()).toBeVisible();

    // Check category filter MUST always be present
    const checkFilter = page.getByLabel("Check category filter");
    await expect(checkFilter).toBeVisible();

    // Grouped findings show count badge (e.g. "4×")
    const groupBtn = page.getByRole("button", { name: /src\/client\.ts/i });
    await expect(groupBtn).toContainText(/×/);
    await groupBtn.click();

    // Expand finding containing <script>alert(1)</script> -> must render as plain text
    await page.getByRole("button", { name: /src\/client\.ts:4/i }).click();
    const snippetEl = page.getByTestId("finding-snippet").first();
    await expect(snippetEl).toContainText("<script>alert(1)</script>");

    // Expand scoring breakdown
    await page.getByRole("button", { name: /How score was calculated/i }).click();
    await expect(page.getByText("Base score:")).toBeVisible();

    await page.screenshot({ path: path.join(SHOT_DIR, "02-report-grouped.png"), fullPage: true });

    // Single dismiss & restore
    await page.getByRole("button", { name: "Mark as false positive" }).first().click();
    await page.getByPlaceholder(/Reason/i).fill("Playwright false positive check");
    await page.getByRole("button", { name: "Save dismissal" }).click();
    await expect(page.getByText("Original", { exact: true })).toBeVisible();
    await expect(page.getByText("Adjusted", { exact: true })).toBeVisible();

    await page.getByRole("button", { name: /dismissed \(1\)/i }).click();
    await expect(page.getByText("Playwright false positive check")).toBeVisible();
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.screenshot({ path: path.join(SHOT_DIR, "03-report-dismissed.png"), fullPage: true });

    await page.getByRole("button", { name: /src\/client\.ts:4/i }).click();
    await page.getByRole("button", { name: "Restore finding" }).click();
    await expect(page.getByRole("button", { name: /dismissed \(0\)/i })).toBeVisible();

    // Filters
    await page.getByRole("button", { name: /all \(/i }).click();
    await checkFilter.selectOption("dependencies");
    await expect(page.getByText("requirements.txt:1")).toBeVisible();
    await checkFilter.selectOption("all");
    await page.getByPlaceholder("Search file, rule, message...").fill("nonexistent-xyz-token");
    await expect(page.getByText("No findings match your current filters.")).toBeVisible();
    await page.getByPlaceholder("Search file, rule, message...").fill("");

    // Bulk dismiss all findings in src/client.ts group
    await page.getByRole("button", { name: "Expand groups" }).click();
    await page.getByRole("button", { name: /Dismiss all 4 in group/i }).click();
    await page.getByPlaceholder(/Reason for dismissing all findings/i).fill("Bulk reviewed in Playwright");
    await page.getByRole("button", { name: "Dismiss 4" }).click();
    await expect(page.getByRole("button", { name: /dismissed \(4\)/i })).toBeVisible();

    // Narrow mobile width inside owning session
    await page.setViewportSize({ width: 390, height: 844 });
    await page.evaluate(() => window.scrollTo(0, 0));
    const overflow = await page.evaluate(() => {
      return document.documentElement.scrollWidth > document.documentElement.clientWidth + 2;
    });
    expect(overflow).toBe(false);
    await page.screenshot({ path: path.join(SHOT_DIR, "05-mobile-report.png"), fullPage: true });
    await page.setViewportSize({ width: 1280, height: 800 });

    // Upload second scan (grouped-demo-v2.zip) in SAME session and test Compare diff view
    await page.getByRole("link", { name: "New Scan" }).click();
    await page.locator('input[type="file"][accept=".zip,application/zip"]').setInputFiles(compareZip);
    await page.getByRole("button", { name: "Run static code scan" }).click();
    await page.waitForURL(/\/scans\/[0-9a-f-]+$/);

    const compareSelect = page.getByLabel("Compare scan selector");
    await expect(compareSelect).toBeVisible();
    await compareSelect.selectOption({ index: 1 });
    await expect(page.getByText("Score delta")).toBeVisible();
    await expect(page.getByText("Fixed", { exact: true })).toBeVisible();
    await expect(page.getByText("New", { exact: true })).toBeVisible();
    await expect(page.getByText("Remaining", { exact: true })).toBeVisible();
  });

  test("3. Failed / empty scan shows Failed with reason (not 0 ran)", async ({ page }) => {
    await page.goto("/");
    await page.locator('input[type="file"][accept=".zip,application/zip"]').setInputFiles(emptyZip);
    await page.getByRole("button", { name: "Run static code scan" }).click();
    await page.waitForURL(/\/scans\/[0-9a-f-]+$/);

    await expect(page.getByText("Failed", { exact: true }).first()).toBeVisible();
    await expect(page.getByText(/No files were found to scan/i)).toBeVisible();
    await expect(page.getByText("0 ran")).toHaveCount(0);

    await page.getByRole("link", { name: "History", exact: true }).click();
    await expect(page).toHaveURL(/\/scans$/);
    await expect(page.getByText("empty-e2e.zip")).toBeVisible();
    await expect(page.getByText("0 ran")).toHaveCount(0);
    await expect(page.getByText(/No files were found to scan/i)).toBeVisible();

    await page.screenshot({ path: path.join(SHOT_DIR, "04-history-with-failed.png"), fullPage: true });
  });

  test("4. Domain ownership /verify page generates DNS TXT and .well-known challenges", async ({ page }) => {
    await page.goto("/verify");
    await expect(page.getByRole("heading", { name: "Verify Domain Ownership" })).toBeVisible();

    await page.getByLabel("Domain name").fill("demo.example.com");
    await page.getByLabel("Proof method").selectOption("dns_txt");
    await page.getByRole("button", { name: /Generate verification token/i }).click();

    await expect(page.getByText("demo.example.com").first()).toBeVisible();
    await page.getByText("Show technical details").click();
    await expect(page.getByText(/vibebreaker-verify=/i).first()).toBeVisible();
    await expect(page.getByText("Pending")).toBeVisible();
    await expect(page.getByRole("button", { name: /Verify now/i })).toBeVisible();
  });

  test("5. Separate browser session cannot open another session's report (404)", async ({ page }) => {
    await page.goto(reportUrl || "/scans/nonexistent-id");
    await expect(page.getByText(/Scan report not found/i)).toBeVisible();
  });
});
