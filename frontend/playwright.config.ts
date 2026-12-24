import { defineConfig, devices } from "@playwright/test";
import path from "path";
import os from "os";
import fs from "fs";

const tempDbPath = path.join(os.tmpdir(), "vibebreaker_playwright_e2e.db").replace(/\\/g, "/");
if (fs.existsSync(tempDbPath)) {
  try { fs.unlinkSync(tempDbPath); } catch {}
}
const repoRoot = path.resolve(__dirname, "..");
const pyExe = path.join(repoRoot, "backend", ".venv", "Scripts", "python.exe");

export default defineConfig({
  testDir: "./tests/e2e",
  timeout: 120_000,
  expect: { timeout: 15_000 },
  fullyParallel: false,
  workers: 1,
  reporter: [["list"]],
  use: {
    baseURL: "http://127.0.0.1:3000",
    headless: true,
    viewport: { width: 1280, height: 800 },
  },
  projects: [
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"] },
    },
  ],
  webServer: [
    {
      command: `"${pyExe}" -m uvicorn app.main:app --app-dir "${path.join(repoRoot, "backend")}" --host 127.0.0.1 --port 8000`,
      url: "http://127.0.0.1:8000/api/health",
      reuseExistingServer: false,
      timeout: 30_000,
      env: {
        VIBEBREAKER_DATABASE_URL: `sqlite:///${tempDbPath}`,
      },
    },
    {
      command: "npm run start",
      url: "http://127.0.0.1:3000/",
      reuseExistingServer: false,
      timeout: 30_000,
    },
  ],
});
