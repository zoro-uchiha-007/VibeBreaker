import { defineConfig, devices } from "@playwright/test";
import path from "path";
import os from "os";
import fs from "fs";

const repoRoot = path.resolve(__dirname, "..");
const runId = `${Date.now()}_${process.pid}`;
const tempScanDir = path.join(repoRoot, "backend", "tmp_scans_test", `pw_${runId}`);
const tempDbPath = path.join(tempScanDir, "vibebreaker_playwright_e2e.db").replace(/\\/g, "/");
fs.mkdirSync(tempScanDir, { recursive: true });
const winPy = path.join(repoRoot, "backend", ".venv", "Scripts", "python.exe");
const unixPy = path.join(repoRoot, "backend", ".venv", "bin", "python");
const pyExe = process.env.PY_EXE || (fs.existsSync(winPy) ? winPy : fs.existsSync(unixPy) ? unixPy : "python3");

export default defineConfig({
  testDir: "./tests/e2e",
  timeout: 180_000,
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
        VIBEBREAKER_TEMP_DIR: tempScanDir,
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
