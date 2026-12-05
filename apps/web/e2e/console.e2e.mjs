// End-to-end test of the ARGUS web console against a REAL stack (see scripts/e2e_web.sh, which starts it).
// Plain Node + the `playwright` library so it runs wherever a Chromium is available. Every check talks to the real API
// through the console; nothing is mocked. Evidence is SYNTHETIC. Passwords come from 0600 files and are never printed.
import { createRequire } from "node:module";
import { readFileSync, mkdirSync, writeFileSync, symlinkSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { createHmac, randomBytes } from "node:crypto";
import path from "node:path";

const require = createRequire(import.meta.url);
let playwright;
try {
  playwright = require("playwright");
} catch {
  playwright = require(path.join(process.env.E2E_PLAYWRIGHT_DIR || "/opt/node-tools/node_modules", "playwright"));
}

const BASE = process.env.E2E_BASE || "http://127.0.0.1:13000";
const ADMIN_PW = readFileSync(process.env.E2E_ADMIN_PW_FILE, "utf8").trim();
const EXAMINER_PW = readFileSync(process.env.E2E_EXAMINER_PW_FILE, "utf8").trim();
const EVIDENCE = process.env.E2E_EVIDENCE_DIR;
const ADMIN_USER = process.env.E2E_ADMIN_USER || "e2e-admin";
const EXAMINER_USER = process.env.E2E_EXAMINER_USER || "e2e-examiner";
const SHOTS = process.env.E2E_SHOTS || "";
const API_URL = process.env.E2E_API_URL;            // the reference endpoint agent talks to the API directly, as a deployed agent would
const AGENT = process.env.E2E_AGENT;
const AGENT_STATE = path.join(EVIDENCE, "..", "agent-state");
const AGENT_ROOT = path.join(EVIDENCE, "..", "endpoint-root");
function agent(...args) {
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/proxy/i.test(k)));
  return execFileSync("python3", ["-I", AGENT, ...args], { env, encoding: "utf8", timeout: 120000 });
}
if (SHOTS) mkdirSync(SHOTS, { recursive: true });

const results = [];
let failed = 0;
async function step(name, fn) {
  const t0 = Date.now();
  try {
    await fn();
    results.push(`PASS  ${name} (${Date.now() - t0} ms)`);
  } catch (e) {
    failed++;
    results.push(`FAIL  ${name}: ${String(e?.message || e).split("\n")[0]}`);
    throw e;
  }
}
function expect(cond, msg) {
  if (!cond) throw new Error(msg);
}
async function shot(page, name) {
  if (SHOTS) await page.screenshot({ path: path.join(SHOTS, `${name}.png`), fullPage: true });
}

const launch = process.env.E2E_CHROMIUM ? { executablePath: process.env.E2E_CHROMIUM } : {};
const browser = await playwright.chromium.launch(launch);
const consoleErrors = [];
const expectedFailures = new Set(); // URLs of deliberate negative checks (401/403/404 expected)

async function newPage() {
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await ctx.newPage();
  page.on("console", (m) => m.type() === "error" && !expectedFailures.has(m.location()?.url || "") && consoleErrors.push(`${page.url()}: ${m.text()}`));
  page.on("pageerror", (e) => consoleErrors.push(`${page.url()}: ${e.message}`));
  page.on("response", (r) => {
    if (r.status() >= 400 && !expectedFailures.has(r.url()) && !r.url().includes("/api/auth/login")) consoleErrors.push(`${page.url()}: HTTP ${r.status()} ${r.url()}`);
  });
  return { ctx, page };
}

async function inPage(page, url, { expectFailure = false } = {}) {
  if (expectFailure) expectedFailures.add(url);
  return page.evaluate(async (u) => {
    const r = await fetch(u, { credentials: "same-origin", cache: "no-store" });
    const h = {};
    r.headers.forEach((v, k) => (h[k] = v));
    const ct = r.headers.get("content-type") || "";
    const json = ct.includes("application/json") ? await r.json() : null;
    const text = ct.includes("ndjson") ? await r.text() : null;
    return { status: r.status, headers: h, json, text };
  }, url);
}

/** RFC 6238 TOTP (SHA-1, 6 digits, 30 s), as an authenticator app computes it. */
function totp(b32, t = Date.now() / 1000) {
  const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const ch of b32.replace(/[\s=]/g, "").toUpperCase()) bits += alpha.indexOf(ch).toString(2).padStart(5, "0");
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(Math.floor(t / 30)));
  const mac = createHmac("sha1", key).update(msg).digest();
  const off = mac[19] & 15;
  return String((mac.readUInt32BE(off) & 0x7fffffff) % 1000000).padStart(6, "0");
}

async function login(page, user, pw) {
  await page.goto(`${BASE}/login`);
  await page.getByLabel("Username").fill(user);
  await page.getByLabel("Password").fill(pw);
  await page.getByRole("button", { name: /sign in/i }).click();
  await page.waitForURL((u) => !u.pathname.startsWith("/login"), { timeout: 15000 });
}

const REVIEWER = `e2e-reviewer-${randomBytes(3).toString("hex")}`;
const reviewerPw = `Rv-${randomBytes(12).toString("base64url")}-7!`;
const reviewerPw2 = `Rv2-${randomBytes(12).toString("base64url")}-7!`;
let caseUrl = "";
let invUrl = "";

try {
  // ---------------------------------------------------------------- unauthenticated & BFF security
  await step("unauthenticated console redirects to /login", async () => {
    const { ctx, page } = await newPage();
    await page.goto(`${BASE}/cases`);
    expect(new URL(page.url()).pathname === "/login", `expected /login, got ${page.url()}`);
    await ctx.close();
  });

  await step("BFF: API proxy refuses requests without a session (401)", async () => {
    const r = await fetch(`${BASE}/api/v1/cases`);
    expect(r.status === 401, `status ${r.status}`);
  });

  await step("BFF: cross-origin POST is refused (403)", async () => {
    const r = await fetch(`${BASE}/api/auth/login`, { method: "POST", headers: { Origin: "https://evil.example", "Content-Type": "application/json" }, body: "{}" });
    expect(r.status === 403, `status ${r.status}`);
  });

  await step("security headers present (CSP with nonce, frame-ancestors none)", async () => {
    const r = await fetch(`${BASE}/login`);
    const csp = r.headers.get("content-security-policy") || "";
    expect(/script-src[^;]*'nonce-/.test(csp), `CSP: ${csp}`);
    expect(/frame-ancestors 'none'/.test(csp), "frame-ancestors");
    expect(r.headers.get("x-content-type-options") === "nosniff", "nosniff");
  });

  await step("wrong password shows an error and no session", async () => {
    const { ctx, page } = await newPage();
    await page.goto(`${BASE}/login`);
    await page.getByLabel("Username").fill(ADMIN_USER);
    await page.getByLabel("Password").fill("definitely-wrong");
    await page.getByRole("button", { name: /sign in/i }).click();
    await page.getByRole("alert").waitFor({ timeout: 10000 });
    expect((await ctx.cookies()).every((c) => c.name !== "argus_session"), "session cookie set after failed login");
    await ctx.close();
  });

  // ---------------------------------------------------------------- administrator
  {
    const { ctx, page } = await newPage();
    await step("admin signs in; session cookie is httpOnly + SameSite=Strict", async () => {
      await login(page, ADMIN_USER, ADMIN_PW);
      const c = (await ctx.cookies()).find((x) => x.name === "argus_session");
      expect(c && c.httpOnly && c.sameSite === "Strict", `cookie ${JSON.stringify(c && { httpOnly: c.httpOnly, sameSite: c.sameSite })}`);
      expect(await page.evaluate(() => !document.cookie.includes("argus_session")), "token readable from JS");
      await shot(page, "01-admin-dashboard");
    });

    await step("admin navigation is role-aware (no case content)", async () => {
      const nav = page.getByRole("complementary", { name: "Main navigation" });
      await nav.getByRole("link", { name: "Users" }).waitFor();
      expect((await nav.getByRole("link", { name: "Cases" }).count()) === 0, "admin sees Cases");
    });

    await step("admin creates an examiner account", async () => {
      await page.goto(`${BASE}/admin/users`);
      await page.getByRole("button", { name: "New account" }).click();
      const dlg = page.getByRole("dialog");
      await dlg.getByLabel("Username").fill(REVIEWER);
      await dlg.getByLabel("Initial password").fill(reviewerPw);
      await dlg.getByRole("button", { name: "Create account" }).click();
      await page.getByRole("cell", { name: REVIEWER }).waitFor({ timeout: 10000 });
      await shot(page, "02-admin-users");
    });

    await step("admin verifies the audit chain and filters entries", async () => {
      await page.goto(`${BASE}/admin/audit`);
      await page.getByRole("button", { name: /Verify chain integrity/ }).click();
      await page.getByText("Audit chain verified").waitFor({ timeout: 15000 });
      await page.getByLabel("Action").fill("user_created");
      await page.getByRole("button", { name: "Apply filters" }).click();
      await page.getByRole("cell", { name: "user_created" }).first().waitFor({ timeout: 10000 });
      await shot(page, "03-admin-audit");
    });

    await step("system page shows live API probes", async () => {
      await page.goto(`${BASE}/system`);
      await page.getByText(/ok · \d+ ms/).first().waitFor({ timeout: 15000 });
      await shot(page, "04-system");
    });

    await step("admin creates a support bundle: shown in full with its SHA-256, no evidence or secrets", async () => {
      await page.goto(`${BASE}/system`);
      await page.getByRole("button", { name: "Create support bundle" }).click();
      const pre = page.getByLabel("Support bundle contents");
      await pre.waitFor({ timeout: 15000 });
      const text = await pre.textContent();
      if (!text.includes("argus-support-bundle/1")) throw new Error("bundle format marker missing");
      if (/postgres(ql)?:\/\/|BEGIN [A-Z ]*PRIVATE KEY/.test(text)) throw new Error("bundle contains a credential-like value");
      if (!/[0-9a-f]{64}/.test(await page.locator("code").first().textContent())) throw new Error("bundle SHA-256 not shown");
      await page.getByRole("link", { name: "Download" }).waitFor({ timeout: 5000 });
      await shot(page, "04a-support-bundle");
    });

    await step("licence page shows the server's real licence state (development: no licence installed)", async () => {
      await page.goto(`${BASE}/license`);
      await page.getByText("Development mode").first().waitFor({ timeout: 15000 });
      await page.getByRole("button", { name: "Verify and install" }).waitFor({ timeout: 5000 });
      await shot(page, "04b-license");
    });

    await step("retention page: disposal disabled without a retention period; holds managed by admins", async () => {
      await page.goto(`${BASE}/admin/retention`);
      await page.getByText("Disposal is disabled").waitFor({ timeout: 10000 });
      const r = await inPage(page, `${BASE}/api/v1/retention`);
      expect(r.status === 200 && r.json.disposal_enabled === false && r.json.retention_days == null, `retention ${r.status}`);
    });

    await step("endpoints: admin creates a single-use enrollment token (shown once) and the real agent enrolls with it", async () => {
      await page.goto(`${BASE}/endpoints`);
      await page.getByText("No endpoints enrolled").waitFor({ timeout: 10000 });
      await page.getByRole("button", { name: "Enrollment token" }).click();
      const dlg = page.getByRole("dialog");
      await dlg.getByLabel("Label").fill("e2e web tier");
      await dlg.getByRole("button", { name: "Create token" }).click();
      await dlg.getByText("Shown once").waitFor({ timeout: 10000 });
      const token = await dlg.getByLabel("Enrollment token").inputValue();
      const key = await dlg.getByLabel("Job public key (pin it on the agent)").inputValue();
      expect(token.startsWith("aet_") && key.length > 40, "token or key missing");
      await shot(page, "04c-enrollment-token");
      await dlg.getByRole("button", { name: "Done" }).click();
      mkdirSync(path.join(AGENT_ROOT, "var", "log"), { recursive: true });
      writeFileSync(path.join(AGENT_ROOT, "var", "log", "auth.log"), "Nov 28 10:00:01 web1 sshd[11]: Failed password for root from 203.0.113.7 port 4000 ssh2\n");
      symlinkSync("/etc/passwd", path.join(AGENT_ROOT, "var", "log", "auth.log.1"));
      agent("enroll", "--server", API_URL, "--token", token, "--job-key", key, "--hostname", "e2e-web1", "--state", AGENT_STATE);
      await page.reload();
      await page.getByRole("cell", { name: /e2e-web1/ }).waitFor({ timeout: 10000 });
      await page.getByText("used").first().waitFor();
      const tokens = (await inPage(page, `${BASE}/api/v1/endpoint-enrollment-tokens`)).json;
      expect(!JSON.stringify(tokens).includes(token), "token listed after creation");
    });

    await step("admin is refused case content by the API (separation of duties)", async () => {
      const r = await inPage(page, `${BASE}/api/v1/engine/agents`, { expectFailure: true });
      expect(r.status === 403, `status ${r.status}`);
    });
    await ctx.close();
  }

  // ---------------------------------------------------------------- examiner casework
  {
    const { ctx, page } = await newPage();
    await step("examiner signs in and sees the dashboard", async () => {
      await login(page, EXAMINER_USER, EXAMINER_PW);
      await page.getByRole("heading", { level: 1 }).waitFor();
      await shot(page, "05-examiner-dashboard");
    });

    await step("create a case", async () => {
      await page.goto(`${BASE}/cases`);
      await page.getByRole("button", { name: "New case" }).first().click();
      await page.getByLabel("Case name").fill("E2E-0001 Synthetic SSH intrusion");
      await page.getByLabel("Description").fill("Synthetic end-to-end test case. Not real evidence.");
      await page.getByRole("button", { name: "Create case" }).click();
      await page.waitForURL(/\/cases\/[^/]+$/, { timeout: 15000 });
      caseUrl = page.url();
    });

    await step("incident: open from a case, apply a playbook, approval cannot be self-granted", async () => {
      await page.goto(`${BASE}/incidents`);
      await page.getByRole("button", { name: "New incident" }).click();
      await page.getByLabel("Case").selectOption({ label: "E2E-0001 Synthetic SSH intrusion" });
      await page.getByLabel("Title").fill("E2E synthetic ransomware drill");
      await page.getByLabel("Category").selectOption("ransomware");
      await page.getByRole("button", { name: "Open incident" }).click();
      await page.waitForURL(/\/incidents\/[^/]+$/, { timeout: 15000 });
      await page.getByLabel("Playbook").selectOption({ label: "Ransomware investigation and recovery" });
      await page.getByRole("button", { name: "Apply", exact: true }).click();
      const iso = page.locator("div", { has: page.getByLabel(/^Note for Isolate/) }).last();
      await iso.getByRole("button", { name: "Request approval" }).click();
      await iso.getByText("Waiting for a second responder to decide.").waitFor({ timeout: 10000 });
      expect(await iso.getByRole("button", { name: "Approve" }).count() === 0, "requester was offered Approve");
      const incId = page.url().split("/").pop();
      const inc = await inPage(page, `${BASE}/api/v1/incidents/${incId}`);
      const t = inc.json.tasks.find((x) => x.step_id === "isolate-hosts");
      expect(t && t.approval === "pending" && t.approved_by == null, `approval ${t && t.approval}`);
      expect(inc.json.tasks.length === 9, `tasks ${inc.json.tasks.length}`);
      await page.goto(caseUrl);                      // the next steps continue on the case page
    });

    await step("change case status with a note (recorded in history)", async () => {
      await page.getByRole("group", { name: "New status" }).getByRole("button", { name: "In progress" }).click();
      await page.getByLabel("Reason / note").fill("Evidence received from client");
      await page.getByRole("button", { name: "Update status" }).click();
      await page.getByText("Evidence received from client").first().waitFor({ timeout: 10000 });
      await shot(page, "06-case-overview");
    });

    for (const f of ["synthetic-auth.log", "synthetic-capture.pcap"]) {
      await step(`ingest evidence ${f} (SHA-256 computed server-side)`, async () => {
        await page.goto(`${caseUrl}/evidence`);
        const input = page.getByLabel("Evidence file");
        if ((await input.count()) === 0) await page.getByRole("button", { name: "Add evidence" }).click();
        await page.getByLabel("Evidence file").setInputFiles(path.join(EVIDENCE, f));
        await page.getByRole("button", { name: "Ingest evidence" }).click();
        await page.getByRole("link", { name: f }).first().waitFor({ timeout: 20000 });
      });
    }
    await shot(page, "07-evidence");

    await step("evidence detail: integrity re-verification and custody chain", async () => {
      await page.getByRole("link", { name: "synthetic-auth.log" }).first().click();
      await page.waitForURL(/\/evidence\/[^/]+$/);
      await page.getByRole("button", { name: /Re-verify|Verify integrity/ }).first().click();
      await page.getByText(/intact|verified|match/i).first().waitFor({ timeout: 15000 });
      await shot(page, "08-evidence-detail");
    });

    await step("launch an investigation over both items", async () => {
      await page.goto(`${caseUrl}/investigations`);
      for (const f of ["synthetic-auth.log", "synthetic-capture.pcap"]) await page.getByRole("checkbox", { name: f }).check();
      await page.getByRole("button", { name: "Run investigation" }).click();
      await page.waitForURL(/\/investigations\/[^/]+$/, { timeout: 15000 });
      invUrl = page.url();
    });

    await step("engine runner completes the investigation (real execution)", async () => {
      await page.getByRole("tab", { name: /Report/ }).waitFor();
      const deadline = Date.now() + 180000;
      for (;;) {
        const id = invUrl.split("/").pop();
        const j = (await inPage(page, `${BASE}/api/v1/engine/requests/${id}`)).json;
        if (["completed", "failed", "cancelled"].includes(j.status)) {
          expect(j.status === "completed", `request ${j.status}`);
          expect((j.result?.findings || []).length > 0, "no findings");
          break;
        }
        expect(Date.now() < deadline, "timed out waiting for the runner");
        await page.waitForTimeout(1500);
      }
      await page.reload();
      await page.getByText("completed").first().waitFor();
      await shot(page, "09-investigation");
    });

    await step("findings: evidence references and analyst review", async () => {
      await page.getByRole("tab", { name: /Findings/ }).click();
      const first = page.locator(".card button[aria-expanded]").first();
      await first.click();
      await page.getByRole("group", { name: "Review decision" }).first().getByRole("button", { name: "Confirmed" }).click();
      await page.getByLabel("Review comment").first().fill("Matches the client's own log export");
      await page.getByRole("button", { name: "Record review" }).first().click();
      await page.getByText("Review recorded in the audit chain").waitFor({ timeout: 10000 });
      await shot(page, "10-findings");
    });

    await step("timeline renders normalised UTC events with sources", async () => {
      await page.getByRole("tab", { name: /Timeline/ }).click();
      await page.getByRole("img", { name: /Timeline of \d+ events/ }).waitFor({ timeout: 10000 });
      await page.getByText("2025-11-28").first().waitFor();
      await shot(page, "11-timeline");
    });

    await step("correlation separates facts from what is not established", async () => {
      await page.getByRole("tab", { name: /Correlation/ }).click();
      const none = await page.getByText("No correlations").count();
      if (!none) await page.getByText("Not established").first().waitFor({ timeout: 10000 });
      await shot(page, "12-correlation");
    });

    let tsLines = 0;
    await step("report: summary, hash and downloads (JSON/HTML/PDF/Timesketch)", async () => {
      await page.getByRole("tab", { name: /Report/ }).click();
      await page.getByText("Report SHA-256").waitFor({ timeout: 15000 });
      const id = invUrl.split("/").pop();
      for (const [fmt, type] of [["json", "application/json"], ["html", "text/html"], ["pdf", "application/pdf"], ["timesketch", "application/x-ndjson"]]) {
        const r = await inPage(page, `${BASE}/api/v1/engine/requests/${id}/report?format=${fmt}`);
        expect(r.status === 200, `${fmt}: ${r.status}`);
        expect((r.headers["content-type"] || "").startsWith(type), `${fmt} type ${r.headers["content-type"]}`);
        const sha = fmt === "json" ? r.json?.sha256 : r.headers["x-report-sha256"];
        expect(/^[0-9a-f]{64}$/.test(sha || ""), `${fmt}: no report SHA-256`);
        if (fmt === "timesketch") tsLines = (r.text || "").split("\n").filter(Boolean).length;
      }
      await page.getByRole("link", { name: "Timesketch" }).waitFor();
      // L6: the manager review states coverage per item, and each finding explains the rule, its limits and the tools that produced it
      await page.getByText("Investigation review").first().waitFor({ timeout: 10000 });
      await page.getByRole("table", { name: "Coverage per evidence item" }).getByText(/^analysed$/).first().waitFor();
      await page.getByText("How this was produced").first().click();
      await page.getByText(/^Limits:/).first().waitFor();
      // the export-status card must state exactly what the download contains (counted from the real file)
      const card = page.getByText(tsLines ? `${tsLines} event(s) will be exported as JSONL` : "Nothing to export");
      await card.first().waitFor({ timeout: 10000 });
      await page.getByRole("button", { name: "Preview" }).click();
      await page.locator("iframe.report-frame").waitFor();
      const frame = page.frameLocator("iframe.report-frame");
      await frame.locator("body").getByText(/Synthetic SSH intrusion/).first().waitFor({ timeout: 10000 });
      await shot(page, "13-report");
    });

    await step("threat hunting: a library hunt matches recorded events; a hunt without its data says 'no data'", async () => {
      const hunt = async (label) => {
        await page.goto(`${BASE}/hunts`);
        await page.getByRole("button", { name: "New hunt" }).click();
        await page.getByLabel("Case", { exact: true }).selectOption({ label: "E2E-0001 Synthetic SSH intrusion" });
        await page.getByLabel("Library hunt").selectOption({ label });
        await page.getByRole("button", { name: "Create hunt" }).click();
        await page.waitForURL(/\/hunts\/[^/]+$/, { timeout: 15000 });
        await page.getByRole("button", { name: "Run hunt" }).click();
        return page.locator("[data-run-status]").first();
      };
      const hit = await hunt("Local account created (T1136.001)");
      await hit.waitFor({ timeout: 15000 });
      expect(await hit.getAttribute("data-run-status") === "matches", `account_created: ${await hit.getAttribute("data-run-status")}`);
      await page.getByText("account backdoor created").first().waitFor({ timeout: 10000 });
      const huntId = page.url().split("/").pop();
      const h = (await inPage(page, `${BASE}/api/v1/hunts/${huntId}`)).json;
      expect(h.last_run.status === "matches" && h.last_run.match_count === 1, `api: ${h.last_run.status} ${h.last_run.match_count}`);
      await shot(page, "13b-hunt");
      const none = await hunt("Windows event log cleared (T1070.001)");
      await none.waitFor({ timeout: 15000 });
      expect(await none.getAttribute("data-run-status") === "no_data", `log_cleared: ${await none.getAttribute("data-run-status")}`);
      await page.getByText("No data to hunt over").first().waitFor();
    });

    await step("endpoints: an examiner requests a signed collection; the agent collects only the profile's files, symlinks not followed", async () => {
      await page.goto(`${BASE}/endpoints`);
      await page.getByRole("button", { name: "Request collection" }).click();
      const dlg = page.getByRole("dialog");
      await dlg.getByLabel("Case", { exact: true }).selectOption({ label: "E2E-0001 Synthetic SSH intrusion" });
      await dlg.getByLabel("Collection profile").selectOption({ label: "Linux authentication logs" });
      await dlg.getByLabel("Reason").fill("e2e: collect auth logs of the intrusion host");
      await dlg.getByRole("button", { name: "Request collection" }).click();
      await page.getByText("ready (not yet picked up)").first().waitFor({ timeout: 10000 });
      const out = agent("run", "--once", "--state", AGENT_STATE, "--root", AGENT_ROOT);
      expect(/completed \(1 file\(s\)\)/.test(out), `agent: ${out.trim()}`);
      await page.reload();
      await page.getByText("completed").first().waitFor({ timeout: 10000 });
      await page.getByRole("button", { name: "linux_auth_logs" }).first().click();
      await page.getByText("/var/log/auth.log.1: symbolic link (not followed)").waitFor();
      const c = (await inPage(page, `${BASE}/api/v1/collections`)).json[0];
      expect(c.state === "completed" && c.artifacts.length === 1 && c.artifacts[0].path === "/var/log/auth.log", `collection ${c.state}`);
      const ev = (await inPage(page, `${BASE}/api/v1/evidence/${c.artifacts[0].evidence_id}/custody`)).json;
      expect(ev[0].actor.startsWith("endpoint:"), `custody actor ${ev[0].actor}`);
      await shot(page, "13c-endpoints");
    });

    // ---- Detections & behaviour: Sigma over a Windows event log and static analysis of an executable (SYNTHETIC evidence, real engine) ----
    for (const f of ["synthetic-sysmon.evtx", "synthetic-injector.exe"]) {
      await step(`ingest evidence ${f}`, async () => {
        await page.goto(`${caseUrl}/evidence`);
        const input = page.getByLabel("Evidence file");
        if ((await input.count()) === 0) await page.getByRole("button", { name: "Add evidence" }).click();
        await page.getByLabel("Evidence file").setInputFiles(path.join(EVIDENCE, f));
        await page.getByRole("button", { name: "Ingest evidence" }).click();
        await page.getByRole("link", { name: f }).first().waitFor({ timeout: 20000 });
      });
    }

    await step("detections: Sigma match and executable tools are shown exactly as the engine recorded them", async () => {
      await page.goto(`${caseUrl}/investigations`);
      for (const f of ["synthetic-sysmon.evtx", "synthetic-injector.exe"]) await page.getByRole("checkbox", { name: f }).check();
      await page.getByRole("button", { name: "Run investigation" }).click();
      await page.waitForURL(/\/investigations\/[^/]+$/, { timeout: 15000 });
      const id = page.url().split("/").pop();
      const deadline = Date.now() + 240000;
      let j;
      for (;;) {
        j = (await inPage(page, `${BASE}/api/v1/engine/requests/${id}`)).json;
        if (["completed", "failed", "cancelled"].includes(j.status)) break;
        expect(Date.now() < deadline, "timed out waiting for the runner");
        await page.waitForTimeout(1500);
      }
      expect(j.status === "completed", `request ${j.status}`);
      const res = j.result;
      // ground truth of the synthetic log: exactly one baseline rule matches (record 301); the notepad start matches none
      const sigma = res.findings.filter((f) => f.data?.rule === "sigma");
      expect(sigma.length === 1, `expected 1 Sigma finding, got ${sigma.length}`);
      expect(sigma[0].data.sigma_title === "PowerShell started with an encoded command", `Sigma rule ${sigma[0].data.sigma_title}`);
      expect(res.observations.some((o) => o.data?.rule === "sigma_summary"), "no Sigma summary");
      // the executable's import table names the injection API set: the static parser reports it whatever tools are installed
      expect(res.findings.some((f) => f.data?.rule === "injection_imports"), "no injection_imports finding");
      const capaRan = res.observations.some((o) => o.data?.rule === "capa_summary");
      const capaGap = res.warnings.find((w) => /^capa analysis (not performed|failed)/.test(w.warning));
      expect(capaRan || capaGap, "capa neither ran nor said why not");

      await page.reload();
      await page.getByRole("tab", { name: /Detections/ }).click();
      await page.getByText("PowerShell started with an encoded command").first().waitFor({ timeout: 10000 });
      if (capaRan) {
        await page.getByText(/^capa \d/).first().waitFor({ timeout: 10000 });       // version from the recorded run, not a placeholder
      } else {
        await page.getByText("Executable analysis that did not run").waitFor({ timeout: 10000 });
        await page.getByText(capaGap.warning.slice(0, 40)).first().waitFor({ timeout: 10000 });
      }
      await shot(page, "14-detections");
    });

    await step("case activity lists audit entries for the case", async () => {
      await page.goto(`${caseUrl}/activity`);
      await page.getByText(/evidence_ingested|engine_finding_reviewed|case_updated/).first().waitFor({ timeout: 10000 });
    });

    await step("signed export: the downloaded bundle verifies against the fingerprint shown", async () => {
      await page.goto(caseUrl);
      const fp = (await page.getByLabel("Signing key fingerprint").textContent({ timeout: 10000 })).trim();
      if (!/^[0-9a-f]{64}$/.test(fp)) throw new Error(`no fingerprint shown: ${fp}`);
      const [dl] = await Promise.all([page.waitForEvent("download", { timeout: 20000 }), page.getByRole("button", { name: "Export and sign" }).click()]);
      const file = path.join(process.env.E2E_WORK || "/tmp", `export-${Date.now()}.zip`);
      await dl.saveAs(file);
      await page.getByLabel("Export result").waitFor({ timeout: 10000 });
      const out = execFileSync("python3", ["-m", "argus_core.export", "verify", file, "--fingerprint", fp], { encoding: "utf8" });
      if (!JSON.parse(out).ok) throw new Error(`bundle did not verify: ${out}`);
      await shot(page, "13b-export");
    });

    await step("tools page lists specialists and tools with real availability", async () => {
      await page.goto(`${BASE}/tools`);
      await page.getByRole("tab", { name: /Engine tools/ }).click();
      await page.getByRole("table").waitFor();
      await shot(page, "14-tools");
    });

    await step("Arabic UI switches the document to RTL; light theme toggles", async () => {
      await page.goto(`${BASE}/cases`);
      await page.getByRole("button", { name: "Switch language" }).click();
      await page.waitForFunction(() => document.documentElement.dir === "rtl", null, { timeout: 10000 });
      await shot(page, "15-rtl");
      await page.getByRole("button", { name: "Switch language" }).click();
      await page.waitForFunction(() => document.documentElement.dir === "ltr", null, { timeout: 10000 });
      const before = await page.evaluate(() => document.documentElement.dataset.theme);
      await page.locator('button[aria-label*="theme" i], button[aria-label*="Light" i], button[aria-label*="Dark" i]').first().click();
      await page.waitForFunction((b) => document.documentElement.dataset.theme !== b, before, { timeout: 10000 });
      await shot(page, "16-light");
    });

    await step("mobile viewport renders the navigation drawer", async () => {
      await page.setViewportSize({ width: 390, height: 844 });
      await page.goto(`${BASE}/cases`);
      await page.getByRole("button", { name: "Open navigation" }).click();
      const nav = page.getByRole("complementary", { name: "Main navigation" });
      await page.waitForFunction(() => { const r = document.querySelector("aside.sidebar")?.getBoundingClientRect(); return !!r && r.left >= 0 && r.right > 100; }, null, { timeout: 5000 });
      await nav.getByRole("link", { name: "Cases" }).click();
      await page.waitForFunction(() => { const r = document.querySelector("aside.sidebar")?.getBoundingClientRect(); return !!r && r.right <= 0; }, null, { timeout: 5000 });
      await shot(page, "17-mobile");
      await page.setViewportSize({ width: 1440, height: 900 });
    });

    await step("sign out ends the session", async () => {
      await page.getByRole("button", { name: "Sign out" }).click();
      await page.waitForURL(/\/login/, { timeout: 10000 });
      const r = await inPage(page, `${BASE}/api/v1/cases`, { expectFailure: true });
      expect(r.status === 401, `after logout ${r.status}`);
    });
    await ctx.close();
  }

  // ---------------------------------------------------------------- account: password change revokes sessions
  {
    const { ctx, page } = await newPage();
    await step("new account changes its password and must sign in again", async () => {
      await login(page, REVIEWER, reviewerPw);
      await page.goto(`${BASE}/account`);
      await page.getByLabel("Current password").fill(reviewerPw);
      await page.getByLabel("New password", { exact: true }).fill(reviewerPw2);
      await page.getByLabel("Repeat new password").fill(reviewerPw2);
      await page.getByRole("button", { name: "Change password" }).click();
      await page.waitForURL(/\/login\?changed=1/, { timeout: 15000 });
      await page.getByText("Password changed").waitFor();
      await login(page, REVIEWER, reviewerPw2);
    });

    await step("two-factor: set up with a code, keep recovery codes, then sign-in needs a second factor", async () => {
      await page.goto(`${BASE}/account`);
      await page.locator("#mfa-pw").fill(reviewerPw2);
      await page.getByRole("button", { name: "Set up an authenticator app" }).click();
      const key = (await page.getByLabel("Authenticator key").textContent()).replace(/\s/g, "");
      expect(/^[A-Z2-7]{32}$/.test(key), "authenticator key format");
      await page.locator("#mfa-code").fill(totp(key));
      await page.getByRole("button", { name: "Turn on" }).click();
      const codes = (await page.getByLabel("Recovery codes").textContent()).trim().split("\n");
      expect(codes.length === 10, `recovery codes: ${codes.length}`);
      await shot(page, "18-mfa-recovery-codes");
      await page.getByRole("button", { name: /I saved them/ }).click();
      await page.waitForURL(/\/login/, { timeout: 15000 });
      expectedFailures.add(`${BASE}/api/auth/login`);
      await page.getByLabel("Username").fill(REVIEWER);
      await page.getByLabel("Password").fill(reviewerPw2);
      await page.getByRole("button", { name: /sign in/i }).click();
      await page.getByLabel("Authenticator code").waitFor({ timeout: 10000 });
      await shot(page, "19-mfa-login");
      await page.getByLabel("Authenticator code").fill(codes[0]);
      await page.getByRole("button", { name: /sign in/i }).click();
      await page.waitForURL((u) => !u.pathname.startsWith("/login"), { timeout: 15000 });
      const st = await inPage(page, `${BASE}/api/v1/auth/mfa`);
      expect(st.json?.status === "active" && st.json?.recovery_codes_left === 9, `mfa status ${JSON.stringify(st.json)}`);
    });

    await step("token-issuing API operations are not reachable through the console proxy", async () => {
      for (const p of ["auth/login", "auth/oidc/callback"]) {
        const r = await fetch(`${BASE}/api/v1/${p}`, { method: "POST", headers: { Origin: BASE, "Content-Type": "application/json" }, body: "{}" });
        expect(r.status === 404, `${p}: ${r.status}`);
      }
      const c = await fetch(`${BASE}/api/v1/auth/oidc/config`);
      expect(c.status === 200 && (await c.json()).enabled === false, "oidc config");
    });

    await step("a non-member cannot open another examiner's case", async () => {
      const caseId = caseUrl.split("/").pop();
      const r = await inPage(page, `${BASE}/api/v1/cases/${caseId}`, { expectFailure: true });
      expect(r.status === 404 || r.status === 403, `status ${r.status}`);
    });
    await ctx.close();
  }
} catch {
  /* the failing step is already recorded */
} finally {
  await browser.close();
  console.log(results.join("\n"));
  if (consoleErrors.length) console.log(`\nBrowser console errors (${consoleErrors.length}):\n` + consoleErrors.slice(0, 20).join("\n"));
  const passed = results.filter((r) => r.startsWith("PASS")).length;
  console.log(`\n${passed} passed, ${failed} failed`);
  process.exitCode = failed || consoleErrors.length ? 1 : 0;
}
