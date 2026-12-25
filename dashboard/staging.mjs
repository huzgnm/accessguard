import { chromium } from "playwright-core";
import { readFileSync } from "node:fs";
import { createHash, X509Certificate } from "node:crypto";
import assert from "node:assert/strict";
const creds = readFileSync("../.runtime/staging/access.txt", "utf8");
const pass = (name) =>
  creds
    .split("\n")
    .find((line) => line.startsWith(name + " "))
    .trim()
    .split(/\s+/)[1];
const cert = new X509Certificate(readFileSync("../.runtime/staging/edge.crt"));
const pin = createHash("sha256")
  .update(cert.publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
const browser = await chromium.launch({
  channel: "chrome",
  headless: true,
  args: ["--ignore-certificate-errors-spki-list=" + pin],
});
const base = "http://127.0.0.1:18765",
  origin = process.env.KEM_PORTAL_URL || "https://localhost:19443";
const ctx = await browser.newContext({
  viewport: { width: 1440, height: 1000 },
  locale: "vi-VN",
});
const admin = await ctx.newPage(),
  portal = await ctx.newPage();
const errors = [];
for (const page of [admin, portal]) {
  page.setDefaultTimeout(15000);
  page.on("pageerror", (e) => errors.push(e.message));
}
async function signin(page, name) {
  await page.locator("input[name=user]").fill(name);
  await page.locator("input[name=password]").fill(pass(name));
  await page.getByRole("button", { name: "Đăng nhập" }).click();
}
const cfg = {maxRetries:2, headers: { "X-Kem": "dashboard" } };
const overview = async () => {
  const resp = await ctx.request.get(base + "/api/overview?mode=live");
  assert.equal(resp.status(), 200);
  return await resp.json();
};
let created;
async function clear() {
  if (!created) return;
  const r = await ctx.request.delete(
    base + "/api/policies/live/" + created,
    cfg,
  );
  assert.equal(r.status(), 200);
  created = undefined;
}
try {
  await admin.goto(base);
  await admin.locator("input[name=user]").waitFor();
  assert.equal((await ctx.request.get(base + "/api/overview")).status(), 401);
  await signin(admin, "admin");
  await admin.waitForSelector(".planet");
  const first = await overview();
  assert.equal(first.database, "postgresql");
  assert(first.gateway); assert(first.origin);
  console.log("Dashboard · authenticated, PostgreSQL, gateway online");
  await portal.goto(origin);
  await portal.locator("input[name=user]").waitFor();
  await portal.screenshot({ path: "../.runtime/portal.png" });
  await signin(portal, "employee");
  await portal.locator("input[name=subject]").waitFor();
  const title = "Kiểm tra kết nối giữa hai văn phòng";
  if (!(await portal.getByText(title, { exact: false }).count())) {
    await portal.locator("input[name=subject]").fill(title);
    await portal.getByText("Gửi yêu cầu", { exact: true }).click();
  }
  await portal.getByText(title, { exact: false }).first().waitFor();
  await portal.screenshot({ path: "../.runtime/ticket.png" });
  await portal.getByText("Đăng xuất", { exact: true }).click();
  await portal.locator("input[name=user]").waitFor();
  console.log("Employee · signed in, ticket stored, signed out");
  const reason = "Kiểm tra khóa tạm trên staging";
  const res = await ctx.request.post(base + "/api/policies/live", {
    ...cfg,
    data: { kind: "account", target: "employee", reason, minutes: 2 },
  });
  assert.equal(res.status(), 200);
  created = (await overview()).policies.find(
    (p) => p.target === "employee" && p.reason === reason,
  ).id;
  await signin(portal, "employee");
  await portal.getByText("Không thể đăng nhập").waitFor();
  await clear();
  await portal.goto(origin);
  await signin(portal, "employee");
  await portal.locator("input[name=subject]").waitFor();
  console.log(
    "Access policy · temporary lock enforced, then removed and sign-in restored",
  );
  const d = await overview();
  assert(
    d.items.some(
      (e) =>
        e.source === "app" && e.user === "employee" && e.action === "block",
    ),
  );
  assert(d.audit.some((e) => e.detail.includes(reason) && e.actor === "admin"));
  assert(
    d.items.some((e) => e.source === "proxy" && e.path === "/tickets") ||
      d.items.some((e) => e.source === "proxy" && e.path === "/login"),
  );
  await admin.getByTitle("Làm mới").click();
  await admin.waitForTimeout(1300);
  await admin.screenshot({ path: "../.runtime/staging.png", fullPage: true });
  await admin
    .getByRole("button", { name: /Sự kiện/ })
    .first()
    .click();
  await admin.locator("tbody tr").first().waitFor();
  await admin.screenshot({ path: "../.runtime/real-events.png" });
  await admin.getByTitle("Đăng xuất").click();
  await signin(admin, "viewer");
  await admin.waitForSelector(".planet");
  await admin.getByRole("button", { name: "Cho phép & Chặn", exact: true }).click();
  assert(
    await admin.getByRole("button", { name: "Thêm IP, tài khoản" }).isDisabled(),
  );
  assert.equal(
    (
      await ctx.request.put(base + "/api/config", { ...cfg, data: d.config })
    ).status(),
    403,
  );
  await admin.getByTitle("Đăng xuất").click();
  await admin.locator("input[name=user]").waitFor();
  assert.deepEqual(errors, []);
  console.log(
    "Audit · admin recorded, viewer read-only, no browser exceptions",
  );
} finally {
  try {
    await clear();
  } finally {
    await browser.close();
  }
}
