/* Drive the dashboard in Chrome and check that each switch changes the local gateway.
   Needs scripts/lab.py running. The test website is removed at the end. */
import { chromium } from "playwright-core";
import assert from "node:assert/strict";
import http from "node:http";
const base = "http://127.0.0.1:8765";
const site = "smoke.example.com";
const attack = "/search?q=1'%20UNION%20SELECT%20password%20FROM%20users--";
let host = 1;

/** Ask the gateway as nginx does, from a new test address unless one is given. */
const ask = (path, { ip = "192.0.2." + host++, method = "GET", body } = {}) =>
  new Promise((done, fail) => {
    const headers = {
      Host: site,
      "X-Real-IP": ip,
      "User-Agent": "Mozilla/5.0 Chrome/143 Safari/537.36",
    };
    if (body) headers["Content-Type"] = "application/x-www-form-urlencoded";
    const r = http.request(
      { host: "127.0.0.1", port: 18080, path, method, headers },
      (res) => {
        let text = "";
        res.on("data", (x) => (text += x));
        res.on("end", () => done({ status: res.statusCode, text }));
      },
    );
    r.on("error", fail);
    r.end(body);
  });
const blocked = (r) => r.status === 403;
/** The gateway reads its rules about once per second. */
async function until(text, test) {
  for (let i = 0; i < 24; i++) {
    if (await test()) return console.log("  ok ", text);
    await new Promise((f) => setTimeout(f, 250));
  }
  assert.fail(text);
}

const browser = await chromium.launch({ channel: "chrome", headless: true });
const page = await browser.newPage({
  viewport: { width: 1440, height: 1000 },
  locale: "vi-VN",
});
page.setDefaultTimeout(6000);
const errors = [];
page.on("pageerror", (e) => errors.push(e.message));
page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
const button = (name) =>
  page.getByRole("button", { name, exact: true }).first();
const open = (name) =>
  page.locator("nav").getByRole("button", { name }).click();
const flip = (name) => page.getByRole("switch", { name }).click();
const send = (path, method, data) =>
  page.request.fetch(base + "/api/" + path, {
    method,
    data,
    headers: { "X-Kem": "dashboard" },
  });
const saved = await (
  await page.request.get(base + "/api/overview?mode=live")
).json();

try {
  await page.goto(base);
  await page.locator(".planet").waitFor();
  await button("2D").click();
  await button("Đã chặn").click();
  await button("Bảo mật").click();
  await page.getByText("IP bị chặn nhiều nhất").waitFor();
  await page.getByTitle("Đổi giao diện").click();
  await page.locator(".shell:not(.light)").waitFor();

  await open("Sự kiện");
  await page.getByPlaceholder(/Tìm IP/).fill("no-such-event");
  await page.getByText("Không tìm thấy sự kiện phù hợp").waitFor();
  await page.getByPlaceholder(/Tìm IP/).clear();
  await page.locator("tbody tr").first().click();
  await button("Chặn IP này").click();
  await page.locator("input[name=target]").fill("192.0.2.254");
  await page.locator("input[name=reason]").fill("Kiểm tra giao diện");
  await button("Áp dụng").click();
  await page.getByRole("dialog").waitFor({ state: "hidden" });
  await open("Cho phép & Chặn");
  await page
    .locator("tr", { hasText: "192.0.2.254" })
    .getByRole("button", { name: "Gỡ" })
    .click();
  await button("Xác nhận gỡ").click();
  await page.getByRole("dialog").waitFor({ state: "hidden" });
  console.log("Simulation: statistics, events and policies");

  await button("Thực tế").click();
  await send("sites/" + site, "DELETE");
  const local = { name: site, scheme: "http", backend: "127.0.0.1:18082" };
  const made = await send("sites", "POST", { ...local, protect: true });
  assert(made.ok(), "start the lab with KEM_LOCAL_BACKENDS=127.0.0.1:18082");
  await until("website is forwarded", async () =>
    (await ask("/")).text.includes("Đã đến máy chủ"),
  );
  await until("SQL injection in the URL is blocked", async () =>
    blocked(await ask(attack)),
  );
  assert(blocked(await ask("/", { method: "POST", body: "id=1' OR '1'='1" })));
  console.log("  ok  SQL injection in a form is blocked");

  await open("Tấn công");
  const mode = async (label) => {
    await button("Bật, tắt từng loại").click();
    await page
      .getByRole("radiogroup", { name: "sqli" })
      .getByText(label, { exact: true })
      .click();
    await page.getByRole("button", { name: /^Lưu/ }).click();
    await button("Bật, tắt từng loại").waitFor();
  };
  await mode("Tắt");
  await until("module off", async () => !blocked(await ask(attack)));
  await mode("Chỉ ghi nhận");
  const seen = "192.0.2.251";
  await until("module records only", async () => {
    assert(!blocked(await ask(attack, { ip: seen })));
    const r = await page.request.get(
      `${base}/api/attacks?minutes=5&ip=${seen}&signal=sqli`,
    );
    return (await r.json()).logs[0]?.action === "allow";
  });
  await mode("Cân bằng");
  await until("module back on", async () => blocked(await ask(attack)));

  await open("Website");
  await flip("Chống tấn công cho " + site);
  await until("protection off", async () => !blocked(await ask(attack)));
  await flip("Chống tấn công cho " + site);
  await until("protection on", async () => blocked(await ask(attack)));

  await open("Chống bot");
  await flip("Xác minh trình duyệt cho " + site);
  await until("browser check on", async () => {
    const r = await ask("/");
    return !r.text.includes("Đã đến máy chủ");
  });
  await flip("Xác minh trình duyệt cho " + site);
  await until("browser check off", async () =>
    (await ask("/")).text.includes("Đã đến máy chủ"),
  );

  await open("HTTP Flood");
  await page.getByRole("button", { name: "Sửa" }).first().click();
  await page.getByLabel("Số lần").fill("20");
  await page.getByLabel("Xử lý").selectOption("block");
  await button("Lưu").click();
  await page.getByText("IP gửi 20 yêu cầu").waitFor();
  const many = { ip: "192.0.2.250" };
  await until("too many requests are blocked", async () => {
    for (let i = 0; i < 12; i++) await ask("/", many);
    return blocked(await ask("/", many));
  });
  const row = page.locator("tr", { hasText: many.ip });
  await row.getByRole("button", { name: "Gỡ chặn" }).click();
  await flip("Bật giới hạn truy cập");
  await until("limit off and address released", async () =>
    (await ask("/", many)).text.includes("Đã đến máy chủ"),
  );

  for (const tab of ["Hành vi đăng nhập", "Nhật ký kiểm toán", "Cài đặt"])
    await open(tab);
  await page.setViewportSize({ width: 390, height: 844 });
  for (const tab of ["Thống kê", "Tấn công", "Hành vi đăng nhập", "Cài đặt"]) {
    await page.getByTitle("Mở menu").click();
    await open(tab);
    await page.waitForTimeout(300);
    const width = () => document.documentElement.scrollWidth;
    assert.equal(await page.evaluate(width), 390, tab);
  }
  console.log("  ok  mobile layout");
  assert.deepEqual(errors, []);
  console.log("Chrome smoke passed");
} catch (e) {
  await page.screenshot({ path: "../.runtime/smoke.png" });
  console.log(errors);
  throw e;
} finally {
  await send("limits", "PUT", saved.config.limits);
  await send("modules", "PUT", { modes: saved.config.modules });
  await send("sites/" + site, "DELETE");
  await browser.close();
}
