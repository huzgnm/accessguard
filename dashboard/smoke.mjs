import { chromium } from "playwright-core";
import assert from "node:assert/strict";
const browser = await chromium.launch({ channel: "chrome", headless: true });
try {
  const page = await browser.newPage({
    viewport: { width: 1440, height: 1000 },
    locale: "vi-VN",
  });
  page.setDefaultTimeout(6000);
  const errors = [];
  page.on("pageerror", (e) => {
    console.log(e.message);
    errors.push(e.message);
  });
  page.on("console", (m) => {
    if (m.type() === "error") {
      console.log(m.text().slice(0, 200));
      errors.push(m.text());
    }
  });
  await page.goto("http://127.0.0.1:8765/");
  await page.waitForSelector(".earth");
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(500);
  await page.screenshot({ path: "../.runtime/desktop.png" });
  const btn = (text) =>
    page.getByRole("button", { name: text, exact: true }).first().click();
  await page.getByTitle("Tạm dừng").click();
  await page.getByTitle("Tiếp tục").click();
  await page.getByTitle("Toàn màn hình").click();
  await page.keyboard.press("Escape");
  await page.getByTitle("Đổi giao diện").click();
  await page.screenshot({ path: "../.runtime/light.png" });
  await page.getByTitle("Đổi giao diện").click();
  await btn("Xem tất cả");
  await page.getByPlaceholder(/Tìm IP/).fill("no-such-event");
  await page.getByText("Không tìm thấy sự kiện phù hợp").waitFor();
  await page.getByPlaceholder(/Tìm IP/).clear();
  await page.locator("tbody tr").first().click();
  await btn("Tạo chính sách");
  await page.locator("input[name=target]").fill("192.0.2.254");
  await page.locator("input[name=reason]").fill("Kiểm tra giao diện");
  await btn("Áp dụng");
  await page.getByRole("dialog").waitFor({ state: "hidden" });
  await btn("Chính sách");
  await page
    .locator(".record")
    .filter({ hasText: "192.0.2.254" })
    .getByText("Gỡ")
    .click();
  await btn("Xác nhận gỡ");
  await page.getByRole("dialog").waitFor({ state: "hidden" });
  for (const tab of [
    "Nhật ký kiểm toán",
    "Cài đặt",
    "Website",
    "Phân tích rủi ro",
    "Lưu lượng",
    "Tổng quan",
  ])
    await btn(tab);
  await btn("Thực tế");
  await page.getByText(/Nhật ký thực tế/).waitFor();
  await page.waitForSelector(".earth");
  await page.screenshot({ path: "../.runtime/live.png" });
  await btn("Mô phỏng");
  await page.waitForSelector(".earth");
  await page.setViewportSize({ width: 390, height: 844 });
  await page.waitForTimeout(350);
  await page.screenshot({ path: "../.runtime/mobile.png", fullPage: true });
  assert.equal(await page.evaluate(() => document.body.scrollWidth), 390);
  assert.deepEqual(errors, []);
  console.log("Chrome smoke passed");
} finally {
  await browser.close();
}
