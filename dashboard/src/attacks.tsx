import { useEffect, useState } from "react";
import {
  ArrowLeft,
  Bot,
  Check,
  Gauge,
  ScanSearch,
  ShieldAlert,
  SlidersHorizontal,
} from "lucide-react";
import {
  Empty,
  Switch,
  Tabs,
  useApi,
  type Common,
  type Config,
  type Limit,
  type Policy,
} from "./ui";
import { country, flag, number, stamp, type Row } from "./visuals";
import type { Site } from "./protect";

export type Module = { key: string; name: string; hint: string };
export const modes: Record<string, string> = {
  off: "Tắt",
  audit: "Chỉ ghi nhận",
  balance: "Cân bằng",
  strict: "Nghiêm ngặt",
};
type Group = {
  ip: string;
  country: string;
  site: string;
  count: number;
  blocked: number;
  first: number;
  last: number;
  reasons: string[];
};
const span = (seconds: number) =>
  seconds < 60
    ? "dưới 1 phút"
    : seconds < 5400
      ? Math.round(seconds / 60) + " phút"
      : Math.round(seconds / 3600) + " giờ";

export function Attacks({
  minutes,
  site,
  config,
  detail,
  ...p
}: Common & {
  minutes: number;
  site: string;
  config: Config;
  detail: (e: Row) => void;
}) {
  const [setup, open] = useState(false);
  const [view, show] = useState("groups");
  const [ip, setIp] = useState("");
  const [signal, setSignal] = useState("");
  const modules = useApi<Module[]>("modules", 0, 0);
  const query = new URLSearchParams({
    minutes: String(minutes),
    site,
    ip,
    signal,
  });
  const data = useApi<{ groups: Group[]; logs: Row[] }>(
    "attacks?" + query,
    p.reload,
  );
  if (setup && modules)
    return (
      <Modules {...p} config={config} list={modules} back={() => open(false)} />
    );
  const on = modules?.filter((m) => config.modules[m.key] !== "off").length;
  return (
    <>
      <section className="hero">
        <div>
          <h2>Nhận diện tấn công</h2>
          <p>
            Gateway đọc URL, tham số, nội dung gửi lên, tên tệp và User-Agent
            của từng yêu cầu rồi so với {modules?.length || 17} nhóm mẫu tấn
            công.
          </p>
          <ul>
            <li>
              <b>Chỉ ghi nhận:</b> lưu lại nhưng vẫn cho qua.
            </li>
            <li>
              <b>Cân bằng:</b> chặn mẫu tấn công rõ ràng, ít chặn nhầm.
            </li>
            <li>
              <b>Nghiêm ngặt:</b> chặn rộng hơn, dễ chặn nhầm hơn.
            </li>
          </ul>
          <button className="primary" onClick={() => open(true)}>
            <SlidersHorizontal /> Bật, tắt từng loại
          </button>
          <span className="count">
            Đang bật <b>{on ?? "…"}</b>/{modules?.length ?? "…"}
          </span>
        </div>
        <ShieldAlert className="art" strokeWidth={0.8} />
      </section>
      <section className="panel">
        <div className="bar">
          <Tabs
            value={view}
            items={{ groups: "Theo nguồn", logs: "Nhật ký" }}
            set={show}
          />
          <div className="spacer" />
          <input
            placeholder="Địa chỉ IP"
            aria-label="Lọc theo IP"
            value={ip}
            onChange={(e) => setIp(e.target.value)}
          />
          <select
            aria-label="Loại tấn công"
            value={signal}
            onChange={(e) => setSignal(e.target.value)}
          >
            <option value="">Mọi loại tấn công</option>
            {modules?.map((m) => (
              <option key={m.key} value={m.key}>
                {m.name}
              </option>
            ))}
          </select>
        </div>
        <div className="scroll">
          {view === "groups" ? (
            <table>
              <thead>
                <tr>
                  <th>Địa chỉ IP</th>
                  <th>Website</th>
                  <th>Loại</th>
                  <th>Số lượt</th>
                  <th>Kéo dài</th>
                  <th>Lần cuối</th>
                </tr>
              </thead>
              <tbody>
                {data?.groups.map((g) => (
                  <tr
                    key={g.ip + g.site}
                    onClick={() => {
                      setIp(g.ip);
                      show("logs");
                    }}
                  >
                    <td>
                      <code>{g.ip}</code>
                      <small>
                        {flag(g.country)} {country(g.country)}
                      </small>
                    </td>
                    <td>{g.site}</td>
                    <td className="wrap">{g.reasons.join(", ")}</td>
                    <td>
                      <span className="hits">{number(g.count)}</span>
                      {g.blocked < g.count && (
                        <small>{number(g.blocked)} bị chặn</small>
                      )}
                    </td>
                    <td>{span(g.last - g.first)}</td>
                    <td>{stamp(g.last)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Xử lý</th>
                  <th>Địa chỉ IP</th>
                  <th>Yêu cầu</th>
                  <th>Lý do</th>
                  <th>Thời gian</th>
                </tr>
              </thead>
              <tbody>
                {data?.logs.map((e) => (
                  <tr key={e.id} onClick={() => detail(e)}>
                    <td>
                      <span
                        className={
                          "tag " +
                          (e.action === "block" ? "block" : "challenge")
                        }
                      >
                        {e.action === "block" ? "Đã chặn" : "Ghi nhận"}
                      </span>
                    </td>
                    <td>
                      <code>{e.ip}</code>
                      <small>
                        {flag(e.country)} {country(e.country)}
                      </small>
                    </td>
                    <td className="clip">
                      {e.method} {e.site}
                      {e.path}
                    </td>
                    <td className="wrap">{e.reason}</td>
                    <td>{stamp(e.ts)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
        {data && !data[view as "groups" | "logs"].length && (
          <Empty text="Không có tấn công nào trong khoảng này" />
        )}
      </section>
    </>
  );
}

function Modules({
  config,
  list,
  back,
  ...p
}: Common & { config: Config; list: Module[]; back: () => void }) {
  const [draft, set] = useState<Record<string, string>>({});
  const now = { ...config.modules, ...draft };
  const changed = Object.keys(draft).filter(
    (k) => draft[k] !== config.modules[k],
  );
  const all = (mode: string) =>
    set(Object.fromEntries(list.map((m) => [m.key, mode])));
  return (
    <section className="panel body">
      <div className="row">
        <h2>Bật, tắt từng loại tấn công</h2>
        <div className="group">
          <button className="box" onClick={back}>
            <ArrowLeft /> Quay lại
          </button>
          <button
            className="primary"
            disabled={p.viewer || p.busy || !changed.length}
            onClick={async () => {
              const body = Object.fromEntries(changed.map((k) => [k, now[k]]));
              if (await p.change("modules", "PUT", { modes: body })) back();
            }}
          >
            <Check /> Lưu{changed.length > 0 && ` ${changed.length} thay đổi`}
          </button>
        </div>
      </div>
      <p>
        Áp dụng cho mọi website đang bật chống tấn công. Nếu một trang bị chặn
        nhầm, chuyển loại đó sang Chỉ ghi nhận hoặc thêm luật cho qua.
      </p>
      <div className="modules">
        <div className="module bulk">
          <b>Đặt tất cả</b>
          <Choice name="all" value="" disabled={p.viewer} set={all} />
        </div>
        {list.map((m) => (
          <div className="module" key={m.key}>
            <div>
              <b>{m.name}</b>
              <small>{m.hint}</small>
            </div>
            <Choice
              name={m.key}
              value={now[m.key]}
              disabled={p.viewer}
              set={(mode) => set({ ...draft, [m.key]: mode })}
            />
          </div>
        ))}
      </div>
    </section>
  );
}
function Choice({
  name,
  value,
  disabled,
  set,
}: {
  name: string;
  value: string;
  disabled: boolean;
  set: (mode: string) => void;
}) {
  return (
    <div className="choice" role="radiogroup" aria-label={name}>
      {Object.entries(modes).map(([k, label]) => (
        <label key={k} className={k}>
          <input
            type="radio"
            name={name}
            checked={value === k}
            disabled={disabled}
            onChange={() => set(k)}
          />
          {label}
        </label>
      ))}
    </div>
  );
}

const limits: [string, string, (l: Limit) => string][] = [
  [
    "access",
    "Giới hạn truy cập",
    (l) =>
      `IP gửi ${number(l.count)} yêu cầu trong ${l.seconds} giây sẽ ` +
      (l.action === "challenge"
        ? `phải xác minh trình duyệt trong ${l.minutes} phút.`
        : `bị chặn ${l.minutes} phút.`),
  ],
  [
    "attack",
    "Giới hạn tấn công",
    (l) =>
      `IP bị chặn vì tấn công ${l.count} lần trong ${l.seconds} giây sẽ bị chặn hẳn ${l.minutes} phút.`,
  ],
  [
    "error",
    "Giới hạn lỗi",
    (l) =>
      `IP gây lỗi 403, 404 ${l.count} lần trong ${l.seconds} giây sẽ bị chặn ${l.minutes} phút.`,
  ],
];
export function Flood({
  config,
  policies,
  now,
  ...p
}: Common & { config: Config; policies: Policy[]; now: number }) {
  const [edit, open] = useState("");
  const [draft, set] = useState<Limit | null>(null);
  const [ceiling, setCeiling] = useState(config.ceiling);
  const save = (key: string, value: Limit) =>
    p.change("limits", "PUT", { ...config.limits, [key]: value });
  const mine = policies.filter((x) => x.actor === "Giới hạn tần suất");
  const field = (
    key: "count" | "seconds" | "minutes",
    label: string,
    min: number,
    max: number,
  ) => (
    <label>
      {label}
      <input
        type="number"
        required
        min={min}
        max={max}
        value={draft![key] || ""}
        onChange={(e) => set({ ...draft!, [key]: +e.target.value })}
      />
    </label>
  );
  return (
    <>
      <section className="hero">
        <div>
          <h2>Chống HTTP Flood</h2>
          <p>
            Gateway đếm yêu cầu theo từng IP. IP vượt ngưỡng bị chặn tạm hoặc
            phải xác minh trình duyệt, nên máy chủ phía sau không bị quá tải.
          </p>
        </div>
        <Gauge className="art" strokeWidth={0.8} />
      </section>
      {limits.map(([key, name, text]) => {
        const l = config.limits[key];
        return (
          <section className="panel body limit" key={key}>
            <div className="row">
              <Switch
                on={l.on}
                label={"Bật " + name.toLowerCase()}
                disabled={p.viewer || p.busy}
                flip={() => save(key, { ...l, on: !l.on })}
              />
              <div>
                <b>{name}</b>
                <small>{text(l)}</small>
              </div>
              <div className="spacer" />
              <button
                className="box"
                disabled={p.viewer}
                onClick={() => {
                  open(edit === key ? "" : key);
                  set(l);
                }}
              >
                {edit === key ? "Đóng" : "Sửa"}
              </button>
            </div>
            {edit === key && draft && (
              <form
                className="inline"
                onSubmit={async (e) => {
                  e.preventDefault();
                  if (await save(key, draft)) open("");
                }}
              >
                {field("count", "Số lần", 3, 100000)}
                {field("seconds", "Trong (giây)", 5, 3600)}
                {field("minutes", "Thời hạn (phút)", 1, 1440)}
                {key === "access" && (
                  <label>
                    Xử lý
                    <select
                      value={draft.action}
                      onChange={(e) =>
                        set({ ...draft, action: e.target.value })
                      }
                    >
                      <option value="challenge">Xác minh trình duyệt</option>
                      <option value="block">Chặn</option>
                    </select>
                  </label>
                )}
                <button className="primary" disabled={p.busy}>
                  <Check /> Lưu
                </button>
              </form>
            )}
          </section>
        );
      })}
      <section className="panel body limit">
        <form
          className="inline"
          onSubmit={(e) => {
            e.preventDefault();
            p.change("config", "PUT", { ...config, ceiling });
          }}
        >
          <div>
            <b>Trần cứng</b>
            <small>
              Số yêu cầu tối đa mỗi IP trong một phút. Phần vượt quá bị từ chối
              ngay, không cần chờ.
            </small>
          </div>
          <label>
            Yêu cầu / phút
            <input
              type="number"
              required
              min={60}
              max={100000}
              value={ceiling || ""}
              onChange={(e) => setCeiling(+e.target.value)}
            />
          </label>
          <button
            className="primary"
            disabled={p.viewer || p.busy || ceiling === config.ceiling}
          >
            <Check /> Lưu
          </button>
        </form>
      </section>
      <section className="panel">
        <div className="bar">
          <h2>IP đang bị chặn do vượt giới hạn</h2>
        </div>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th>Địa chỉ IP</th>
                <th>Lý do</th>
                <th>Bắt đầu</th>
                <th>Còn lại</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {mine.map((x) => (
                <tr key={x.id}>
                  <td>
                    <code>{x.target}</code>
                  </td>
                  <td>{x.reason}</td>
                  <td>{stamp(x.created)}</td>
                  <td>{Math.max(1, Math.ceil((x.until - now) / 60))} phút</td>
                  <td>
                    <button
                      className="link"
                      disabled={p.busy}
                      onClick={() =>
                        p.change("policies/live/" + x.id, "DELETE")
                      }
                    >
                      Gỡ chặn
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {!mine.length && <Empty text="Không có IP nào đang bị chặn" />}
      </section>
    </>
  );
}

export function Bots({ config, ...p }: Common & { config: Config }) {
  const data = useApi<{ sites: Site[] }>("sites", p.reload);
  return (
    <>
      <section className="hero">
        <div>
          <h2>Chống bot</h2>
          <p>
            Trình duyệt thật tự vượt qua bước kiểm tra JavaScript trong khoảng
            một giây. Bot đơn giản, công cụ quét và script không vượt qua được.
          </p>
        </div>
        <Bot className="art" strokeWidth={0.8} />
      </section>
      <section className="panel body">
        <h2>Xác minh mọi khách truy cập</h2>
        <p>
          Dùng khi website đang bị tấn công. Bot của công cụ tìm kiếm và API gọi
          vào website cũng bị chặn, nên cần thêm luật cho qua.
        </p>
        {data?.sites.map((s) => (
          <div className="record" key={s.name}>
            <Switch
              on={s.challenge}
              label={"Xác minh trình duyệt cho " + s.name}
              disabled={p.viewer || p.busy}
              flip={() =>
                p.change("sites/" + encodeURIComponent(s.name), "PUT", {
                  ...s,
                  challenge: !s.challenge,
                })
              }
            />
            <b>{s.name}</b>
            <div className="spacer" />
            <span>{s.challenge ? "Đang xác minh mọi khách" : "Đang tắt"}</span>
          </div>
        ))}
        {data && !data.sites.length && <Empty text="Chưa có website nào" />}
      </section>
      <section className="panel body">
        <h2>
          <ScanSearch /> Công cụ quét tự động
        </h2>
        <p>
          Nhận diện qua User-Agent. Mức nghiêm ngặt chặn cả curl,
          python-requests và yêu cầu không có User-Agent.
        </p>
        <Choice
          name="scanner"
          value={config.modules.scanner}
          disabled={p.viewer || p.busy}
          set={(mode) =>
            p.change("modules", "PUT", { modes: { scanner: mode } })
          }
        />
      </section>
    </>
  );
}

const builtin: [string, string, (c: Config) => string][] = [
  ["guess", "Dò mật khẩu", (c) => `${c.threshold} lần sai trong 10 phút`],
  ["slow", "Dò mật khẩu chậm", (c) => `${2 * c.threshold} lần sai trong 1 giờ`],
  ["spray", "Rải mật khẩu", (c) => `${c.threshold} tài khoản trong 1 giờ`],
  [
    "spread",
    "Tấn công phân tán",
    (c) => `${c.threshold} lần sai từ ít nhất 2 IP lạ`,
  ],
  [
    "stuffing",
    "Nhồi thông tin đăng nhập",
    (c) => `${3 * c.threshold} IP lạ và ${2 * c.threshold} tài khoản`,
  ],
  ["scan", "Dò quét đường dẫn", () => "15 lỗi 404 hoặc 3 tệp nhạy cảm"],
  ["signature", "SQLi, XSS, traversal", () => "2 yêu cầu trong 10 phút"],
  ["rate", "Tần suất", (c) => `trên ${c.limit} yêu cầu mỗi phút`],
  ["admin", "Trang quản trị từ IP lạ", () => "3 lần bị từ chối"],
  ["model", "Hành vi bất thường", () => "Isolation Forest kèm IP lạ"],
];
/** Keys match RULES in detection/engine.py. */
export function Behaviour({
  config,
  items,
  ...p
}: Common & { config: Config; items: Row[] }) {
  const [draft, set] = useState(config);
  // Follow a change made in another tab, but keep what is being typed.
  const saved = JSON.stringify(config);
  useEffect(() => set(JSON.parse(saved)), [saved]);
  const high = items.filter((e) => e.risk >= 75).length;
  const off = new Set(draft.disabled);
  const lock = p.viewer || p.busy;
  return (
    <>
      <section className="panel body limit">
        <div className="row">
          <Switch
            on={config.automatic}
            label="Tự động chặn theo hành vi"
            disabled={lock}
            flip={() =>
              p.change("config", "PUT", {
                ...config,
                automatic: !config.automatic,
              })
            }
          />
          <div>
            <b>Tự động chặn theo hành vi</b>
            <small>
              Chặn IP từ 15 phút, gấp đôi khi tái phạm, tối đa 24 giờ. Tài khoản
              bị tấn công được khóa tạm, chủ tài khoản vẫn vào được từ IP quen.
            </small>
          </div>
          <div className="spacer" />
          <span className={config.automatic ? "good" : "warn"}>
            {config.automatic ? "Đang chặn" : "Chỉ cảnh báo"}
          </span>
        </div>
      </section>
      <div className="settings">
        <form
          className="panel body"
          onSubmit={(e) => {
            e.preventDefault();
            p.change("config", "PUT", draft);
          }}
        >
          <h2>10 luật hành vi</h2>
          {builtin.map(([key, name, text]) => (
            <div className="record" key={key}>
              <Switch
                on={!off.has(key)}
                label={"Luật " + name}
                disabled={lock}
                flip={() => {
                  if (!off.delete(key)) off.add(key);
                  set({ ...draft, disabled: [...off] });
                }}
              />
              <b>{name}</b>
              <div className="spacer" />
              <span>{text(draft)}</span>
            </div>
          ))}
          <div className="pair">
            <label>
              Số lần đăng nhập sai
              <input
                type="number"
                required
                min={2}
                max={50}
                value={draft.threshold || ""}
                onChange={(e) => set({ ...draft, threshold: +e.target.value })}
              />
            </label>
            <label>
              Yêu cầu mỗi IP / phút
              <input
                type="number"
                required
                min={10}
                max={10000}
                value={draft.limit || ""}
                onChange={(e) => set({ ...draft, limit: +e.target.value })}
              />
            </label>
          </div>
          <button
            className="primary"
            disabled={lock || JSON.stringify(draft) === saved}
          >
            <Check /> Lưu thay đổi
          </button>
        </form>
        <section className="panel body">
          <h2>Điểm rủi ro</h2>
          <p>
            Điểm từ 0 đến 100, kết hợp các luật với mô hình Isolation Forest.
            Trong {items.length} sự kiện gần nhất có <b>{high}</b> sự kiện rủi
            ro cao. Mô hình học từ dữ liệu mô phỏng.
          </p>
          {[
            ["Cao, từ 75", "bad", (r: number) => r >= 75],
            ["Trung bình, 40 đến 74", "mid", (r: number) => r >= 40 && r < 75],
            ["Thấp, dưới 40", "", (r: number) => r < 40],
          ].map(([label, tone, test]) => {
            const n = items.filter((e) =>
              (test as (r: number) => boolean)(e.risk),
            ).length;
            return (
              <div className="ranks one" key={label as string}>
                <div>
                  <span>{label as string}</span>
                  <b>{n}</b>
                  <div className={"rail " + tone}>
                    <i
                      style={{ width: (100 * n) / (items.length || 1) + "%" }}
                    />
                  </div>
                </div>
              </div>
            );
          })}
        </section>
      </div>
    </>
  );
}
