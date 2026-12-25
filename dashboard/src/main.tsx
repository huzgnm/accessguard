import { useEffect, useRef, useState, type FormEvent } from "react";
import { createRoot } from "react-dom/client";
import {
  Activity,
  ArrowRight,
  BookOpen,
  Bot,
  BrainCircuit,
  ChartNoAxesCombined,
  Clock3,
  Gauge,
  Globe2,
  History,
  ListFilter,
  LockKeyhole,
  LogOut,
  Menu,
  Moon,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Search,
  Server,
  Settings2,
  ShieldAlert,
  Sun,
  X,
} from "lucide-react";
import {
  Bars,
  Chart,
  Trend,
  actions,
  clock,
  colors,
  country,
  flag,
  names,
  number,
  percent,
  short,
  stamp,
  type Row,
} from "./visuals";
import { Geo } from "./globe";
import { Attacks, Behaviour, Bots, Flood, type Module } from "./attacks";
import { Rules, Websites } from "./protect";
import { Dialog, Empty, Tabs, useApi, type Config, type Policy } from "./ui";
import "@fontsource-variable/inter/index.css";
import "./style.css";
type Data = {
  ts: number;
  series: number[][];
  items: Row[];
  countries: Record<string, number>;
  origins: Record<string, number>;
  kinds: Record<string, number>;
  totals: Record<
    | "requests"
    | "blocked"
    | "challenged"
    | "visitors"
    | "attackers"
    | "errors4"
    | "errors5",
    number
  >;
  pulse: number[];
  attackers: [string, string, number][];
  targets: [string, string, number][];
  causes: [string, number][];
  located: boolean;
  domains: string[];
  policies: Policy[];
  audit: { id: number; actor: string; ts: number; detail: string }[];
  config: Config;
  channels: Record<string, boolean>;
  gateway: boolean;
  dropped: boolean;
  database: string;
};
const pages = {
  stats: ["Thống kê", ChartNoAxesCombined, "Giám sát"],
  events: ["Sự kiện", Activity, ""],
  sites: ["Website", Globe2, "Bảo vệ"],
  attacks: ["Tấn công", ShieldAlert, ""],
  rules: ["Cho phép & Chặn", ListFilter, ""],
  flood: ["HTTP Flood", Gauge, ""],
  bots: ["Chống bot", Bot, ""],
  behaviour: ["Hành vi đăng nhập", BrainCircuit, ""],
  audit: ["Nhật ký kiểm toán", History, "Hệ thống"],
  settings: ["Cài đặt", Settings2, ""],
} as const;
type Page = keyof typeof pages;
// These pages show and change the running gateway, so sample data has no place there.
const real: Page[] = ["sites", "attacks", "flood", "bots", "behaviour"];
const ranges: [number, string][] = [
  [5, "5 phút qua"],
  [15, "15 phút qua"],
  [60, "1 giờ qua"],
  [1440, "24 giờ qua"],
  [10080, "7 ngày qua"],
];
const kinds: Record<string, string> = {
  ip: "Chặn IP",
  account: "Khóa tài khoản",
  trust: "IP tin cậy",
};
const lightTheme = () => localStorage.getItem("theme") !== "dark";

function Tiles({ items }: { items: [string, string, string, string?][] }) {
  return (
    <div className="tiles">
      {items.map(([label, value, note, tone]) => (
        <section className="panel tile" key={label}>
          <span>{label}</span>
          <strong className={tone}>{value}</strong>
          <small>{note}</small>
        </section>
      ))}
    </div>
  );
}
function Traffic({ d, light }: { d: Data; light: boolean }) {
  const t = d.totals;
  const all = d.series.map((p) => p[1] + p[2] + p[3]);
  const rate = d.pulse.slice(-10).reduce((a, b) => a + b, 0) / 10;
  return (
    <>
      <Tiles
        items={[
          ["Yêu cầu", short(t.requests), number(t.requests) + " lượt"],
          ["Khách truy cập", short(t.visitors), "địa chỉ IP"],
          [
            "Đã chặn",
            short(t.blocked),
            percent(t.blocked, t.requests) + " số yêu cầu",
            "red",
          ],
          ["IP bị chặn", short(t.attackers), "địa chỉ IP", "red"],
          [
            "Lỗi 4xx",
            short(t.errors4),
            percent(t.errors4, t.requests) + " số yêu cầu",
          ],
          [
            "Lỗi 5xx",
            short(t.errors5),
            percent(t.errors5, t.requests) + " số yêu cầu",
          ],
        ]}
      />
      <div className="split">
        <Geo
          origins={d.origins}
          blocked={d.countries}
          light={light}
          located={d.located}
        />
        <div className="stack">
          <section className="panel mini">
            <h2>Yêu cầu mỗi giây</h2>
            <strong>{rate.toLocaleString("vi-VN")}</strong>
            <small>cao nhất {number(Math.max(...d.pulse))} trong 60 giây</small>
            <Bars data={d.pulse} />
          </section>
          <section className="panel mini">
            <h2>Yêu cầu</h2>
            <strong>{short(t.requests)}</strong>
            <Trend data={all} color={colors[1]} />
          </section>
          <section className="panel mini">
            <h2>Đã chặn</h2>
            <strong className="red">{short(t.blocked)}</strong>
            <Trend data={d.series.map((p) => p[2])} color={colors[2]} />
          </section>
        </div>
      </div>
      <Chart data={d.series} />
    </>
  );
}
function Top({
  title,
  rows,
  none,
}: {
  title: string;
  rows: [string, number, string?][];
  none: string;
}) {
  return (
    <section className="panel body">
      <h2>{title}</h2>
      <div className="ranks">
        {rows.map(([name, n, note], i) => (
          <div key={i}>
            <span title={name}>
              {name}
              {note && <small>{note}</small>}
            </span>
            <b title={number(n)}>{short(n)}</b>
            <div className="rail bad">
              <i style={{ width: Math.max(2, (100 * n) / rows[0][1]) + "%" }} />
            </div>
          </div>
        ))}
      </div>
      {!rows.length && <Empty text={none} />}
    </section>
  );
}
function Security({ d, label }: { d: Data; label: (key: string) => string }) {
  const t = d.totals;
  const none = "Chưa có lượt chặn";
  return (
    <>
      <Tiles
        items={[
          [
            "Đã chặn",
            short(t.blocked),
            percent(t.blocked, t.requests) + " số yêu cầu",
            "red",
          ],
          ["IP bị chặn", short(t.attackers), "địa chỉ IP", "red"],
          [
            "Yêu cầu xác minh",
            short(t.challenged),
            percent(t.challenged, t.requests) + " số yêu cầu",
          ],
          [
            "IP đang bị cấm",
            number(d.policies.filter((p) => p.kind === "ip").length),
            "chính sách còn hiệu lực",
          ],
        ]}
      />
      <div className="settings">
        <Top
          title="Loại tấn công"
          none="Chưa nhận diện tấn công nào"
          rows={Object.entries(d.kinds)
            .sort((a, b) => b[1] - a[1])
            .slice(0, 8)
            .map(([k, n]) => [label(k), n])}
        />
        <Top
          title="IP bị chặn nhiều nhất"
          none={none}
          rows={d.attackers.map(([ip, cc, n]) => [
            ip,
            n,
            `${flag(cc)} ${country(cc)}`,
          ])}
        />
        <Top
          title="Đường dẫn bị nhắm tới"
          none={none}
          rows={d.targets.map(([site, path, n]) => [path, n, site])}
        />
        <Top title="Lý do chặn" none={none} rows={d.causes} />
      </div>
    </>
  );
}
function Events({ d, detail }: { d: Data; detail: (e: Row) => void }) {
  const [q, setQ] = useState(""),
    [act, setAct] = useState(""),
    [src, setSrc] = useState("");
  const events = d.items.filter(
    (e) =>
      (!act || act === e.action) &&
      (!src || src === e.source) &&
      [e.ip, e.country, e.path, e.reason, e.site, e.user, country(e.country)]
        .join(" ")
        .toLowerCase()
        .includes(q.toLowerCase()),
  );
  return (
    <section className="panel events">
      <div className="bar">
        <label className="search">
          <Search />
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Tìm IP, tài khoản, đường dẫn…"
          />
        </label>
        <select
          aria-label="Quyết định"
          value={act}
          onChange={(e) => setAct(e.target.value)}
        >
          <option value="">Mọi quyết định</option>
          {actions.map((a, i) => (
            <option value={a} key={a}>
              {names[i]}
            </option>
          ))}
        </select>
        <select
          aria-label="Nguồn"
          value={src}
          onChange={(e) => setSrc(e.target.value)}
        >
          <option value="">Mọi nguồn</option>
          {["proxy", "nginx", "app", "ssh"].map((a) => (
            <option key={a}>{a}</option>
          ))}
        </select>
      </div>
      <div className="scroll">
        <table>
          <thead>
            <tr>
              {[
                "Thời gian",
                "Địa chỉ IP",
                "Nguồn",
                "Đích",
                "Lý do",
                "Rủi ro",
                "Quyết định",
              ].map((t) => (
                <th key={t}>{t}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {events.map((e) => (
              <tr key={e.id} onClick={() => detail(e)}>
                <td>{clock(e.ts, true)}</td>
                <td>
                  <code>{e.ip}</code>
                  <small>
                    {flag(e.country)} {country(e.country)}
                  </small>
                </td>
                <td>{e.source.toUpperCase()}</td>
                <td className="clip">
                  {e.site}
                  {e.path}
                </td>
                <td>{e.reason}</td>
                <td>
                  <b
                    style={{
                      color:
                        e.risk >= 75
                          ? colors[2]
                          : e.risk >= 40
                            ? colors[3]
                            : undefined,
                    }}
                  >
                    {e.risk}
                  </b>
                </td>
                <td>
                  <span className={"tag " + e.action}>
                    {names[actions.indexOf(e.action)]}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {!events.length && <Empty text="Không tìm thấy sự kiện phù hợp" />}
    </section>
  );
}
type User = { user: string; role: string; stage: boolean };
function LoginGate() {
  const [who, setWho] = useState<User | null | undefined>(undefined),
    [err, setErr] = useState(""),
    [waiting, setWait] = useState(false);
  useEffect(() => {
    fetch("/api/session")
      .then((r) => r.json())
      .then((v) => setWho(v.user ? v : null))
      .catch(() => {
        setWho(null);
        setErr("Không kết nối được máy chủ");
      });
  }, []);
  if (who === undefined)
    return (
      <div className={"shell login" + (lightTheme() ? " light" : "")}>
        <span>Đang kết nối…</span>
      </div>
    );
  if (who) return <App who={who} out={() => setWho(null)} />;
  return (
    <div className={"shell login" + (lightTheme() ? " light" : "")}>
      <section className="panel body">
        <div className="brand">
          <img src="/shield.svg" />
          <div>
            <strong>
              Access<span>Guard</span>
            </strong>
            <small>WEB APPLICATION FIREWALL</small>
          </div>
        </div>
        <h1>Đăng nhập quản trị</h1>
        <p>Phát hiện và ngăn chặn truy cập bất thường</p>
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            const f = new FormData(e.currentTarget);
            setWait(true);
            try {
              const r = await fetch("/api/login", {
                method: "POST",
                headers: {
                  "X-Kem": "dashboard",
                  "Content-Type": "application/json",
                },
                body: JSON.stringify(Object.fromEntries(f)),
              });
              const v = await r.json();
              if (r.ok) {
                setErr("");
                setWho(v);
              } else
                setErr(
                  typeof v.detail === "string"
                    ? v.detail
                    : "Đăng nhập thất bại",
                );
            } catch {
              setErr("Không kết nối được máy chủ");
            } finally {
              setWait(false);
            }
          }}
        >
          <label>
            Tài khoản
            <input
              name="user"
              autoComplete="username"
              required
              maxLength={50}
            />
          </label>
          <label>
            Mật khẩu
            <input
              name="password"
              type="password"
              autoComplete="current-password"
              required
              maxLength={160}
            />
          </label>
          {err && <p role="alert">{err}</p>}
          <button className="primary" disabled={waiting}>
            Đăng nhập <ArrowRight />
          </button>
        </form>
      </section>
    </div>
  );
}
function App({ who, out }: { who: User; out: () => void }) {
  const viewer = who.role !== "admin";
  const [mode, setMode] = useState(who.stage ? "live" : "demo"),
    [tab, go] = useState<Page>("stats"),
    [view, look] = useState("traffic"),
    [d, setD] = useState<Data | null>(null),
    [minutes, range] = useState(who.stage ? 1440 : 15),
    [site, setSite] = useState(""),
    [paused, pause] = useState(false),
    [menu, setMenu] = useState(false),
    [light, theme] = useState(lightTheme());
  const [message, tell] = useState(""),
    [error, setError] = useState(""),
    [event, detail] = useState<Row | null>(null),
    [form, policy] = useState<{ kind: string; target: string } | null>(null),
    [remove, revoke] = useState<Policy | null>(null),
    [busy, working] = useState(false),
    [reload, refresh] = useState(0);
  const demo = mode === "demo";
  const modules = useApi<Module[]>("modules", 0, 0);
  const label = (key: string) =>
    modules?.find((m) => m.key === key)?.name || key;
  const url =
    "/api/overview?mode=" +
    mode +
    "&minutes=" +
    minutes +
    "&site=" +
    encodeURIComponent(site);
  const last = useRef("");
  useEffect(() => {
    let alive = true,
      timer = 0;
    const controller = new AbortController();
    async function get() {
      if (last.current !== url) {
        setD(null);
        last.current = url;
      }
      try {
        const r = await fetch(url, { signal: controller.signal });
        if (r.status === 401) {
          out();
          return;
        }
        if (!r.ok) throw Error();
        const next = await r.json();
        if (alive) {
          setD(next);
          setError("");
        }
      } catch {
        if (alive) setError("Mất kết nối API. Đang thử lại…");
      }
      if (alive && !paused) timer = window.setTimeout(get, 2500);
    }
    get();
    return () => {
      alive = false;
      controller.abort();
      clearTimeout(timer);
    };
  }, [url, paused, reload]);
  useEffect(() => {
    if (message) {
      const id = setTimeout(() => tell(""), 3400);
      return () => clearTimeout(id);
    }
  }, [message]);
  function close() {
    detail(null);
    policy(null);
    revoke(null);
  }
  function jump(i: Page) {
    go(i);
    close();
    setMenu(false);
    window.scrollTo(0, 0);
  }
  async function change(path: string, method: string, body?: unknown) {
    working(true);
    try {
      const r = await fetch("/api/" + path, {
        method,
        headers: { "X-Kem": "dashboard", "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const v = await r.json();
      if (!r.ok) {
        const found = Array.isArray(v.detail) ? v.detail[0] : null;
        throw Error(
          typeof v.detail === "string"
            ? v.detail
            : found?.type === "value_error"
              ? found.msg.replace("Value error, ", "")
              : "Kiểm tra lại các trường đã nhập",
        );
      }
      close();
      refresh((x) => x + 1);
      tell("Đã lưu thay đổi");
      return true;
    } catch (e) {
      tell(e instanceof Error ? e.message : "Không thể lưu");
      return false;
    } finally {
      working(false);
    }
  }
  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    change("policies/" + mode, "POST", {
      kind: f.get("kind"),
      target: f.get("target"),
      reason: f.get("reason"),
      minutes: Number(f.get("minutes")),
    });
  }
  const status = error
    ? "Mất kết nối"
    : d?.gateway
      ? "Gateway đang chạy"
      : "Gateway ngoại tuyến";
  const common = { change, viewer, busy, reload };
  const timed = ["stats", "attacks"].includes(tab);
  const blocked = demo && real.includes(tab);
  return (
    <div className={"shell" + (light ? " light" : "")}>
      {menu && <div className="scrim" onClick={() => setMenu(false)} />}
      <aside className={menu ? "open" : ""}>
        <div className="brand">
          <img src="/shield.svg" alt="" />
          <div>
            <strong>
              Access<span>Guard</span>
            </strong>
            <small>WEB APPLICATION FIREWALL</small>
          </div>
          <button
            className="mobile"
            title="Đóng menu"
            onClick={() => setMenu(false)}
          >
            <X />
          </button>
        </div>
        <nav>
          {(Object.keys(pages) as Page[]).map((key) => {
            const [name, Icon, group] = pages[key];
            return (
              <div key={key}>
                {group && <label>{group}</label>}
                <button
                  className={tab === key ? "active" : ""}
                  onClick={() => jump(key)}
                >
                  <Icon />
                  {name}
                </button>
              </div>
            );
          })}
        </nav>
        <div className="spacer" />
        <div className="system">
          <span className={d?.gateway && !error ? "good" : "warn"}>
            <i />
            {status}
          </span>
        </div>
        <div className="user">
          <b>{who.user.slice(0, 2).toUpperCase()}</b>
          <div>
            {viewer ? "Giám sát viên" : "Quản trị viên"}
            <small>{who.stage ? who.user : "Chạy trên máy này"}</small>
          </div>
        </div>
      </aside>
      <main>
        <header>
          <button
            className="mobile"
            title="Mở menu"
            onClick={() => setMenu(true)}
          >
            <Menu />
          </button>
          <h1>{pages[tab][0]}</h1>
          <div className="sub">
            {!error && <i className={paused ? "off" : ""} />}
            {error || (paused ? "Đã tạm dừng" : d && clock(d.ts, true))}
          </div>
          <div className="spacer" />
          {!who.stage && (
            <Tabs
              small
              value={mode}
              items={{ demo: "Mô phỏng", live: "Thực tế" }}
              set={(k) => {
                if (mode === k) return;
                setSite("");
                setMode(k);
                pause(false);
                close();
              }}
            />
          )}
          <button
            aria-label="Tạm dừng"
            aria-pressed={paused}
            title={paused ? "Tiếp tục" : "Tạm dừng"}
            onClick={() => pause(!paused)}
          >
            {paused ? <Play /> : <Pause />}
          </button>
          <button title="Làm mới" onClick={() => refresh((x) => x + 1)}>
            <RefreshCw />
          </button>
          <button
            title="Đổi giao diện"
            onClick={() => {
              localStorage.setItem("theme", light ? "dark" : "light");
              theme(!light);
            }}
          >
            {light ? <Moon /> : <Sun />}
          </button>
          {who.stage && (
            <button
              title="Đăng xuất"
              onClick={async () => {
                const r = await fetch("/api/logout", {
                  method: "POST",
                  headers: { "X-Kem": "dashboard" },
                });
                if (r.ok) out();
                else tell("Không đăng xuất được");
              }}
            >
              <LogOut />
            </button>
          )}
        </header>
        <div className="content">
          {(timed || tab === "events") && !blocked && (
            <div className="tools">
              {tab === "stats" && (
                <Tabs
                  value={view}
                  items={{ traffic: "Lưu lượng", security: "Bảo mật" }}
                  set={look}
                />
              )}
              <div className="spacer" />
              <label>
                <Globe2 />
                <select
                  aria-label="Website"
                  value={site}
                  onChange={(e) => setSite(e.target.value)}
                >
                  <option value="">Tất cả website</option>
                  {d?.domains.map((x) => (
                    <option key={x}>{x}</option>
                  ))}
                </select>
              </label>
              {timed && (
                <label>
                  <Clock3 />
                  <select
                    aria-label="Khoảng thời gian"
                    value={minutes}
                    onChange={(e) => range(Number(e.target.value))}
                  >
                    {ranges.map(([n, text]) => (
                      <option value={n} key={n}>
                        {text}
                      </option>
                    ))}
                  </select>
                </label>
              )}
            </div>
          )}
          {d?.dropped && !demo && (
            <div className="notice">
              Đã có sự kiện bị bỏ qua do hàng đợi đầy.
            </div>
          )}
          {!d ? (
            <Empty text={error || "Đang kết nối…"} />
          ) : blocked ? (
            <section className="panel">
              <Empty text="Trang này điều khiển gateway thật, không có dữ liệu mô phỏng" />
              <button
                className="primary middle"
                onClick={() => setMode("live")}
              >
                Chuyển sang Thực tế
              </button>
            </section>
          ) : (
            <>
              {tab === "stats" &&
                (view === "traffic" ? (
                  <Traffic d={d} light={light} />
                ) : (
                  <Security d={d} label={label} />
                ))}
              {tab === "events" && <Events d={d} key={mode} detail={detail} />}
              {tab === "sites" && (
                <Websites
                  {...common}
                  open={(name) => {
                    setSite(name);
                    range(1440);
                    jump("stats");
                  }}
                />
              )}
              {tab === "attacks" && (
                <Attacks
                  {...common}
                  minutes={minutes}
                  site={site}
                  config={d.config}
                  detail={detail}
                />
              )}
              {tab === "rules" && (
                <>
                  {!demo && <Rules {...common} />}
                  <section className="panel">
                    <div className="bar">
                      <h2>IP và tài khoản</h2>
                      <div className="spacer" />
                      <button
                        className="primary"
                        disabled={viewer}
                        onClick={() => policy({ kind: "ip", target: "" })}
                      >
                        <Plus />
                        Thêm IP, tài khoản
                      </button>
                    </div>
                    <p className="hint">
                      {demo
                        ? "Chỉ đổi các dòng sự kiện mẫu, không tác động gateway thật."
                        : "IP bị chặn ngay tại gateway, tài khoản bị khóa khi đăng nhập ứng dụng. IP tin cậy không bị chặn tự động."}
                    </p>
                    <div className="scroll">
                      <table>
                        <thead>
                          <tr>
                            <th>Loại</th>
                            <th>Đối tượng</th>
                            <th>Lý do</th>
                            <th>Người đặt</th>
                            <th>Còn lại</th>
                            <th />
                          </tr>
                        </thead>
                        <tbody>
                          {d.policies.map((p) => (
                            <tr key={p.id}>
                              <td>
                                <span
                                  className={
                                    "tag " +
                                    (p.kind === "trust" ? "allow" : "block")
                                  }
                                >
                                  {kinds[p.kind]}
                                </span>
                              </td>
                              <td>
                                <code>{p.target}</code>
                              </td>
                              <td className="wrap">{p.reason}</td>
                              <td>{p.actor}</td>
                              <td>{Math.ceil((p.until - d.ts) / 60)} phút</td>
                              <td>
                                <button
                                  className="link"
                                  disabled={viewer && p.kind === "trust"}
                                  onClick={() => revoke(p)}
                                >
                                  Gỡ
                                </button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                    {!d.policies.length && (
                      <Empty text="Chưa có IP hay tài khoản nào" />
                    )}
                  </section>
                </>
              )}
              {tab === "flood" && (
                <Flood
                  {...common}
                  config={d.config}
                  policies={d.policies}
                  now={d.ts}
                />
              )}
              {tab === "bots" && <Bots {...common} config={d.config} />}
              {tab === "behaviour" && (
                <Behaviour {...common} config={d.config} items={d.items} />
              )}
              {tab === "audit" && (
                <section className="panel body">
                  <h2>Thao tác quản trị</h2>
                  {d.audit.map((a) => (
                    <div className="record" key={a.id}>
                      <BookOpen />
                      <div>
                        {a.detail}
                        <small>
                          {stamp(a.ts)} · {a.actor}
                        </small>
                      </div>
                    </div>
                  ))}
                  {!d.audit.length && <Empty text="Chưa có thao tác nào" />}
                </section>
              )}
              {tab === "settings" && (
                <div className="settings">
                  <section className="panel body">
                    <h2>Trạng thái dịch vụ</h2>
                    {[
                      ["Gateway", status, d.gateway],
                      ["Cơ sở dữ liệu", d.database, true],
                      [
                        "Định vị IP",
                        d.located ? "Đã cài dữ liệu" : "Chưa cài dữ liệu",
                        d.located,
                      ],
                    ].map(([k, v, ok]) => (
                      <div className="record" key={String(k)}>
                        <Server />
                        {k}
                        <div className="spacer" />
                        <span className={ok ? "good" : "warn"}>{v}</span>
                      </div>
                    ))}
                    {d.located && (
                      <p>
                        This product includes GeoLite2 data created by MaxMind,
                        available from maxmind.com.
                      </p>
                    )}
                  </section>
                  <section className="panel body">
                    <h2>Kênh cảnh báo</h2>
                    {Object.entries(d.channels).map(([k, v]) => (
                      <div className="record" key={k}>
                        <Server />
                        {k}
                        <div className="spacer" />
                        <span className={v ? "good" : ""}>
                          {v ? "Đã cấu hình" : "Chưa cấu hình"}
                        </span>
                      </div>
                    ))}
                    <p>
                      Đặt kênh cảnh báo bằng biến môi trường khi khởi động máy
                      chủ.
                    </p>
                  </section>
                </div>
              )}
            </>
          )}
        </div>
      </main>
      {event && (
        <Dialog title="Chi tiết sự kiện" close={close}>
          {[
            ["Thời gian", stamp(event.ts)],
            ["Nguồn", event.source + " · " + event.ip],
            ["Vị trí", country(event.country)],
            ["Tài khoản", event.user || "—"],
            ["Tài nguyên", `${event.method} ${event.site} ${event.path}`],
            ["Quyết định", names[actions.indexOf(event.action)]],
            ["Lý do", event.reason],
            ["Loại tấn công", event.signal ? label(event.signal) : "—"],
            ["Rủi ro", event.risk + "/100"],
            ["Isolation Forest", event.ml + "/100"],
          ].map(([k, v]) => (
            <div className="kv" key={k}>
              <span>{k}</span>
              <b>{v}</b>
            </div>
          ))}
          <button
            className="primary"
            disabled={viewer}
            onClick={() => {
              policy({ kind: "ip", target: event.ip });
              detail(null);
            }}
          >
            <LockKeyhole />
            Chặn IP này
          </button>
        </Dialog>
      )}
      {form && (
        <Dialog title="Thêm IP, tài khoản" close={close}>
          <form onSubmit={submit}>
            <label>
              Loại
              <select
                name="kind"
                value={form.kind}
                onChange={(e) => policy({ kind: e.target.value, target: "" })}
              >
                {Object.entries(kinds).map(([k, v]) => (
                  <option key={k} value={k}>
                    {v}
                  </option>
                ))}
              </select>
            </label>
            <label>
              {form.kind === "account" ? "Tên tài khoản" : "Địa chỉ IP"}
              <input
                required
                maxLength={80}
                name="target"
                value={form.target}
                onChange={(e) => policy({ ...form, target: e.target.value })}
              />
            </label>
            <label>
              Thời hạn (phút)
              <input
                name="minutes"
                type="number"
                defaultValue={15}
                min={1}
                max={1440}
                required
              />
            </label>
            <label>
              Lý do
              <input name="reason" minLength={2} maxLength={120} required />
            </label>
            <button className="primary" disabled={busy}>
              Áp dụng
            </button>
          </form>
        </Dialog>
      )}
      {remove && (
        <Dialog title="Gỡ khỏi danh sách" close={close}>
          <p>
            {kinds[remove.kind]} · {remove.target} · {remove.reason}
          </p>
          <button
            className="primary"
            disabled={busy}
            onClick={() => change(`policies/${mode}/${remove.id}`, "DELETE")}
          >
            Xác nhận gỡ
          </button>
        </Dialog>
      )}
      {message && (
        <div className="toast" role="status">
          {message}
        </div>
      )}
    </div>
  );
}
createRoot(document.getElementById("root")!).render(<LoginGate />);
