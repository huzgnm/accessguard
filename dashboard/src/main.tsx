import { useEffect, useRef, useState, type FormEvent } from "react";
import { createRoot } from "react-dom/client";
import {
  Activity,
  ArrowRight,
  ArrowUpRight,
  Bell,
  BookOpen,
  ChartNoAxesCombined,
  ChevronDown,
  ChevronRight,
  Clock3,
  Globe2,
  LayoutDashboard,
  LockKeyhole,
  Menu,
  Monitor,
  Play,
  Plus,
  Radio,
  RefreshCw,
  Search,
  Settings2,
  ShieldBan,
  ShieldCheck,
  ShieldQuestion,
  Sun,
  Moon,
  X,
  Check,
  Server,
  BrainCircuit,
  History,
  ListFilter,
  LogOut,
} from "lucide-react";
import {
  Chart,
  World,
  NetworkFlow,
  Spark,
  actions,
  colors,
  names,
  clock,
  number,
  country,
  type Row,
} from "./visuals";
import { Rules, Websites } from "./protect";
import "@fontsource-variable/inter/index.css";
import "./style.css";
type Policy = {
  id: number;
  kind: string;
  target: string;
  reason: string;
  until: number;
  actor: string;
};
type Config = {
  threshold: number;
  limit: number;
  automatic: boolean;
  ceiling: number;
  disabled: string[];
};
type Data = {
  ts: number;
  series: number[][];
  items: Row[];
  countries: Record<string, number>;
  sites: Record<string, number>;
  domains: string[];
  policies: Policy[];
  audit: { id: number; actor: string; ts: number; detail: string }[];
  config: Config;
  channels: Record<string, boolean>;
  gateway: boolean;
  origin: boolean;
  dropped: boolean;
  database: string;
};
const nav = [
  "Tổng quan",
  "Lưu lượng",
  "Sự kiện",
  "Phân tích rủi ro",
  "Chính sách",
  "Website",
  "Nhật ký kiểm toán",
  "Cài đặt",
  "Luật tùy chỉnh",
];
// The new page sits next to the related ones without renumbering the tabs.
const order = [0, 1, 2, 3, 4, 8, 5, 6, 7];
const icons = [
  LayoutDashboard,
  ChartNoAxesCombined,
  Activity,
  BrainCircuit,
  ShieldCheck,
  Globe2,
  History,
  Settings2,
  ListFilter,
];
const kinds: Record<string, string> = {
  ip: "Chặn IP",
  account: "Khóa tài khoản",
  trust: "IP tin cậy",
};
// Keys match RULES in detection/engine.py.
const builtin: [string, string, (c: Config) => string][] = [
  ["guess", "Dò mật khẩu", (c) => `${c.threshold} lần sai / 10 phút`],
  ["slow", "Dò mật khẩu chậm", (c) => `${2 * c.threshold} lần sai / giờ`],
  ["spray", "Rải mật khẩu", (c) => `${c.threshold} tài khoản / giờ`],
  [
    "spread",
    "Tấn công phân tán",
    (c) => `${c.threshold} lần sai, từ 2 IP lạ`,
  ],
  [
    "stuffing",
    "Nhồi thông tin đăng nhập",
    (c) => `${3 * c.threshold} IP lạ, ${2 * c.threshold} tài khoản`,
  ],
  ["scan", "Dò quét đường dẫn", () => "15 lỗi 404 hoặc 3 tệp nhạy cảm"],
  ["signature", "SQLi, XSS, traversal", () => "2 yêu cầu / 10 phút"],
  ["rate", "Tần suất", (c) => `trên ${c.limit} yêu cầu / phút`],
  ["admin", "Trang quản trị từ IP lạ", () => "3 lần bị từ chối"],
  ["model", "Hành vi bất thường", () => "Isolation Forest kèm IP lạ"],
];
const signals: Record<string, string> = {
  sqli: "SQL Injection",
  xss: "XSS",
  traversal: "Path traversal",
  probe: "Dò tệp nhạy cảm",
};
const flag = (cc: string) =>
  cc
    ? Array.from(cc, (x) =>
        String.fromCodePoint(x.charCodeAt(0) + 127397),
      ).join("")
    : "—";
const labels = ["Tổng sự kiện", "Cho phép", "Đã chặn", "Yêu cầu xác minh"];
function Overview({ d }: { d: Data }) {
  const sum = d.series.reduce((s, p) => s + p[1] + p[2] + p[3], 0);
  return (
    <div className="metrics">
      {labels.map((label, i) => {
        const Icon = [Activity, ShieldCheck, ShieldBan, ShieldQuestion][i];
        const values = d.series.map((p) => (i ? p[i] : p[1] + p[2] + p[3]));
        const total = values.reduce((a, b) => a + b, 0);
        const rate = total / (60 * (d.series[1][0] - d.series[0][0]));
        return (
          <section
            className="panel metric"
            key={label}
            style={{ color: colors[i] }}
          >
            <div>
              <span className="mark">
                <Icon />
              </span>
              {label}
            </div>
            <strong>{number(total)}</strong>
            <small>
              {i
                ? sum
                  ? ((100 * total) / sum).toFixed(1).replace(".", ",") +
                    "% tổng số"
                  : "Chưa có dữ liệu"
                : rate.toLocaleString("vi-VN", { maximumFractionDigits: 2 }) +
                  " sự kiện/s"}
            </small>
            <Spark data={values} color={colors[i]} />
          </section>
        );
      })}
    </div>
  );
}
function Countries({ d }: { d: Data }) {
  const list = Object.entries(d.countries).sort((a, b) => b[1] - a[1]);
  const total = list.reduce((s, p) => s + p[1], 0);
  return (
    <section className="panel sources">
      <div className="panel-head">
        <h2>Nguồn bị chặn</h2>
        <div className="spacer" />
        <Globe2 />
      </div>
      {total ? (
        <>
          <div className="country-title">
            <span>Quốc gia</span>
            <span>Sự kiện</span>
          </div>
          <div className="ranking">
            {list.slice(0, 6).map(([cc, n]) => (
              <div className="country" key={cc}>
                <b>{flag(cc)}</b>
                <div>
                  <span>{country(cc)}</span>
                  <small>{number(n)}</small>
                  <div className="rail">
                    <i style={{ width: (100 * n) / list[0][1] + "%" }} />
                  </div>
                </div>
              </div>
            ))}
          </div>
          <footer>
            {list.length} quốc gia đã định vị <b>{number(total)} lượt</b>
          </footer>
        </>
      ) : (
        <Empty text="Chưa có lượt chặn kèm vị trí" />
      )}
    </section>
  );
}
function Empty({ text }: { text: string }) {
  return (
    <div className="empty">
      <Monitor />
      {text}
    </div>
  );
}
function Events({
  d,
  detail,
  full = false,
  risk = false,
  onMore,
}: {
  d: Data;
  detail: (e: Row) => void;
  full?: boolean;
  risk?: boolean;
  onMore: () => void;
}) {
  const [q, setQ] = useState(""),
    [act, setAct] = useState(""),
    [src, setSrc] = useState("");
  const filtered = d.items.filter(
    (e) =>
      (!act || act === e.action) &&
      (!src || src === e.source) &&
      [e.ip, e.country, e.path, e.reason, e.site, e.user, country(e.country)]
        .join(" ")
        .toLowerCase()
        .includes(q.toLowerCase()),
  );
  const events = risk
    ? [...filtered].sort((a, b) => b.risk - a.risk)
    : filtered;
  return (
    <section className="panel events">
      <div className="panel-head">
        <h2>
          {risk
            ? "Xếp hạng theo điểm rủi ro"
            : full
              ? "100 sự kiện gần nhất"
              : "Sự kiện gần đây"}
        </h2>
        <div className="spacer" />
        {!full && (
          <button className="link" onClick={onMore}>
            Xem tất cả <ArrowRight />
          </button>
        )}
      </div>
      {full && (
        <div className="filters">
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
      )}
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
                "",
              ].map((t) => (
                <th key={t}>{t}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {events.slice(0, full ? 100 : 7).map((e) => (
              <tr key={e.id} onClick={() => detail(e)}>
                <td>{clock(e.ts, true)}</td>
                <td>
                  <span title={country(e.country)}>{flag(e.country)}</span>{" "}
                  <code>{e.ip}</code>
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
                            : colors[1],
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
                <td>
                  <button aria-label="Chi tiết">
                    <ChevronRight />
                  </button>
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
      <div className="shell login">
        <span>Đang kết nối…</span>
      </div>
    );
  if (who) return <App who={who} out={() => setWho(null)} />;
  return (
    <div className="shell login">
      <section className="panel body">
        <div className="brand">
          <img src="/shield.svg" />
          <div>
            <strong>
              Access<span>Guard</span>
            </strong>
            <small>L7 ANTI-DDoS PROXY</small>
          </div>
        </div>
        <h1>Đăng nhập quản trị</h1>
        <p>Tường lửa ứng dụng web</p>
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
    [tab, go] = useState(0),
    [d, setD] = useState<Data | null>(null),
    [minutes, range] = useState(15),
    [site, setSite] = useState(""),
    [paused, pause] = useState(false),
    [menu, setMenu] = useState(false),
    [light, theme] = useState(localStorage.getItem("theme") === "light");
  const [message, tell] = useState(""),
    [error, setError] = useState(""),
    [event, detail] = useState<Row | null>(null),
    [form, policy] = useState<{ kind: string; target: string } | null>(null),
    [remove, revoke] = useState<Policy | null>(null),
    [busy, working] = useState(false),
    [reload, refresh] = useState(0);
  const demo = mode === "demo";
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
  useEffect(() => {
    function key(e: KeyboardEvent) {
      if (e.key === "Escape") {
        close();
        setMenu(false);
      }
    }
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, []);
  function jump(i: number) {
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
  const high = d?.items.filter((e) => e.risk >= 75).length || 0;
  const status = error
    ? "Mất kết nối"
    : d?.gateway
      ? "Proxy trực tuyến"
      : "Proxy ngoại tuyến";
  const map = d && (
    <div className="geogrid">
      {!demo && who.stage && !d.items.some((e) => e.country) ? (
        <>
          <NetworkFlow
            items={d.items}
            paused={paused}
            setPaused={pause}
            gateway={d.gateway}
            online={d.origin}
          />
          <section className="panel sources">
            <div className="panel-head">
              <h2>Dịch vụ doanh nghiệp</h2>
              <Server />
            </div>
            <div className="health">
              {[
                ["Web proxy", d.gateway],
                ["Cổng nhân viên", d.origin],
                ["PostgreSQL", d.database === "postgresql"],
                ["Ghi nhận sự kiện", !d.dropped],
              ].map(([n, ok]) => (
                <div key={String(n)}>
                  <span>{n}</span>
                  <span className={ok ? "good" : "warn"}>
                    {ok ? "Hoạt động" : "Kiểm tra"}
                  </span>
                </div>
              ))}
              <p>
                Địa chỉ truy cập là IP cục bộ của đường hầm SSH. Vị trí quốc gia
                chỉ hiển thị khi có dữ liệu định vị.
              </p>
            </div>
          </section>
        </>
      ) : (
        <>
          <World
            items={d.items}
            demo={demo}
            paused={paused}
            setPaused={pause}
          />
          <Countries d={d} />
        </>
      )}
    </div>
  );
  return (
    <div className={"shell" + (light ? " light" : "")}>
      {menu && <div className="scrim" onClick={() => setMenu(false)} />}
      <aside className={menu ? "open" : ""}>
        <div className="brand">
          <img src="/shield.svg" />
          <div>
            <strong>
              Access<span>Guard</span>
            </strong>
            <small>L7 ANTI-DDoS PROXY</small>
          </div>
          <button className="mobile" onClick={() => setMenu(false)}>
            <X />
          </button>
        </div>
        <nav>
          {order.map((i) => {
            const name = nav[i];
            const Icon = icons[i];
            return (
              <div key={name}>
                {[0, 4, 6].includes(i) && (
                  <label>
                    {i === 0 ? "Giám sát" : i === 4 ? "Bảo vệ" : "Hệ thống"}
                  </label>
                )}
                <button
                  className={tab === i ? "active" : ""}
                  onClick={() => jump(i)}
                >
                  <Icon />
                  {name}
                  {i === 2 && high > 0 && (
                    <em title="Sự kiện rủi ro cao">{high}</em>
                  )}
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
          <small>balooProxy · v0.1.0</small>
        </div>
        <div className="user">
          <b>{who.user.slice(0, 2).toUpperCase()}</b>
          <div>
            {viewer ? "Giám sát viên" : "Quản trị viên"}
            <small>
              {who.stage ? who.user : "Chạy trên máy này"}
            </small>
          </div>
        </div>
      </aside>
      <main>
        <header>
          <button className="mobile" onClick={() => setMenu(true)}>
            <Menu />
          </button>
          <div className="breadcrumb">
            <Layers />
            AccessGuard <ChevronRight />
            <strong>{nav[tab]}</strong>
          </div>
          <div className="spacer" />
          <div className="toggle">
            {["demo", "live"].map((k, i) => (
              <button
                key={k}
                className={mode === k ? "selected" : ""}
                onClick={() => {
                  if (mode !== k) {
                    setSite("");
                    setMode(k);
                    pause(false);
                    close();
                  }
                }}
              >
                {i ? <Radio /> : <Play />}
                {i ? "Thực tế" : "Mô phỏng"}
              </button>
            ))}
          </div>
          <button
            title="Đổi giao diện"
            onClick={() => {
              localStorage.setItem("theme", light ? "dark" : "light");
              theme(!light);
            }}
          >
            {light ? <Moon /> : <Sun />}
          </button>
          <button
            className="bell"
            title="Sự kiện rủi ro cao"
            onClick={() => jump(3)}
          >
            <Bell />
            {high > 0 && <i />}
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
          <div className="intro">
            <div>
              <h1>{tab === 0 ? "Tổng quan bảo mật" : nav[tab]}</h1>
              <div className="sub">
                {!error && <i className={paused ? "off" : ""} />}
                {error ||
                  (paused
                    ? "Đã tạm dừng"
                    : demo
                      ? "Dữ liệu mô phỏng"
                      : "Nhật ký thực tế")}
                {d && " · " + clock(d.ts, true)}
              </div>
            </div>
            <div className="tools">
              {[0, 1, 2, 3, 5].includes(tab) && (
                <>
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
                    <ChevronDown />
                  </label>
                  <label>
                    <Clock3 />
                    <select
                      aria-label="Khoảng thời gian"
                      value={minutes}
                      onChange={(e) => range(Number(e.target.value))}
                    >
                      {[5, 15, 60].map((n) => (
                        <option value={n} key={n}>
                          {n === 60 ? "1 giờ qua" : n + " phút qua"}
                        </option>
                      ))}
                    </select>
                    <ChevronDown />
                  </label>
                </>
              )}
              <button
                className="box"
                title="Làm mới"
                onClick={() => refresh((x) => x + 1)}
              >
                <RefreshCw />
              </button>
            </div>
          </div>
          {d?.dropped && !demo && (
            <div className="notice">
              Đã có sự kiện bị bỏ qua do hàng đợi đầy.
            </div>
          )}
          {!d ? (
            <Empty text={error || "Đang kết nối…"} />
          ) : (
            <>
              {tab < 2 && <Overview d={d} />}
              {tab === 0 && map}
              {tab < 2 && <Chart data={d.series} />}
              {tab === 1 && map}
              {tab === 3 && (
                <section className="panel body">
                  <h2>
                    <BrainCircuit /> Isolation Forest
                  </h2>
                  <p>
                    Trong {d.items.length} sự kiện gần nhất có{" "}
                    <b>{high} sự kiện rủi ro cao</b> (từ 75 điểm). Điểm rủi ro
                    kết hợp các luật với tín hiệu bất thường. Mô hình được huấn
                    luyện bằng dữ liệu mô phỏng.
                  </p>
                  <div className="risk-bars">
                    {["Thấp", "Trung bình", "Cao"].map((label, i) => {
                      const n = d.items.filter(
                        (e) => (e.risk >= 75 ? 2 : e.risk >= 40 ? 1 : 0) === i,
                      ).length;
                      return (
                        <div key={label}>
                          {label} · {n}
                          <div className="rail">
                            <i
                              style={{
                                width:
                                  (100 * n) / Math.max(1, d.items.length) + "%",
                                background: colors[[1, 3, 2][i]],
                              }}
                            />
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </section>
              )}
              {tab <= 3 && (
                <Events
                  d={d}
                  key={tab + mode}
                  detail={detail}
                  full={tab >= 2}
                  risk={tab === 3}
                  onMore={() => jump(2)}
                />
              )}
              {tab === 4 && (
                <section className="panel body">
                  <div className="row">
                    <h2>Chính sách đang áp dụng</h2>
                    <button
                      className="primary"
                      disabled={viewer}
                      onClick={() => policy({ kind: "ip", target: "" })}
                    >
                      <Plus />
                      Thêm chính sách
                    </button>
                  </div>
                  <p>
                    {demo
                      ? "Chính sách mô phỏng chỉ điều chỉnh các dòng sự kiện mẫu, không thay đổi biểu đồ tổng hợp và proxy thật."
                      : "Chặn IP áp dụng tại gateway. Tài khoản được kiểm tra qua API quyết định của ứng dụng. IP tin cậy được ưu tiên."}
                  </p>
                  {d.policies.map((p) => (
                    <div key={p.id} className="record">
                      <ShieldCheck />
                      <div>
                        <b>
                          {kinds[p.kind]} · {p.target}
                        </b>
                        <small>
                          {p.reason} · {p.actor}
                        </small>
                      </div>
                      <div className="spacer" />
                      <span>Còn {Math.ceil((p.until - d.ts) / 60)} phút</span>
                      <button
                        className="box"
                        disabled={viewer && p.kind === "trust"}
                        onClick={() => revoke(p)}
                      >
                        Gỡ
                      </button>
                    </div>
                  ))}
                  {!d.policies.length && (
                    <Empty text="Chưa có chính sách nào" />
                  )}
                </section>
              )}
              {tab === 5 && !demo && (
                <Websites
                  {...{ change, viewer, busy, reload }}
                  counts={d.sites}
                  open={(name) => {
                    setSite(name);
                    jump(1);
                  }}
                />
              )}
              {tab === 8 &&
                (demo ? (
                  <section className="panel body">
                    <h2>Luật tùy chỉnh</h2>
                    <p>Chuyển sang Thực tế để thêm và sửa luật.</p>
                  </section>
                ) : (
                  <Rules {...{ change, viewer, busy, reload }} />
                ))}
              {tab === 5 && demo && (
                <section className="panel body">
                  <h2>Website ghi nhận trong nhật ký</h2>
                  <p>
                    Ba tên miền ví dụ. Chuyển sang Thực tế để thêm website.
                  </p>
                  {d.domains
                    .filter((s) => !site || site === s)
                    .map((s) => (
                      <button
                        className="record"
                        key={s}
                        onClick={() => {
                          setSite(s);
                          jump(1);
                        }}
                      >
                        <Globe2 />
                        <b>{s}</b>
                        <div className="spacer" />
                        {number(d.sites[s] || 0)} sự kiện
                        <ArrowUpRight />
                      </button>
                    ))}
                </section>
              )}
              {tab === 6 && (
                <section className="panel body">
                  <h2>Hoạt động quản trị</h2>
                  {d.audit.map((a) => (
                    <div className="record" key={a.id}>
                      <BookOpen />
                      <div>
                        {a.detail}
                        <small>
                          {new Date(a.ts * 1000).toLocaleString("vi-VN")} ·{" "}
                          {a.actor}
                        </small>
                      </div>
                    </div>
                  ))}
                  {!d.audit.length && (
                    <Empty text="Chưa có thao tác nào trong chế độ này" />
                  )}
                </section>
              )}
              {tab === 7 && (
                <div className="settings">
                  <section className="panel body">
                    <h2>Bộ luật thực tế</h2>
                    <p>
                      {demo
                        ? "Chuyển sang Thực tế để chỉnh bộ luật."
                        : "Chặn tự động áp dụng cho IP chưa được tin cậy, trừ địa chỉ loopback. Thời hạn bắt đầu từ 15 phút, tăng gấp đôi khi tái phạm, tối đa 24 giờ. Khóa tài khoản tự động không ảnh hưởng tới IP quen thuộc của chủ tài khoản."}
                    </p>
                    <form
                      key={mode}
                      onSubmit={(e) => {
                        e.preventDefault();
                        const f = new FormData(e.currentTarget);
                        change("config", "PUT", {
                          threshold: +String(f.get("threshold")),
                          limit: +String(f.get("limit")),
                          automatic: f.has("automatic"),
                          ceiling: +String(f.get("ceiling")),
                          disabled: builtin
                            .map(([k]) => k)
                            .filter((k) => !f.has("rule-" + k)),
                        });
                      }}
                    >
                      <fieldset disabled={viewer || demo || busy}>
                        <label>
                          Số lần xác thực lỗi trong 10 phút
                          <input
                            name="threshold"
                            type="number"
                            required
                            min="2"
                            max="50"
                            defaultValue={d.config.threshold}
                          />
                        </label>
                        <label>
                          Giới hạn sự kiện mỗi IP / phút
                          <input
                            name="limit"
                            type="number"
                            required
                            min="10"
                            max="10000"
                            defaultValue={d.config.limit}
                          />
                        </label>
                        <p>
                          Một trang thật tải nhiều tệp cùng lúc. Nên đặt từ 300
                          trước khi bật chặn tự động.
                        </p>
                        <label>
                          Trần cứng mỗi IP / phút, vượt là chặn ngay
                          <input
                            name="ceiling"
                            type="number"
                            required
                            min="60"
                            max="100000"
                            defaultValue={d.config.ceiling}
                          />
                        </label>
                        <label className="check">
                          <input
                            type="checkbox"
                            name="automatic"
                            defaultChecked={d.config.automatic}
                          />{" "}
                          Tự động chặn IP và khóa tạm tài khoản
                        </label>
                        <h2>Luật có sẵn</h2>
                        <p>
                          Bỏ chọn để tắt chặn tự động của luật đó. IP quen thuộc
                          của tổ chức được nhân đôi ngưỡng đếm.
                        </p>
                        {builtin.map(([key, name, detail]) => (
                          <label className="check toggle-rule" key={key}>
                            <input
                              type="checkbox"
                              name={"rule-" + key}
                              defaultChecked={!d.config.disabled.includes(key)}
                            />
                            <span>
                              {name}
                              <small>{detail(d.config)}</small>
                            </span>
                          </label>
                        ))}
                        <button className="primary">
                          <Check />
                          Lưu thay đổi
                        </button>
                      </fieldset>
                    </form>
                  </section>
                  <section className="panel body">
                    <h2>Trạng thái dịch vụ</h2>
                    {[
                      ["Gateway", status],
                      ["Cơ sở dữ liệu", d.database],
                      ...Object.entries(d.channels).map(([k, v]) => [
                        k,
                        v ? "Đã cấu hình" : "Chưa cấu hình",
                      ]),
                    ].map(([k, v]) => (
                      <div className="record" key={k}>
                        <Server />
                        {k}
                        <div className="spacer" />
                        {v}
                      </div>
                    ))}
                    <p>
                      Cấu hình kênh cảnh báo bằng biến môi trường khi khởi động.
                    </p>
                  </section>
                </div>
              )}
            </>
          )}
        </div>
      </main>
      {(event || form || remove) && (
        <div className="modal" onClick={close}>
          <section
            role="dialog"
            aria-modal="true"
            className="panel body"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="row">
              <h2>
                {event
                  ? "Chi tiết sự kiện"
                  : form
                    ? "Thêm chính sách"
                    : "Gỡ chính sách"}
              </h2>
              <button title="Đóng" onClick={close}>
                <X />
              </button>
            </div>
            <p>{demo ? "Mô phỏng" : "Thực tế"}</p>
            {event && (
              <>
                {[
                  [
                    "Thời gian",
                    new Date(event.ts * 1000).toLocaleString("vi-VN"),
                  ],
                  ["Nguồn", event.source + " · " + event.ip],
                  ["Vị trí", country(event.country)],
                  ["Tài khoản", event.user || "—"],
                  [
                    "Tài nguyên",
                    event.method + " " + event.site + " " + event.path,
                  ],
                  ["Quyết định", names[actions.indexOf(event.action)]],
                  ["Lý do", event.reason],
                  ["Mẫu tấn công", signals[event.signal || ""] || "—"],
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
                  Tạo chính sách
                </button>
              </>
            )}
            {form && (
              <form onSubmit={submit}>
                <label>
                  Loại chính sách
                  <select
                    name="kind"
                    value={form.kind}
                    onChange={(e) =>
                      policy({ kind: e.target.value, target: "" })
                    }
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
                    onChange={(e) =>
                      policy({ ...form, target: e.target.value })
                    }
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
            )}
            {remove && (
              <>
                <p>
                  {kinds[remove.kind]} · {remove.target} · {remove.reason}
                </p>
                <button
                  className="primary"
                  disabled={busy}
                  onClick={() =>
                    change("policies/" + mode + "/" + remove.id, "DELETE")
                  }
                >
                  Xác nhận gỡ
                </button>
              </>
            )}
          </section>
        </div>
      )}
      {message && (
        <div className="toast" role="status">
          {message}
        </div>
      )}
    </div>
  );
}
function Layers() {
  return <Server size={16} />;
}
createRoot(document.getElementById("root")!).render(<LoginGate />);
