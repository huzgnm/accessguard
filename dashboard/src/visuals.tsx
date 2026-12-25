import { useRef, useState, useEffect } from "react";
import { feature } from "topojson-client";
import { geoEquirectangular, geoPath } from "d3-geo";
import atlas from "world-atlas/countries-110m.json";
import type { Topology } from "topojson-specification";
import { Maximize2, Minimize2, Pause, Play, MapPin, Radio } from "lucide-react";

export type Row = {
  id: string | number;
  ts: number;
  ip: string;
  country: string;
  source: string;
  site: string;
  user: string;
  path: string;
  method: string;
  action: string;
  risk: number;
  ml: number;
  reason: string;
  signal?: string;
};
export const number = (x: number) => x.toLocaleString("vi-VN");
export const clock = (t: number, seconds = false) =>
  new Date(t * 1000).toLocaleTimeString("vi-VN", {
    hour: "2-digit",
    minute: "2-digit",
    second: seconds ? "2-digit" : undefined,
    hour12: false,
  });
export const colors = ["#55b4ff", "#3bdfbb", "#ff647d", "#ffba61"];
export const actions = ["allow", "block", "challenge"];
export const names = ["Cho phép", "Đã chặn", "Xác minh"];
const geo = new Intl.DisplayNames("vi", { type: "region" });
export const country = (cc: string) => (cc ? geo.of(cc) || cc : "Chưa định vị");
const coords: Record<string, [number, number]> = {
  US: [-98, 38],
  CN: [114, 35],
  DE: [10, 51],
  JP: [139, 36],
  SG: [103, 1],
  BR: [-47, -20],
  GB: [-2, 54],
  AU: [150, -33],
  IN: [78, 22],
  FR: [2, 46],
  ZA: [28, -26],
  KR: [127, 37],
  CA: [-113, 54],
  ID: [111, -7],
  AE: [54, 24],
  NL: [5, 52],
  VN: [106, 11],
  TH: [100, 14],
  RU: [60, 57],
  HK: [114, 22],
  PL: [19, 52],
  MX: [-99, 19],
  TW: [121, 24],
  ES: [-3, 40],
};
const topo = atlas as unknown as Topology;
const shapes = feature(
  topo,
  topo.objects.countries,
) as unknown as GeoJSON.FeatureCollection;
const project = geoEquirectangular().scale(142).translate([445, 211]);
const path = geoPath(project);
const land = shapes.features
  .filter((x) => String(x.id) !== "010")
  .map((x) => path(x))
  .join(" ");
const [hx, hy] = project([105.85, 21.03])!;
const width = 890;
export function World({
  items,
  demo,
  paused,
  setPaused,
}: {
  items: Row[];
  demo: boolean;
  paused: boolean;
  setPaused: (v: boolean) => void;
}) {
  const [big, setBig] = useState(false),
    [focus, setFocus] = useState(""),
    [zoom, setZoom] = useState(1);
  const ref = useRef<SVGSVGElement>(null);
  useEffect(() => {
    const f = (e: KeyboardEvent) => {
      if (e.key === "Escape") setBig(false);
    };
    window.addEventListener("keydown", f);
    return () => window.removeEventListener("keydown", f);
  }, []);
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  useEffect(() => {
    if (paused || reduced) ref.current?.pauseAnimations();
    else ref.current?.unpauseAnimations();
  }, [paused, reduced]);
  const flights = [
    ...new Set(items.map((e) => e.country).filter((c) => coords[c])),
  ]
    .slice(0, 15)
    .map((cc) => items.find((e) => e.country === cc)!);
  return (
    <section className={"panel world" + (big ? " big" : "")}>
      <div className="panel-head">
        <h2>Bản đồ lưu lượng</h2>
        <span className="live">
          <i />
          {paused ? "Đã dừng" : demo ? "Mô phỏng" : "Trực tiếp"}
        </span>
        <div className="spacer" />
        <button
          title={paused ? "Tiếp tục" : "Tạm dừng"}
          onClick={() => setPaused(!paused)}
        >
          {paused ? <Play /> : <Pause />}
        </button>
        <button
          title={big ? "Thu nhỏ" : "Toàn màn hình"}
          onClick={() => setBig(!big)}
        >
          {big ? <Minimize2 /> : <Maximize2 />}
        </button>
      </div>
      <div className="stage">
        <svg
          className="earth"
          ref={ref}
          viewBox="0 0 890 370"
          role="img"
          aria-label="Luồng truy cập theo quốc gia đến nút minh họa"
        >
          <defs>
            <pattern
              id="graticule"
              width="46"
              height="46"
              patternUnits="userSpaceOnUse"
            >
              <path
                d="M46 0H0V46"
                stroke="var(--grid)"
                strokeWidth=".75"
                fill="none"
              />
            </pattern>
            <pattern
              id="dots"
              width="4.1"
              height="4.1"
              patternUnits="userSpaceOnUse"
            >
              <circle cx="2" cy="2" r="1.38" fill="var(--land)" />
            </pattern>
            <filter id="bloom" x="-250%" width="600%" y="-250%" height="600%">
              <feGaussianBlur stdDeviation="3.1" />
            </filter>
            <radialGradient id="center">
              <stop stopColor="#31eaba" stopOpacity=".18" />
              <stop offset="1" stopColor="#31eaba" stopOpacity="0" />
            </radialGradient>
          </defs>
          <rect width={width} height="370" fill="url(#graticule)" />
          <g
            transform={
              "translate(" +
              (1 - zoom) * 610 +
              " " +
              (1 - zoom) * 178 +
              ") scale(" +
              zoom +
              ")"
            }
          >
            <path
              d={land}
              fill="var(--continent)"
              stroke="var(--shore)"
              strokeWidth=".45"
            />
            <path d={land} fill="url(#dots)" />
            <circle cx={hx} cy={hy} r="109" fill="url(#center)" />
            {[24, 42, 62].map((r) => (
              <circle
                key={r}
                cx={hx}
                cy={hy}
                r={r}
                fill="none"
                stroke="#48fccc"
                strokeOpacity=".17"
                strokeDasharray="3 5"
              />
            ))}
            {flights.map((e) => {
              const [x, y] = project(coords[e.country])!,
                col = colors[actions.indexOf(e.action) + 1],
                a = Math.abs(hx - x),
                b = (x + hx) / 2;
              const d =
                "M" +
                x +
                " " +
                y +
                " Q" +
                (b + (y > hy ? 25 : -6)) +
                " " +
                (Math.min(y, hy) - Math.min(126, 24 + a * 0.23)) +
                " " +
                hx +
                " " +
                hy;
              const t = 1.35 + a / 280 + (x % 5) * 0.11;
              return (
                <g
                  key={e.country}
                  opacity={!focus || e.country === focus ? 1 : 0.18}
                  onMouseEnter={() => setFocus(e.country)}
                  onMouseLeave={() => setFocus("")}
                >
                  <title>
                    {country(e.country) +
                      " · " +
                      e.ip +
                      " · " +
                      names[actions.indexOf(e.action)]}
                  </title>
                  <path
                    d={d}
                    fill="none"
                    stroke={col}
                    strokeWidth={focus === e.country ? 2 : 1.15}
                    opacity=".56"
                  />
                  <path
                    d={d}
                    fill="none"
                    stroke={col}
                    strokeWidth="2.1"
                    strokeLinecap="round"
                    pathLength="100"
                    strokeDasharray="6 94"
                  >
                    <animate
                      attributeName="stroke-dashoffset"
                      from="6"
                      to="-94"
                      dur={t + "s"}
                      begin={(-x % 4) + "s"}
                      repeatCount="indefinite"
                    />
                  </path>
                  <g>
                    <animateMotion
                      path={d}
                      dur={t + "s"}
                      begin={(-x % 4) + "s"}
                      repeatCount="indefinite"
                    />
                    <circle r="5" fill={col} filter="url(#bloom)" />
                    <circle r="1.9" fill="#fff" />
                  </g>
                  <circle cx={x} cy={y} r="8" fill={col} opacity=".18" />
                  <circle
                    cx={x}
                    cy={y}
                    r="3.2"
                    stroke={col}
                    strokeWidth="1.3"
                    fill="var(--surface)"
                  />
                  <circle cx={x} cy={y} r="1.6" fill={col} />
                </g>
              );
            })}
            <circle
              cx={hx}
              cy={hy}
              r="11"
              stroke="#44f4cd"
              fill="#042a26"
              strokeWidth="1.5"
            />
            <circle cx={hx} cy={hy} r="5" fill="#50ffcf" />
            <circle cx={hx} cy={hy} r="11" fill="none" stroke="#48e8cc">
              <animate
                attributeName="r"
                values="11;31"
                dur="2.2s"
                repeatCount="indefinite"
              />
              <animate
                attributeName="opacity"
                values="1;0"
                dur="2.2s"
                repeatCount="indefinite"
              />
            </circle>
            <g transform={"translate(" + (hx + 15) + " " + (hy + 10) + ")"}>
              <rect
                width="68"
                height="24"
                rx="5"
                fill="#0a2928"
                stroke="#247865"
              />
              <text
                x="34"
                y="16"
                textAnchor="middle"
                fill="#6dfbd5"
                fontWeight="650"
                fontSize="12"
              >
                {demo ? "Hà Nội" : "Proxy"}
              </text>
            </g>
          </g>
        </svg>
        {!flights.length && (
          <div className="no-geo">
            <MapPin />
            Chưa có log kèm mã quốc gia
          </div>
        )}
        <div className="zoom">
          <button
            title="Phóng to"
            disabled={zoom >= 1.8}
            onClick={() => setZoom(Math.min(1.8, zoom + 0.4))}
          >
            +
          </button>
          <button
            title="Thu nhỏ bản đồ"
            disabled={zoom <= 1}
            onClick={() => setZoom(Math.max(1, zoom - 0.4))}
          >
            −
          </button>
        </div>
      </div>
      <footer>
        <div className="legend">
          {[0, 2, 1].map((i) => (
            <span key={i}>
              <i style={{ background: colors[i + 1] }} />
              {names[i]}
            </span>
          ))}
        </div>
        <span className="map-info">
          <Radio size={14} />
          {focus ? country(focus) : flights.length + " điểm nguồn"}
        </span>
      </footer>
    </section>
  );
}
export function Spark({ data, color }: { data: number[]; color: string }) {
  const min = Math.min(...data),
    max = Math.max(...data),
    id = "s" + color.slice(1);
  const line = data
    .map(
      (v, i) =>
        (i ? "L" : "M") +
        i * 3 +
        " " +
        (35 - (29 * (v - min)) / Math.max(1, max - min)),
    )
    .join(" ");
  return (
    <svg className="spark" viewBox="0 0 177 40" preserveAspectRatio="none">
      <defs>
        <linearGradient id={id} x2="0" y2="1">
          <stop stopColor={color} stopOpacity=".25" />
          <stop offset="1" stopColor={color} stopOpacity="0" />
        </linearGradient>
      </defs>
      <path d={line + " L177 40 H0Z"} fill={"url(#" + id + ")"} />
      <path
        d={line}
        stroke={color}
        strokeWidth="1.35"
        vectorEffect="non-scaling-stroke"
        fill="none"
        strokeLinejoin="round"
      />
    </svg>
  );
}
export function Chart({ data }: { data: number[][] }) {
  const [index, setIndex] = useState(-1),
    [hide, setHide] = useState<number[]>([]);
  const dt = data[1][0] - data[0][0];
  const max = Math.max(
    1,
    ...data.flatMap((p) =>
      p.slice(1).map((v, i) => (hide.includes(i) ? 0 : v / dt)),
    ),
  );
  const unit = Math.pow(10, Math.floor(Math.log10(max))) / 2;
  const peak = Math.ceil(max / unit) * unit;
  const y = (v: number) => 164 - (156 * v) / dt / peak;
  return (
    <section className="panel chart">
      <div className="panel-head">
        <h2>Phân tích lưu lượng</h2>
        <span className="meta">Sự kiện / giây</span>
        <div className="spacer" />
        <div className="legend">
          {names.map((n, i) => (
            <button
              className={hide.includes(i) ? "faded" : ""}
              key={n}
              onClick={() =>
                setHide(
                  hide.includes(i) ? hide.filter((v) => v !== i) : [...hide, i],
                )
              }
            >
              <i style={{ background: colors[i + 1] }} />
              {n}
            </button>
          ))}
        </div>
      </div>
      <div className="plot">
        <div className="ticks">
          {[4, 3, 2, 1, 0].map((j) => (
            <span key={j}>{+((peak * j) / 4).toFixed(2)}</span>
          ))}
        </div>
        <svg
          viewBox="0 0 885 170"
          preserveAspectRatio="none"
          onPointerMove={(e) => {
            const b = e.currentTarget.getBoundingClientRect();
            setIndex(
              Math.min(
                59,
                Math.max(0, Math.round(((e.clientX - b.left) / b.width) * 59)),
              ),
            );
          }}
          onPointerLeave={() => setIndex(-1)}
        >
          {[0, 1, 2, 3, 4].map((i) => (
            <path
              key={i}
              d={"M0 " + (8 + 39 * i) + "h885"}
              stroke="var(--line)"
              strokeDasharray="3 4"
            />
          ))}
          {[0, 1, 2].map((j) => {
            const col = colors[j + 1],
              coords = data.map((p, i) => [i * 15, y(p[j + 1])]),
              line = coords
                .map(([x, v], i) =>
                  i
                    ? "C" +
                      (x - 7) +
                      " " +
                      coords[i - 1][1] +
                      " " +
                      (x - 8) +
                      " " +
                      v +
                      " " +
                      x +
                      " " +
                      v
                    : "M0 " + v,
                )
                .join(" ");
            return hide.includes(j) ? null : (
              <g key={j}>
                <defs>
                  <linearGradient id={"fill" + j} x2="0" y2="1">
                    <stop stopColor={col} stopOpacity=".2" />
                    <stop offset="1" stopColor={col} stopOpacity="0" />
                  </linearGradient>
                </defs>
                <path d={line + "V164H0Z"} fill={"url(#fill" + j + ")"} />
                <path
                  d={line}
                  stroke={col}
                  strokeWidth="1.9"
                  fill="none"
                  vectorEffect="non-scaling-stroke"
                />
              </g>
            );
          })}
          {index >= 0 && (
            <path
              d={"M" + index * 15 + " 0v164"}
              stroke="var(--muted)"
              strokeDasharray="3 3"
            />
          )}
        </svg>
        <div className="xaxis">
          {[0, 10, 20, 30, 40, 50, 59].map((i) => (
            <span key={i}>{clock(data[i][0], dt === 5)}</span>
          ))}
        </div>
        {index >= 0 && (
          <div
            className="tip"
            style={{ left: Math.min((index / 59) * 90, 72) + "%" }}
          >
            {clock(data[index][0], true)}
            {names.map((n, j) => (
              <div key={n} style={{ color: colors[j + 1] }}>
                {n} · {+(data[index][j + 1] / dt).toFixed(2)}
              </div>
            ))}
          </div>
        )}
      </div>
    </section>
  );
}

export function NetworkFlow({
  items,
  paused,
  setPaused,
  gateway,
  online,
}: {
  items: Row[];
  paused: boolean;
  setPaused: (v: boolean) => void;
  gateway: boolean;
  online: boolean;
}) {
  const [big, expand] = useState(false);
  const ref = useRef<SVGSVGElement>(null);
  const volume = items.filter((e) => e.source === "proxy").length;
  const allowed = items.filter(
    (e) => e.source === "proxy" && e.action === "allow",
  ).length;
  const app = items.filter((e) => e.source === "app").length;
  const last = items.find((e) => e.source === "proxy");
  const moving =
    !!last && Date.now() / 1000 - last.ts < 12 && online && gateway;
  useEffect(() => {
    if (paused || window.matchMedia("(prefers-reduced-motion: reduce)").matches)
      ref.current?.pauseAnimations();
    else ref.current?.unpauseAnimations();
  }, [paused]);
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape") expand(false);
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, []);
  return (
    <section className={"panel world" + (big ? " big" : "")}>
      <div className="panel-head">
        <h2>Luồng truy cập nội bộ</h2>
        <span className="live">
          <i />
          {paused ? "Tạm dừng" : "SSH"}
        </span>
        <div className="spacer" />
        <button
          title={paused ? "Tiếp tục" : "Tạm dừng"}
          onClick={() => setPaused(!paused)}
        >
          {paused ? <Play /> : <Pause />}
        </button>
        <button
          title={big ? "Thu nhỏ" : "Toàn màn hình"}
          onClick={() => expand(!big)}
        >
          {big ? <Minimize2 /> : <Maximize2 />}
        </button>
      </div>
      <div className="stage">
        <svg
          ref={ref}
          className="earth"
          viewBox="0 0 800 290"
          role="img"
          aria-label="Trình duyệt qua SSH tới AccessGuard và cổng nhân viên"
        >
          <defs>
            <pattern
              id="mesh"
              width="17"
              height="17"
              patternUnits="userSpaceOnUse"
            >
              <circle r="1" cx="2" cy="2" fill="var(--land)" opacity=".46" />
            </pattern>
            <radialGradient id="glow">
              <stop stopColor="#37dfbd" stopOpacity=".16" />
              <stop offset="1" stopColor="#37dfbd" stopOpacity="0" />
            </radialGradient>
          </defs>
          <rect width="800" height="290" fill="url(#mesh)" />
          <circle cx="400" cy="134" r="140" fill="url(#glow)" />
          {[0, 1].map((i) => {
            const a = 145 + 285 * i,
              b = 365 + 285 * i,
              col = i ? "#47e3bd" : "#5ab8ff";
            return (
              <g key={i}>
                <text
                  x={(a + b) / 2}
                  y="101"
                  textAnchor="middle"
                  fontSize="13"
                  fill="var(--muted)"
                >
                  {i ? "Đường hầm SSH" : "HTTPS"}
                </text>
                {[-1, 1].map((dir) => {
                  const y = 132 + dir * 9,
                    d =
                      "M" +
                      (dir === 1 ? b : a) +
                      " " +
                      y +
                      " H" +
                      (dir === 1 ? a : b);
                  return (
                    <g key={dir}>
                      <path
                        d={d}
                        fill="none"
                        stroke={col}
                        strokeOpacity=".4"
                        strokeDasharray="5 4"
                        strokeWidth="1.5"
                      />
                      {moving && (!i || last?.action === "allow") && (
                        <g>
                          <animateMotion
                            path={d}
                            dur={i ? "1.5s" : "1.2s"}
                            repeatCount="indefinite"
                          />
                          <circle r="9" fill={col} opacity=".16" />
                          <circle r="3.4" fill={col} />
                        </g>
                      )}
                    </g>
                  );
                })}
                <text
                  x={(a + b) / 2}
                  y="174"
                  textAnchor="middle"
                  fontSize="13"
                  fill="var(--soft)"
                >
                  {i
                    ? number(allowed) + " chuyển tiếp"
                    : number(volume) + " lượt vào"}
                </text>
              </g>
            );
          })}
          {["Trình duyệt", "AccessGuard", "Cổng nhân viên"].map((n, i) => {
            const col =
              i === 0
                ? "#5cbaff"
                : (i === 1 ? gateway : online)
                  ? "#46e4bd"
                  : "#ffac65";
            return (
              <g key={n} transform={"translate(" + (115 + i * 285) + " 132)"}>
                <circle r="47" fill={col} opacity=".07" />
                <circle
                  r="38"
                  stroke={col}
                  fill="var(--surface)"
                  strokeWidth="1.6"
                />
                {i === 1 ? (
                  <image
                    href="/shield.svg"
                    x="-19"
                    y="-21"
                    width="38"
                    height="42"
                  />
                ) : (
                  <g
                    stroke={col}
                    fill="none"
                    strokeWidth="2.2"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  >
                    {i === 0 ? (
                      <path d="M-17 -12H17V9H-17Z M0 9V15 M-8 15H8" />
                    ) : (
                      <path d="M-16 -15H16V-3H-16Z M-16 3H16V15H-16Z M-10 -9H-6 M-10 9H-6" />
                    )}
                  </g>
                )}
                <text
                  y="73"
                  fontSize="17"
                  fill="var(--text)"
                  fontWeight="650"
                  textAnchor="middle"
                >
                  {n}
                </text>
                <text
                  y="96"
                  fontSize="13"
                  fill="var(--muted)"
                  textAnchor="middle"
                >
                  {i === 0
                    ? "Truy cập riêng"
                    : i === 1
                      ? gateway
                        ? "Proxy trực tuyến"
                        : "Proxy ngoại tuyến"
                      : online
                        ? "Ứng dụng trực tuyến"
                        : "Chưa kết nối"}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
      <footer>
        <span>
          {last
            ? "Yêu cầu cuối · " + clock(last.ts, true)
            : "Đang chờ truy cập"}
        </span>
        <span>
          {app} sự kiện ứng dụng / {items.length} gần nhất
        </span>
      </footer>
    </section>
  );
}
