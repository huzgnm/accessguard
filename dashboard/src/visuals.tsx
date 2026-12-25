import { useState } from "react";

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
  status?: number;
  action: string;
  risk: number;
  ml: number;
  reason: string;
  signal?: string;
};
export const number = (x: number) => x.toLocaleString("vi-VN");
/** 120345 becomes 120,3k, as space on the cards is short. */
export const short = (x: number) => {
  const [n, unit] =
    x >= 1e6 ? [x / 1e6, "tr"] : x >= 1e4 ? [x / 1e3, "k"] : [x, ""];
  return n.toLocaleString("vi-VN", { maximumFractionDigits: 1 }) + unit;
};
export const percent = (part: number, all: number) =>
  (all ? (100 * part) / all : 0).toLocaleString("vi-VN", {
    maximumFractionDigits: 2,
  }) + "%";
export const clock = (t: number, seconds = false) =>
  new Date(t * 1000).toLocaleTimeString("vi-VN", {
    hour: "2-digit",
    minute: "2-digit",
    second: seconds ? "2-digit" : undefined,
    hour12: false,
  });
export const stamp = (t: number) =>
  new Date(t * 1000).toLocaleString("vi-VN", { hour12: false });
export const colors = ["#3aa0f3", "#12bfae", "#ef5470", "#f0a13a"];
export const actions = ["allow", "block", "challenge"];
export const names = ["Cho phép", "Đã chặn", "Xác minh"];
const geo = new Intl.DisplayNames("vi", { type: "region" });
export const country = (cc: string) => (cc ? geo.of(cc) || cc : "Chưa định vị");
export const flag = (cc: string) =>
  cc
    ? Array.from(cc, (x) =>
        String.fromCodePoint(x.charCodeAt(0) + 127397),
      ).join("")
    : "";

/** A smooth area line without axes, for the narrow cards. */
export function Trend({ data, color }: { data: number[]; color: string }) {
  const max = Math.max(1, ...data);
  const at = data.map((v, i) => [
    (i * 300) / (data.length - 1),
    104 - (92 * v) / max,
  ]);
  const line = at
    .map(([x, y], i) => {
      if (!i) return `M${x} ${y}`;
      const [px, py] = at[i - 1];
      const m = (px + x) / 2;
      return `C${m} ${py} ${m} ${y} ${x} ${y}`;
    })
    .join("");
  const id = "t" + color.slice(1);
  return (
    <svg className="trend" viewBox="0 0 300 108" preserveAspectRatio="none">
      <defs>
        <linearGradient id={id} x2="0" y2="1">
          <stop stopColor={color} stopOpacity=".28" />
          <stop offset="1" stopColor={color} stopOpacity="0" />
        </linearGradient>
      </defs>
      {[12, 58, 104].map((y) => (
        <path key={y} d={`M0 ${y}H300`} stroke="var(--line)" />
      ))}
      <path d={line + "V108H0Z"} fill={`url(#${id})`} />
      <path
        d={line}
        fill="none"
        stroke={color}
        strokeWidth="2.4"
        strokeLinecap="round"
        vectorEffect="non-scaling-stroke"
      />
    </svg>
  );
}
export function Bars({ data }: { data: number[] }) {
  const max = Math.max(1, ...data);
  return (
    <div className="pulse">
      {data.map((v, i) => (
        <i
          key={i}
          title={number(v)}
          style={{ height: 3 + (97 * v) / max + "%" }}
        />
      ))}
    </div>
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
        <span className="meta">Yêu cầu / giây</span>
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
            {(dt > 60 ? stamp : (t: number) => clock(t, true))(data[index][0])}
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
