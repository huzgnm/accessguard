import { useEffect, useRef, useState } from "react";
import { feature } from "topojson-client";
import {
  geoCentroid,
  geoDistance,
  geoGraticule10,
  geoNaturalEarth1,
  geoOrthographic,
  geoPath,
} from "d3-geo";
import atlas from "world-atlas/countries-110m.json";
import type { Topology } from "topojson-specification";
import { country, flag, number, short } from "./visuals";
import { Empty, Tabs } from "./ui";

const topo = atlas as unknown as Topology;
const shapes = (
  feature(topo, topo.objects.countries) as unknown as GeoJSON.FeatureCollection<
    GeoJSON.Geometry,
    { name: string }
  >
).features;

// The atlas has English names only, so look the codes up through the browser.
const codes: Record<string, string> = {
  "W. Sahara": "EH",
  "United States of America": "US",
  "Dem. Rep. Congo": "CD",
  "Dominican Rep.": "DO",
  "Falkland Is.": "FK",
  "Côte d'Ivoire": "CI",
  "Central African Rep.": "CF",
  Congo: "CG",
  "Eq. Guinea": "GQ",
  eSwatini: "SZ",
  Palestine: "PS",
  Myanmar: "MM",
  Turkey: "TR",
  "Solomon Is.": "SB",
  "Bosnia and Herz.": "BA",
  Macedonia: "MK",
  "Trinidad and Tobago": "TT",
  "S. Sudan": "SS",
};
const english = new Intl.DisplayNames("en", { type: "region" });
for (let i = 65; i < 91; i++)
  for (let j = 65; j < 91; j++) {
    const code = String.fromCharCode(i, j);
    const name = english.of(code) || code;
    // A retired code such as VD (North Vietnam) reads as the current VN.
    if (name !== code) codes[name] ??= new Intl.Locale("und-" + code).region!;
  }
// Small places are missing from the atlas. Large ones look better off their centroid.
const centers: Record<string, [number, number]> = {
  SG: [103.8, 1.35],
  HK: [114.2, 22.3],
  MO: [113.5, 22.2],
  MT: [14.4, 35.9],
  BH: [50.5, 26],
  MU: [57.5, -20.2],
  SC: [55.5, -4.6],
  US: [-98, 38],
  FR: [2, 46],
  RU: [60, 57],
  VN: [106, 16],
};
for (const shape of shapes) {
  const code = codes[shape.properties.name];
  if (code) centers[code] ??= geoCentroid(shape);
}

type Counts = Record<string, number>;
export function Geo({
  origins,
  blocked,
  light,
  located,
}: {
  origins: Counts;
  blocked: Counts;
  light: boolean;
  located: boolean;
}) {
  const [flat, setFlat] = useState(localStorage.getItem("map") === "2d");
  const [bad, setBad] = useState(false);
  const counts = bad ? blocked : origins;
  const list = Object.entries(counts)
    .filter(([, n]) => n)
    .sort((a, b) => b[1] - a[1]);
  return (
    <section className="panel geo">
      <div className="geo-head">
        <h2>Vị trí truy cập</h2>
        <div className="spacer" />
        <Tabs
          small
          value={flat ? "2d" : "3d"}
          items={{ "3d": "3D", "2d": "2D" }}
          set={(v) => {
            localStorage.setItem("map", v);
            setFlat(v === "2d");
          }}
        />
        <Tabs
          small
          value={bad ? "bad" : "all"}
          items={{ all: "Yêu cầu", bad: "Đã chặn" }}
          set={(v) => setBad(v === "bad")}
        />
      </div>
      <div className="geo-body">
        <Planet counts={counts} flat={flat} bad={bad} light={light} />
        <div className="ranks">
          {list.slice(0, 9).map(([cc, n]) => (
            <div key={cc}>
              <span>
                {flag(cc)} {country(cc)}
              </span>
              <b title={number(n)}>{short(n)}</b>
              <div className={"rail" + (bad ? " bad" : "")}>
                <i
                  style={{ width: Math.max(2, (100 * n) / list[0][1]) + "%" }}
                />
              </div>
            </div>
          ))}
          {!list.length && (
            <Empty
              text={
                located
                  ? bad
                    ? "Chưa có lượt chặn"
                    : "Chưa có truy cập"
                  : "Chưa cài dữ liệu định vị IP"
              }
            />
          )}
        </div>
      </div>
    </section>
  );
}

const grid = geoGraticule10();
function Planet({
  counts,
  flat,
  bad,
  light,
}: {
  counts: Counts;
  flat: boolean;
  bad: boolean;
  light: boolean;
}) {
  const ref = useRef<HTMLCanvasElement>(null);
  // Vietnam faces the reader first.
  const turn = useRef<[number, number]>([-100, -14]);
  const drag = useRef(false);
  const latest = useRef(counts);
  latest.current = counts;
  useEffect(() => {
    const canvas = ref.current!;
    const ctx = canvas.getContext("2d")!;
    const calm = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const tone = bad ? [239, 84, 112] : [18, 178, 166];
    const paint = (a: number) => `rgba(${tone.join()},${a})`;
    const land = light ? "#d3e7e7" : "#24424c";
    const edge = light ? "#ffffff" : "#122831";
    let frame = 0,
      before = 0;
    function draw(time: number) {
      frame = requestAnimationFrame(draw);
      if (time - before < 32) return;
      const passed = Math.min(100, time - before);
      before = time;
      const w = canvas.clientWidth,
        h = canvas.clientHeight,
        ratio = Math.min(2, window.devicePixelRatio || 1);
      if (!w || !h) return;
      if (canvas.width !== Math.round(w * ratio)) canvas.width = w * ratio;
      if (canvas.height !== Math.round(h * ratio)) canvas.height = h * ratio;
      ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
      ctx.clearRect(0, 0, w, h);
      if (!flat && !calm && !drag.current) turn.current[0] += passed * 0.005;
      const r = Math.min(w, h) / 2 - 26;
      const project = flat
        ? geoNaturalEarth1().fitExtent(
            [
              [8, 8],
              [w - 8, h - 8],
            ],
            { type: "Sphere" },
          )
        : geoOrthographic()
            .scale(r)
            .translate([w / 2, h / 2])
            .rotate(turn.current)
            .clipAngle(90);
      const path = geoPath(project, ctx);
      if (!flat) {
        for (const [grow, alpha] of [
          [24, 0.35],
          [12, 0.6],
        ]) {
          ctx.beginPath();
          ctx.arc(w / 2, h / 2, r + grow, 0, 7);
          ctx.strokeStyle = light
            ? `rgba(208,226,229,${alpha})`
            : `rgba(48,84,94,${alpha})`;
          ctx.stroke();
        }
        const sea = ctx.createRadialGradient(
          w / 2 - r / 3,
          h / 2 - r / 2.4,
          r / 9,
          w / 2,
          h / 2,
          r,
        );
        sea.addColorStop(0, light ? "#c9f3ee" : "#1d5c63");
        sea.addColorStop(1, light ? "#6cc3cd" : "#0d2f3b");
        ctx.beginPath();
        path({ type: "Sphere" });
        ctx.fillStyle = sea;
        ctx.fill();
        ctx.beginPath();
        path(grid);
        ctx.strokeStyle = light ? "#ffffff30" : "#ffffff0d";
        ctx.lineWidth = 0.6;
        ctx.stroke();
      }
      const found = latest.current;
      const max = Math.max(1, ...Object.values(found));
      ctx.lineWidth = 0.6;
      ctx.strokeStyle = flat ? edge : light ? "#ffffffa0" : "#0d2f3b";
      for (const shape of shapes) {
        if (flat && shape.properties.name === "Antarctica") continue;
        const n = found[codes[shape.properties.name]] || 0;
        ctx.beginPath();
        path(shape);
        ctx.fillStyle = flat ? land : light ? "#f4fdfcd0" : "#3b7580";
        ctx.fill();
        if (n) {
          ctx.fillStyle = paint(0.45 + 0.5 * Math.sqrt(n / max));
          ctx.fill();
        }
        ctx.stroke();
      }
      const middle: [number, number] = [-turn.current[0], -turn.current[1]];
      Object.entries(found)
        .filter(([, n]) => n)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 12)
        .forEach(([code], i) => {
          const place = centers[code];
          if (!place || (!flat && geoDistance(place, middle) > 1.45)) return;
          const at = project(place);
          if (!at) return;
          const phase = calm ? 0.4 : (time / 1800 + i * 0.23) % 1;
          ctx.beginPath();
          ctx.arc(at[0], at[1], 3 + 11 * phase, 0, 7);
          ctx.strokeStyle = paint(0.8 * (1 - phase));
          ctx.lineWidth = 1.4;
          ctx.stroke();
          ctx.beginPath();
          ctx.arc(at[0], at[1], 3, 0, 7);
          ctx.fillStyle = bad ? "#c92748" : "#04786f";
          ctx.fill();
          ctx.strokeStyle = "#fff";
          ctx.lineWidth = 1.2;
          ctx.stroke();
        });
    }
    frame = requestAnimationFrame(draw);
    return () => cancelAnimationFrame(frame);
  }, [flat, bad, light]);
  return (
    <canvas
      ref={ref}
      className={flat ? "planet" : "planet round"}
      role="img"
      aria-label="Bản đồ các quốc gia có truy cập"
      onPointerDown={(e) => {
        if (flat) return;
        drag.current = true;
        e.currentTarget.setPointerCapture(e.pointerId);
      }}
      onPointerMove={(e) => {
        if (!drag.current) return;
        const [x, y] = turn.current;
        turn.current = [
          x + e.movementX * 0.35,
          Math.max(-60, Math.min(60, y - e.movementY * 0.35)),
        ];
      }}
      onPointerUp={() => (drag.current = false)}
      onPointerCancel={() => (drag.current = false)}
    />
  );
}
