import { useState, type FormEvent } from "react";
import { ArrowUp, Pencil, Plus, ShieldCheck, Trash2, X } from "lucide-react";
import { Confirm, Dialog, Empty, Switch, useApi, type Common } from "./ui";
import { number, short } from "./visuals";
export type Site = {
  name: string;
  scheme: string;
  backend: string;
  protect: boolean;
  challenge: boolean;
  flood: boolean;
  state: { code: string };
  today: [number, number];
};
type Condition = { field: string; op: string; value: string };
type Rule = {
  id: number;
  name: string;
  site: string;
  action: string;
  when: Condition[];
  enabled: boolean;
  hits: number;
};
type Saved = { address: string; sites: Site[]; rules: Rule[] };
const states: Record<string, [string, string]> = {
  https: ["good", "Đang chạy HTTPS"],
  http: ["warn", "Đang chạy HTTP, chờ chứng chỉ"],
  dns: ["warn", "Chưa trỏ DNS về firewall"],
  conflict: ["bad", "Tên miền đã dùng ở website khác trên máy chủ"],
  error: ["bad", "nginx từ chối cấu hình"],
  waiting: ["warn", "Đang áp dụng"],
};
const actions: Record<string, string> = {
  block: "Chặn",
  allow: "Cho qua",
  challenge: "Xác minh trình duyệt",
  captcha: "Hỏi captcha",
};
const fields: Record<string, string> = {
  ip: "Địa chỉ IP",
  country: "Quốc gia",
  path: "Đường dẫn",
  query: "Tham số URL",
  agent: "User-Agent",
  referer: "Trang giới thiệu",
  method: "Phương thức",
};
const ops: Record<string, string> = {
  is: "bằng",
  not: "khác",
  has: "chứa",
  starts: "bắt đầu bằng",
  regex: "khớp biểu thức",
};
const hints: Record<string, string> = {
  ip: "203.0.113.5, 198.51.100.0/24",
  country: "VN, SG",
  path: "/admin",
  query: "debug=1",
  agent: "curl",
  referer: "example.com",
  method: "GET, POST",
};
const allowed = (field: string) =>
  ["ip", "country", "method"].includes(field)
    ? ["is", "not"]
    : Object.keys(ops);

const guards: ["flood" | "challenge" | "protect", string][] = [
  ["flood", "HTTP Flood"],
  ["challenge", "Xác minh bot"],
  ["protect", "Chống tấn công"],
];
export function Websites(p: Common & { open: (site: string) => void }) {
  const data = useApi<Saved>("sites", p.reload);
  const [form, edit] = useState<Partial<Site> | null>(null);
  const [gone, drop] = useState<Site | null>(null);
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const old = form?.name;
    const body = {
      name: old || f.get("name"),
      scheme: f.get("scheme"),
      backend: f.get("backend"),
      protect: f.has("protect"),
      challenge: f.has("challenge"),
      flood: f.has("flood"),
    };
    if (
      await p.change(
        old ? "sites/" + encodeURIComponent(old) : "sites",
        old ? "PUT" : "POST",
        body,
      )
    )
      edit(null);
  }
  return (
    <>
      <div className="lead">
        <p>
          Trỏ bản ghi A của tên miền về{" "}
          <b>{data?.address || "máy chủ firewall"}</b>. Chứng chỉ HTTPS được cấp
          tự động sau khi DNS trỏ đúng.
        </p>
        <button
          className="primary"
          disabled={p.viewer}
          onClick={() => edit({})}
        >
          <Plus />
          Thêm website
        </button>
      </div>
      <div className="sites">
        {data?.sites.map((s) => {
          const [tone, label] = states[s.state.code] || states.waiting;
          return (
            <section className="panel site" key={s.name}>
              <div className="site-head">
                <span className={"shield" + (s.protect ? "" : " off")}>
                  <ShieldCheck />
                </span>
                <div>
                  <h2>{s.name}</h2>
                  <small className={"state " + tone}>{label}</small>
                </div>
                <div className="spacer" />
                <button
                  className="box"
                  title={"Sửa " + s.name}
                  disabled={p.viewer}
                  onClick={() => edit(s)}
                >
                  <Pencil />
                </button>
                <button
                  className="box"
                  title={"Xóa " + s.name}
                  disabled={p.viewer}
                  onClick={() => drop(s)}
                >
                  <Trash2 />
                </button>
              </div>
              <div className="site-info">
                <div>
                  <small>Backend</small>
                  <code>
                    {s.scheme}://{s.backend}
                  </code>
                </div>
                <button title="Xem thống kê" onClick={() => p.open(s.name)}>
                  <small>Yêu cầu hôm nay</small>
                  <b title={number(s.today[0])}>{short(s.today[0])}</b>
                </button>
                <button title="Xem thống kê" onClick={() => p.open(s.name)}>
                  <small>Chặn hôm nay</small>
                  <b className="red" title={number(s.today[1])}>
                    {short(s.today[1])}
                  </b>
                </button>
              </div>
              <div className="site-switches">
                {guards.map(([key, name]) => (
                  <div key={key} className={s[key] ? "" : "off"}>
                    <span>{name}</span>
                    <Switch
                      on={s[key]}
                      label={`${name} cho ${s.name}`}
                      disabled={p.viewer || p.busy}
                      flip={() =>
                        p.change("sites/" + encodeURIComponent(s.name), "PUT", {
                          ...s,
                          [key]: !s[key],
                        })
                      }
                    />
                  </div>
                ))}
              </div>
            </section>
          );
        })}
      </div>
      {data && !data.sites.length && (
        <section className="panel">
          <Empty text="Chưa có website nào. Bấm Thêm website để bắt đầu." />
        </section>
      )}
      {form && (
        <Dialog
          title={form.name ? "Sửa website" : "Thêm website"}
          close={() => edit(null)}
        >
          <form onSubmit={submit}>
            <label>
              Tên miền
              <input
                name="name"
                required
                maxLength={253}
                placeholder="shop.example.com"
                defaultValue={form.name}
                disabled={!!form.name}
                autoCapitalize="none"
                spellCheck={false}
              />
            </label>
            <div className="pair">
              <label>
                Giao thức backend
                <select name="scheme" defaultValue={form.scheme || "http"}>
                  <option value="http">HTTP</option>
                  <option value="https">HTTPS</option>
                </select>
              </label>
              <label>
                IP:port backend
                <input
                  name="backend"
                  required
                  maxLength={60}
                  placeholder="203.0.113.10:80"
                  defaultValue={form.backend}
                  spellCheck={false}
                />
              </label>
            </div>
            <p>
              Backend HTTPS cần chứng chỉ hợp lệ cho đúng tên miền này. Nên chặn
              truy cập thẳng vào backend, chỉ nhận từ IP của firewall.
            </p>
            <label className="check">
              <input
                type="checkbox"
                name="protect"
                defaultChecked={form.protect ?? true}
              />{" "}
              Chống tấn công (bỏ chọn thì chỉ ghi nhận)
            </label>
            <label className="check">
              <input
                type="checkbox"
                name="flood"
                defaultChecked={form.flood ?? true}
              />{" "}
              Chống HTTP Flood theo giới hạn tần suất
            </label>
            <label className="check">
              <input
                type="checkbox"
                name="challenge"
                defaultChecked={form.challenge ?? false}
              />{" "}
              Luôn xác minh trình duyệt (chặn cả bot tìm kiếm và API)
            </label>
            <button className="primary" disabled={p.busy}>
              Lưu website
            </button>
          </form>
        </Dialog>
      )}
      {gone && (
        <Confirm
          text={`${gone.name} sẽ ngừng chạy qua firewall. Các luật riêng của website này cũng bị xóa.`}
          busy={p.busy}
          close={() => drop(null)}
          run={async () => {
            if (
              await p.change("sites/" + encodeURIComponent(gone.name), "DELETE")
            )
              drop(null);
          }}
        />
      )}
    </>
  );
}

const blank: Condition = { field: "path", op: "starts", value: "" };
export function Rules(p: Common) {
  const data = useApi<Saved>("sites", p.reload);
  const [form, edit] = useState<Partial<Rule> | null>(null);
  const [when, setWhen] = useState<Condition[]>([]);
  const [gone, drop] = useState<Rule | null>(null);
  function start(r: Partial<Rule>) {
    setWhen(r.when || [blank]);
    edit(r);
  }
  function patch(i: number, next: Partial<Condition>) {
    setWhen(
      when.map((c, j) => {
        if (i !== j) return c;
        const v = { ...c, ...next };
        return allowed(v.field).includes(v.op) ? v : { ...v, op: "is" };
      }),
    );
  }
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const body = {
      name: f.get("name"),
      site: f.get("site"),
      action: f.get("action"),
      enabled: form?.enabled ?? true,
      when,
    };
    if (
      await p.change(
        form?.id ? "rules/" + form.id : "rules",
        form?.id ? "PUT" : "POST",
        body,
      )
    )
      edit(null);
  }
  return (
    <section className="panel">
      <div className="bar">
        <h2>Luật tùy chỉnh</h2>
        <div className="spacer" />
        <button
          className="primary"
          disabled={p.viewer}
          onClick={() => start({})}
        >
          <Plus />
          Thêm luật
        </button>
      </div>
      <p className="hint">
        Xét từ trên xuống, dùng luật khớp đầu tiên. Luật cho qua bỏ qua cả nhận
        diện tấn công, giới hạn tần suất và xác minh trình duyệt. IP bị chặn ở
        mục IP và tài khoản luôn bị chặn trước.
      </p>
      <div className="scroll">
        <table>
          <thead>
            <tr>
              <th>Bật</th>
              <th>Tên luật</th>
              <th>Hành động</th>
              <th>Điều kiện</th>
              <th>Website</th>
              <th>Hôm nay</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {data?.rules.map((r, i) => (
              <tr key={r.id} className={r.enabled ? "" : "muted"}>
                <td>
                  <Switch
                    on={r.enabled}
                    label={"Bật luật " + r.name}
                    disabled={p.viewer || p.busy}
                    flip={() =>
                      p.change("rules/" + r.id, "PUT", {
                        ...r,
                        enabled: !r.enabled,
                      })
                    }
                  />
                </td>
                <td>
                  <b>{r.name}</b>
                </td>
                <td>
                  <span
                    className={
                      "tag " + (r.action === "captcha" ? "challenge" : r.action)
                    }
                  >
                    {actions[r.action]}
                  </span>
                </td>
                <td className="wrap">
                  {r.when
                    .map((c) => `${fields[c.field]} ${ops[c.op]} ${c.value}`)
                    .join(" và ")}
                </td>
                <td>{r.site || "Tất cả"}</td>
                <td>{number(r.hits)}</td>
                <td>
                  <div className="group">
                    <button
                      title={"Ưu tiên " + r.name}
                      disabled={p.viewer || p.busy || !i}
                      onClick={() => p.change(`rules/${r.id}/up`, "POST")}
                    >
                      <ArrowUp />
                    </button>
                    <button
                      title={"Sửa " + r.name}
                      disabled={p.viewer}
                      onClick={() => start(r)}
                    >
                      <Pencil />
                    </button>
                    <button
                      title={"Xóa " + r.name}
                      disabled={p.viewer}
                      onClick={() => drop(r)}
                    >
                      <Trash2 />
                    </button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {data && !data.rules.length && <Empty text="Chưa có luật nào" />}
      {form && (
        <Dialog
          title={form.id ? "Sửa luật" : "Thêm luật"}
          close={() => edit(null)}
        >
          <form onSubmit={submit}>
            <label>
              Tên luật
              <input
                name="name"
                required
                minLength={2}
                maxLength={60}
                placeholder="Chỉ văn phòng vào trang quản trị"
                defaultValue={form.name}
              />
            </label>
            <div className="pair">
              <label>
                Website
                <select name="site" defaultValue={form.site || ""}>
                  <option value="">Tất cả website</option>
                  {data?.sites.map((s) => (
                    <option key={s.name}>{s.name}</option>
                  ))}
                </select>
              </label>
              <label>
                Hành động
                <select name="action" defaultValue={form.action || "block"}>
                  {Object.entries(actions).map(([k, v]) => (
                    <option key={k} value={k}>
                      {v}
                    </option>
                  ))}
                </select>
              </label>
            </div>
            <fieldset>
              <legend>Khi thỏa tất cả điều kiện</legend>
              {when.map((c, i) => (
                <div className="condition" key={i}>
                  <select
                    aria-label="Trường"
                    value={c.field}
                    onChange={(e) => patch(i, { field: e.target.value })}
                  >
                    {Object.entries(fields).map(([k, v]) => (
                      <option key={k} value={k}>
                        {v}
                      </option>
                    ))}
                  </select>
                  <select
                    aria-label="Phép so sánh"
                    value={c.op}
                    onChange={(e) => patch(i, { op: e.target.value })}
                  >
                    {allowed(c.field).map((k) => (
                      <option key={k} value={k}>
                        {ops[k]}
                      </option>
                    ))}
                  </select>
                  <input
                    aria-label="Giá trị"
                    required
                    maxLength={500}
                    placeholder={hints[c.field]}
                    value={c.value}
                    spellCheck={false}
                    onChange={(e) => patch(i, { value: e.target.value })}
                  />
                  <button
                    type="button"
                    title="Bỏ điều kiện"
                    disabled={when.length === 1}
                    onClick={() => setWhen(when.filter((_, j) => i !== j))}
                  >
                    <X />
                  </button>
                </div>
              ))}
              {when.length < 5 && (
                <button
                  type="button"
                  className="box"
                  onClick={() => setWhen([...when, blank])}
                >
                  <Plus /> Thêm điều kiện
                </button>
              )}
            </fieldset>
            <button className="primary" disabled={p.busy}>
              Lưu luật
            </button>
          </form>
        </Dialog>
      )}
      {gone && (
        <Confirm
          text={`Xóa luật "${gone.name}"?`}
          busy={p.busy}
          close={() => drop(null)}
          run={async () => {
            if (await p.change("rules/" + gone.id, "DELETE")) drop(null);
          }}
        />
      )}
    </section>
  );
}
