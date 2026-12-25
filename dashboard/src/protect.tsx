import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import {
  ArrowUp,
  Globe2,
  ListFilter,
  Pencil,
  Plus,
  Trash2,
  X,
} from "lucide-react";
type Site = {
  name: string;
  scheme: string;
  backend: string;
  protect: boolean;
  challenge: boolean;
  state: { code: string };
};
type Condition = { field: string; op: string; value: string };
type Rule = {
  id: number;
  name: string;
  site: string;
  action: string;
  when: Condition[];
  enabled: boolean;
};
type Saved = { address: string; sites: Site[]; rules: Rule[] };
export type Change = (
  path: string,
  method: string,
  body?: unknown,
) => Promise<boolean>;
type Props = {
  change: Change;
  viewer: boolean;
  busy: boolean;
  reload: number;
  counts: Record<string, number>;
  open: (site: string) => void;
};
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
  path: "/admin",
  query: "debug=1",
  agent: "curl",
  referer: "example.com",
  method: "GET, POST",
};
const allowed = (field: string) =>
  ["ip", "method"].includes(field) ? ["is", "not"] : Object.keys(ops);

function useSaved(reload: number) {
  const [data, set] = useState<Saved | null>(null);
  useEffect(() => {
    let alive = true,
      timer = 0;
    async function get() {
      try {
        const r = await fetch("/api/sites");
        if (r.ok && alive) set(await r.json());
      } catch {
        // The main view already reports a lost connection.
      }
      if (alive) timer = window.setTimeout(get, 5000);
    }
    get();
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [reload]);
  return data;
}
function Dialog({
  title,
  close,
  children,
}: {
  title: string;
  close: () => void;
  children: ReactNode;
}) {
  useEffect(() => {
    const key = (e: KeyboardEvent) => e.key === "Escape" && close();
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  });
  return (
    <div className="modal">
      <section
        role="dialog"
        aria-modal="true"
        aria-label={title}
        className="panel body wide"
      >
        <div className="row">
          <h2>{title}</h2>
          <button title="Đóng" onClick={close}>
            <X />
          </button>
        </div>
        {children}
      </section>
    </div>
  );
}
function Confirm({
  text,
  busy,
  close,
  run,
}: {
  text: string;
  busy: boolean;
  close: () => void;
  run: () => void;
}) {
  return (
    <Dialog title="Xác nhận xóa" close={close}>
      <p>{text}</p>
      <button className="primary" disabled={busy} onClick={run}>
        <Trash2 /> Xóa
      </button>
    </Dialog>
  );
}

export function Websites(p: Props) {
  const data = useSaved(p.reload);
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
    <section className="panel body">
      <div className="row">
        <h2>Website được bảo vệ</h2>
        <button
          className="primary"
          disabled={p.viewer}
          onClick={() => edit({})}
        >
          <Plus />
          Thêm website
        </button>
      </div>
      <p>
        Trỏ bản ghi A của tên miền về{" "}
        <b>{data?.address || "máy chủ firewall"}</b>. Firewall lọc truy cập rồi
        chuyển tới IP:port của backend. Chứng chỉ HTTPS được cấp tự động sau khi
        DNS đã trỏ đúng.
      </p>
      {data?.sites.map((s) => {
        const [tone, label] = states[s.state.code] || states.waiting;
        return (
          <div className="record" key={s.name}>
            <Globe2 />
            <div>
              <b>{s.name}</b>
              <small>
                {s.scheme}://{s.backend} · {s.protect ? "Chặn" : "Chỉ ghi nhận"}{" "}
                mẫu tấn công
                {s.challenge && " · Xác minh trình duyệt"}
              </small>
              <small className={"state " + tone}>{label}</small>
            </div>
            <div className="spacer" />
            <button className="box" onClick={() => p.open(s.name)}>
              {(p.counts[s.name] || 0).toLocaleString("vi-VN")} sự kiện
            </button>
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
        );
      })}
      {data && !data.sites.length && (
        <p>Chưa có website nào. Bấm Thêm website để bắt đầu.</p>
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
              Backend HTTPS cần chứng chỉ hợp lệ cho đúng tên miền này. Nên
              chặn truy cập thẳng vào backend, chỉ nhận từ IP của firewall.
            </p>
            <label className="check">
              <input
                type="checkbox"
                name="protect"
                defaultChecked={form.protect ?? true}
              />{" "}
              Chặn ngay SQL Injection, XSS và path traversal trong URL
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
              await p.change(
                "sites/" + encodeURIComponent(gone.name),
                "DELETE",
              )
            )
              drop(null);
          }}
        />
      )}
    </section>
  );
}

const blank: Condition = { field: "path", op: "starts", value: "" };
export function Rules(p: Omit<Props, "counts" | "open">) {
  const data = useSaved(p.reload);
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
    <section className="panel body">
      <div className="row">
        <h2>Luật tùy chỉnh</h2>
        <button
          className="primary"
          disabled={p.viewer}
          onClick={() => start({})}
        >
          <Plus />
          Thêm luật
        </button>
      </div>
      <p>
        Gateway xét từ trên xuống và dùng luật khớp đầu tiên. IP đang bị chặn ở
        mục Chính sách luôn bị chặn trước. Luật cho qua bỏ qua bước chặn mẫu tấn
        công và xác minh trình duyệt.
      </p>
      {data?.rules.map((r, i) => (
        <div className={"record" + (r.enabled ? "" : " muted")} key={r.id}>
          <ListFilter />
          <div>
            <b>
              {i + 1}. {r.name}
            </b>
            <small>
              {r.when
                .map((c) => `${fields[c.field]} ${ops[c.op]} ${c.value}`)
                .join(" và ")}
            </small>
            <small
              className={
                "state " +
                (r.action === "block"
                  ? "bad"
                  : r.action === "allow"
                    ? "good"
                    : "warn")
              }
            >
              {actions[r.action]} · {r.site || "Tất cả website"}
              {!r.enabled && " · Đang tắt"}
            </small>
          </div>
          <div className="spacer" />
          <button
            className="box"
            title={"Ưu tiên " + r.name}
            disabled={p.viewer || p.busy || !i}
            onClick={() => p.change(`rules/${r.id}/up`, "POST")}
          >
            <ArrowUp />
          </button>
          <button
            className="box"
            disabled={p.viewer || p.busy}
            onClick={() =>
              p.change("rules/" + r.id, "PUT", { ...r, enabled: !r.enabled })
            }
          >
            {r.enabled ? "Tắt" : "Bật"}
          </button>
          <button
            className="box"
            title={"Sửa " + r.name}
            disabled={p.viewer}
            onClick={() => start(r)}
          >
            <Pencil />
          </button>
          <button
            className="box"
            title={"Xóa " + r.name}
            disabled={p.viewer}
            onClick={() => drop(r)}
          >
            <Trash2 />
          </button>
        </div>
      ))}
      {data && !data.rules.length && <p>Chưa có luật nào.</p>}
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
