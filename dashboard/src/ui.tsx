import { useEffect, useState, type ReactNode } from "react";
import { Inbox, Trash2, X } from "lucide-react";

export type Change = (
  path: string,
  method: string,
  body?: unknown,
) => Promise<boolean>;
export type Common = {
  change: Change;
  viewer: boolean;
  busy: boolean;
  reload: number;
};
export type Policy = {
  id: number;
  kind: string;
  target: string;
  reason: string;
  created: number;
  until: number;
  actor: string;
};
export type Limit = {
  on: boolean;
  count: number;
  seconds: number;
  minutes: number;
  action: string;
};
export type Config = {
  threshold: number;
  limit: number;
  automatic: boolean;
  ceiling: number;
  disabled: string[];
  modules: Record<string, string>;
  limits: Record<string, Limit>;
};

/** Poll one address of the API. The main view reports a lost connection. */
export function useApi<T>(path: string, reload: number, every = 5000) {
  const [data, set] = useState<T | null>(null);
  useEffect(() => {
    let alive = true,
      timer = 0;
    async function get() {
      try {
        const r = await fetch("/api/" + path);
        const v = r.ok && (await r.json());
        if (v && alive) set(v);
      } catch {
        /* try again below */
      }
      if (alive && every) timer = window.setTimeout(get, every);
    }
    get();
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [path, reload, every]);
  return data;
}
export function Tabs({
  items,
  value,
  set,
  small = false,
}: {
  items: Record<string, string>;
  value: string;
  set: (key: string) => void;
  small?: boolean;
}) {
  return (
    <div className={"tabs" + (small ? " small" : "")}>
      {Object.entries(items).map(([k, label]) => (
        <button
          key={k}
          type="button"
          aria-pressed={value === k}
          className={value === k ? "on" : ""}
          onClick={() => set(k)}
        >
          {label}
        </button>
      ))}
    </div>
  );
}
export function Switch({
  on,
  label,
  disabled,
  flip,
}: {
  on: boolean;
  label: string;
  disabled?: boolean;
  flip: () => void;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={on}
      aria-label={label}
      title={label}
      className="switch"
      disabled={disabled}
      onClick={flip}
    >
      <i />
    </button>
  );
}
export function Empty({ text }: { text: string }) {
  return (
    <div className="empty">
      <Inbox />
      {text}
    </div>
  );
}
export function Dialog({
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
export function Confirm({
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
