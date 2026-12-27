"""Measure detection on the labelled week and compare with Fail2ban on the same logs."""

import argparse, json, statistics, time
from collections import Counter, defaultdict
from pathlib import Path
from random import Random
from replay import ROOT, Bans, Labels, load
from generate import Company
from accessguard.detection import model
from accessguard.detection.engine import Engine

WINDOW = 600


def warm(engine, entries):
    """Learn familiar addresses from the normal period. Returns (events, bans)."""
    bans = 0
    for i in range(0, len(entries), 1000):
        bans += sum(bool(v.bans) for v in engine.process(entries[i : i + 1000]))
    return bans


def accessguard(train, test, use_model=True, bans=None):
    engine = Engine(use_model=use_model)
    warm(engine, train)
    bans, locks, alerts = bans or Bans(), {}, set()
    for i in range(0, len(test), 200):
        batch = test[i : i + 200]
        for e, v in zip(batch, engine.process(batch)):
            if v.risk >= 50:
                alerts.add((str(e.ip), e.ts // WINDOW))
            for kind, target, reason in v.bans:
                if kind == "ip":
                    bans.add(target, e.ts, reason)
                else:
                    locks.setdefault(target, []).append(e.ts)
    return bans.log, locks, alerts, engine


def measure(test, labels, log, name):
    """One decision unit is one address in one ten-minute window.

    A unit is positive when it holds an attack event, and predicted positive when the
    address is banned at any moment of that window.
    """
    banned = defaultdict(list)
    for ts, ip, until, _ in log:
        banned[ip].append((ts, until))
    truth = {}
    stopped = Counter()
    for e in test:
        ip = str(e.ip)
        s = labels.find(ip, e.ts)
        key = (ip, e.ts // WINDOW)
        truth[key] = truth.get(key, False) or bool(s)
        hit = any(a <= e.ts < b for a, b in banned.get(ip, ()))
        stopped[bool(s), hit] += 1
    cells = Counter()
    for (ip, slot), attack in truth.items():
        a, b = slot * WINDOW, (slot + 1) * WINDOW
        hit = any(x < b and y > a for x, y in banned.get(ip, ()))
        cells[attack, hit] += 1
    kinds = defaultdict(lambda: dict(total=0, found=0, delay=[], ips=0, banned=0))
    for s in labels.scenarios:
        k = kinds[s["kind"]]
        times = {
            ip: [a for a, _ in banned.get(ip, ()) if s["start"] <= a <= s["end"]]
            for ip in s["ips"]
        }
        hits = [min(v) for v in times.values() if v]
        k["total"] += 1
        k["ips"] += len(s["ips"])
        k["banned"] += len(hits)
        if hits:
            k["found"] += 1
            k["delay"].append(min(hits) - s["start"])
    tp, fn, fp, tn = (
        cells[True, True], cells[True, False], cells[False, True], cells[False, False],
    )  # fmt: skip
    precision, recall = tp / max(1, tp + fp), tp / max(1, tp + fn)
    return dict(
        name=name, tp=tp, fn=fn, fp=fp, tn=tn,
        precision=precision, recall=recall,
        f1=2 * precision * recall / max(1e-9, precision + recall),
        fpr=fp / max(1, fp + tn),
        scenarios=sum(k["found"] for k in kinds.values()) / len(labels.scenarios),
        events_stopped=stopped[True, True] / max(1, stopped[True, True] + stopped[True, False]),
        normal_events_hit=stopped[False, True] / max(1, stopped[False, True] + stopped[False, False]),
        kinds={
            k: dict(total=v["total"], found=v["found"], ips=v["ips"], banned=v["banned"],
                    delay=statistics.median(v["delay"]) if v["delay"] else None,
                    worst=max(v["delay"], default=None),
                    within30=sum(d <= 30 for d in v["delay"]))
            for k, v in kinds.items()
        },
    )  # fmt: skip


def alert_rate(test, labels, alerts):
    """Share of normal windows that raise an alert (risk 50 or more) without a ban."""
    normal = {(str(e.ip), e.ts // WINDOW) for e in test}
    normal -= {
        (str(e.ip), e.ts // WINDOW) for e in test if labels.find(str(e.ip), e.ts)
    }
    return len(normal & alerts) / max(1, len(normal))


def lockout(labels, locks, engine, log):
    """In every deliberate lockout, could the owner still sign in from the office?"""
    result = []
    for s in labels.scenarios:
        if s["kind"] != "lockout_abuse":
            continue
        ip, ts = s["owner"]["ip"], s["owner"]["ts"]
        result.append(dict(
            account=s["account"],
            locked=any(s["start"] <= t <= s["end"] for t in locks.get(s["account"], ())),
            owner_allowed=engine.known(s["account"], ip, ts)
            and not any(i == ip and a <= ts < b for a, i, b, _ in log),
            attacker_familiar=any(engine.known(s["account"], i, ts) for i in s["ips"]),
        ))  # fmt: skip
    return result


def show(m):
    print(f"\n{m['name']}")
    print(f"  Precision {m['precision']:.1%}  Recall {m['recall']:.1%}  F1 {m['f1']:.1%}  FPR {m['fpr']:.2%}   TP {m['tp']} FN {m['fn']} FP {m['fp']} TN {m['tn']}")  # fmt: skip
    print(f"  Kịch bản phát hiện {m['scenarios']:.1%}  Sự kiện tấn công bị chặn {m['events_stopped']:.1%}  Sự kiện bình thường bị chặn {m['normal_events_hit']:.3%}")  # fmt: skip
    for k, v in m["kinds"].items():
        print(f"    {k:26} {v['found']}/{v['total']}  IP bị chặn {v['banned']}/{v['ips']}  trung vị {v['delay']} s, lâu nhất {v['worst']} s")  # fmt: skip


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--seeds", type=int, nargs="+", default=[1])
    p.add_argument("--data", type=Path, default=ROOT / ".runtime/dataset")
    p.add_argument("--fit", action="store_true", help="Rebuild the bundled baseline from the training weeks of the first seed")  # fmt: skip
    p.add_argument("--fail2ban", type=Path, help="Fail2ban source checkout")
    p.add_argument("--json", type=Path)
    a = p.parse_args()
    results = []
    for seed in a.seeds:
        folder = a.data / f"seed{seed}"
        if not (folder / "test/attacks.json").exists():
            Company(folder, seed).run()
        train, test = load(folder / "train"), load(folder / "test")
        if a.fit and seed == a.seeds[0]:
            fit(train)
        labels = Labels(folder / "test")
        began = time.perf_counter()
        log, locks, alerts, engine = accessguard(train, test)
        took = time.perf_counter() - began
        runs = [measure(test, labels, log, "AccessGuard (luật + Isolation Forest)")]
        runs.append(measure(test, labels, accessguard(train, test, False)[0], "AccessGuard (chỉ luật)"))  # fmt: skip
        if a.fail2ban:
            from fail2ban_replay import replay

            runs.append(measure(test, labels, replay(a.fail2ban, folder / "test"), "Fail2ban"))  # fmt: skip
        print(f"\n===== seed {seed} · {len(train):,} sự kiện huấn luyện, {len(test):,} đánh giá · {(len(train) + len(test)) / took:,.0f} sự kiện/giây trong engine")  # fmt: skip
        for m in runs:
            show(m)
        owners = lockout(labels, locks, engine, log)
        print(f"  Cố tình khóa tài khoản: {sum(o['locked'] for o in owners)}/{len(owners)} tài khoản bị khóa tạm, chủ tài khoản đăng nhập được {sum(o['owner_allowed'] for o in owners)}/{len(owners)}")  # fmt: skip
        normal = Counter(r for t, ip, _, r in log if not labels.find(ip, t))
        noisy = alert_rate(test, labels, alerts)
        print(
            f"  Cảnh báo trên cửa sổ bình thường {noisy:.2%} · chặn nhầm {dict(normal)}"
        )
        results.append(dict(seed=seed, train=len(train), test=len(test), runs=runs, lockout=owners, false_bans=dict(normal), alert_rate=noisy))  # fmt: skip
    if a.json:
        a.json.parent.mkdir(parents=True, exist_ok=True)
        a.json.write_text(json.dumps(results, indent=1, ensure_ascii=False))


def fit(train):
    """Keep one window per address and ten minutes, plus a thin sample within windows."""
    engine, rows = Engine(use_model=False), {}
    for i, e in enumerate(train):
        v = engine.observe(e, str(e.ip))
        rows[str(e.ip), e.ts // WINDOW] = v.vector
        if i % 25 == 0:
            rows["mid", i] = v.vector
    kept = Random(149).sample(sorted(rows.values()), min(8000, len(rows)))
    model.save(model.BUNDLED, sorted(kept))
    model.train.cache_clear()
    print(f"baseline.csv: {len(kept):,} trong {len(rows):,} cửa sổ")


if __name__ == "__main__":
    main()
