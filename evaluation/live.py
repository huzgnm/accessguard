"""Write company logs in real time for a demonstration. Sends no network traffic.

Point one collector at each file, enable automatic blocking and watch the dashboard.

    python evaluation/live.py .runtime/live --minutes 6 --attacks brute_force_ssh web_injection
"""

import argparse, time
from pathlib import Path
from random import Random
from generate import Company
from replay import FILES


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("folder", type=Path)
    p.add_argument("--minutes", type=float, default=6)
    p.add_argument("--attacks", nargs="*", choices=Company.KINDS, default=[
        "brute_force_ssh", "distributed_brute_force", "web_injection", "account_takeover", "lockout_abuse",
    ])  # fmt: skip
    p.add_argument("--seed", type=int, default=int(time.time()))
    a = p.parse_args()
    r, c = Random(a.seed), Company(a.folder, a.seed)
    # Attack addresses differ between runs, so an earlier block does not hide a new one.
    for _ in range(r.randrange(60000)):
        next(c.addresses)
    start, length = time.time() + 2, a.minutes * 60
    for person in c.people:
        # Sign-ins from two days ago let the service recognise the usual addresses.
        for ip in (person["office"], person["home"]):
            c.login(start - 2 * 86400, ip, person["user"], True)
        if r.random() < 0.5:
            t = start + r.uniform(0, length / 3)
            c.browse(r, person, person["office"], c.sign_in(r, person, person["office"], t, 0.03), start + length, person["pace"] * 6)  # fmt: skip
    for i, kind in enumerate(a.attacks):
        c.attack(r, kind, start + length * (i + 0.5) / (len(a.attacks) + 1))
    a.folder.mkdir(parents=True, exist_ok=True)
    lines = sorted(
        ((t, source, line) for source, items in c.lines.items() for t, line in items),
        key=lambda v: v[0],
    )
    shown = sorted(c.scenarios, key=lambda s: s["start"])
    files = {s: (a.folder / name).open("a") for s, name in FILES.items()}
    try:
        for t, source, line in lines:
            if t > start + length:
                break
            if t > time.time():
                time.sleep(t - time.time())
            while shown and shown[0]["start"] <= t:
                s = shown.pop(0)
                print(time.strftime("%H:%M:%S"), s["kind"], *s["ips"][:3], f"({len(s['ips'])} IP)", s.get("account", ""), flush=True)  # fmt: skip
            files[source].write(line + "\n")
            files[source].flush()
    finally:
        for f in files.values():
            f.close()


if __name__ == "__main__":
    main()
