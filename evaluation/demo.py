"""Run the labelled attacks in a terminal, in plain Vietnamese, for a live presentation.

    python evaluation/demo.py            # menu
    python evaluation/demo.py --seeds 11 # one week, 96 attacks

Attacks are written into generated logs. No network traffic is sent.
"""

import argparse, contextlib, io, tempfile, time
from collections import Counter
from pathlib import Path
from random import SystemRandom
from evaluate import accessguard
from generate import Company
from replay import ROOT, Bans, Labels, load

NAMES = {
    "brute_force_web": "Dò mật khẩu trang đăng nhập",
    "brute_force_ssh": "Dò mật khẩu máy chủ",
    "brute_force_slow": "Dò mật khẩu thật chậm",
    "password_spraying": "Thử một mật khẩu cho nhiều người",
    "password_spraying_slow": "Thử nhiều người, thật chậm",
    "distributed_brute_force": "Nhiều máy cùng dò một tài khoản",
    "credential_stuffing": "Thử mật khẩu bị lộ từ nơi khác",
    "directory_scan": "Mò đường dẫn, tệp bí mật",
    "web_injection": "Chèn lệnh lấy trộm dữ liệu",
    "request_flood": "Gửi quá nhiều yêu cầu",
    "account_takeover": "Dùng mật khẩu đánh cắp được",
    "lockout_abuse": "Cố tình làm khóa tài khoản",
}
SEEDS = [11, 12, 13, 14, 15]
GREEN, RED, BOLD, DIM, END = "\033[32m", "\033[31m", "\033[1m", "\033[2m", "\033[0m"


def span(seconds):
    return f"{seconds} giây" if seconds < 120 else f"{seconds // 60} phút"


class Shown(Bans):
    """Print an attack the first time one of its addresses is banned."""

    def __init__(self, labels, pause):
        super().__init__()
        self.labels, self.pause, self.found, self.wrong = labels, pause, {}, 0

    def add(self, ip, ts, reason=""):
        before = len(self.log)
        super().add(ip, ts, reason)
        if len(self.log) == before:
            return
        s = self.labels.find(ip, ts)
        if not s:
            self.wrong += 1
        elif id(s) not in self.found:
            self.found[id(s)] = took = ts - s["start"]
            when = time.strftime("%d/%m %H:%M", time.localtime(s["start"]))
            print(f"  {DIM}{when}{END}  {NAMES[s['kind']]:34}{len(s['ips']):>3} máy   {GREEN}CHẶN sau {span(took)}{END}", flush=True)  # fmt: skip
            time.sleep(self.pause)


def week(seed, pause, data):
    folder = data / f"seed{seed}"
    if not (folder / "test/attacks.json").exists():
        print("Đang tạo dữ liệu mới...", flush=True)
        with contextlib.redirect_stdout(io.StringIO()):
            Company(folder, seed).run()
    print("Đang đọc nhật ký của công ty 50 nhân viên...", flush=True)
    train, test = load(folder / "train"), load(folder / "test")
    labels = Labels(folder / "test")
    count = lambda n: f"{n:,}".replace(",", ".")  # noqa: E731
    print(f"  {count(len(train))} dòng ngày thường để máy học")
    print(f"  {count(len(test))} dòng có trộn {len(labels.scenarios)} lần tấn công\n")
    print("Máy đang học, rồi tìm tấn công...\n", flush=True)
    shown = Shown(labels, pause)
    accessguard(train, test, bans=shown)
    return labels.scenarios, shown


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--seeds", type=int, nargs="+")
    p.add_argument("--pause", type=float, default=0.05, help="Seconds between printed lines")  # fmt: skip
    a = p.parse_args()
    if not a.seeds:
        print(f"\n{BOLD}THỬ TẤN CÔNG VÀ XEM HỆ THỐNG CHẶN{END}\n")
        print("  1. Chạy nhanh: 96 lần tấn công")
        print("  2. Chạy đủ:   480 lần tấn công (số liệu trong báo cáo)")
        print("  3. Dữ liệu mới hoàn toàn: 96 lần tấn công chưa từng thử\n")
        pick = input("Chọn 1, 2 hoặc 3 rồi nhấn Enter: ").strip()
        new = [SystemRandom().randrange(1000, 10**6)]
        a.seeds = {"2": SEEDS, "3": new}.get(pick, SEEDS[:1])
    (ROOT / ".runtime").mkdir(exist_ok=True)
    total, found, fast, wrong = Counter(), Counter(), 0, 0
    for i, seed in enumerate(a.seeds, 1):
        print(f"\n{BOLD}=== Lượt {i}/{len(a.seeds)} (bộ dữ liệu số {seed}) ==={END}")
        # New data takes 44 MB, so it is removed after the run.
        with tempfile.TemporaryDirectory(dir=ROOT / ".runtime") as spare:
            keep = ROOT / ".runtime/dataset"
            data = keep if seed in SEEDS else Path(spare)
            scenarios, shown = week(seed, a.pause, data)
        for s in scenarios:
            total[s["kind"]] += 1
            found[s["kind"]] += id(s) in shown.found
        fast += sum(t <= 30 for t in shown.found.values())
        wrong += shown.wrong
    print(f"\n{BOLD}KẾT QUẢ{END}\n")
    for kind, name in NAMES.items():
        ok = found[kind] == total[kind]
        print(f"  {name:36}{GREEN if ok else RED}{found[kind]:>3}/{total[kind]}{END}")
    n = sum(total.values())
    print(f"\n  {BOLD}Phát hiện được:      {found.total()}/{n} lần tấn công{END}")
    print(f"  Chặn trong 30 giây:  {fast}/{n}")
    print(f"  Chặn nhầm:           {wrong} lần\n")


if __name__ == "__main__":
    main()
