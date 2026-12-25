"""Create local, untracked credentials for a new staging installation."""

import os, sys, json, secrets
from pathlib import Path

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "backend"))
from accessguard.auth import account

os.umask(0o077)
directory = root / ".runtime" / "staging"
directory.mkdir(exist_ok=True, mode=0o700)
if (directory / "access.txt").exists():
    raise SystemExit("Existing staging credentials retained.")
passwords = {
    name: secrets.token_urlsafe(18) for name in ["admin", "viewer", "employee"]
}
(directory / "operators.json").write_text(
    json.dumps({name: account(passwords[name], name) for name in ["admin", "viewer"]})
)
(directory / "employee.json").write_text(
    json.dumps(account(passwords["employee"], "employee"))
)
(directory / "agent.env").write_text(
    "KEM_AGENT_TOKEN=" + secrets.token_urlsafe(40) + "\n"
)
(directory / "access.txt").write_text(
    "AccessGuard • Staging riêng qua SSH\n\nDashboard http://127.0.0.1:18765\n"
    + "admin     "
    + passwords["admin"]
    + "\nviewer    "
    + passwords["viewer"]
    + "\n\nCổng nội bộ https://localhost:19443\nemployee  "
    + passwords["employee"]
    + "\n\nKhông chia sẻ tệp này hoặc đưa vào Git.\n"
)
