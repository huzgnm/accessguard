"""Export only application source and docs. Staging state and thesis files stay private."""

from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED
from hashlib import sha256
import re

root = Path(__file__).resolve().parents[1]
out = root / "artifacts" / "accessguard-source.zip"
out.parent.mkdir(exist_ok=True)
folders = [
    "backend/accessguard",
    "backend/tests",
    "dashboard/src",
    "dashboard/public",
    "gateway",
    "agent",
    "evaluation",
    "lab",
    "deploy",
    "scripts",
    "notices",
    "docs/images",
]
files = [
    "README.md",
    "README.en.md",
    "CONTRIBUTING.md",
    "docs/reference.md",
    "docs/staging.md",
    "docs/evaluation.md",
    "Dockerfile",
    ".dockerignore",
    "compose.yaml",
    ".github/workflows/ci.yml",
    "LICENSE",
    "NOTICE.md",
    "gateway/balooProxy/LICENSE",
    ".gitignore",
    "backend/requirements.txt",
    "backend/requirements.lock",
    "dashboard/index.html",
    "dashboard/package-lock.json",
    "dashboard/package.json",
    "dashboard/tsconfig.json",
    "dashboard/vite.config.ts",
    "dashboard/smoke.mjs",
    "dashboard/staging.mjs",
]
for name in folders:
    for f in (root / name).rglob("*"):
        if (
            f.is_file()
            and not f.is_symlink()
            and not any(part.startswith(".") for part in f.relative_to(root).parts)
            and f.suffix
            in {
                ".go",
                ".mod",
                ".sum",
                ".py",
                ".ts",
                ".tsx",
                ".svg",
                ".png",
                ".md",
                ".css",
                ".sh",
                ".service",
                ".path",
                ".timer",
                ".txt",
                ".json",
                ".csv",
                ".conf",
                ".local",
            }
        ):
            files.append(str(f.relative_to(root)))
tmp = out.with_suffix(".tmp")
with ZipFile(tmp, "w", ZIP_DEFLATED) as z:
    for name in sorted(files):
        f = root / name
        if f.resolve() != f or not f.is_file():
            raise ValueError(name)
        data = f.read_bytes().decode(errors="ignore")
        if re.search(
            r"(?m)^-----BEGIN [A-Z ]*PRIVATE KEY-----|^ssh-ed25519 [A-Za-z0-9+/]{30,}|/(?:Users|Volumes)/[^/\s]+/",
            data,
        ):
            raise ValueError("Check private data in " + name)
        z.write(f, "accessguard/" + name)
with ZipFile(tmp) as z:
    assert z.testzip() is None
tmp.replace(out)
print(
    len(files),
    "files",
    out.stat().st_size,
    "bytes",
    sha256(out.read_bytes()).hexdigest(),
)
