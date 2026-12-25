"""Issue a certificate with the Let's Encrypt account that aaPanel already uses.

Run with aaPanel's own Python: btpython cert-aapanel.py DOMAIN WEBROOT OUTPUT_DIRECTORY
"""

import os, sys

domain, webroot, output = sys.argv[1:4]
panel = "/www/server/panel"
os.chdir(panel)
sys.path[:0] = [panel, panel + "/class"]
from acme_v2 import acme_v2  # noqa: E402

result = acme_v2().apply_cert([domain], "http", webroot)
if not result.get("status"):
    raise SystemExit(str(result.get("msg"))[:400])
os.umask(0o077)
for name, text in (
    ("privkey.pem", result["private_key"]),
    ("fullchain.pem", result["cert"] + result.get("root", "")),
):
    with open(os.path.join(output, name + ".new"), "w") as f:
        f.write(text)
for name in ("privkey.pem", "fullchain.pem"):
    os.replace(os.path.join(output, name + ".new"), os.path.join(output, name))
