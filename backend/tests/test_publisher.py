"""The root helper must survive bad input and a configuration that nginx refuses."""

import importlib.util, json
from pathlib import Path
import pytest


@pytest.fixture
def helper(tmp_path, monkeypatch):
    fake = tmp_path / "nginx"
    fake.write_text(
        "#!/bin/sh\n"
        f"echo \"$@\" >> {tmp_path}/calls\n"
        '[ "$1" = -T ] && printf "# configuration file /x.conf:\\n  server_name used.example.com;\\n"\n'
        f'[ "$1" = -t ] && [ -e {tmp_path}/refuse ] && exit 1\nexit 0\n'
    )
    fake.chmod(0o755)
    for name, value in dict(
        SOURCE="sites.json", CONF="sites.conf", CERTS="certs", WEBROOT="web", STATE="run/state.json"
    ).items():
        monkeypatch.setenv("AG_" + name, str(tmp_path / value))
    monkeypatch.setenv("AG_NGINX", str(fake))
    path = Path(__file__).resolve().parents[2] / "deploy/sites.py"
    spec = importlib.util.spec_from_file_location("publisher", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "pointed", lambda domain: False)
    monkeypatch.setattr(module.time, "sleep", lambda s: None)

    def write(*names):
        sites = [{"name": n} for n in names]
        (tmp_path / "sites.json").write_text(json.dumps({"sites": sites}))
        module.main()
        return json.loads((tmp_path / "run/state.json").read_text())["sites"]

    module.write, module.folder = write, tmp_path
    return module


def test_publisher_accepts_only_domain_names(helper):
    states = helper.write(
        "a.example.com", "used.example.com", "x;}server{", "../etc", "a.com\nroot /;", 5, "LOCAL"
    )  # fmt: skip
    assert states == {"a.example.com": {"code": "dns"}, "used.example.com": {"code": "conflict"}}
    text = (helper.folder / "sites.conf").read_text()
    assert text.count("server_name a.example.com;") == 2 and "used" not in text
    assert "root /;" not in text and "proxy_cache off" in text
    helper.write("a.example.com")
    # Nothing changed, so nginx is not reloaded again.
    assert (helper.folder / "calls").read_text().count("-s reload") == 1


def test_publisher_restores_a_refused_configuration(helper):
    helper.write("a.example.com")
    before = (helper.folder / "sites.conf").read_text()
    (helper.folder / "refuse").touch()
    states = helper.write("a.example.com", "b.example.com")
    assert states["b.example.com"] == {"code": "error"}
    assert (helper.folder / "sites.conf").read_text() == before
