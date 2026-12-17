"""Keep the setup guide honest: its Cloudflare ranges, fail2ban filters and jails must work.

The fail2ban checks run when F2B_SRC points at a fail2ban source checkout (see test_real_fail2ban.py).
"""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from app.cf_ranges import CLOUDFLARE_RANGES

ROOT = Path(__file__).resolve().parent.parent
GUIDE = (ROOT / "docs" / "SETUP-GUIDE.md").read_text()
README = (ROOT / "README.md").read_text()
F2B_SRC = os.environ.get("F2B_SRC")
needs_f2b = pytest.mark.skipif(not F2B_SRC or not Path(F2B_SRC, "bin", "fail2ban-regex").exists(),
                               reason="set F2B_SRC to a fail2ban source checkout to run")

V4 = [r for r in CLOUDFLARE_RANGES if ":" not in r]
V6 = [r for r in CLOUDFLARE_RANGES if ":" in r]
CIDR = re.compile(r"^([0-9a-f.:]+/\d+)$", re.M)


def text_blocks(doc: str) -> list[str]:
    return re.findall(r"```text\n(.*?)```", doc, re.S)


def heredoc(doc: str, filename: str) -> str:
    m = re.search(re.escape(filename) + r" > /dev/null <<'EOF'\n(.*?)\nEOF", doc, re.S)
    assert m, f"no heredoc for {filename} in the guide"
    return m.group(1) + "\n"


@pytest.mark.parametrize("doc", [GUIDE, README], ids=["guide", "readme"])
def test_cloudflare_ranges_match_the_dashboards_list(doc):
    lists = [CIDR.findall(b) for b in text_blocks(doc)]
    assert V4 in lists and V6 in lists


def test_edgerouter_commands_cover_every_range():
    v4 = re.findall(r"network-group Cloudflare network (\S+)", GUIDE)
    v6 = re.findall(r"ipv6-network-group Cloudflare6 ipv6-network (\S+)", GUIDE)
    assert v4 == V4 and v6 == V6


SAMPLE = """\
[17/Dec/2026:13:05:10 +1100] - 401 401 - POST https jellyfin.example.com "/Users/AuthenticateByName" [Client 203.0.113.24] [Length 153] [Gzip -] [Sent-to 192.168.0.10] "python-requests/2.31" "-"
[17/Dec/2026:13:05:11 +1100] - - 403 - GET https app.example.com "/.env.save" [Client 198.51.100.7] [Length 107] [Gzip -] [Sent-to 192.168.0.10] "curl/8" "-"
[17/Dec/2026:13:05:12 +1100] - 200 200 - GET https app.example.com "/" [Client 192.0.2.10] [Length 900] [Gzip 2.1] [Sent-to 192.168.0.10] "Mozilla/5.0" "-"
[17/Dec/2026:13:05:13 +1100] - 404 404 - GET https app.example.com "/api/.git/config" [Client 2001:db8::5] [Length 0] [Gzip -] [Sent-to 192.168.0.10] "zgrab" "-"
[17/Dec/2026:13:05:14 +1100] 404 - GET http app.example.com "/wp-login.php" [Client 198.51.100.8] [Length 0] [Gzip -] "zgrab/0.x" "-"
[17/Dec/2026:13:05:15 +1100] - 403 200 - GET https app.example.com "/environment" [Client 192.0.2.11] [Length 5] [Gzip -] [Sent-to 192.168.0.10] "Mozilla/5.0" "-"
[17/Dec/2026:13:05:16 +1100] - 200 200 - GET https app.example.com "/docs/environment.html" [Client 192.0.2.12] [Length 5] [Gzip -] [Sent-to 192.168.0.10] "Mozilla/5.0" "-"
[17/Dec/2026:13:05:17 +1100] - 200 200 - GET https app.example.com "/search?q=.env" [Client 192.0.2.13] [Length 5] [Gzip -] [Sent-to 192.168.0.10] "Mozilla/5.0" "-"
"""


def _f2b(tool: str, *args: str) -> subprocess.CompletedProcess:
    env = dict(os.environ, PYTHONPATH=F2B_SRC)
    return subprocess.run([sys.executable, str(Path(F2B_SRC, "bin", tool)), *args], env=env,
                          capture_output=True, text=True, timeout=60)


@needs_f2b
@pytest.mark.parametrize("name,expected", [
    ("npm-auth", {"203.0.113.24", "198.51.100.7"}),
    ("npm-scan", {"198.51.100.7", "2001:db8::5", "198.51.100.8"}),
])
def test_guide_filters_match_npm_logs(tmp_path, name, expected):
    log = tmp_path / "proxy-host-1_access.log"
    log.write_text(SAMPLE)
    flt = tmp_path / f"{name}.local"
    flt.write_text(heredoc(GUIDE, f"filter.d/{name}.local"))
    out = _f2b("fail2ban-regex", "--print-all-matched", "--print-no-missed", str(log), str(flt))
    assert out.returncode == 0, out.stdout + out.stderr
    matched = set(re.findall(r"\[Client ([^\]]+)\]", out.stdout.split("Lines:", 1)[1]))
    assert matched == expected
    assert re.search(rf"Lines: 8 lines, 0 ignored, {len(expected)} matched", out.stdout)


@needs_f2b
def test_guide_jails_load(tmp_path):
    conf = tmp_path / "conf"
    subprocess.run(["cp", "-r", str(Path(F2B_SRC, "config")), str(conf)], check=True)
    for name in ("npm-auth", "npm-scan"):
        (conf / "filter.d" / f"{name}.local").write_text(heredoc(GUIDE, f"filter.d/{name}.local"))
    logs = tmp_path / "npm"
    logs.mkdir()
    (logs / "proxy-host-1_access.log").write_text(SAMPLE)
    jail = heredoc(GUIDE, "jail.local").replace("/remotelogs/npm", str(logs))
    (conf / "jail.local").write_text(jail + "\n[sshd]\nenabled = false\n")
    out = _f2b("fail2ban-client", "-c", str(conf), "-d")
    assert out.returncode == 0 and "ERROR" not in out.stdout + out.stderr, out.stdout + out.stderr
    for jail_name, retries, ban in (("npm-auth", 5, "1d"), ("npm-scan", 1, "1w")):
        assert f"['set', '{jail_name}', 'maxretry', {retries}]" in out.stdout
        assert f"['set', '{jail_name}', 'bantime', '{ban}']" in out.stdout
        assert f"['chain', 'DOCKER-USER']" in out.stdout


def _unban_off_command(target_dir: Path) -> str:
    """The guide's command that blanks cloudflare-token's unban, aimed at target_dir."""
    m = re.search(r"docker exec fail2ban sh -c '(printf [^']*cloudflare-token\.local)'", GUIDE)
    assert m, "the guide lost its command for switching off cloudflare-token's unban"
    cmd = m.group(1)
    assert "/config/fail2ban/action.d/" in cmd
    return cmd.replace("/config/fail2ban/action.d/", f"{target_dir}/")


def test_guide_unban_off_command_writes_the_override(tmp_path):
    subprocess.run(["sh", "-c", _unban_off_command(tmp_path)], check=True)
    assert (tmp_path / "cloudflare-token.local").read_text() == "[Definition]\nactionunban =\n"


@needs_f2b
def test_guide_unban_off_command_blanks_the_unban(tmp_path):
    conf = tmp_path / "conf"
    subprocess.run(["cp", "-r", str(Path(F2B_SRC, "config")), str(conf)], check=True)
    subprocess.run(["sh", "-c", _unban_off_command(conf / "action.d")], check=True)
    log = tmp_path / "x.log"
    log.write_text("")
    (conf / "jail.local").write_text(
        "[sshd]\nenabled = false\n\n[npm-401]\nenabled = true\nfilter = sshd\n"
        f"logpath = {log}\naction = %(action_)s\n         cloudflare-token[cftoken=\"t\"]\n")
    out = _f2b("fail2ban-client", "-c", str(conf), "-d")
    assert out.returncode == 0 and "ERROR" not in out.stdout + out.stderr, out.stdout + out.stderr
    line = next(l for l in out.stdout.splitlines() if "'action', 'cloudflare-token'" in l)
    assert "['actionunban', '']" in line and "['actionban', 'curl" in line
