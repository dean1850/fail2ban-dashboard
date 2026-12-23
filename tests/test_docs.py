"""Keep the guides honest: their Cloudflare ranges, fail2ban files and links must work.

The fail2ban checks run when F2B_SRC points at a fail2ban source checkout (see test_real_fail2ban.py).
"""

import html
import os
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote

import pytest

from app.cf_ranges import CLOUDFLARE_RANGES

ROOT = Path(__file__).resolve().parent.parent
GUIDE = (ROOT / "docs" / "SETUP-GUIDE.md").read_text()
DEPLOY = (ROOT / "docs" / "DEPLOYMENT.md").read_text()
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


def test_npms_own_check_covers_every_range():
    """For routers that can't limit a port: NPM hangs up on everyone who isn't Cloudflare or at home."""
    allowed = re.findall(r"^    (\S+/\d+) 1;$", heredoc(GUIDE, "http_top.conf"), re.M)
    assert allowed == ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] + V4


def anchors(doc: str) -> set[str]:
    """The heading links GitHub makes: lower case, spaces to hyphens, no other punctuation."""
    out: set[str] = set()
    for title in re.findall(r"^#{1,6} (.+?)\s*$", re.sub(r"^ *```.*?^ *```", "", doc, flags=re.S | re.M), re.M):
        text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", html.unescape(title))
        slug = re.sub(r"[^\w\- ]", "", text.lower()).replace(" ", "-")
        out.add(slug if slug not in out else f"{slug}-1")
    return out


@pytest.mark.parametrize("path", ["README.md", "docs/SETUP-GUIDE.md", "docs/DEPLOYMENT.md", "docs/USER-GUIDE.md", "docs/API.md"])
def test_links_lead_somewhere(path):
    doc = (ROOT / path).read_text()
    links = re.findall(r"\]\(([^)\s]+)\)", doc) + re.findall(r'(?:src|href)="([^"]+)"', doc)
    broken = []
    for link in links:
        if re.match(r"[a-z]+:", link):
            continue
        target, _, anchor = unquote(link).partition("#")
        file = (ROOT / path).parent / target if target else ROOT / path
        if not file.exists() or anchor and anchor not in anchors(file.read_text()):
            broken.append(link)
    assert not broken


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
    # the LinuxServer.io image ships jail.conf with these two commented out, so jail.local must set them
    stock = re.sub(r"^(banaction(?:_allports)? *=)", r"#\1", (conf / "jail.conf").read_text(), flags=re.M)
    (conf / "jail.conf").write_text(stock)
    for name in ("npm-auth", "npm-scan", "crowdsec-handoff"):
        (conf / "filter.d" / f"{name}.local").write_text(heredoc(GUIDE, f"filter.d/{name}.local"))
    logs = tmp_path / "npm"
    logs.mkdir()
    (logs / "proxy-host-1_access.log").write_text(SAMPLE)
    (logs / "bans.log").write_text("")
    jail = heredoc(GUIDE, "jail.local").replace("/remotelogs/npm", str(logs))
    (conf / "jail.local").write_text(jail + "\n[sshd]\nenabled = false\n")
    (conf / "jail.d").mkdir(exist_ok=True)
    (conf / "jail.d" / "crowdsec.local").write_text(
        heredoc(GUIDE, "jail.d/crowdsec.local").replace("/remotelogs/crowdsec", str(logs)))
    out = _f2b("fail2ban-client", "-c", str(conf), "-d")
    assert out.returncode == 0 and "ERROR" not in out.stdout + out.stderr, out.stdout + out.stderr
    for jail_name, retries, ban in (("npm-auth", 5, "1d"), ("npm-scan", 1, "1w"), ("crowdsec", 1, "4h")):
        assert f"['set', '{jail_name}', 'maxretry', {retries}]" in out.stdout
        assert f"['set', '{jail_name}', 'bantime', '{ban}']" in out.stdout
        assert "['chain', 'DOCKER-USER']" in out.stdout


@needs_f2b
def test_guide_reads_crowdsecs_bans(tmp_path):
    """The lines CrowdSec writes with the guide's format, and the filter that reads them."""
    assert '{{ now | date "2006-01-02T15:04:05Z07:00" }} crowdsec ban {{ .Value }} reason {{ .Scenario }}' in GUIDE
    log = tmp_path / "bans.log"
    log.write_text("2026-12-23T22:54:43Z crowdsec ban 198.51.100.7 reason crowdsecurity/http-probing\n"
                   "2026-12-23T23:54:43+01:00 crowdsec ban 2001:db8::5 reason crowdsecurity/http-cve\n\n")
    flt = tmp_path / "crowdsec-handoff.local"
    flt.write_text(heredoc(GUIDE, "filter.d/crowdsec-handoff.local"))
    out = _f2b("fail2ban-regex", "--print-all-matched", "--print-no-missed", str(log), str(flt))
    assert out.returncode == 0, out.stdout + out.stderr
    assert re.search(r"Lines: \d+ lines, 0 ignored, 2 matched", out.stdout), out.stdout


def guide_unban_fix() -> str:
    """The deployment guide's dashboard-unban.local, as its heredoc writes it (list indent removed)."""
    m = re.search(r"^( *)docker exec -i fail2ban sh -c '[^']*cloudflare-token\.d/dashboard-unban\.local' <<'EOF'\n"
                  r"(.*?)\n\1EOF$", DEPLOY, re.S | re.M)
    assert m, "the guide lost its dashboard-unban.local heredoc"
    indent = m.group(1)
    lines = m.group(2).split("\n")
    assert all(line.startswith(indent) or not line for line in lines)
    return "\n".join(line[len(indent):] for line in lines) + "\n"


def test_guide_unban_fix_keeps_the_token_file():
    fix = guide_unban_fix()
    assert fix.startswith("[Definition]\n") and "[Init]" not in fix  # never touches cftoken/cfzone
    assert "cloudflare-token.local'" not in DEPLOY.replace("cloudflare-token.d/dashboard-unban.local'", "")
    assert " ;" not in fix  # fail2ban reads " ;" as the start of a comment


@needs_f2b
def test_guide_unban_fix_loads(tmp_path):
    conf = tmp_path / "conf"
    subprocess.run(["cp", "-r", str(Path(F2B_SRC, "config")), str(conf)], check=True)
    (conf / "action.d" / "cloudflare-token.local").write_text("[Init]\ncftoken = t0ken\ncfzone = z0ne\n")
    (conf / "action.d" / "cloudflare-token.d").mkdir()
    (conf / "action.d" / "cloudflare-token.d" / "dashboard-unban.local").write_text(guide_unban_fix())
    log = tmp_path / "x.log"
    log.write_text("")
    (conf / "jail.local").write_text(
        "[sshd]\nenabled = false\n\n[npm-401]\nenabled = true\nfilter = sshd\n"
        f"logpath = {log}\naction = %(action_)s\n         cloudflare-token\n")
    out = _f2b("fail2ban-client", "-c", str(conf), "-d")
    assert out.returncode == 0 and "ERROR" not in out.stdout + out.stderr, out.stdout + out.stderr
    line = next(l for l in out.stdout.splitlines() if "'action', 'cloudflare-token'" in l)
    assert "['actionflush', 'true']" in line
    unban = re.search(r"\['actionunban', '(.*?)'\], \[", line).group(1)
    assert "curl -s -G" in unban and "Bearer t0ken" in unban and "zones/z0ne/" in unban
    assert "notes=Fail2Ban npm-401" in unban and "python3 -c" in unban
