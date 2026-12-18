"""Client for fail2ban's control socket, the one `fail2ban-client` talks to.

The protocol is fail2ban's own: a pickled list of strings followed by an end marker, answered
with a pickled (return code, result) pair. Replies are unpickled with a restricted unpickler
that only builds plain Python containers and turns fail2ban's exception classes into a local
RemoteError, so nothing from the socket can run code here.
"""

from __future__ import annotations

import builtins
import io
import ipaddress
import pickle
import re
import socket
import threading
import time
from pathlib import Path
from zoneinfo import ZoneInfo

from .f2b_log import local_to_epoch

END = b"<F2B_END_COMMAND>"
CLOSE = b"<F2B_CLOSE_COMMAND>"
PROTOCOL = 4  # every Python 3 fail2ban can read this

# fail2ban 1.1.0's cloudflare-token action looks the rule up with `curl -X GET --data-urlencode ...` but
# without -G, so the filter goes in the request body, Cloudflare returns every rule and the action deletes
# the first one, which may belong to another address. fail2ban 1.1.1 and LinuxServer.io's copy add -G.
_CURL_GET_FLAG = re.compile(r"(?<!\S)(?:-G|--get)(?!\S)")


def cloudflare_unban_state(command: str | None) -> str:
    """How one of fail2ban's Cloudflare actions lifts a ban, judged from its actionunban command.

    fixed: it looks the rule up with a filter. unfiltered: fail2ban 1.1.0's lookup, which can delete the
    wrong rule. off: it does nothing, so the rule stays. unknown: the command couldn't be read or isn't
    recognised. Only the verdict is kept, never the command: it holds the Cloudflare token.
    """
    if command is None:
        return "unknown"
    if not command.strip():
        return "off"
    if _CURL_GET_FLAG.search(command):
        return "fixed"
    if "--data-urlencode" in command:
        return "unfiltered"
    if "configuration_value=" in command or "configuration.value=" in command:
        return "fixed"  # filter written into the URL, as in the older cloudflare action
    return "unknown"


_SAFE_BUILTINS = {
    "list", "dict", "tuple", "set", "frozenset", "str", "bytes", "bytearray", "int", "float",
    "bool", "complex", "slice", "range",
}

# "203.0.113.7 \t2026-12-17 13:05:10 + 600 = 2026-12-17 13:15:10"
_BANTIME_RE = re.compile(
    r"^\s*(?P<ip>\S+)\s+(?P<date>\d{4}-\d{2}-\d{2})[ T](?P<time>\d{2}:\d{2}:\d{2})\s*\+\s*(?P<secs>-?\d+)"
)


class F2BError(Exception):
    """fail2ban answered with an error, or could not be reached."""


class RemoteError(Exception):
    """An exception raised inside fail2ban, rebuilt locally."""

    remote_type = "Exception"

    def __str__(self) -> str:
        detail = " ".join(str(a) for a in self.args)
        return f"{self.remote_type}: {detail}" if detail else self.remote_type


_remote_types: dict[str, type] = {}


def _remote_exception(qualname: str) -> type:
    cls = _remote_types.get(qualname)
    if cls is None:
        cls = type(qualname.rsplit(".", 1)[-1], (RemoteError,), {"remote_type": qualname.rsplit(".", 1)[-1]})
        _remote_types[qualname] = cls
    return cls


class _SafeUnpickler(pickle.Unpickler):
    def find_class(self, module: str, name: str):
        if module == "builtins":
            if name in _SAFE_BUILTINS:
                return getattr(builtins, name)
            obj = getattr(builtins, name, None)
            if isinstance(obj, type) and issubclass(obj, BaseException):
                return _remote_exception(name)
        if name.endswith(("Exception", "Error", "Warning")):
            return _remote_exception(f"{module}.{name}")
        raise pickle.UnpicklingError(f"refusing to load {module}.{name} from the fail2ban socket")


def _loads(data: bytes):
    return _SafeUnpickler(io.BytesIO(data)).load()


class F2BSocket:
    def __init__(self, path: Path, tz: ZoneInfo, timeout: float = 5.0):
        self.path = Path(path)
        self.tz = tz
        self.timeout = timeout
        self._lock = threading.Lock()  # fail2ban handles one command per connection; keep it simple
        self.status = {"ok": False, "detail": "Not checked yet"}
        self.version: str | None = None

    def exists(self) -> bool:
        try:
            return self.path.is_socket()
        except OSError:
            return False

    def send(self, *command):
        """Send one command, e.g. send("status", "sshd"). Returns fail2ban's result."""
        cmd = [c if isinstance(c, (str, bool, int, float, list, dict, set)) else str(c) for c in command]
        payload = pickle.dumps(cmd, PROTOCOL) + END
        with self._lock:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            try:
                sock.connect(str(self.path))
                sock.sendall(payload)
                data = b""
                while data.rfind(END, -32) == -1:
                    chunk = sock.recv(65536)
                    if not chunk:
                        raise F2BError("fail2ban closed the connection")
                    data += chunk
                try:
                    sock.sendall(CLOSE + END)
                except OSError:
                    pass
            except FileNotFoundError:
                raise F2BError(f"socket {self.path} not found") from None
            except PermissionError:
                raise F2BError(f"no permission to use {self.path} (the dashboard must run as root)") from None
            except (ConnectionRefusedError, socket.timeout, OSError) as exc:
                raise F2BError(f"cannot talk to fail2ban: {exc}") from None
            finally:
                sock.close()
        try:
            reply = _loads(data[: data.rfind(END)])
        except Exception as exc:
            raise F2BError(f"unreadable reply from fail2ban: {exc}") from None
        if not isinstance(reply, (list, tuple)) or len(reply) != 2:
            raise F2BError("unexpected reply from fail2ban")
        code, result = reply
        if code != 0:
            raise F2BError(str(result))
        return result

    # ── queries ──────────────────────────────────────────────
    def ping(self) -> bool:
        return self.send("ping") == "pong"

    def jails(self) -> list[str]:
        result = self.send("status")
        info = dict(result) if isinstance(result, (list, tuple)) else {}
        names = info.get("Jail list", "")
        return [j.strip() for j in str(names).split(",") if j.strip()]

    def jail_status(self, jail: str) -> dict:
        """Counters from `fail2ban-client status <jail>`."""
        result = self.send("status", jail)
        out = {"currently_failed": None, "total_failed": None, "currently_banned": None, "total_banned": None,
               "banned": []}
        for section, values in result or []:
            for key, value in values or []:
                k = str(key).lower()
                if k == "currently failed":
                    out["currently_failed"] = value
                elif k == "total failed":
                    out["total_failed"] = value
                elif k == "currently banned":
                    out["currently_banned"] = value
                elif k == "total banned":
                    out["total_banned"] = value
                elif k == "banned ip list":
                    out["banned"] = [str(v) for v in value] if isinstance(value, (list, tuple)) else str(value).split()
        return out

    def actions(self, jail: str) -> list[str]:
        """Names of the actions a jail runs, from `get <jail> actions` (for example iptables-allports)."""
        try:
            result = self.send("get", jail, "actions")
        except F2BError:
            return []
        return [str(a) for a in result] if isinstance(result, (list, tuple, set, frozenset)) else []

    def cloudflare_unban(self, jail: str, actions: list[str]) -> dict[str, str]:
        """For each of the jail's Cloudflare actions, how it lifts a ban (see cloudflare_unban_state)."""
        out = {}
        for name in actions:
            if "cloudflare" not in name.lower():
                continue
            try:
                command = self.send("get", jail, "action", name, "actionunban")
            except F2BError:
                command = None
            out[name] = cloudflare_unban_state(command if isinstance(command, str) else None)
        return out

    def bantime(self, jail: str) -> int | None:
        try:
            return int(self.send("get", jail, "bantime"))
        except (F2BError, TypeError, ValueError):
            return None

    def bans_with_time(self, jail: str, default_bantime: int | None = None) -> list[dict]:
        """Current bans in a jail with their start and end, from `get <jail> banip --with-time`."""
        out = []
        try:
            lines = self.send("get", jail, "banip", "--with-time")
        except F2BError:
            lines = None
        if isinstance(lines, (list, tuple)) and lines and all(isinstance(x, str) and "\t" in x for x in lines):
            for line in lines:
                m = _BANTIME_RE.match(line)
                if not m:
                    continue
                ip = _norm(m["ip"])
                if ip is None:
                    continue
                start = local_to_epoch(m["date"], m["time"], self.tz)
                secs = int(m["secs"])
                out.append({"jail": jail, "ip": ip, "since": start,
                            "until": None if secs < 0 else start + secs, "permanent": secs < 0})
            return out
        # Older fail2ban: only the list of addresses
        for raw in self.jail_status(jail)["banned"]:
            ip = _norm(raw)
            if ip is None:
                continue
            out.append({"jail": jail, "ip": ip, "since": None,
                        "until": None, "permanent": default_bantime is not None and default_bantime < 0})
        return out

    # ── actions ──────────────────────────────────────────────
    def unban(self, ip: str, jail: str | None = None) -> int:
        if jail:
            return int(self.send("set", jail, "unbanip", ip) or 0)
        return int(self.send("unban", ip) or 0)

    def ban(self, ip: str, jail: str) -> int:
        return int(self.send("set", jail, "banip", ip) or 0)

    # ── snapshot for the collector ───────────────────────────
    def snapshot(self) -> dict | None:
        """All jails with counters and current bans, or None when fail2ban can't be reached."""
        if not self.exists():
            self.status = {"ok": False, "detail": f"No socket at {self.path}"}
            return None
        try:
            if self.version is None:
                try:
                    self.version = str(self.send("version"))
                except F2BError:
                    self.version = "?"
            jails = []
            bans = []
            for name in self.jails():
                st = self.jail_status(name)
                bt = self.bantime(name)
                actions = self.actions(name)
                jails.append({"name": name, "bantime": bt, "actions": actions,
                              "cloudflare_unban": self.cloudflare_unban(name, actions),
                              **{k: v for k, v in st.items() if k != "banned"}})
                bans.extend(self.bans_with_time(name, bt))
        except F2BError as exc:
            self.status = {"ok": False, "detail": str(exc)}
            return None
        self.status = {"ok": True, "detail": f"{len(jails)} jails · fail2ban {self.version}"}
        return {"time": time.time(), "jails": jails, "bans": bans}


def _norm(ip: str) -> str | None:
    """Canonical IP address, or None for a hostname or subnet entry (not tracked)."""
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        return None
