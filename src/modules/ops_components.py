"""Bounded host diagnostics for Remnawave maintenance.

Only fixed container names and known actions are exposed. A caller of a restart
must also supply the immutable ID observed in the last status snapshot. This
module never accepts arbitrary command arguments, configuration paths or URLs.
The parent daemon owns authorization/confirmations and automatic cooldowns.
"""
from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import time

SUPPORTED = frozenset({
    "components.status", "components.restart", "components.autoheal",
    "ipv6.status", "certificates.status", "certificates.renew",
    "updates.status", "updates.check", "updates.apply",
})

COMPONENTS = frozenset({
    "remnawave", "remnawave-db", "remnawave-redis", "remnawave-nginx",
    "remnawave-caddy", "caddy-remnawave", "remnawave-subscription-page",
    "remnanode", "tinyauth", "xray-checker", "xray-checker-nginx",
    "xray-checker-caddy", "xray-checker-statuspage",
})
SAFE_RESTART = frozenset({
    "remnawave-subscription-page", "xray-checker", "xray-checker-statuspage",
})
ID_RE = re.compile(r"[0-9a-f]{64}\Z")
IMAGE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+\-]{0,255}\Z")
VERSION_RE = re.compile(r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}(?:-x\.[0-9]{1,6})?\Z")
CERT_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._\-]{0,252}\Z")
IFACE_RE = re.compile(r"[A-Za-z0-9._:\-]{1,32}\Z")
CHECK_SCRIPT_URL = "https://raw.githubusercontent.com/samur005/remnawave-reverse-proxy-X/refs/heads/main/install_remnawave.sh"
INSTALLED_SCRIPT = Path("/usr/local/remnawave_reverse/remnawave_reverse")
LE_ROOT = Path("/etc/letsencrypt")
MAX_OUTPUT = 1024 * 1024

INSPECT_FORMAT = "\t".join((
    "{{json .Id}}", "{{json .Name}}", "{{json .Config.Image}}",
    "{{json .State.Status}}",
    '{{with index .State "Health"}}{{json .Status}}{{else}}null{{end}}',
    "{{json .RestartCount}}",
))
STATES = {"created", "restarting", "running", "removing", "paused", "exited", "dead"}
HEALTH_STATES = {"healthy", "unhealthy", "starting", "none"}
EVENTS = {"create", "start", "stop", "die", "restart", "oom", "kill", "destroy", "pause", "unpause",
          "health_status: healthy", "health_status: unhealthy", "health_status: starting"}


def _run(args: list[str], timeout: int = 8) -> tuple[int, str]:
    """Return only bounded stdout, never stderr or exceptions containing secrets."""
    try:
        result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=timeout, check=False,
                                env={**os.environ, "LC_ALL": "C", "TZ": "UTC"})
        if len(result.stdout) > MAX_OUTPUT:
            return 1, ""
        return result.returncode, result.stdout.decode("utf-8", errors="replace")
    except (OSError, subprocess.TimeoutExpired):
        return 1, ""


def _timestamp(epoch: float | None = None) -> str:
    return datetime.fromtimestamp(time.time() if epoch is None else epoch, timezone.utc).isoformat()


def _decode_rows(output: str) -> list[dict]:
    rows = []
    for line in output.splitlines():
        parts = line.split("\t")
        if len(parts) != 6:
            continue
        try:
            cid, docker_name, image, state, health, restart_count = [json.loads(x) for x in parts]
        except (ValueError, TypeError):
            continue
        if not isinstance(cid, str) or not ID_RE.fullmatch(cid):
            continue
        if not isinstance(docker_name, str) or not docker_name.startswith("/"):
            continue
        name = docker_name[1:]
        if name not in COMPONENTS:
            continue
        if not isinstance(state, str) or state not in STATES:
            state = "unknown"
        if not isinstance(health, str) or health not in HEALTH_STATES:
            health = None
        if not isinstance(image, str) or not IMAGE_RE.fullmatch(image):
            image = "unknown"
        if type(restart_count) is not int or restart_count < 0:
            restart_count = 0
        rows.append({"name": name, "id": cid, "image": image, "status": state,
                     "health": health, "restartCount": restart_count,
                     # Do not automatically start a deliberately stopped or paused component.
                     "restartAllowed": name in SAFE_RESTART and state in {"running", "exited"},
                     "autohealAllowed": name in SAFE_RESTART and state == "running" and health == "unhealthy"})
    # Docker names are unique, but do not trust malformed output for mutations.
    return rows


def _inspect_ids(ids: list[str]) -> tuple[int, list[dict]]:
    if not ids:
        return 0, []
    rc, output = _run(["docker", "inspect", "--type", "container", "--format", INSPECT_FORMAT, *ids])
    return rc, _decode_rows(output)


def _snapshot() -> tuple[str, list[dict]]:
    name_filter = "name=^/(" + "|".join(sorted(COMPONENTS)) + ")$"
    rc, output = _run(["docker", "ps", "--all", "--no-trunc", "--filter", name_filter,
                       "--format", "{{.Names}}\t{{.ID}}"])
    if rc != 0:
        return "unavailable", []
    names = {}
    for line in output.splitlines():
        field = line.split("\t")
        if len(field) == 2 and field[0] in COMPONENTS and ID_RE.fullmatch(field[1]):
            names[field[0]] = field[1]
    rc, rows = _inspect_ids(list(names.values()))
    # Only expose results that still correspond to our original known names/IDs.
    rows = [r for r in rows if names.get(r["name"]) == r["id"]]
    status = "ok" if rc == 0 and len(rows) == len(names) else "partial"
    return status, sorted(rows, key=lambda x: x["name"])


def _events() -> tuple[str, list[dict]]:
    now = int(time.time())
    rc, output = _run(["docker", "events", "--since", str(now - 1800), "--until", str(now),
                       "--filter", "type=container",
                       *[arg for name in sorted(COMPONENTS) for arg in ("--filter", f"container={name}")],
                       "--format", "{{.Actor.Attributes.name}}\t{{.Action}}\t{{.Time}}"], 10)
    if rc != 0:
        return "unavailable", []
    events = []
    for line in output.splitlines():
        data = line.split("\t")
        if len(data) != 3 or data[0] not in COMPONENTS or data[1] not in EVENTS:
            continue
        try:
            epoch = int(data[2])
            if not now - 1800 <= epoch <= now:
                continue
            events.append({"name": data[0], "action": data[1], "at": _timestamp(epoch)})
        except (ValueError, OverflowError, OSError):
            continue
    return "ok", events[-50:]


def components_status() -> dict:
    status, rows = _snapshot()
    event_status, events = _events() if status != "unavailable" else ("unavailable", [])
    return {"status": status, "components": rows, "events": events, "eventsStatus": event_status,
            "checkedAt": _timestamp()}


def _validated_target(payload: dict) -> tuple[str, str]:
    name, cid = payload.get("name"), payload.get("id")
    if not isinstance(name, str) or name not in SAFE_RESTART:
        raise ValueError("Restart disallowed for this component")
    if not isinstance(cid, str) or not ID_RE.fullmatch(cid):
        raise ValueError("An immutable container ID from the status page is required")
    return name, cid


def restart(payload: dict, automatic: bool = False) -> dict:
    name, cid = _validated_target(payload)
    rc, rows = _inspect_ids([cid])
    if rc != 0 or len(rows) != 1 or rows[0]["id"] != cid or rows[0]["name"] != name:
        raise ValueError("Container was replaced or renamed; refresh status")
    current = rows[0]
    allowed_key = "autohealAllowed" if automatic else "restartAllowed"
    if not current[allowed_key]:
        raise ValueError("Component is not eligible for this restart")
    # Immutable ID, never mutable Docker container name. Health/state are
    # rechecked immediately before the action, not trusted from the UI.
    rc, _ = _run(["docker", "restart", "--time", "10", cid], 40)
    return {"status": "ok" if rc == 0 else "failed", "name": name, "id": cid,
            "message": "Restart command completed; recheck health" if rc == 0 else "Docker restart failed"}


def _list_json(args: list[str]) -> tuple[bool, list]:
    rc, output = _run(args)
    if rc != 0:
        return False, []
    try:
        values = json.loads(output)
        if isinstance(values, list):
            return True, values
    except (ValueError, TypeError):
        pass
    return False, []


def _safe_ipv6(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        if "%" in value:
            return None
        return str(ipaddress.IPv6Address(value))
    except ValueError:
        return None


def _valid_iface(value: object) -> bool:
    return isinstance(value, str) and IFACE_RE.fullmatch(value) is not None


def ipv6_status() -> dict:
    rc, value = _run(["sysctl", "-n", "net.ipv6.conf.all.disable_ipv6"])
    enabled = {"0": True, "1": False}.get(value.strip()) if rc == 0 else None
    addr_ok, addr_rows = _list_json(["ip", "-j", "-6", "address", "show", "scope", "global"])
    route_ok, route_rows = _list_json(["ip", "-j", "-6", "route", "show", "default"])
    addresses, routes = [], []
    for item in addr_rows[:128]:
        if not isinstance(item, dict) or not _valid_iface(item.get("ifname")):
            continue
        addr_infos = item.get("addr_info", [])
        if not isinstance(addr_infos, list):
            continue
        for info in addr_infos[:64]:
            if not isinstance(info, dict) or info.get("family") != "inet6" or info.get("scope") != "global":
                continue
            address, prefix = _safe_ipv6(info.get("local")), info.get("prefixlen")
            if address is None or type(prefix) is not int or not 0 <= prefix <= 128:
                continue
            if info.get("tentative") or info.get("dadfailed"):
                continue
            addresses.append({"interface": item["ifname"], "address": address, "prefixLength": prefix})
    for item in route_rows[:128]:
        if not isinstance(item, dict) or item.get("dst") != "default":
            continue
        hops = item.get("nexthops")
        for hop in (hops[:16] if isinstance(hops, list) else [item]):
            if not isinstance(hop, dict) or not _valid_iface(hop.get("dev")):
                continue
            gateway = _safe_ipv6(hop.get("gateway"))
            if hop.get("gateway") is not None and not gateway:
                continue
            routes.append({"interface": hop["dev"], "gateway": gateway})
    status = "ok" if enabled is not None and addr_ok and route_ok else "partial"
    if enabled is None and not addr_ok and not route_ok:
        status = "unavailable"
    return {"status": status, "enabled": enabled, "addresses": addresses[:128], "defaultRoutes": routes[:128],
            "internetReachability": "not_checked", "checkedAt": _timestamp(),
            "message": "Local kernel, addresses and default routes only; public IPv6 reachability was not tested"}


def _renew_schedule() -> dict:
    active = []
    for unit in ("certbot.timer", "snap.certbot.renew.timer"):
        rc, output = _run(["systemctl", "is-active", unit])
        if rc == 0 and output.strip() == "active":
            active.append(unit)
    # This installer schedules /usr/bin/certbot renew in root's crontab. Only
    # report presence, never commands, credentials, hooks or cron contents.
    rc, output = _run(["crontab", "-u", "root", "-l"])
    cron = None if rc != 0 else any(re.search(r"\bcertbot\s+renew\b", line) and not line.lstrip().startswith("#")
                                    for line in output.splitlines())
    if Path("/etc/cron.d/certbot").is_file():
        cron = True
    return {"active": active, "cronConfigured": cron}


def _expiry(path: Path) -> datetime | None:
    rc, output = _run(["openssl", "x509", "-in", str(path), "-noout", "-enddate"])
    if rc != 0 or not output.startswith("notAfter="):
        return None
    try:
        return datetime.strptime(output.strip().split("=", 1)[1], "%b %d %H:%M:%S %Y GMT").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def certificates_status() -> dict:
    live, archive, renewal = LE_ROOT / "live", LE_ROOT / "archive", LE_ROOT / "renewal"
    try:
        paths = sorted(live.iterdir())[:128] if live.is_dir() else []
        inventory_ok = True
    except OSError:
        paths = []
        inventory_ok = False
    rows = []
    now = datetime.now(timezone.utc)
    for directory in paths:
        name = directory.name
        if not CERT_NAME_RE.fullmatch(name) or not directory.is_dir() or directory.is_symlink():
            continue
        renewal_conf = (renewal / f"{name}.conf").is_file()
        exp = None
        try:
            cert = (directory / "fullchain.pem").resolve(strict=True)
            if cert.is_file() and (cert.is_relative_to(live.resolve()) or cert.is_relative_to(archive.resolve())):
                exp = _expiry(cert)
        except (OSError, RuntimeError):
            pass
        days = (exp - now).days if exp else None
        status = "unknown" if days is None else "expired" if days < 0 else "expiring" if days < 30 else "valid"
        rows.append({"name": name, "expiresAt": exp.isoformat() if exp else None, "daysRemaining": days,
                     "renewalConfigured": renewal_conf, "status": status})
    return {"status": "ok" if inventory_ok else "unavailable", "certificates": rows,
            "renewalTimer": _renew_schedule(), "checkedAt": _timestamp()}


def _parse_version(text: str) -> str | None:
    # Existing shell scripts declare SCRIPT_VERSION at the top. Do not execute
    # a fetched file or parse arbitrary output as a version.
    for line in text.splitlines()[:12]:
        match = re.fullmatch(r'SCRIPT_VERSION=[\"\']([^\"\']+)[\"\']', line.strip())
        if match and VERSION_RE.fullmatch(match.group(1)):
            return match.group(1)
    return None


def _installed_version() -> str | None:
    try:
        with INSTALLED_SCRIPT.open("rb") as stream:
            return _parse_version(stream.read(4096).decode("utf-8", errors="replace"))
    except OSError:
        return None


def _version_tuple(version: str) -> tuple[int, int, int, int]:
    base, _, suffix = version.partition("-x.")
    return (*map(int, base.split(".")), int(suffix or "0"))


def updates_status(check: bool = False) -> dict:
    installed = _installed_version()
    remote = None
    if check:
        rc, output = _run(["curl", "--silent", "--show-error", "--fail", "--location", "--max-redirs", "2",
                           "--proto", "=https", "--proto-redir", "=https", "--connect-timeout", "5",
                           "--max-time", "12", "--max-filesize", str(MAX_OUTPUT), CHECK_SCRIPT_URL], 15)
        remote = _parse_version(output) if rc == 0 else None
    docker_status, components = _snapshot()
    available = _version_tuple(remote) > _version_tuple(installed) if remote and installed else None
    status = "ok" if installed and docker_status == "ok" and (not check or remote) else "partial"
    if not installed and docker_status == "unavailable" and remote is None:
        status = "unavailable"
    return {"status": status, "installedVersion": installed, "remoteVersion": remote, "updateAvailable": available,
            "checkPerformed": check, "components": components, "checkedAt": _timestamp(),
            "message": "Remote check applies to the installer version; container image updates are not checked remotely"}


def dispatch(action: str, payload: dict) -> dict:
    if not isinstance(action, str) or action not in SUPPORTED or not isinstance(payload, dict):
        raise ValueError("Unsupported action or invalid payload")
    if action not in {"components.restart", "components.autoheal"} and payload:
        raise ValueError("Unexpected payload")
    if action in {"components.restart", "components.autoheal"}:
        if set(payload) != {"name", "id"}:
            raise ValueError("Expected name and immutable ID")
        return restart(payload, action == "components.autoheal")
    if action == "components.status":
        return components_status()
    if action == "ipv6.status":
        return ipv6_status()
    if action == "certificates.status":
        return certificates_status()
    if action == "certificates.renew":
        return {"status": "manual_required", "command": "rr", "menuPath": "12 → 1",
                "message": "Use installer certificate renewal (rr → 12 → 1); existing HTTP-01 hooks and reverse-proxy restarts require operator supervision"}
    if action == "updates.apply":
        return {"status": "manual_required", "command": "rr", "menuPath": "13 / 3 → 3",
                "message": "Use rr → 13 for installer updates or rr → 3 → 3 for component updates after checking backups and compatibility"}
    return updates_status(action == "updates.check")
