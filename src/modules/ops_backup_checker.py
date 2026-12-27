"""Fixed local backup and Xray Checker operations for the maintenance daemon.

No caller-controlled paths, commands or HTTP destinations. Only successfully
created and verified archives with our private metadata are eligible for
listing, downloading or retention.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time

PANEL_DIR = Path("/opt/remnawave")
BACKUP_DIR = PANEL_DIR / "backup/panel-ops"
CHECKER_DIR = Path("/opt/xray-checker")
ID_RE = re.compile(r"rwx-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}\.tar\.gz\Z")
SHA_RE = re.compile(r"[0-9a-f]{64}\Z")
CONFIG_REQUIRED = (".env", "docker-compose.yml")
CONFIG_OPTIONAL = ("docker-compose.override.yml", "docker-compose.override.yaml", "nginx.conf", "Caddyfile")
MAX_CONFIG = 16 * 1024 * 1024
MAX_CHECKER_RESPONSE = 1024 * 1024
DUMP_TIMEOUT = 300
MIN_FREE_BYTES = 128 * 1024 * 1024
SUPPORTED = frozenset({
    "backup.status", "backup.list", "backup.create", "backup.prune",
    "checker.status", "checker.check",
})


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _iso(when: dt.datetime) -> str:
    return when.isoformat(timespec="seconds").replace("+00:00", "Z")


def _safe_dir(path: Path, *, private: bool = False) -> os.stat_result:
    try:
        s = path.lstat()
    except OSError:
        raise RuntimeError("Backup directory unavailable") from None
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != os.geteuid() or s.st_mode & (0o077 if private else 0o022):
        raise RuntimeError("Unsafe backup directory ownership or permissions")
    return s


def _safe_file(path: Path) -> os.stat_result:
    s = path.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid() or s.st_mode & 0o077 or s.st_nlink != 1:
        raise ValueError("Invalid managed backup file")
    return s


def _prepare_dir(create: bool) -> bool:
    _safe_dir(PANEL_DIR)
    # The backup parent is also checked; a symlink/non-root-writable path is
    # never accepted, including when an older rr backup directory exists.
    parent = BACKUP_DIR.parent
    if create:
        parent.mkdir(mode=0o700, exist_ok=True)
    elif not parent.exists() and not parent.is_symlink():
        return False
    _safe_dir(parent)
    if create:
        BACKUP_DIR.mkdir(mode=0o700, exist_ok=True)
    elif not BACKUP_DIR.exists() and not BACKUP_DIR.is_symlink():
        return False
    _safe_dir(BACKUP_DIR, private=True)
    return True


@contextlib.contextmanager
def _backup_lock():
    _prepare_dir(True)
    fd = os.open(BACKUP_DIR / ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        _safe_file(BACKUP_DIR / ".lock")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("A backup operation is already in progress") from None
        yield
    finally:
        os.close(fd)


def _valid_id(backup_id: str) -> str:
    if not isinstance(backup_id, str) or not ID_RE.fullmatch(backup_id):
        raise ValueError("Invalid backup identifier")
    return backup_id


def _metadata(backup_id: str) -> dict:
    backup_id = _valid_id(backup_id)
    archive = BACKUP_DIR / backup_id
    metadata = BACKUP_DIR / (backup_id + ".json")
    try:
        s = _safe_file(archive)
        ms = _safe_file(metadata)
        if not s.st_size or ms.st_size > 4096:
            raise ValueError("Invalid managed backup")
        # No symlink follow, even if a file changed between lstat and open.
        fd = os.open(metadata, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as f:
            raw = f.read(4097)
        if len(raw) > 4096:
            raise ValueError("Invalid backup metadata")
        info = json.loads(raw)
        if (
            not isinstance(info, dict)
            or info.get("version") != 1
            or info.get("verified") is not True
            or info.get("id") != backup_id
            or type(info.get("sizeBytes")) is not int
            or info["sizeBytes"] != s.st_size
            or not isinstance(info.get("sha256"), str)
            or not SHA_RE.fullmatch(info["sha256"])
            or not isinstance(info.get("createdAt"), str)
            or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", info["createdAt"])
        ):
            raise ValueError("Invalid backup metadata")
        created = dt.datetime.fromisoformat(info["createdAt"].replace("Z", "+00:00"))
        if created.strftime("%Y%m%dT%H%M%SZ") != backup_id[4:20]:
            raise ValueError("Invalid backup timestamp")
        return {
            "id": backup_id, "filename": backup_id,
            "sizeBytes": s.st_size,
            "createdAt": info["createdAt"], "sha256": info["sha256"],
        }
    except (OSError, ValueError, UnicodeError):
        raise ValueError("Managed backup not found") from None


def resolve_backup(backup_id: str) -> Path:
    """Return only an existing, verified, privately stored managed backup."""
    _valid_id(backup_id)
    try:
        if not _prepare_dir(False):
            raise ValueError("Managed backup not found")
    except RuntimeError:
        # The download endpoint treats all inaccessible/unsafe managed paths
        # as not found; never disclose directory or permission diagnostics.
        raise ValueError("Managed backup not found") from None
    _metadata(backup_id)
    return BACKUP_DIR / backup_id


def _managed_backups() -> list[dict]:
    if not _prepare_dir(False):
        return []
    entries = []
    for path in BACKUP_DIR.iterdir():
        if ID_RE.fullmatch(path.name):
            try:
                entries.append(_metadata(path.name))
            except ValueError:
                # A partial archive, orphan, symlink or unrelated file must
                # never be downloadable or automatically removed.
                continue
    return sorted(entries, key=lambda a: (a["createdAt"], a["id"]), reverse=True)


def _backup_installed() -> bool:
    return all((PANEL_DIR / filename).is_file() for filename in CONFIG_REQUIRED)


def _list_backups() -> dict:
    if not PANEL_DIR.exists():
        return {"status": "not_installed", "installed": False, "backups": [], "totalBytes": 0}
    entries = _managed_backups()
    installed = _backup_installed()
    return {
        "status": "ok" if installed else "not_installed",
        "installed": installed,
        "backups": entries[:100],
        "count": len(entries),
        "totalBytes": sum(b["sizeBytes"] for b in entries),
        "freeBytes": shutil.disk_usage(PANEL_DIR).free,
    }


def _compose_db() -> list[str]:
    # The base project directory and service are fixed. Include the currently
    # installed override if present, without running a compose update.
    command = ["docker", "compose", "--project-directory", str(PANEL_DIR), "-f", str(PANEL_DIR / "docker-compose.yml")]
    for name in ("docker-compose.override.yml", "docker-compose.override.yaml"):
        path = PANEL_DIR / name
        if path.is_file():
            command.extend(("-f", str(path)))
            break
    return command + ["exec", "-T", "remnawave-db"]


def _db_size() -> int:
    # Let the existing DB container read its own role/database environment.
    # No secret or user-supplied SQL is passed through argv.
    cmd = _compose_db() + [
        "sh", "-c",
        'exec psql -U "${POSTGRES_USER:-postgres}" -d "${POSTGRES_DB:-postgres}" -tAc "SELECT pg_database_size(current_database())"',
    ]
    try:
        result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                check=True, timeout=30)
        value = result.stdout.strip()
        if not re.fullmatch(rb"[0-9]{1,18}", value):
            raise ValueError
        return int(value)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise RuntimeError("Database backup preflight failed") from None


def _copy_config(src: Path, dst: Path) -> int:
    try:
        fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            s = os.fstat(source.fileno())
            if not stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid() or s.st_mode & 0o022 or s.st_size > MAX_CONFIG:
                raise ValueError
            # Bound read size, and refuse a file that grows during the copy.
            contents = source.read(MAX_CONFIG + 1)
            if len(contents) > MAX_CONFIG:
                raise ValueError
        with dst.open("xb") as target:
            os.fchmod(target.fileno(), 0o600)
            target.write(contents)
        return len(contents)
    except (OSError, ValueError):
        raise RuntimeError("Cannot safely copy panel configuration") from None


def _dump_database(dump: Path) -> None:
    try:
        with dump.open("xb") as target:
            os.fchmod(target.fileno(), 0o600)
            subprocess.run(
                _compose_db() + [
                    "sh", "-c",
                    'exec pg_dump -U "${POSTGRES_USER:-postgres}" -d "${POSTGRES_DB:-postgres}" -Fc --no-owner --no-privileges',
                ],
                stdout=target, stderr=subprocess.DEVNULL, check=True, timeout=DUMP_TIMEOUT,
            )
        with dump.open("rb", buffering=0) as source:
            if source.read(5) != b"PGDMP":
                raise ValueError
            source.seek(0)
            # Verify the actual archive TOC before making the backup visible.
            subprocess.run(_compose_db() + ["pg_restore", "--list"],
                           stdin=source, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, check=True, timeout=60)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise RuntimeError("Database dump or pg_restore verification failed") from None


def _digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _create_backup() -> dict:
    if not _backup_installed():
        raise RuntimeError("Remnawave panel is not installed")
    with _backup_lock():
        # File names are never supplied by a caller. The random suffix prevents
        # collisions even within the same second.
        now = _now()
        backup_id = f"rwx-{now.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(6)}.tar.gz"
        archive = BACKUP_DIR / backup_id
        metadata = BACKUP_DIR / (backup_id + ".json")
        if archive.exists() or metadata.exists():
            raise RuntimeError("Backup identifier already exists")
        try:
            with tempfile.TemporaryDirectory(prefix=".pending-", dir=BACKUP_DIR) as stage_dir:
                stage = Path(stage_dir)
                # Required config is copied first. Optional paths are fixed and
                # existing symlinks are refused rather than silently omitted.
                files = []
                config_bytes = 0
                for filename in CONFIG_REQUIRED + CONFIG_OPTIONAL:
                    src = PANEL_DIR / filename
                    if filename in CONFIG_REQUIRED or src.exists() or src.is_symlink():
                        dst = stage / filename
                        config_bytes += _copy_config(src, dst)
                        files.append(dst)
                db_size = _db_size()
                required = db_size * 2 + config_bytes * 2 + MIN_FREE_BYTES
                if shutil.disk_usage(stage).free < required:
                    raise RuntimeError("Insufficient free space for a verified backup")
                dump = stage / "remnawave-db.dump"
                _dump_database(dump)
                files.append(dump)
                pending = stage / "archive.tar.gz"
                # Open explicitly so restrictive permissions do not depend on
                # the service's process-wide umask; archive members are private.
                with pending.open("xb") as out:
                    os.fchmod(out.fileno(), 0o600)
                    with tarfile.open(fileobj=out, mode="w:gz", compresslevel=1) as tar:
                        for path in files:
                            tar.add(path, arcname=path.name, recursive=False)
                    out.flush()
                    os.fsync(out.fileno())
                info = {
                    "version": 1, "verified": True, "id": backup_id,
                    "createdAt": _iso(now), "sizeBytes": pending.stat().st_size,
                    "sha256": _digest(pending),
                }
                temporary_metadata = stage / "archive.json"
                with temporary_metadata.open("x", encoding="utf-8") as out:
                    os.fchmod(out.fileno(), 0o600)
                    json.dump(info, out, sort_keys=True)
                    out.flush()
                    os.fsync(out.fileno())

                # Final name appears only after verification. Metadata is the
                # second atomic publication: an interrupted operation leaves
                # an orphan that will never be listed/pruned/downloaded.
                pending.replace(archive)
                temporary_metadata.replace(metadata)
                _sync_directory(BACKUP_DIR)
                entry = _metadata(backup_id)
        except OSError:
            # Paths and OS diagnostic details may include secret material.
            raise RuntimeError("Could not write verified backup") from None
    return {"status": "ok", "backup": entry, "pgRestoreList": True}


def _prune_backups(keep: int) -> dict:
    if type(keep) is not int or not 1 <= keep <= 90:
        raise ValueError("keep must be an integer between 1 and 90")
    if not PANEL_DIR.exists() or not _prepare_dir(False):
        return {"status": "ok", "removed": [], "backups": []}
    removed = []
    with _backup_lock():
        for entry in _managed_backups()[keep:]:
            backup_id = entry["id"]
            # Recheck the managed pair before deleting exact names. Keep at
            # least one verified backup. No glob or user path can be deleted.
            resolve_backup(backup_id).unlink()
            (BACKUP_DIR / (backup_id + ".json")).unlink()
            removed.append(backup_id)
        _sync_directory(BACKUP_DIR)
    return {"status": "ok", "removed": removed, "backups": _managed_backups()[:100]}


def _checker_get(path: str, limit: int) -> bytes:
    # Fixed local origin only, no redirect, proxy settings or auth. A deadline
    # plus small socket timeout and explicit bound cap both time and memory.
    if path not in ("/health", "/api/v1/public/proxies"):
        raise ValueError("Unsupported checker endpoint")
    conn = http.client.HTTPConnection("127.0.0.1", 2112, timeout=2)
    deadline = time.monotonic() + 6
    try:
        conn.request("GET", path, headers={"Accept": "application/json, text/plain"})
        with conn.getresponse() as response:
            if response.status != 200:
                raise RuntimeError("Checker endpoint is unavailable")
            chunks = bytearray()
            while True:
                if time.monotonic() > deadline:
                    raise RuntimeError("Checker response timed out")
                part = response.read1(min(65536, limit + 1 - len(chunks)))
                if not part:
                    return bytes(chunks)
                chunks.extend(part)
                if len(chunks) > limit:
                    raise RuntimeError("Checker response is too large")
    except (OSError, http.client.HTTPException):
        raise RuntimeError("Checker endpoint is unavailable") from None
    finally:
        conn.close()


def _checker_status() -> dict:
    out = {
        "installed": (CHECKER_DIR / "docker-compose.yml").is_file(),
        "healthy": False, "checkedAt": _iso(_now()),
        "total": 0, "available": 0, "unavailable": 0, "unknown": 0,
        "source": "scheduled", "lastResultAt": None,
    }
    if not out["installed"]:
        return dict(out, status="not_installed", message="Xray Checker is not installed. Configure it using rr → 8.")
    try:
        if _checker_get("/health", 64).strip() != b"OK":
            raise ValueError("Unexpected health response")
        out["healthy"] = True
        payload = json.loads(_checker_get("/api/v1/public/proxies", MAX_CHECKER_RESPONSE))
        # Upstream documented public response wraps data in a success envelope
        # and lastCheck is Unix seconds (0 for a check not yet performed).
        if not isinstance(payload, dict) or payload.get("success") is not True or not isinstance(payload.get("data"), list):
            raise ValueError("Unexpected checker response")
        available = unavailable = unknown = 0
        latest = 0
        for proxy in payload["data"]:
            if not isinstance(proxy, dict):
                unknown += 1
                continue
            online = proxy.get("online")
            last = proxy.get("lastCheck")
            # Refuse unknown, unchecked and implausible future data; never
            # count the default online=false as a real outage before a check.
            if type(last) is not int or not 0 < last <= int(time.time()) + 300 or type(online) is not bool:
                unknown += 1
            elif online:
                available += 1
                latest = max(latest, last)
            else:
                unavailable += 1
                latest = max(latest, last)
        out.update(
            status="ok", total=available + unavailable + unknown,
            available=available, unavailable=unavailable, unknown=unknown,
            lastResultAt=_iso(dt.datetime.fromtimestamp(latest, tz=dt.timezone.utc)) if latest else None,
            message="Showing results of the existing scheduled proxy checks; this does not trigger a new test.",
        )
        return out
    except (RuntimeError, ValueError, UnicodeError, OverflowError):
        return dict(out, status="unavailable", message="Xray Checker result endpoint is unavailable.")


def dispatch(action: str, payload: dict) -> dict:
    if not isinstance(action, str) or action not in SUPPORTED:
        raise ValueError("Unsupported operation")
    if not isinstance(payload, dict):
        raise ValueError("Invalid payload")
    if action == "backup.prune":
        if set(payload) != {"keep"}:
            raise ValueError("Specify only the retention count (keep)")
        return _prune_backups(payload["keep"])
    if payload:
        raise ValueError("No payload is accepted for this operation")
    if action == "backup.create":
        return _create_backup()
    if action in ("backup.status", "backup.list"):
        return _list_backups()
    return _checker_status()
