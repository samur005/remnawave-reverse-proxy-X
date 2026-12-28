"""Experimental, fail-closed Valkey/Redis reversible logical-cache cutover.

This is not yet a production API. It never flushes or deletes cache contents.
The retained DB is a recovery copy; its marker disambiguates a crash before
or after SWAPDB. Only an exclusive, standalone, local Redis is supported.
"""
from __future__ import annotations

import json
import re
from typing import Callable

TOKEN = re.compile(r"[a-f0-9]{16}\Z")
KEY = re.compile(r"rwx:restore:[a-f0-9]{16}\Z")
IDX = range(16)
QUEUE_SUFFIXES = {"wait", "active", "delayed", "prioritized", "waiting-children", "paused"}
MAX_KEYS = 100_000

class CacheRestoreError(RuntimeError):
    pass

class ReversibleCache:
    def __init__(self, run: Callable[..., str], current: int, spare: int, token: str):
        if type(current) is not int or type(spare) is not int or current not in IDX or spare not in IDX or current == spare:
            raise CacheRestoreError("invalid_cache_db_indexes")
        if not isinstance(token, str) or not TOKEN.fullmatch(token):
            raise CacheRestoreError("invalid_restore_token")
        self.run = run
        self.current, self.spare, self.key = current, spare, "rwx:restore:" + token

    def cmd(self, index: int, *args: str) -> str:
        value = self.run(index, *args)
        if not isinstance(value, str) or len(value) > 1024 * 1024:
            raise CacheRestoreError("invalid_cache_reply")
        return value

    def _count(self, index: int) -> int:
        value = self.cmd(index, "DBSIZE").strip()
        if not value.isdecimal():
            raise CacheRestoreError("invalid_cache_size")
        return int(value)

    def cutover_state(self) -> str:
        live = self.cmd(self.current, "GET", self.key).strip()
        retained = self.cmd(self.spare, "GET", self.key).strip()
        if (live, retained) == ("original", "candidate"):
            return "original"
        if (live, retained) == ("candidate", "original"):
            return "candidate"
        if not live and not retained:
            return "unprepared"
        # A partial marker creation never authorizes swap.
        raise CacheRestoreError("ambiguous_cache_marker_mapping")

    def assert_quiesced(self) -> None:
        # Redis standalone mode and non-replica are mandatory; a cluster or
        # replica has different durability semantics.
        info = self.cmd(self.current, "INFO", "replication")
        if "role:master" not in info.splitlines():
            raise CacheRestoreError("cache_is_not_standalone_master")
        cluster = self.cmd(self.current, "INFO", "cluster")
        if "cluster_enabled:0" not in cluster.splitlines():
            raise CacheRestoreError("cache_cluster_not_supported")
        # CLIENT LIST includes this very CLI invocation. Reject all other
        # connections of any type, including monitoring or other logical DBs.
        clients = [x for x in self.cmd(self.current, "CLIENT", "LIST").splitlines() if x.strip()]
        if len(clients) != 1:
            raise CacheRestoreError("external_cache_clients_present")

    def persist(self) -> None:
        """Synchronously checkpoint all logical DBs and validate the result.

        Adapter must separately prove that the configured data directory is
        a persistent, exclusive mount (not tmpfs). Only standalone RDB with
        AOF disabled is supported by this conservative initial implementation.
        """
        self.assert_quiesced()
        info=dict(line.split(":",1) for line in self.cmd(self.current,"INFO","persistence").splitlines() if ":" in line)
        if info.get("loading")!="0" or info.get("aof_enabled")!="0" or info.get("rdb_bgsave_in_progress")!="0":
            raise CacheRestoreError("unsupported_cache_persistence")
        # No eviction is allowed: the journal markers must remain present.
        memory=dict(line.split(":",1) for line in self.cmd(self.current,"INFO","memory").splitlines() if ":" in line)
        if memory.get("maxmemory_policy")!="noeviction":
            raise CacheRestoreError("unsafe_cache_eviction_policy")
        if self.cmd(self.current,"SAVE").strip()!="OK":
            raise CacheRestoreError("cache_checkpoint_failed")
        info=dict(line.split(":",1) for line in self.cmd(self.current,"INFO","persistence").splitlines() if ":" in line)
        if info.get("rdb_last_bgsave_status")!="ok" or info.get("rdb_changes_since_last_save")!="0" or info.get("rdb_bgsave_in_progress")!="0":
            raise CacheRestoreError("cache_checkpoint_not_verified")
        self.assert_quiesced()

    def assert_no_pending_jobs(self) -> None:
        if self._count(self.current) > MAX_KEYS:
            raise CacheRestoreError("cache_scan_limit_exceeded")
        cursor, seen = "0", set()
        for iteration in range(1000):
            # The runner must issue SCAN with valkey-cli --json. Raw scan
            # output is ambiguous for keys containing newline or binary data.
            try:
                result = json.loads(self.cmd(self.current, "SCAN", cursor, "COUNT", "500"))
                if not isinstance(result,list) or len(result)!=2 or not isinstance(result[0],str) or not result[0].isdecimal() or not isinstance(result[1],list):
                    raise ValueError
                cursor, keys = result
            except (ValueError,TypeError):
                raise CacheRestoreError("invalid_cache_scan") from None
            for key in keys:
                if not isinstance(key,str) or not key or len(key) > 1024 or any(ord(c) < 32 or ord(c) == 127 or 0xD800 <= ord(c) <= 0xDFFF for c in key):
                    raise CacheRestoreError("unsupported_cache_key")
                if key in seen:
                    continue
                seen.add(key)
                if len(seen) > MAX_KEYS:
                    raise CacheRestoreError("cache_scan_limit_exceeded")
                suffix = key.rsplit(":", 1)[-1]
                if suffix not in QUEUE_SUFFIXES:
                    continue
                key_type = self.cmd(self.current, "TYPE", key).strip()
                commands = {"list": "LLEN", "zset": "ZCARD", "set": "SCARD", "hash": "HLEN", "stream":"XLEN"}
                if key_type == "none":
                    continue
                if key_type not in commands:
                    raise CacheRestoreError("unsupported_queue_key_type")
                size = self.cmd(self.current, commands[key_type], key).strip()
                if not size.isdecimal() or int(size):
                    raise CacheRestoreError("pending_cache_jobs")
            if cursor == "0":
                return
        raise CacheRestoreError("cache_scan_iteration_limit")

    def prepare(self) -> None:
        self.assert_quiesced()
        self.assert_no_pending_jobs()
        if self._count(self.spare) != 0 or self.cutover_state() != "unprepared":
            raise CacheRestoreError("cache_spare_not_empty")
        if self.cmd(self.current, "SET", self.key, "original", "NX").strip() != "OK":
            raise CacheRestoreError("cache_marker_not_created")
        if self.cmd(self.spare, "SET", self.key, "candidate", "NX").strip() != "OK":
            raise CacheRestoreError("cache_marker_not_created")
        if self.cutover_state() != "original" or self._count(self.spare) != 1:
            raise CacheRestoreError("cache_mapping_changed")
        self.persist()

    def cutover(self) -> None:
        self.assert_quiesced()
        self.assert_no_pending_jobs()
        if self.cutover_state() != "original" or self._count(self.spare) != 1:
            raise CacheRestoreError("cache_mapping_changed")
        if self.cmd(self.current, "SWAPDB", str(self.current), str(self.spare)).strip() != "OK":
            raise CacheRestoreError("cache_swap_failed")
        if self.cutover_state() != "candidate":
            raise CacheRestoreError("cache_swap_not_verified")
        self.persist()

    def rollback(self) -> None:
        self.assert_quiesced()
        state = self.cutover_state()
        if state == "original":
            self.persist()
            return
        if state != "candidate":
            raise CacheRestoreError("cache_swap_not_prepared")
        if self.cmd(self.current, "SWAPDB", str(self.current), str(self.spare)).strip() != "OK":
            raise CacheRestoreError("cache_rollback_failed")
        if self.cutover_state() != "original":
            raise CacheRestoreError("cache_rollback_not_verified")
        self.persist()
