"""Bounded namespace stores. These adapters implement CAS, not authority."""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
import sqlite3
import threading
import time


class StoreError(Exception):
    """A store failure without a verified outcome."""


class UncertainWrite(StoreError):
    """The adapter cannot determine whether the remote commit took place."""


@dataclass(frozen=True)
class Snapshot:
    value: bytes | None
    stamp: bytes | int | None


class MemoryStore:
    kind = "memory"

    def __init__(self):
        self._values = {}
        self._guard = threading.Lock()

    def read(self, namespace):
        with self._guard:
            value = self._values.get(namespace)
            return Snapshot(value, value)

    def compare_and_replace(self, namespace, snapshot, encoded):
        with self._guard:
            if self._values.get(namespace) != snapshot.value:
                return False
            if len(self._values) >= 32 and namespace not in self._values:
                raise StoreError("namespace_capacity")
            self._values[namespace] = encoded
            return True

    def clock_ms(self):
        return time.monotonic_ns() // 1_000_000


class SQLiteStore:
    kind = "sqlite"

    def __init__(self, database):
        self._database = Path(database).expanduser().absolute()

    def _open(self):
        return sqlite3.connect(self._database, timeout=1.0, isolation_level=None)

    def read(self, namespace):
        if not self._database.exists():
            return Snapshot(None, None)
        try:
            with closing(self._open()) as conn:
                exists = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='cache_namespace'").fetchone()
                if not exists:
                    return Snapshot(None, None)
                row = conn.execute("SELECT value FROM cache_namespace WHERE name=?", (namespace,)).fetchone()
                return Snapshot(row[0], row[0]) if row else Snapshot(None, None)
        except sqlite3.Error as exc:
            raise StoreError("store_unavailable") from exc

    def compare_and_replace(self, namespace, snapshot, encoded):
        try:
            with closing(self._open()) as conn:
                conn.execute("PRAGMA synchronous=FULL")
                conn.execute("BEGIN IMMEDIATE")
                try:
                    conn.execute("CREATE TABLE IF NOT EXISTS cache_namespace (name TEXT PRIMARY KEY, value BLOB NOT NULL)")
                    row = conn.execute("SELECT value FROM cache_namespace WHERE name=?", (namespace,)).fetchone()
                    if (row[0] if row else None) != snapshot.value:
                        conn.execute("ROLLBACK")
                        return False
                    if not row and conn.execute("SELECT COUNT(*) FROM cache_namespace").fetchone()[0] >= 32:
                        raise StoreError("namespace_capacity")
                    conn.execute("INSERT INTO cache_namespace VALUES(?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value",
                                 (namespace, encoded))
                except Exception:
                    conn.execute("ROLLBACK")
                    raise
                try:
                    conn.execute("COMMIT")
                except sqlite3.Error as exc:
                    raise UncertainWrite("commit_outcome_unknown") from exc
                return True
        except sqlite3.Error as exc:
            raise StoreError("store_unavailable") from exc

    def clock_ms(self):
        return time.time_ns() // 1_000_000


def loopback(host, port):
    if host != "127.0.0.1" or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("backend_must_be_numeric_ipv4_loopback")


def state_key(namespace):
    return f"tlcache:v1:{namespace}"


class RedisStore:
    kind = "redis"

    def __init__(self, port, host="127.0.0.1"):
        loopback(host, port)
        try:
            from redis import Redis, exceptions
            from redis.backoff import NoBackoff
            from redis.retry import Retry
        except ImportError as exc:
            raise ValueError("install_redis_extra") from exc
        self._errors = exceptions
        self._client = Redis(host=host, port=port, protocol=2, socket_timeout=0.3,
                             socket_connect_timeout=0.3, retry=Retry(NoBackoff(), 0),
                             decode_responses=False)

    def close(self):
        self._client.close()

    def read(self, namespace):
        try:
            value = self._client.get(state_key(namespace))
            return Snapshot(value, value)
        except self._errors.RedisError as exc:
            raise StoreError("store_unavailable") from exc

    def compare_and_replace(self, namespace, snapshot, encoded):
        key = state_key(namespace)
        compare_store = """
            local old = redis.call('GET', KEYS[1])
            if ARGV[1] == 'absent' then
                if old then return 0 end
            elseif old ~= ARGV[2] then return 0 end
            redis.call('SET', KEYS[1], ARGV[3])
            return 1
        """
        try:
            flag = "absent" if snapshot.value is None else "present"
            return self._client.eval(compare_store, 1, key, flag, snapshot.value or b"", encoded) == 1
        except self._errors.RedisError as exc:
            # A disconnect can arrive after the server applied the script.
            raise UncertainWrite("commit_outcome_unknown") from exc

    def clock_ms(self):
        try:
            sec, usec = self._client.time()
            return sec * 1000 + usec // 1000
        except self._errors.RedisError as exc:
            raise StoreError("store_unavailable") from exc


class MemcachedStore:
    kind = "memcached"

    def __init__(self, port, host="127.0.0.1"):
        loopback(host, port)
        try:
            from pymemcache.client.base import PooledClient
            from pymemcache.exceptions import MemcacheError
        except ImportError as exc:
            raise ValueError("install_memcached_extra") from exc
        self._errors = (OSError, MemcacheError)
        self._client = PooledClient((host, port), connect_timeout=0.3, timeout=0.3,
                                    no_delay=True, ignore_exc=False, default_noreply=False,
                                    max_pool_size=8)

    def close(self):
        self._client.close()

    def read(self, namespace):
        try:
            value, stamp = self._client.gets(state_key(namespace))
            return Snapshot(value, stamp)
        except self._errors as exc:
            raise StoreError("store_unavailable") from exc

    def compare_and_replace(self, namespace, snapshot, encoded):
        key = state_key(namespace)
        try:
            if snapshot.stamp is None:
                return bool(self._client.add(key, encoded, noreply=False))
            return bool(self._client.cas(key, encoded, snapshot.stamp, noreply=False))
        except self._errors as exc:
            raise UncertainWrite("commit_outcome_unknown") from exc

    def clock_ms(self):
        # Fixture clients are on the same machine. This is not a lease clock.
        return time.time_ns() // 1_000_000
