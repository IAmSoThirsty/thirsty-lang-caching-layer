"""Execute local and real loopback backend integration checks."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

from jsonschema import Draft202012Validator, FormatChecker

from tl_cache import engine
from tl_cache.engine import Engine, canonical, InvalidRequest, RuntimeErrorClosed
from tl_cache.store import MemoryStore, RedisStore, MemcachedStore, SQLiteStore

ROOT = Path(__file__).resolve().parents[1]
COMMAND = ([str(Path(sys.executable).parent / "tl-cache")] if os.environ.get("CACHE_INSTALLED")
           else [sys.executable, "-m", "tl_cache.cli"])


def raw(op, namespace="fixture", **data):
    return canonical({"schema": "TL-CACHE-REQUEST-1", "op": op, "namespace": namespace, **data})


def ask(app, op, namespace="fixture", **data):
    return app.request(raw(op, namespace, **data))


def put(app, key, value, ttl=120_000, tags=()):
    return ask(app, "put", key=key, value=value, ttl_ms=ttl, tags=list(tags))


def allowed(answer):
    output, receipt = answer
    if receipt["effect_state"] != "COMMITTED":
        raise AssertionError(receipt)
    return output


def schema_validator(part):
    full = json.loads((ROOT / "contracts/host-adapter.schema.json").read_text())
    return Draft202012Validator({"$defs": full["$defs"], "$ref": "#/$defs/" + part}, format_checker=FormatChecker())


@contextmanager
def daemon(kind):
    executable = os.environ.get("CACHE_REDIS_SERVER" if kind == "redis" else "CACHE_MEMCACHED")
    if not executable:
        raise unittest.SkipTest("daemon binary not specified")
    with tempfile.TemporaryDirectory() as work, socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
        reservation.close()
        if kind == "redis":
            args = ["--bind", "127.0.0.1", "--port", str(port), "--save", "", "--appendonly", "no",
                    "--protected-mode", "yes", "--loglevel", "warning"]
        else:
            args = ["-l", "127.0.0.1", "-p", str(port), "-U", "0", "-m", "8"]
        with open(Path(work) / "daemon.log", "w+b") as log:
            proc = subprocess.Popen([executable, *args], stdout=log, stderr=log, cwd=work)
            try:
                for _ in range(100):
                    if proc.poll() is not None:
                        break
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                            pass
                        break
                    except OSError:
                        time.sleep(0.03)
                else:
                    raise AssertionError("daemon start timeout")
                if proc.poll() is not None:
                    log.seek(0)
                    raise AssertionError(log.read().decode(errors="replace"))
                yield port, proc
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(3)


@contextmanager
def remote(kind, port):
    backend = RedisStore(port) if kind == "redis" else MemcachedStore(port)
    try:
        yield backend
    finally:
        backend.close()


class BarrierStore:
    """Synchronize the first true CAS per worker to prove a retry occurs."""
    def __init__(self, backend, barrier):
        self.real = backend
        self.kind = backend.kind
        self.clock_ms = backend.clock_ms
        self.read = backend.read
        self.barrier = barrier
        self.attempts = 0

    def compare_and_replace(self, *args):
        self.attempts += 1
        if self.attempts == 1:
            self.barrier.wait(40)
        return self.real.compare_and_replace(*args)


class Verify(unittest.TestCase):
    def cli(self, lines, *, role="writer", tail=(), expected=0, command="serve"):
        data = b"\n".join(lines) + b"\n" if lines else b""
        run = subprocess.run([*COMMAND, command, "--namespace", "fixture", "--role", role, *tail],
                             input=data, capture_output=True, check=False, timeout=220)
        self.assertEqual(run.returncode, expected, run.stdout + run.stderr)
        self.assertEqual(run.stderr, b"")
        return [json.loads(line) for line in run.stdout.splitlines()]

    def test_01_cli_and_contract(self):
        payload = [raw("put", key="tag:1", value={"n": 2}, tags=["items"], ttl_ms=120_000),
                   raw("get", key="tag:1"), raw("invalidate", selector={"tag": "items"}),
                   raw("get", key="tag:1")]
        rows = self.cli(payload)
        self.assertEqual([x["result"] for x in rows],
                         [{"stored": True, "evicted": None, "queued": False},
                          {"found": True, "from": "cache", "value": {"n": 2}},
                          {"removed": 1}, {"found": False}])
        for row in rows:
            schema_validator("receipt").validate(row["receipt"])
        schema_validator("register").validate(self.cli([], command="registration")[0])

    def test_02_lru_ttl_and_null(self):
        now = [0]
        app = Engine(MemoryStore(), "fixture", "writer", 2, clock=lambda: now[0])
        allowed(put(app, "first", None, 50))
        allowed(put(app, "second", "b"))
        self.assertEqual(allowed(ask(app, "get", key="first")), {"found": True, "from": "cache", "value": None})
        self.assertEqual(allowed(put(app, "third", 3))["evicted"], "second")
        now[0] = 49
        self.assertTrue(allowed(ask(app, "get", key="first"))["found"])
        now[0] = 50
        self.assertFalse(allowed(ask(app, "get", key="first"))["found"])
        self.assertEqual(allowed(ask(app, "remove", key="third")), {"removed": 1})
        self.assertFalse(allowed(ask(app, "get", key="third"))["found"])

    def test_03_validation_and_closed_denial(self):
        with tempfile.TemporaryDirectory() as work:
            db = Path(work) / "new.db"
            opts = ("--backend", "sqlite", "--db", str(db))
            attempted = raw("put", key="a", value="private-fixture", tags=[], ttl_ms=1)
            denied = self.cli([attempted, raw("get", "elsewhere", key="a")], role="reader",
                              tail=opts, expected=1)
            self.assertEqual([r["receipt"]["reason_code"] for r in denied],
                             ["write_grant_required", "namespace_mismatch"])
            self.assertTrue(all(r["receipt"]["effect_state"] == "NOT_EXECUTED" for r in denied))
            self.assertNotIn("private-fixture", repr(denied))
            self.assertFalse(db.exists())
            invalid = self.cli([attempted.replace(b'"op":',b'"op":"get","op":'),
                                attempted.replace(b'"ttl_ms":1',b'"ttl_ms":true'),
                                attempted[:-1] + b',"role":"writer"}',
                                b"{"*6000, b" " * 16385], tail=opts, expected=2)
            self.assertEqual(len(invalid), 5)
            self.assertTrue(all("error" in row for row in invalid))
            self.assertFalse(db.exists())

    def test_04_native_tarl_denial_no_effect(self):
        with tempfile.TemporaryDirectory() as work:
            p = Path(work)
            for filename in ("policy.thirsty", "policy.tarl", "cli.py", "engine.py", "store.py"):
                shutil.copyfile(engine.ROOT / filename, p / filename)
            (p / "policy.tarl").write_text("when true => DENY\n")
            db = p / "closed.db"
            with patch.object(engine, "ROOT", p):
                app = Engine(SQLiteStore(db), "fixture", "writer")
                _, denied = put(app, "x", 42)
            self.assertEqual(denied["reason_code"], "authorization_unavailable")
            self.assertEqual(denied["effect_state"], "NOT_EXECUTED")
            self.assertFalse(db.exists())

    def test_05_local_cache_aside_and_write_through(self):
        with tempfile.TemporaryDirectory() as work:
            db = Path(work) / "through.db"
            opts = ("--backend", "sqlite", "--db", str(db))
            first = self.cli([raw("write_through", key="p:one", value=4, tags=["products"], ttl_ms=120_000),
                              raw("invalidate", selector={"prefix":"p:"})], tail=opts)
            self.assertEqual(first[1]["result"], {"removed": 1})
            last = self.cli([raw("get", key="p:one"), raw("get_aside", key="p:one", ttl_ms=120_000),
                             raw("get", key="p:one")], tail=opts)
            self.assertEqual([x["result"] for x in last], [
                {"found":False}, {"found":True,"from":"backing","value":4}, {"found":True,"from":"cache","value":4}])

    def test_06_write_behind_restart_and_rollback(self):
        with tempfile.TemporaryDirectory() as work:
            db = Path(work) / "behind.db"
            opts = ("--backend", "sqlite", "--db", str(db))
            self.cli([raw("write_behind", key="a", value=1, tags=[], ttl_ms=1000),
                      raw("write_behind", key="a", value=2, tags=["q"], ttl_ms=1000)], tail=opts)
            with sqlite3.connect(db) as conn:
                before = conn.execute("SELECT value FROM cache_namespace").fetchone()[0]
                self.assertEqual(json.loads(before)["pending"]["a"]["value"], 2)
                self.assertEqual(json.loads(before)["source"], {})
                conn.execute("CREATE TRIGGER refused BEFORE UPDATE ON cache_namespace BEGIN SELECT RAISE(ABORT, 'fixture'); END")
            failed = self.cli([raw("flush", limit=16)], tail=opts, expected=1)[0]["receipt"]
            self.assertEqual(failed["effect_state"], "FAILED")
            with sqlite3.connect(db) as conn:
                self.assertEqual(conn.execute("SELECT value FROM cache_namespace").fetchone()[0], before)
                conn.execute("DROP TRIGGER refused")
            rows = self.cli([raw("flush", limit=1), raw("remove",key="a"),raw("get_aside",key="a",ttl_ms=1000)], tail=opts)
            self.assertEqual(rows[0]["result"], {"flushed": 1, "remaining": 0})
            self.assertEqual(rows[2]["result"], {"found": True, "from": "backing", "value": 2})

    def _concurrent(self, store1, store2):
        start = Engine(store1, "fixture", "writer")
        allowed(put(start, "invalidate:one", 1, tags=["inventory"]))
        barrier = threading.Barrier(2)
        wrapped = [BarrierStore(store1, barrier), BarrierStore(store2, barrier)]
        left, right = [Engine(b, "fixture", "writer") for b in wrapped]
        with ThreadPoolExecutor(max_workers=2) as pool:
            a = pool.submit(ask, left, "invalidate", selector={"tag": "inventory"})
            b = pool.submit(put, right, "other", 2)
            self.assertEqual(allowed(a.result(timeout=120)), {"removed": 1})
            self.assertTrue(allowed(b.result(timeout=120))["stored"])
        self.assertGreaterEqual(sum(w.attempts for w in wrapped), 3)
        self.assertFalse(allowed(ask(start,"get",key="invalidate:one"))["found"])
        self.assertEqual(allowed(ask(start,"get",key="other"))["value"], 2)

    def test_07_sqlite_concurrent_cas(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "atomic.db"
            self._concurrent(SQLiteStore(path), SQLiteStore(path))

    def _lease(self, one, two):
        first = allowed(ask(one, "acquire", key="lease", ttl_ms=120_000))
        self.assertTrue(first["acquired"])
        self.assertFalse(allowed(ask(two,"acquire",key="lease",ttl_ms=120_000))["acquired"])
        self.assertFalse(allowed(ask(two,"release",key="lease",token="0" * 32))["released"])
        self.assertTrue(allowed(ask(one,"release",key="lease",token=first["token"]))["released"])
        second = allowed(ask(two, "acquire", key="lease", ttl_ms=120_000))
        self.assertTrue(second["acquired"])
        self.assertFalse(allowed(ask(one,"release",key="lease",token=first["token"]))["released"])
        self.assertTrue(allowed(ask(two,"release",key="lease",token=second["token"]))["released"])

    def test_08_local_lease_expiry(self):
        now = [20]
        store = MemoryStore()
        one = Engine(store,"fixture","writer",clock=lambda: now[0])
        two = Engine(store,"fixture","writer",clock=lambda: now[0])
        self._lease(one, two)
        prior = allowed(ask(one,"acquire",key="lease",ttl_ms=10))
        now[0] = 30
        new = allowed(ask(two,"acquire",key="lease",ttl_ms=5))
        self.assertNotEqual(prior["token"], new["token"])
        self.assertFalse(allowed(ask(one,"release",key="lease",token=prior["token"]))["released"])

    def test_09_redis_real_cas_ttl_leases_outage(self):
        with daemon("redis") as (port, proc), remote("redis",port) as a, remote("redis",port) as b:
            self._concurrent(a,b)
            one = Engine(a,"fixture","writer")
            two = Engine(b,"fixture","writer")
            self._lease(one, two)
            short = allowed(ask(one,"acquire",key="short",ttl_ms=1))
            next_ = allowed(ask(two,"acquire",key="short",ttl_ms=120_000))
            self.assertTrue(next_["acquired"])
            self.assertFalse(allowed(ask(one,"release",key="short",token=short["token"]))["released"])
            allowed(put(one,"expired",3,ttl=1))
            self.assertFalse(allowed(ask(two,"get",key="expired"))["found"])
            proc.terminate()
            proc.wait(12)
            self.assertEqual(put(one,"after",5)[1]["effect_state"],"FAILED")

    def test_10_memcached_real_cas_and_outage(self):
        with daemon("memcached") as (port, proc), remote("memcached",port) as a, remote("memcached",port) as b:
            self._concurrent(a,b)
            one = Engine(a,"fixture","writer")
            two = Engine(b,"fixture","writer")
            self.assertEqual(ask(two,"acquire",key="lease",ttl_ms=120_000)[1]["reason_code"],"leases_unsupported")
            allowed(put(one,"expired",3,ttl=1))
            self.assertFalse(allowed(ask(two,"get",key="expired"))["found"])
            proc.terminate()
            proc.wait(12)
            self.assertEqual(put(one,"after",5)[1]["effect_state"],"FAILED")

    def test_11_runtime_and_bounds(self):
        with self.assertRaisesRegex(RuntimeErrorClosed, "runtime_unavailable"):
            Engine(MemoryStore(), "fixture", "writer", runtime="/nonexistent/thirsty")
        app = Engine(MemoryStore(), "fixture", "writer", 1)
        with self.assertRaises(InvalidRequest):
            put(app, "huge", "x" * 2049)
        for k in ("one","two","three"):
            allowed(put(app,k,k))
        self.assertFalse(allowed(ask(app,"get",key="one"))["found"])
        self.assertTrue(allowed(ask(app,"get",key="three"))["found"])

    def test_12_host_refusal(self):
        for cls in (RedisStore, MemcachedStore):
            with self.assertRaisesRegex(ValueError,"loopback"):
                cls(1234, host="localhost")
            with self.assertRaisesRegex(ValueError,"loopback"):
                cls(1234, host="192.0.2.10")
        mem = Engine(MemoryStore(),"fixture","writer")
        self.assertEqual(ask(mem,"flush",limit=1)[1]["reason_code"],"durable_store_required")


if __name__ == "__main__":
    unittest.main(verbosity=2)
