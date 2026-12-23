"""Line-oriented cache CLI. Authority is fixed at process launch, not in JSON."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .engine import MAX_WIRE, Engine, InvalidRequest, RuntimeErrorClosed, canonical
from .store import MemoryStore, MemcachedStore, RedisStore, SQLiteStore


def output(data):
    sys.stdout.buffer.write(canonical(data) + b"\n")
    sys.stdout.buffer.flush()


def arguments(argv):
    parser = argparse.ArgumentParser(prog="tl-cache", description="Governed local and loopback reference cache.")
    parser.add_argument("command", choices=("serve", "registration"))
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--role", required=True, choices=("reader", "writer"))
    parser.add_argument("--backend", choices=("memory", "sqlite", "redis", "memcached"), default="memory")
    parser.add_argument("--capacity", type=int, default=32)
    parser.add_argument("--db", type=Path)
    parser.add_argument("--port", type=int)
    parser.add_argument("--runtime", default="thirsty", help="Trusted Thirsty-Lang 0.9.25 executable.")
    a = parser.parse_args(argv)
    if (a.backend == "sqlite") != (a.db is not None) or (a.backend in {"redis", "memcached"}) != (a.port is not None):
        parser.error("sqlite requires --db; redis and memcached require a loopback --port")
    return a


def main(argv=None):
    a = arguments(argv)
    backend = None
    try:
        if a.backend == "sqlite":
            backend = SQLiteStore(a.db)
        elif a.backend == "redis":
            backend = RedisStore(a.port)
        elif a.backend == "memcached":
            backend = MemcachedStore(a.port)
        else:
            backend = MemoryStore()
        engine = Engine(backend, a.namespace, a.role, a.capacity, runtime=a.runtime)
        if a.command == "registration":
            output(engine.gate.registration())
            return 0
        exit_code = 0
        while (line := sys.stdin.buffer.readline(MAX_WIRE + 2)):
            if len(line) > MAX_WIRE + 1 or (len(line) > MAX_WIRE and not line.endswith(b"\n")):
                output({"error": "input_size"})
                return 2
            try:
                value, receipt = engine.request(line.removesuffix(b"\n"))
                output({"result": value, "receipt": receipt})
                if receipt["effect_state"] != "COMMITTED":
                    exit_code = max(exit_code, 1)
            except InvalidRequest as exc:
                output({"error": str(exc)})
                exit_code = 2
        return exit_code
    except (ValueError, RuntimeErrorClosed) as exc:
        output({"error": str(exc)})
        return 2
    finally:
        if hasattr(backend, "close"):
            backend.close()


if __name__ == "__main__":
    raise SystemExit(main())
