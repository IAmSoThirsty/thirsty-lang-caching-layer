"""Thirsty-Lang governed request path and bounded cache semantics."""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from .store import StoreError, UncertainWrite

ROOT = Path(__file__).resolve().parent
VERSION = "0.1.0"
MAX_WIRE = 16384
MAX_VALUE = 2048
MAX_STATE = 750000
MAX_SOURCE = 128
MAX_TTL = 86400000
SCHEMA = "TL-CACHE-REQUEST-1"
NAMESPACE = re.compile(r"[a-z][a-z0-9-]{0,31}\Z", re.ASCII)
ITEM_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9:._-]{0,63}\Z", re.ASCII)
TOKEN = re.compile(r"[a-f0-9]{32}\Z", re.ASCII)
WRITES = frozenset(("put", "write_through", "write_behind"))
KEY_OPS = WRITES | frozenset(("get", "get_aside", "remove", "acquire", "release"))
TTL_OPS = WRITES | frozenset(("get_aside", "acquire"))
KIND = {
    "get": "read",
    "put": "write", "remove": "write", "invalidate": "write",
    "get_aside": "persist", "write_through": "persist",
    "write_behind": "persist", "flush": "persist",
    "acquire": "lease", "release": "lease",
}
DENIAL_CODES = {
    "namespace_mismatch", "missing_grant", "ttl_out_of_scope", "write_grant_required",
    "durable_store_required", "leases_unsupported", "unknown_operation",
}
SOURCE_FILES = ("cli.py", "engine.py", "store.py", "policy.thirsty")


class InvalidRequest(ValueError):
    """Input failed validation before any adapter effect."""


class RuntimeErrorClosed(Exception):
    """Native authorization was unavailable or did not produce the exact contract."""


def utc():
    return datetime.now(timezone.utc).isoformat()


def canonical(data):
    return json.dumps(data, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("ascii")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique(pairs):
    d = {}
    for key, value in pairs:
        if key in d:
            raise ValueError("duplicate_key")
        d[key] = value
    return d


def nonfinite(_):
    raise ValueError("nonfinite")


def from_json(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=nonfinite)


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def validate(raw):
    if not raw or len(raw) > MAX_WIRE:
        raise InvalidRequest("input_size")
    try:
        req = from_json(raw)
        if not isinstance(req, dict) or req.get("schema") != SCHEMA or not matches(NAMESPACE, req.get("namespace")):
            raise ValueError
        op = req.get("op")
        if not isinstance(op, str) or op not in KIND:
            raise ValueError
        required = {"schema", "op", "namespace"}
        if op in KEY_OPS:
            required.add("key")
            if not matches(ITEM_NAME, req.get("key")):
                raise ValueError
        if op in TTL_OPS:
            required.add("ttl_ms")
            if type(req.get("ttl_ms")) is not int or not 1 <= req["ttl_ms"] <= MAX_TTL:
                raise ValueError
        if op in WRITES:
            required |= {"value", "tags"}
            tags = req.get("tags")
            if (not isinstance(tags, list) or len(tags) > 8
                    or not all(matches(ITEM_NAME, x) for x in tags)
                    or len(tags) != len(set(tags)) or len(canonical(req["value"])) > MAX_VALUE):
                raise ValueError
        if op == "invalidate":
            required.add("selector")
            s = req["selector"]
            if (not isinstance(s, dict) or len(s) != 1
                    or not (matches(ITEM_NAME, s.get("prefix")) or matches(ITEM_NAME, s.get("tag")))):
                raise ValueError
        if op == "release":
            required.add("token")
            if not matches(TOKEN, req.get("token")):
                raise ValueError
        if op == "flush":
            required.add("limit")
            if type(req.get("limit")) is not int or not 1 <= req["limit"] <= 128:
                raise ValueError
        if req.keys() != required:
            raise ValueError
    except (KeyError, ValueError, TypeError, RecursionError) as exc:
        raise InvalidRequest("invalid_request") from exc
    return req


def target(req):
    ns = req["namespace"]
    if "selector" in req:
        kind, name = next(iter(req["selector"].items()))
        return f"cache://{ns}/selector/{kind}/{name}"
    if "key" in req:
        s = "leases" if req["op"] in {"acquire", "release"} else "entries"
        return f"cache://{ns}/{s}/{req['key']}"
    return f"cache://{ns}/write-queue"


def source_digest():
    return digest(canonical({p: digest((ROOT / p).read_bytes()) for p in SOURCE_FILES}))


class Gate:
    def __init__(self, runtime="thirsty"):
        exe = shutil.which(str(runtime))
        if not exe:
            raise RuntimeErrorClosed("runtime_unavailable")
        self.exe = str(Path(exe).absolute())
        try:
            p = subprocess.run([self.exe, "--version"], check=False, timeout=40, capture_output=True)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeErrorClosed("runtime_unavailable") from exc
        if p.returncode or p.stderr or p.stdout != b"Thirsty-Lang 0.9.25\n":
            raise RuntimeErrorClosed("wrong_runtime")
        self.policy_sha256 = digest((ROOT / "policy.tarl").read_bytes())
        self.adapter_sha256 = source_digest()

    def decision(self, req, namespace, role, backend, authority):
        facts = {"authorized_namespace": namespace, "requested_namespace": req["namespace"],
                 "role": role, "operation": req["op"], "store": backend,
                 "ttl_ms": req.get("ttl_ms", 0)}
        try:
            p = subprocess.run([self.exe, "run", "--policy", str(ROOT / "policy.tarl"),
                                "--authority", authority, "--max-stdin-bytes", "1024",
                                "--max-stdout-bytes", "512", "--max-steps", "12000",
                                str(ROOT / "policy.thirsty")], input=canonical(facts) + b"\n",
                               capture_output=True, check=False, timeout=40)
            if p.returncode or p.stderr or not p.stdout:
                raise ValueError
            result = from_json(p.stdout)
            if not isinstance(result, dict) or set(result) != {"allow", "kind", "reason"}:
                raise ValueError
            if result["allow"] is True and result["kind"] == KIND[req["op"]] and result["reason"] == "scoped_grant":
                return True, "scoped_grant"
            if result["allow"] is False and result["kind"] == "deny" and result["reason"] in DENIAL_CODES:
                return False, result["reason"]
            raise ValueError
        except (OSError, ValueError, TypeError, subprocess.TimeoutExpired, RecursionError) as exc:
            raise RuntimeErrorClosed("authorization_unavailable") from exc

    def registration(self):
        return {"schema": "HAP-1", "adapter_id": "tl-cache", "adapter_version": VERSION,
                "host_profile": "local-loopback-reference", "owner": "Thirsty's Projects LLC",
                "adapter_sha256": self.adapter_sha256, "declared_capabilities": [
                    {"capability_id": f"cache.{op}", "action": op,
                     "resource_selector": "cache://<approved-namespace>/<resource>",
                     "input_schema_ref": "contracts/cache.md#requests",
                     "output_schema_ref": "contracts/cache.md#results",
                     "max_bytes": MAX_WIRE, "timeout_ms": 55000,
                     "effect_class": "read" if op == "get" else "write"} for op in KIND]}


def blank(capacity):
    return {"schema": 1, "capacity": capacity, "sequence": 0, "entries": {},
            "source": {}, "pending": {}, "leases": {}, "revision": ""}


def state(raw, capacity):
    if raw is None:
        return blank(capacity)
    try:
        if not isinstance(raw, bytes) or len(raw) > MAX_STATE:
            raise ValueError
        s = from_json(raw)
        if (not isinstance(s, dict) or s.keys() != blank(capacity).keys()
                or type(s["schema"]) is not int or s["schema"] != 1
                or type(s["capacity"]) is not int
                or type(s["sequence"]) is not int or s["sequence"] < 0
                or not matches(TOKEN, s["revision"])):
            raise ValueError
        if s["capacity"] != capacity:
            raise StoreError("namespace_capacity_conflict")
        caps = {"entries": capacity, "leases": capacity, "source": MAX_SOURCE, "pending": MAX_SOURCE}
        for section, cap in caps.items():
            if not isinstance(s[section], dict) or len(s[section]) > cap:
                raise ValueError
            for name, rec in s[section].items():
                if not matches(ITEM_NAME, name):
                    raise ValueError
                if section == "leases":
                    if (not isinstance(rec, dict) or rec.keys() != {"token", "until"}
                            or not matches(TOKEN, rec["token"])
                            or type(rec["until"]) is not int):
                        raise ValueError
                    continue
                needed = {"value", "tags"} if section == "source" else {"value", "tags", "seq"}
                if section == "entries":
                    needed |= {"until"}
                if (not isinstance(rec, dict) or rec.keys() != needed
                        or not isinstance(rec["tags"], list) or len(rec["tags"]) > 8
                        or not all(matches(ITEM_NAME, tag) for tag in rec["tags"])
                        or len(set(rec["tags"])) != len(rec["tags"])
                        or len(canonical(rec["value"])) > MAX_VALUE
                        or ("seq" in rec and (type(rec["seq"]) is not int or not 1 <= rec["seq"] <= s["sequence"]))
                        or ("until" in rec and type(rec["until"]) is not int)):
                    raise ValueError
        return s
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise StoreError("invalid_backend_state") from exc


def bump(s):
    s["sequence"] += 1
    return s["sequence"]


def cache(s, key, rec, ttl, now):
    entries = s["entries"]
    for k in [k for k, v in entries.items() if v["until"] <= now]:
        del entries[k]
    entries[key] = {"value": rec["value"], "tags": rec["tags"], "until": now + ttl, "seq": bump(s)}
    evicted = None
    if len(entries) > s["capacity"]:
        evicted = min(entries, key=lambda k: (entries[k]["seq"], k))
        del entries[evicted]
    return evicted


def transition(s, req, now, renewal_token):
    op = req["op"]
    key = req.get("key")
    ttl = req.get("ttl_ms", 0)
    entries = s["entries"]
    if op in {"get", "get_aside"}:
        r = entries.get(key)
        if r is not None and now < r["until"]:
            r["seq"] = bump(s)
            return {"found": True, "from": "cache", "value": r["value"]}, True
        if op == "get_aside":
            r = s["pending"].get(key, s["source"].get(key))
            if r is not None:
                cache(s, key, r, ttl, now)
                return {"found": True, "from": "backing", "value": r["value"]}, True
        return {"found": False}, False
    if op in WRITES:
        record = {"value": req["value"], "tags": req["tags"]}
        if op != "put":
            dest = s["source"] if op == "write_through" else s["pending"]
            if key not in dest and len(dest) == MAX_SOURCE:
                raise StoreError("backing_capacity")
            if op == "write_through":
                s["source"][key] = record
                s["pending"].pop(key, None)
            else:
                dest[key] = {**record, "seq": bump(s)}
        evicted = cache(s, key, record, ttl, now)
        return {"stored": True, "evicted": evicted, "queued": op == "write_behind"}, True
    if op == "remove":
        removed = entries.pop(key, None) is not None
        return {"removed": int(removed)}, removed
    if op == "invalidate":
        s_type, label = next(iter(req["selector"].items()))
        keys = [k for k, r in entries.items() if
                (k.startswith(label) if s_type == "prefix" else label in r["tags"])]
        for k in keys:
            del entries[k]
        return {"removed": len(keys)}, bool(keys)
    if op == "flush":
        queue = s["pending"]
        batch = sorted(queue, key=lambda k: (queue[k]["seq"], k))[:req["limit"]]
        if len(set(s["source"]) | set(batch)) > MAX_SOURCE:
            raise StoreError("backing_capacity")
        for k in batch:
            r = queue.pop(k)
            s["source"][k] = {"value": r["value"], "tags": r["tags"]}
        return {"flushed": len(batch), "remaining": len(queue)}, bool(batch)
    leases = s["leases"]
    if op == "acquire":
        if key in leases and now < leases[key]["until"]:
            return {"acquired": False}, False
        for k in [k for k, v in leases.items() if v["until"] <= now]:
            del leases[k]
        if len(leases) == s["capacity"]:
            raise StoreError("lease_capacity")
        leases[key] = {"token": renewal_token, "until": now + ttl}
        return {"acquired": True, "token": renewal_token}, True
    if op == "release":
        current = leases.get(key)
        if current is None or now >= current["until"] or req["token"] != current["token"]:
            return {"released": False}, False
        del leases[key]
        return {"released": True}, True
    raise AssertionError(op)


class Engine:
    def __init__(self, backend, namespace, role, capacity=32, runtime="thirsty", clock=None):
        if not matches(NAMESPACE, namespace) or role not in {"reader", "writer"}:
            raise ValueError("invalid_bound_authority")
        if type(capacity) is not int or not 1 <= capacity <= 128:
            raise ValueError("invalid_capacity")
        self.gate = Gate(runtime)
        self.store = backend
        self.namespace = namespace
        self.role = role
        self.capacity = capacity
        self.clock = clock if clock is not None else backend.clock_ms

    def _execute(self, req, deadline):
        nonce = uuid4().hex
        for _ in range(8):
            if time.monotonic() >= deadline:
                raise StoreError("request_deadline")
            snapshot = self.store.read(self.namespace)
            s = state(snapshot.value, self.capacity)
            now = self.clock()
            result, changed = transition(s, req, now, nonce)
            if not changed:
                return result
            s["revision"] = uuid4().hex
            encoded = canonical(s)
            if len(encoded) > MAX_STATE:
                raise StoreError("bounded_state_capacity")
            if time.monotonic() >= deadline:
                raise StoreError("request_deadline")
            if self.store.compare_and_replace(self.namespace, snapshot, encoded):
                return result
        raise StoreError("contention_limit")

    def request(self, raw):
        deadline = time.monotonic() + 55
        req = validate(raw)
        authority = f"local:{self.role}:{self.namespace}"
        receipt = {"schema": "HAP-1", "request_id": uuid4().hex, "adapter_id": "tl-cache",
                   "capability_id": f"cache.{req['op']}", "action": req["op"],
                   "canonical_resource": target(req), "authority_ref": authority,
                   "adapter_sha256": self.gate.adapter_sha256, "input_sha256": digest(raw),
                   "policy_sha256": self.gate.policy_sha256, "audit_ref": None}
        try:
            allowed, reason = self.gate.decision(req, self.namespace, self.role, self.store.kind, authority)
        except RuntimeErrorClosed as exc:
            return None, {**receipt, "decided_at_utc": utc(), "verdict": "DENY",
                          "reason_code": str(exc), "effect_state": "NOT_EXECUTED"}
        receipt["decided_at_utc"] = utc()
        if not allowed:
            return None, {**receipt, "verdict": "DENY", "reason_code": reason, "effect_state": "NOT_EXECUTED"}
        try:
            value = self._execute(req, deadline)
        except UncertainWrite as exc:
            return None, {**receipt, "verdict": "ALLOW", "reason_code": str(exc), "effect_state": "UNKNOWN"}
        except StoreError as exc:
            return None, {**receipt, "verdict": "ALLOW", "reason_code": str(exc), "effect_state": "FAILED"}
        return value, {**receipt, "verdict": "ALLOW", "reason_code": reason,
                       "effect_state": "COMMITTED", "output_sha256": digest(canonical(value))}
