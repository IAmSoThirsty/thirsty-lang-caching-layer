# Cache contract

## Requests

Each UTF-8 JSON line is one request, at most 16384 bytes. Every request has
exactly `schema: "TL-CACHE-REQUEST-1"`, `op`, `namespace` and the operation fields
below. Duplicate keys, non-finite numbers and unknown fields are refused before
launching the guest. Namespace names are 1–32 ASCII lowercase letters, digits
or hyphens, start with a letter, and must match the configured operator grant.
Keys and labels are 1–64 ASCII letters, digits, colon, period, underscore or
hyphen, starting with a letter or digit. The max item JSON is 2048 canonical
ASCII bytes, with at most eight unique tags.

| Operation | Extra fields | Role | Result |
| --- | --- | --- | --- |
| get | key | reader/writer | found, and source/value on a hit |
| put | key, value, tags, ttl_ms | writer | stored, evicted key or null, queued=false |
| remove | key | writer | removed count |
| invalidate | selector containing exactly tag or prefix | writer | removed count |
| get_aside | key, ttl_ms | writer; SQLite | found, and source/value on a hit |
| write_through | key, value, tags, ttl_ms | writer; SQLite | stored, evicted, queued=false |
| write_behind | key, value, tags, ttl_ms | writer; SQLite | stored, evicted, queued=true |
| flush | limit (1–128) | writer; SQLite | flushed and remaining counts |
| acquire | key, ttl_ms | writer; memory/SQLite/Redis | acquired, plus owner token if granted |
| release | key, token | writer; memory/SQLite/Redis | released |

TTL is an integer from 1–86400000 ms. A value with a deadline equal to the
current clock is expired. A read hit updates internal LRU metadata, but does
not extend TTL. General reads may not update values or refill from backing
storage. Missing and null-valued records are distinguishable.

## Results

A valid request returns `{result, receipt}`, with an HAP-1 receipt carrying
scope, policy SHA-256, input SHA-256 and either a refusal, completion, known
failure or unknown commit outcome. A failed result has `result: null`. This is
an immediate per-call receipt, not a durable audit log or signature. Validate
effective authority separately from the JSON schema. CLI exit code 0 means all
lines completed, 1 means at least one denial/store failure, 2 means at least
one invalid input/startup error. A line over the byte limit terminates the
stream. Python application callers use `Engine.request(bytes)` and receive
the same result and receipt, or an `InvalidRequest` for malformed input.
`tl-cache registration` prints the adapter's declared HAP-1 capabilities.

## Effects and bounds

An allowed request snapshots at most 128 cache entries, 128 backing records,
128 queued writes and 128 leases per namespace, bounded by an encoded 750000
byte cap. Where both persistence and cache apply, SQLite commits them in the
same transaction. Write-through replaces any pending write to that same key.
Write-behind updates cache and the SQLite queue in one transaction; flush
commits both the backing update and queue removal. Cache-aside consults the
newest staged value first and never reloads via external I/O.

An operation that changes state compares and replaces its exact snapshot;
conflicting operations retry from current state up to eight times. Concurrent
updates and invalidation are serialized by the adapter, not by cache clients'
trust in one another. Namespaced backend keyspaces must be controlled by the
operator and must not be directly editable by less privileged clients.
External backends operate only on numerical IPv4 loopback in this version,
with short socket timeouts. On ambiguous write results reconcile with a
subsequent read; do not blindly retry a request with an unknown outcome.
Distributed Redis reports use server time; Memcached cache expiry uses the
same-host clock. Only Redis single-primary and same-local-database lease
semantics are claimed; no cluster/failover, fencing or leader election.

## Reproducing backend evidence

The integration suite starts real Redis and Memcached subprocesses on loopback
when supplied to the test harness. Use:

```sh
python -m pip install '.[redis,memcached,test]'
CACHE_REDIS_SERVER=/path/to/redis-server CACHE_MEMCACHED=/path/to/memcached python tests/verify.py
```

Each request uses a bounded guest subprocess; this reference is not a low-latency cache benchmark. The backend daemons and their dependencies are not vendored or installed by
this package. Tests without daemon paths skip distributed cases instead of
reporting them as passed.
