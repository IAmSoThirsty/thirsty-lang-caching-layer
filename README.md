# Thirsty-Lang Caching Layer

`tl-cache` is a governed JSON-lines cache with a working local CLI. Thirsty-Lang
0.9.25 evaluates the namespace, role, operation and backend before any cache
operation. TARL restricts the guest to validated input on stdin and a decision
on stdout. Python owns storage, clocks, transactions and client transports.
The fixed role and namespace come from trusted launch settings, not the input.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install .
tl-cache serve --namespace example --role writer < fixtures/session.jsonl
```

This fixture writes one record, reads it, invalidates it by tag, and confirms
the miss. For a persistent local namespace, add `--backend sqlite --db cache.db`.
Distributed fixtures use the `redis` or `memcached` extra and a separately started
backend on `127.0.0.1`; add `--backend redis --port 16379` or
`--backend memcached --port 11211`. No default remote addresses or credentials.

| Capability | Memory | SQLite | Redis | Memcached |
| --- | --- | --- | --- | --- |
| Get/put/remove; bounded LRU, TTL; tag/prefix invalidation | Yes | Yes | Yes | Yes |
| Durable backing, cache-aside, write-through and restart-safe write-behind | No | Yes | No | No |
| Owner-checked expiring lease | Process-local | Same local database | One primary | No |

The durable write-behind mode acknowledges a persisted SQLite queue record,
not a completed backing write. Explicit `flush` applies a bounded batch; work
survives process restart and unflushed same-key values coalesce to the newest
value. Disk loss and downstream transactions are outside this guarantee.

Redis compare-and-replace uses one fixed server-side script on one primary.
Memcached uses its own gets/CAS/add operations. A Memcached eviction can
discard a cache namespace; it is not a durable store and cannot issue leases.
Leases have no fencing tokens and must not protect an external critical
operation. Backend failures do not silently fall back to a different cache.

See [the contract](contracts/cache.md) for requests, results, durability,
authority and operating bounds. See [the ledger](feature-ledger.json) and
[evidence](evidence/) for the tested combinations and the outstanding scope.
The application is MIT; the published runtime and optional client libraries are
separate dependencies.
