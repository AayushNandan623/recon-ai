# DNS subsystem decision

RECONAI retains the existing async dnspython implementation rather than replacing
it with dnsx. The current subsystem already provides bounded concurrency, retries,
TTL caching, CNAME-chain traversal, and isolated record-level errors. A dnsx
subprocess would not materially improve those properties and would add process and
JSON parsing failure modes.

Architecture-required coverage is provided by A, AAAA, CNAME, MX, NS, and TXT
queries. Each phase writes normalized JSONL evidence to
`artifacts/{target_id}/{scan_run_id}/dns/dnsx.jsonl` for replay and auditability.
