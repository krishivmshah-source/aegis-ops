# aegis-ops

`aegis-ops` is a local incident triage and state-recovery engine written in standard-library Rust with a small Python test harness. It wires together six components into a single closed loop (~2.7 ms end-to-end on a single core):

1. **Order book latency monitor (`src/lob_telemetry.rs`)** - Price-time priority limit order book using integer basis-point ticks (`i64`) that trips a circuit breaker when p99 matching latency diverges from baseline.
2. **Build log scrubber and AST diff generator (`src/forensics_dag.rs`)** - Redacts credentials and high-entropy tokens (Shannon byte entropy >= 4.20 bits) before logs touch downstream indexes or storage, parses multi-stage `Dockerfile` dependencies, and emits a unified diff fix.
3. **Hybrid runbook search (`src/hybrid_rag.rs`)** - Searches local remediation runbooks using LEB128 varint-compressed BM25+ postings, a multi-layer HNSW cosine graph, Reciprocal Rank Fusion (`k = 60`), and an IEEE CRC32 corpus check.
4. **4-bit quantized triage model (`src/quant_triage.rs`)** - Runs a group-32 4-bit matrix-vector scoring pass (`Q4_AWQ`) over `[telemetry_features || runbook_embedding]`. Channel pre-scaling keeps activation outliers (such as a 45x p99 latency spike) from saturating 4-bit blocks.
5. **Sharded encrypted MVCC log (`src/mvcc_ledger.rs`)** - Replicates incident state across 16 HMAC-indexed ChaCha20-HMAC shards with Hybrid Logical Clock (HLC) last-writer-wins merge, HTTP `304 Not Modified` ETag tracking, and historical revision reads.
6. **DNS TXT / Git ref broadcast (`src/mesh_refdrop.rs`)** - Packages the signed mitigation record into RFC 1035 DNS `TXT` packets with 2D XOR parity stripes so peers can peel back dropped UDP packets without a central broker.

![Pipeline trace](assets/aegis-pipeline-trace.svg)

## Stage timings

Measured on Linux (`rustc -O`, single thread, `INC-2026-LON-01` drill):

| Stage | Module | Time | Notes |
| :--- | :--- | ---: | :--- |
| Order book + sentinel | `src/lob_telemetry.rs` | `2,431 us` | 25,000 orders, 19,059 FIFO fills, 45.1x p99 spike |
| Scrubber + Dockerfile DAG | `src/forensics_dag.rs` | `47 us` | 2 secrets redacted, `glibc`/`musl` runtime patch |
| Hybrid BM25+ / HNSW | `src/hybrid_rag.rs` | `15 us` | `RB-101-ABI-GLIBC-MUSL` ranked #1 in both indexes |
| 4-bit `Q4_AWQ` triage | `src/quant_triage.rs` | `18 us` | 27.04 dB SQNR vs 9.97 dB naive symmetric `Q4_0` |
| Sharded MVCC state | `src/mvcc_ledger.rs` | `111 us` | 12 ETag 304 cache hits, revision lookup verified |
| RFC 1035 DNS peeling | `src/mesh_refdrop.rs` | `46 us` | 3 of 10 UDP packets dropped, full payload recovered |
| **Total** | | **`2,668 us`** | |

## Usage

```bash
# Run Rust unit and integration tests
cargo test --release

# Run default canary failure drill and write assets/aegis-pipeline-trace.svg
cargo run --release

# Emit JSON output for a specific scenario (canary-abi | pep668)
cargo run --release -- pep668 --json

# Run Python multi-scenario test harness
python3 python/aegis_chaos_orchestrator.py
```

## License

MIT
