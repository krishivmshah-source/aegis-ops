pub mod forensics_dag;
pub mod hybrid_rag;
pub mod lob_telemetry;
pub mod mesh_refdrop;
pub mod mvcc_ledger;
pub mod quant_triage;
pub mod svg_telemetry;

use std::time::Instant;

use forensics_dag::{analyze_canary_failure, ForensicsBundle};
use hybrid_rag::{EmbeddedRunbookRag, RunbookHit};
use lob_telemetry::{run_venue_telemetry_burst, TelemetryAlert};
use mesh_refdrop::{broadcast_and_recover_over_lossy_dns, MeshRecoveryReceipt};
use mvcc_ledger::{Hlc, ShardedMvccLedger};
use quant_triage::{OnDeviceQuantTriage, TriageDecision};

#[derive(Debug, Clone)]
pub struct ChaosScenarioInput<'a> {
    pub scenario_id: &'a str,
    pub venue: &'a str,
    pub orders_burst: u64,
    pub canary_stall_ns: u64,
    pub raw_dockerfile: &'a str,
    pub raw_buildkit_log: &'a str,
}

#[derive(Debug, Clone)]
pub struct PipelineReport {
    pub scenario_id: String,
    pub alert: TelemetryAlert,
    pub forensics: ForensicsBundle,
    pub top_runbook: RunbookHit,
    pub rag_crc32: u32,
    pub rag_varint_bytes: usize,
    pub triage: TriageDecision,
    pub mvcc_genesis_incident_rev: String,
    pub mvcc_head_rev: String,
    pub mvcc_zero_quota_304_hits: usize,
    pub mvcc_time_travel_verified: bool,
    pub mesh: MeshRecoveryReceipt,
    pub mesh_bit_exact_verified: bool,
    pub stage_us: [u128; 6],
}

pub fn execute_aegis_pipeline(input: &ChaosScenarioInput<'_>) -> Result<PipelineReport, &'static str> {
    // Stage 1: Fixed-Point GBP Limit Order Book & Latency Anomaly Engine
    let t1 = Instant::now();
    let alert = run_venue_telemetry_burst(input.venue, input.orders_burst, input.canary_stall_ns);
    let s1_us = t1.elapsed().as_micros().max(1);

    // Stage 2: Privacy-First Shannon Entropy Secret Scrubber + Dockerfile AST/DAG Forensics
    let t2 = Instant::now();
    let forensics = analyze_canary_failure(input.raw_dockerfile, input.raw_buildkit_log);
    let s2_us = t2.elapsed().as_micros().max(1);

    // Stage 3: Zero-Framework Hybrid BM25+ Varint + Multi-Layer HNSW + RRF Runbook Retrieval
    let rag = EmbeddedRunbookRag::build_default_sre_corpus(32);
    let t3 = Instant::now();
    let hits = rag.retrieve_hybrid(&forensics.rag_search_query, 2);
    let top_runbook = hits.into_iter().next().ok_or("no runbook retrieved")?;
    let s3_us = t3.elapsed().as_micros().max(1);

    // Stage 4: BareMetal-Int4 Activation-Aware (`Q4_AWQ`) Neural Incident Triage
    let triage_engine = OnDeviceQuantTriage::new_calibrated();
    let t4 = Instant::now();
    let triage = triage_engine.evaluate(&alert, &forensics, &top_runbook);
    let s4_us = t4.elapsed().as_micros().max(1);

    // Stage 5: Sharded Zero-Knowledge MVCC GistDB Ledger (Multi-Region HLC CRDT + HTTP 304 ETag + Time Travel)
    let t5 = Instant::now();
    let mut ledger = ShardedMvccLedger::new(b"cluster-uk-venue-master-passphrase");
    let incident_key = format!("incident:{}", input.scenario_id);

    let rev_open = ledger.commit_crdt(
        &incident_key,
        b"state=DETECTED;cb=ARMING",
        Hlc {
            wall_ms: 1_797_718_000_100,
            logical: 0,
            node_id: "london-primary".to_string(),
        },
    );
    // Concurrent Edinburgh DR node converges cleanly via HLC LWW CRDT
    let final_record = format!(
        "state=MITIGATED;rule={};runbook={};action={}",
        forensics.rule_id, top_runbook.runbook_id, triage.action
    );
    let rev_head = ledger.commit_crdt(
        &incident_key,
        final_record.as_bytes(),
        Hlc {
            wall_ms: 1_797_718_000_105,
            logical: 1,
            node_id: "edinburgh-dr".to_string(),
        },
    );

    // Simulate 12 dashboard polling reads using HTTP `If-None-Match` ETag -> 0 GitHub API quota.
    let etag = ledger.head_etag();
    for _ in 0..12 {
        let _ = ledger.get_verified(&incident_key, Some(&etag), None)?;
    }
    // Verify Git revision time-travel back to `rev_open`
    let historical = ledger
        .get_verified(&incident_key, None, Some(&rev_open))?
        .ok_or("missing historical revision")?;
    let time_travel_ok = historical == b"state=DETECTED;cb=ARMING";
    let s5_us = t5.elapsed().as_micros().max(1);

    // Stage 6: RefDrop Zero-Server ChaCha20-HMAC + RFC 1035 DNS TXT Peeling Erasure Broadcast (20% UDP loss)
    let t6 = Instant::now();
    let emergency_wire = format!(
        "AEGIS|{}|cb={}|rb={}|patch_bytes={}",
        input.scenario_id,
        alert.circuit_breaker_armed,
        top_runbook.runbook_id,
        forensics.unified_diff_patch.len()
    );
    let mesh = broadcast_and_recover_over_lossy_dns(
        b"aegis-mesh-32byte-preshared-key!",
        9_102_400,
        emergency_wire.as_bytes(),
        4, // Drop 20% of RFC 1035 UDP DNS packets in transit.
    )?;
    let mesh_ok = mesh.recovered_payload == emergency_wire.as_bytes();
    let s6_us = t6.elapsed().as_micros().max(1);

    Ok(PipelineReport {
        scenario_id: input.scenario_id.to_string(),
        alert,
        forensics,
        top_runbook,
        rag_crc32: rag.snapshot_crc32,
        rag_varint_bytes: rag.varint_bytes,
        triage,
        mvcc_genesis_incident_rev: rev_open,
        mvcc_head_rev: rev_head,
        mvcc_zero_quota_304_hits: ledger.zero_quota_304_hits,
        mvcc_time_travel_verified: time_travel_ok,
        mesh,
        mesh_bit_exact_verified: mesh_ok,
        stage_us: [s1_us, s2_us, s3_us, s4_us, s5_us, s6_us],
    })
}

pub fn default_canary_abi_scenario() -> ChaosScenarioInput<'static> {
    ChaosScenarioInput {
        scenario_id: "INC-2026-LON-01",
        venue: "LON-LMAX-EDGE-01",
        orders_burst: 25_000,
        canary_stall_ns: 4_850, // 45.1x p99 tail-latency jump.
        raw_dockerfile: "\
FROM rust:1.85-bookworm AS builder
ENV GITHUB_TOKEN=ghp_LiveProdSecretToken9876543210abcdef
WORKDIR /gateway
COPY . .
RUN cargo build --release

FROM alpine:3.20 AS runtime
COPY --from=builder /gateway/target/release/fix-order-router /usr/local/bin/fix-order-router
RUN /usr/local/bin/fix-order-router --healthcheck",
        raw_buildkit_log: "\
#7 [builder 4/4] RUN cargo build --release
#8 [runtime 2/3] COPY --from=builder /gateway/target/release/fix-order-router /usr/local/bin/fix-order-router
#9 [runtime 3/3] RUN /usr/local/bin/fix-order-router --healthcheck
#9 0.091 DEPLOY_KEY=aB9xQ7mP4zK2wL8nR5vT1yH6jF3cD0sG
#9 0.094 Error loading shared library ld-linux-x86-64.so.2: No such file or directory
#9 0.095 Error relocating /usr/local/bin/fix-order-router: __libc_start_main: symbol not found
#9 ERROR: process \"/bin/sh -c /usr/local/bin/fix-order-router --healthcheck\" did not complete successfully: exit code: 127",
    }
}

pub fn pep668_risk_batch_scenario() -> ChaosScenarioInput<'static> {
    ChaosScenarioInput {
        scenario_id: "INC-2026-EDI-02",
        venue: "EDI-RISK-BATCH-02",
        orders_burst: 15_000,
        canary_stall_ns: 320,
        raw_dockerfile: "\
FROM debian:bookworm-slim AS risk_worker
ENV API_KEY=sk-live-RiskEngineSecretKey123456789
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-pip && rm -rf /var/lib/apt/lists/*
RUN pip3 install --no-cache-dir polars",
        raw_buildkit_log: "\
#5 [risk_worker 3/3] RUN pip3 install --no-cache-dir polars
#5 0.331 error: externally-managed-environment (PEP 668)
#5 ERROR: process \"/bin/sh -c pip3 install --no-cache-dir polars\" did not complete successfully: exit code: 1",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_end_to_end_6_layer_canary_abi_pipeline() {
        let rep = execute_aegis_pipeline(&default_canary_abi_scenario()).unwrap();

        // Layer 1: Fixed-point LOB & anomaly
        assert_eq!(rep.alert.orders_processed, 25_000);
        assert!(rep.alert.fills_executed > 15_000);
        assert!(rep.alert.circuit_breaker_armed);

        // Layer 2: Zero secret leakage + stage DAG + diff synthesis
        assert_eq!(rep.forensics.secrets_redacted, 2);
        assert!(!rep.forensics.scrubbed_dockerfile.contains("ghp_LiveProd"));
        assert!(!rep.forensics.scrubbed_log.contains("aB9xQ7mP4zK2"));
        assert_eq!(rep.forensics.rule_id, "ALPINE_GLIBC_ABI_MISMATCH");
        assert!(rep.forensics.unified_diff_patch.contains("+FROM debian:bookworm-slim AS runtime"));

        // Layer 3: Hybrid varint-BM25+ & HNSW RRF retrieval
        assert_eq!(rep.top_runbook.runbook_id, "RB-101-ABI-GLIBC-MUSL");

        // Layer 4: BareMetal Q4_AWQ rescues outlier SQNR over naive Q4_0
        assert!(
            rep.triage.awq_q4_sqnr_db > rep.triage.naive_q4_sqnr_db + 8.0,
            "expected AWQ SQNR ({}) >> naive Q4_0 ({})",
            rep.triage.awq_q4_sqnr_db,
            rep.triage.naive_q4_sqnr_db
        );
        assert_eq!(rep.triage.severity, "SEV-1 CRITICAL");

        // Layer 5: Zero-knowledge MVCC 304 ETag hits + Git time-travel
        assert_eq!(rep.mvcc_zero_quota_304_hits, 12);
        assert!(rep.mvcc_time_travel_verified);

        // Layer 6: RefDrop RFC 1035 DNS TXT erasure recovery under packet loss
        assert!(rep.mesh.udp_packets_dropped >= 3);
        assert!(rep.mesh_bit_exact_verified);
    }

    #[test]
    fn test_end_to_end_pep668_scenario() {
        let rep = execute_aegis_pipeline(&pep668_risk_batch_scenario()).unwrap();
        assert_eq!(rep.forensics.rule_id, "PEP668_EXTERNALLY_MANAGED");
        assert_eq!(rep.top_runbook.runbook_id, "RB-204-PEP668-VENV");
        assert!(rep.mesh_bit_exact_verified);
    }
}
