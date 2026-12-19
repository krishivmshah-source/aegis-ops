use std::fs;
use std::path::Path;

use aegis_ops::{
    default_canary_abi_scenario, execute_aegis_pipeline, pep668_risk_batch_scenario,
    svg_telemetry::render_pipeline_svg, PipelineReport,
};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let scenario_arg = args.get(1).map(|s| s.as_str()).unwrap_or("canary-abi");
    let json_mode = args.iter().any(|a| a == "--json");

    let scenario = match scenario_arg {
        "pep668" => pep668_risk_batch_scenario(),
        _ => default_canary_abi_scenario(),
    };

    let rep = execute_aegis_pipeline(&scenario).expect("Aegis-Ops pipeline failed");

    if scenario_arg == "canary-abi" && !json_mode {
        let _ = fs::create_dir_all("assets");
        let svg = render_pipeline_svg(&rep);
        let _ = fs::write(Path::new("assets/aegis-pipeline-trace.svg"), svg);
    }

    if json_mode {
        print_json(&rep);
    } else {
        print_human_report(&rep);
    }
}

fn print_human_report(r: &PipelineReport) {
    let total_us: u128 = r.stage_us.iter().sum();
    println!("================================================================================");
    println!(
        " AEGIS-OPS :: 6-Layer Autonomous Incident & Mesh-Recovery Drill ({})",
        r.scenario_id
    );
    println!("================================================================================\n");

    println!(
        "[Layer 1 | {:>4} us] Fixed-Point GBP Limit Order Book & Latency Sentinel ({})",
        r.stage_us[0], r.alert.venue
    );
    println!(
        "  - Matched {} orders -> {} FIFO fills (zero IEEE-754 float drift) | BBO: {}/{} ticks",
        r.alert.orders_processed,
        r.alert.fills_executed,
        r.alert.best_bid_ticks,
        r.alert.best_ask_ticks
    );
    println!(
        "  - Tail Latency: baseline={} ns -> observed={} ns ({:.1}x outlier!) | CircuitBreaker={}\n",
        r.alert.baseline_p99_ns,
        r.alert.observed_p99_ns,
        r.alert.latency_spike_ratio,
        r.alert.circuit_breaker_armed
    );

    println!(
        "[Layer 2 | {:>4} us] Privacy-First Shannon Scrubber & Dockerfile Stage DAG Forensics",
        r.stage_us[1]
    );
    println!(
        "  - Redacted {} live credentials (PAT + high-entropy token) BEFORE RAG/AI/ledger ingestion",
        r.forensics.secrets_redacted
    );
    println!(
        "  - Parsed {} stages -> failed_stage='{}' (exit={}) -> Rule: {}",
        r.forensics.stages.len(),
        r.forensics.failed_stage,
        r.forensics.exit_code,
        r.forensics.rule_id
    );
    for dl in r.forensics.unified_diff_patch.lines() {
        println!("    {}", dl);
    }
    println!();

    println!(
        "[Layer 3 | {:>4} us] Embedded Hybrid Local RAG (LEB128 Varint BM25+ + HNSW + RRF)",
        r.stage_us[2]
    );
    println!(
        "  - Corpus CRC32: 0x{:08x} | Varint Postings: {} B",
        r.rag_crc32, r.rag_varint_bytes
    );
    println!(
        "  - Top Hit: {} [RRF={:.5} | BM25={:?} | HNSW={:?}]\n",
        r.top_runbook.runbook_id,
        r.top_runbook.rrf_score,
        r.top_runbook.bm25_rank,
        r.top_runbook.hnsw_rank
    );

    println!(
        "[Layer 4 | {:>4} us] BareMetal-Int4 Activation-Aware (Q4_AWQ) On-Device Neural Triage",
        r.stage_us[3]
    );
    println!(
        "  - Packed 4-bit Footprint: {} B ({:.2}x compression) | Outlier SQNR: {:.2} dB (Q4_AWQ) vs {:.2} dB (naive Q4_0)",
        r.triage.q4_footprint_bytes,
        r.triage.compression_ratio,
        r.triage.awq_q4_sqnr_db,
        r.triage.naive_q4_sqnr_db
    );
    println!(
        "  - Decision: {} ({:.1}% confidence) -> {}\n",
        r.triage.severity,
        r.triage.confidence * 100.0,
        r.triage.action
    );

    println!(
        "[Layer 5 | {:>4} us] GistDB Sharded Zero-Knowledge MVCC Ledger (London <-> Edinburgh CRDT)",
        r.stage_us[4]
    );
    println!(
        "  - Converged HLC Head: {} | Zero-Quota HTTP 304 ETag Reads: {} | Git Time-Travel Verified: {}\n",
        r.mvcc_head_rev, r.mvcc_zero_quota_304_hits, r.mvcc_time_travel_verified
    );

    println!(
        "[Layer 6 | {:>4} us] RefDrop Rotating Git-Ref & RFC 1035 DNS TXT Erasure Mesh",
        r.stage_us[5]
    );
    println!(
        "  - Rotating Ref: {} | DNS Zone: *.{}",
        r.mesh.rotating_git_ref, r.mesh.dns_zone
    );
    println!(
        "  - Sent {} RFC 1035 UDP packets (avg {} B) -> Dropped {} packets -> Bit-Exact ChaCha20-HMAC Peeling: {}\n",
        r.mesh.total_dns_packets_sent,
        r.mesh.avg_dns_packet_bytes,
        r.mesh.udp_packets_dropped,
        r.mesh_bit_exact_verified
    );

    println!(
        "=== PIPELINE COMPLETE in {} us ({:.2} ms) | Trace written to assets/aegis-pipeline-trace.svg ===",
        total_us,
        total_us as f64 / 1000.0
    );
}

fn print_json(r: &PipelineReport) {
    let total_us: u128 = r.stage_us.iter().sum();
    println!(
        "{{\"scenario_id\":\"{}\",\"orders_processed\":{},\"fills\":{},\"circuit_breaker\":{},\"secrets_redacted\":{},\"rule_id\":\"{}\",\"runbook_id\":\"{}\",\"severity\":\"{}\",\"awq_sqnr_db\":{:.2},\"naive_q4_sqnr_db\":{:.2},\"mvcc_304_hits\":{},\"mvcc_time_travel_ok\":{},\"dns_packets_sent\":{},\"dns_packets_dropped\":{},\"mesh_peeling_ok\":{},\"total_us\":{}}}",
        r.scenario_id,
        r.alert.orders_processed,
        r.alert.fills_executed,
        r.alert.circuit_breaker_armed,
        r.forensics.secrets_redacted,
        r.forensics.rule_id,
        r.top_runbook.runbook_id,
        r.triage.severity,
        r.triage.awq_q4_sqnr_db,
        r.triage.naive_q4_sqnr_db,
        r.mvcc_zero_quota_304_hits,
        r.mvcc_time_travel_verified,
        r.mesh.total_dns_packets_sent,
        r.mesh.udp_packets_dropped,
        r.mesh_bit_exact_verified,
        total_us
    );
}
