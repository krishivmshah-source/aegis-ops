//! Zero-Dependency SVG End-to-End Pipeline Trace & Telemetry Generator

use crate::PipelineReport;

pub fn render_pipeline_svg(rep: &PipelineReport) -> String {
    let stages = [
        (
            "1. Fixed-Point LOB & Anomaly",
            format!(
                "{} orders | p99 {}ns ({:.1}x) | CB={}",
                rep.alert.orders_processed,
                rep.alert.observed_p99_ns,
                rep.alert.latency_spike_ratio,
                rep.alert.circuit_breaker_armed
            ),
            rep.stage_us[0],
            "#38bdf8",
        ),
        (
            "2. Entropy Scrub & AST DAG",
            format!(
                "{} secrets scrubbed | rule={} (exit {})",
                rep.forensics.secrets_redacted, rep.forensics.rule_id, rep.forensics.exit_code
            ),
            rep.stage_us[1],
            "#f472b6",
        ),
        (
            "3. Hybrid HNSW + BM25+ RAG",
            format!(
                "hit={} (RRF {:.4}) | CRC32 {:08x}",
                rep.top_runbook.runbook_id, rep.top_runbook.rrf_score, rep.rag_crc32
            ),
            rep.stage_us[2],
            "#fbbf24",
        ),
        (
            "4. BareMetal Q4_AWQ Triage",
            format!(
                "{} ({:.1}%) | SQNR {:.1}dB vs {:.1}dB Q4_0",
                rep.triage.severity,
                rep.triage.confidence * 100.0,
                rep.triage.awq_q4_sqnr_db,
                rep.triage.naive_q4_sqnr_db
            ),
            rep.stage_us[3],
            "#fb923c",
        ),
        (
            "5. GistDB Zero-Knowledge MVCC",
            format!(
                "rev={} | {} zero-quota HTTP 304 hits | time-travel OK",
                &rep.mvcc_head_rev[..12],
                rep.mvcc_zero_quota_304_hits
            ),
            rep.stage_us[4],
            "#a78bfa",
        ),
        (
            "6. RefDrop DNS/Git Erasure",
            format!(
                "{}/{} UDP pkts dropped -> 100% ChaCha20-HMAC peeled",
                rep.mesh.udp_packets_dropped, rep.mesh.total_dns_packets_sent
            ),
            rep.stage_us[5],
            "#34d399",
        ),
    ];

    let total_us: u128 = rep.stage_us.iter().sum();
    let mut rows = String::new();
    for (i, (name, detail, us, color)) in stages.iter().enumerate() {
        let y = 74 + i * 44;
        rows.push_str(&format!(
            "  <rect x=\"18\" y=\"{y}\" width=\"844\" height=\"36\" rx=\"6\" fill=\"#0f172a\" stroke=\"#1e293b\"/>\n\
             <rect x=\"18\" y=\"{y}\" width=\"6\" height=\"36\" rx=\"3\" fill=\"{color}\"/>\n\
             <text x=\"36\" y=\"{ty}\" fill=\"{color}\" font-family=\"monospace\" font-size=\"12.5\" font-weight=\"bold\">{name}</text>\n\
             <text x=\"290\" y=\"{ty}\" fill=\"#e2e8f0\" font-family=\"monospace\" font-size=\"11.5\">{detail}</text>\n\
             <text x=\"780\" y=\"{ty}\" fill=\"#94a3b8\" font-family=\"monospace\" font-size=\"11.5\">{us} us</text>\n",
            y = y,
            ty = y + 22,
            color = color,
            name = name,
            detail = xml_escape(detail),
            us = us
        ));
    }

    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"880\" height=\"356\" viewBox=\"0 0 880 356\">\n\
           <rect width=\"880\" height=\"356\" rx=\"12\" fill=\"#060913\" stroke=\"#1e293b\" stroke-width=\"2\"/>\n\
           <text x=\"22\" y=\"32\" fill=\"#f8fafc\" font-family=\"monospace\" font-size=\"14.5\" font-weight=\"bold\">AEGIS-OPS :: 6-Layer Autonomous Incident &amp; Mesh-Recovery Trace ({total_us} us total)</text>\n\
           <text x=\"22\" y=\"54\" fill=\"#64748b\" font-family=\"monospace\" font-size=\"11.5\">Zero External Crates · Fixed-Point LOB -> Entropy Scrub/DAG -> Hybrid HNSW+BM25 -> Q4_AWQ -> MVCC -> DNS Peeling</text>\n\
         {rows}</svg>\n",
        total_us = total_us,
        rows = rows
    )
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}
