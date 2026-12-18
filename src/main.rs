use lunasense::{
    EpochFilter, GateConfig, GateDecision, LunasenseEngine, SpanMeta, VerificationTier,
};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::time::Instant;

fn print_usage() {
    eprintln!(
        "Lunasense v0.1.0 — Zero-dependency Epistemic Push-MTP Engine\n\n\
         Usage:\n  \
           lunasense index <path> -o <out.lsidx> [--epoch N] [--tier verified|corroborated|quarantined]\n  \
           lunasense draft --index <in.lsidx> --prefix <code_prefix> [--prompt <user_prompt>] [--epoch N] [--json]\n  \
           lunasense bench [--tokens N]\n"
    );
}

fn collect_source_files(p: &Path, out: &mut Vec<PathBuf>) {
    if p.is_file() {
        out.push(p.to_path_buf());
        return;
    }
    if let Ok(rd) = fs::read_dir(p) {
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        for ep in entries {
            let name = ep.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name.starts_with('.') || name == "target" || name == "node_modules" {
                continue;
            }
            if ep.is_dir() {
                collect_source_files(&ep, out);
            } else if let Some(ext) = ep.extension().and_then(|s| s.to_str()) {
                if matches!(
                    ext,
                    "rs" | "py"
                        | "ts"
                        | "tsx"
                        | "js"
                        | "sql"
                        | "go"
                        | "c"
                        | "h"
                        | "cpp"
                        | "json"
                        | "graphql"
                        | "proto"
                ) {
                    out.push(ep);
                }
            }
        }
    }
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn cmd_index(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("missing <path> for `lunasense index`".to_string());
    }
    let src_path = PathBuf::from(&args[0]);
    let mut out_path: Option<PathBuf> = None;
    let mut epoch: i64 = 0;
    let mut tier = VerificationTier::Verified;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--out" => {
                i += 1;
                out_path = Some(PathBuf::from(args.get(i).ok_or("missing -o value")?));
            }
            "--epoch" => {
                i += 1;
                epoch = args
                    .get(i)
                    .ok_or("missing --epoch value")?
                    .parse::<i64>()
                    .map_err(|_| "invalid --epoch integer")?;
            }
            "--tier" => {
                i += 1;
                tier = VerificationTier::from_label(args.get(i).ok_or("missing --tier value")?)
                    .ok_or("invalid --tier (use verified|corroborated|quarantined)")?;
            }
            other => return Err(format!("unknown option `{other}`")),
        }
        i += 1;
    }

    let out_file = out_path.ok_or("missing required `-o <out.lsidx>`")?;
    let mut files = Vec::new();
    collect_source_files(&src_path, &mut files);
    if files.is_empty() {
        return Err(format!(
            "no supported source files found under {}",
            src_path.display()
        ));
    }

    // Split on blank-line boundaries once a span reaches >= 1,600 bytes so multi-line function
    // signatures and struct/schema declarations are never sliced mid-declaration.
    let mut raw_docs: Vec<(String, SpanMeta)> = Vec::new();
    let mut span_id = 1u64;
    for f in &files {
        if let Ok(content) = fs::read_to_string(f) {
            let mut block = String::new();
            for line in content.lines() {
                if line.trim().is_empty() {
                    if block.len() >= 1_600 {
                        raw_docs
                            .push((block.clone(), SpanMeta::new(span_id, epoch, i64::MAX, tier)));
                        span_id += 1;
                        block.clear();
                    }
                    continue;
                }
                block.push_str(line);
                block.push('\n');
            }
            if !block.trim().is_empty() {
                raw_docs.push((block, SpanMeta::new(span_id, epoch, i64::MAX, tier)));
                span_id += 1;
            }
        }
    }

    let t0 = Instant::now();
    let borrowed: Vec<(&str, SpanMeta)> = raw_docs.iter().map(|(s, m)| (s.as_str(), *m)).collect();
    let engine = LunasenseEngine::from_texts(&borrowed, GateConfig::default());
    let bytes = engine.to_lsidx_bytes();
    let build_ms = t0.elapsed().as_secs_f64() * 1000.0;
    fs::write(&out_file, &bytes)
        .map_err(|e| format!("failed to write {}: {e}", out_file.display()))?;

    println!(
        "indexed files={} spans={} tokens={} size_kib={:.1} ({:.2} B/tok) build_ms={build_ms:.2} -> {}",
        files.len(),
        engine.index().num_spans(),
        engine.index().num_tokens(),
        bytes.len() as f64 / 1024.0,
        bytes.len() as f64 / (engine.index().num_tokens().max(1) as f64),
        out_file.display()
    );
    Ok(())
}

fn cmd_draft(args: &[String]) -> Result<(), String> {
    let mut index_path: Option<PathBuf> = None;
    let mut prefix: Option<String> = None;
    let mut prompt = String::new();
    let mut epoch: i64 = 0;
    let mut json_out = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--index" | "-i" => {
                i += 1;
                index_path = Some(PathBuf::from(args.get(i).ok_or("missing --index value")?));
            }
            "--prefix" => {
                i += 1;
                prefix = Some(args.get(i).ok_or("missing --prefix value")?.clone());
            }
            "--prompt" => {
                i += 1;
                prompt = args.get(i).ok_or("missing --prompt value")?.clone();
            }
            "--epoch" => {
                i += 1;
                epoch = args
                    .get(i)
                    .ok_or("missing --epoch value")?
                    .parse::<i64>()
                    .map_err(|_| "invalid --epoch integer")?;
            }
            "--json" => json_out = true,
            other => return Err(format!("unknown option `{other}`")),
        }
        i += 1;
    }

    let idx_file = index_path.ok_or("missing `--index <in.lsidx>`")?;
    let pfx = prefix.ok_or("missing `--prefix <code_prefix>`")?;
    let bytes = fs::read(&idx_file).map_err(|e| format!("read {}: {e}", idx_file.display()))?;
    let engine = LunasenseEngine::from_lsidx_bytes(&bytes, GateConfig::default())
        .map_err(|e| format!("corrupt index: {e}"))?;

    let filter = EpochFilter::new(epoch);
    let t0 = Instant::now();
    let decision = engine.draft_for_prefix(&prompt, &pfx, &filter);
    let elapsed_us = t0.elapsed().as_nanos() as f64 / 1000.0;

    match decision {
        GateDecision::Fire {
            continuation,
            full_reference,
            bayesian_lcb,
            matched_suffix_len,
            used_bpe_healing,
        } => {
            if json_out {
                println!(
                    "{{\"status\":\"fire\",\"latency_us\":{elapsed_us:.2},\"bayesian_lcb\":{bayesian_lcb:.4},\"matched_suffix_len\":{matched_suffix_len},\"used_bpe_healing\":{used_bpe_healing},\"continuation\":\"{}\",\"full_reference\":\"{}\"}}",
                    escape_json(&continuation),
                    escape_json(&full_reference)
                );
            } else {
                println!("{full_reference}");
            }
        }
        GateDecision::Passthrough { reason } => {
            if json_out {
                println!(
                    "{{\"status\":\"passthrough\",\"reason\":\"{reason}\",\"latency_us\":{elapsed_us:.2}}}"
                );
            }
        }
    }
    Ok(())
}

fn cmd_bench(args: &[String]) -> Result<(), String> {
    let mut target_tokens = 100_000usize;
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == "--tokens" {
            i += 1;
            target_tokens = args
                .get(i)
                .ok_or("missing --tokens value")?
                .parse::<usize>()
                .map_err(|_| "invalid --tokens integer")?;
        }
        i += 1;
    }

    let mut docs = Vec::new();
    let mut sid = 1u64;
    while docs.len() * 25 < target_tokens {
        let k = sid % 200;
        docs.push((
            format!(
                "pub fn open_verified_channel_{k}(endpoint: &str, lease_ticks: u64, strict_crc32: bool) -> Result<ChannelHandle, SdkError>;\n"
            ),
            SpanMeta::new(sid, 2, i64::MAX, VerificationTier::Verified),
        ));
        sid += 1;
    }
    let borrowed: Vec<(&str, SpanMeta)> = docs.iter().map(|(s, m)| (s.as_str(), *m)).collect();
    let tb = Instant::now();
    let engine = LunasenseEngine::from_texts(&borrowed, GateConfig::default());
    let build_ms = tb.elapsed().as_secs_f64() * 1000.0;
    let filter = EpochFilter::new(2);

    let iters = 1000usize;
    let mut lats = Vec::with_capacity(iters);
    let mut fires = 0usize;
    for q in 0..iters {
        let pfx = format!("pub fn open_verified_channel_{}(endpoint: &", q % 200);
        let t0 = Instant::now();
        let dec = engine.draft_for_prefix("Implement compliant client wrapper", &pfx, &filter);
        lats.push(t0.elapsed().as_nanos() as u64);
        if matches!(dec, GateDecision::Fire { .. }) {
            fires += 1;
        }
    }
    lats.sort_unstable();
    println!(
        "{{\"tokens\":{},\"spans\":{},\"build_ms\":{build_ms:.2},\"iters\":{iters},\"fires\":{fires},\"p50_us\":{:.2},\"p95_us\":{:.2},\"p99_us\":{:.2}}}",
        engine.index().num_tokens(),
        engine.index().num_spans(),
        lats[iters / 2] as f64 / 1000.0,
        lats[(iters * 95) / 100] as f64 / 1000.0,
        lats[(iters * 99) / 100] as f64 / 1000.0
    );
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_usage();
        return;
    }
    if args[0] == "-V" || args[0] == "--version" {
        println!("lunasense 0.1.0");
        return;
    }
    let res = match args[0].as_str() {
        "index" => cmd_index(&args[1..]),
        "draft" => cmd_draft(&args[1..]),
        "bench" => cmd_bench(&args[1..]),
        other => Err(format!("unknown subcommand `{other}`")),
    };
    if let Err(e) = res {
        eprintln!("error: {e}");
        process::exit(1);
    }
}
