use lunasense::{
    escape_json, load_engine_from_file, send_daemon_request, DaemonServer, EpochFilter, GateConfig,
    GateDecision, LunasenseEngine, SpanMeta, SwarmConfig, SwarmCoordinator, VerificationTier,
    DEFAULT_DAEMON_ADDR,
};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::time::Instant;

fn default_index_path() -> PathBuf {
    PathBuf::from("repo.lsidx")
}

fn print_usage() {
    eprintln!(
        "Lunasense v{} — Zero-dependency Epistemic Push-MTP & Stigmergic Swarm Engine\n\n\
         Usage:\n  \
           lunasense index <path>... [-o <out.lsidx>] [--epoch N] [--tier verified|corroborated|quarantined]\n  \
           lunasense draft --index <in.lsidx> --prefix <code_prefix> [--prompt <user_prompt>] [--epoch N] [--json]\n  \
           lunasense serve --index <in.lsidx> [--addr 127.0.0.1:18765]\n  \
           lunasense query --prefix <code_prefix> [--prompt <user_prompt>] [--epoch N] [--addr 127.0.0.1:18765]\n  \
           lunasense augment --prompt <user_prompt> --prefix <p1> [--prefix <p2> ...] [--epoch N] [--addr 127.0.0.1:18765]\n  \
           lunasense reload [--index <in.lsidx>] [--addr 127.0.0.1:18765]\n  \
           lunasense bench [--tokens N]\n  \
           lunasense swarm-bench [--tokens N] [--queries Q] [--shards S] [--threads T]\n",
        env!("CARGO_PKG_VERSION")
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
                        | "toml"
                ) {
                    out.push(ep);
                }
            }
        }
    }
}

fn cmd_index(args: &[String]) -> Result<(), String> {
    let mut src_paths: Vec<PathBuf> = Vec::new();
    let mut out_path: Option<PathBuf> = None;
    let mut epoch: i64 = 0;
    let mut tier = VerificationTier::Verified;

    let mut i = 0usize;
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
            other if other.starts_with('-') => return Err(format!("unknown option `{other}`")),
            pos_arg => src_paths.push(PathBuf::from(pos_arg)),
        }
        i += 1;
    }

    if src_paths.is_empty() {
        return Err("missing <path> for `lunasense index`".to_string());
    }
    let out_file = out_path.unwrap_or_else(default_index_path);
    if let Some(parent) = out_file.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }

    let mut files = Vec::new();
    for sp in &src_paths {
        collect_source_files(sp, &mut files);
    }
    if files.is_empty() {
        return Err("no supported source files found".to_string());
    }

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

fn cmd_serve(args: &[String]) -> Result<(), String> {
    let mut index_path = default_index_path();
    let mut addr = DEFAULT_DAEMON_ADDR.to_string();
    let mut allow_non_loopback = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--index" | "-i" => {
                i += 1;
                index_path = PathBuf::from(args.get(i).ok_or("missing --index value")?);
            }
            "--addr" => {
                i += 1;
                addr = args.get(i).ok_or("missing --addr value")?.clone();
            }
            "--allow-non-loopback" => allow_non_loopback = true,
            other => return Err(format!("unknown option `{other}`")),
        }
        i += 1;
    }

    let engine = load_engine_from_file(&index_path)?;
    let server = DaemonServer::bind(&addr, engine, index_path, allow_non_loopback)?;
    server.run_blocking()
}

fn cmd_query(args: &[String]) -> Result<(), String> {
    let mut prefix: Option<String> = None;
    let mut prompt = String::new();
    let mut epoch: i64 = 0;
    let mut addr = DEFAULT_DAEMON_ADDR.to_string();

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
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
            "--addr" => {
                i += 1;
                addr = args.get(i).ok_or("missing --addr value")?.clone();
            }
            other => return Err(format!("unknown option `{other}`")),
        }
        i += 1;
    }

    let pfx = prefix.ok_or("missing `--prefix <code_prefix>`")?;
    let req_json = format!(
        "{{\"prompt\":\"{}\",\"prefix\":\"{}\",\"epoch\":{epoch}}}",
        escape_json(&prompt),
        escape_json(&pfx)
    );
    let (_, body) = send_daemon_request(&addr, "POST", "/draft", Some(&req_json))?;
    println!("{body}");
    Ok(())
}

fn cmd_augment(args: &[String]) -> Result<(), String> {
    let mut prefixes: Vec<String> = Vec::new();
    let mut prompt: Option<String> = None;
    let mut epoch: i64 = 0;
    let mut addr = DEFAULT_DAEMON_ADDR.to_string();

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--prefix" => {
                i += 1;
                prefixes.push(args.get(i).ok_or("missing --prefix value")?.clone());
            }
            "--prompt" => {
                i += 1;
                prompt = Some(args.get(i).ok_or("missing --prompt value")?.clone());
            }
            "--epoch" => {
                i += 1;
                epoch = args
                    .get(i)
                    .ok_or("missing --epoch value")?
                    .parse::<i64>()
                    .map_err(|_| "invalid --epoch integer")?;
            }
            "--addr" => {
                i += 1;
                addr = args.get(i).ok_or("missing --addr value")?.clone();
            }
            other => return Err(format!("unknown option `{other}`")),
        }
        i += 1;
    }

    let user_prompt = prompt.ok_or("missing `--prompt <user_prompt>`")?;
    let arr: Vec<String> = prefixes
        .iter()
        .map(|p| format!("\"{}\"", escape_json(p)))
        .collect();
    let req_json = format!(
        "{{\"prompt\":\"{}\",\"prefixes\":[{}],\"epoch\":{epoch}}}",
        escape_json(&user_prompt),
        arr.join(",")
    );
    let (_, body) = send_daemon_request(&addr, "POST", "/augment", Some(&req_json))?;
    println!("{body}");
    Ok(())
}

fn cmd_reload(args: &[String]) -> Result<(), String> {
    let mut index_path = default_index_path();
    let mut addr = DEFAULT_DAEMON_ADDR.to_string();

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--index" | "-i" => {
                i += 1;
                index_path = PathBuf::from(args.get(i).ok_or("missing --index value")?);
            }
            "--addr" => {
                i += 1;
                addr = args.get(i).ok_or("missing --addr value")?.clone();
            }
            other => return Err(format!("unknown option `{other}`")),
        }
        i += 1;
    }

    let req_json = format!(
        "{{\"index_path\":\"{}\"}}",
        escape_json(&index_path.display().to_string())
    );
    let (_, body) = send_daemon_request(&addr, "POST", "/reload", Some(&req_json))?;
    println!("{body}");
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

    let idx_file = index_path.unwrap_or_else(default_index_path);
    let pfx = prefix.ok_or("missing `--prefix <code_prefix>`")?;
    let engine = load_engine_from_file(&idx_file)?;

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

fn cmd_swarm_bench(args: &[String]) -> Result<(), String> {
    let mut target_tokens = 250_000usize;
    let mut total_queries = 10_000usize;
    let mut num_shards = 8usize;
    let mut num_threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8);

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--tokens" => {
                i += 1;
                target_tokens = args
                    .get(i)
                    .ok_or("missing --tokens")?
                    .parse()
                    .map_err(|_| "invalid --tokens")?;
            }
            "--queries" => {
                i += 1;
                total_queries = args
                    .get(i)
                    .ok_or("missing --queries")?
                    .parse()
                    .map_err(|_| "invalid --queries")?;
            }
            "--shards" => {
                i += 1;
                num_shards = args
                    .get(i)
                    .ok_or("missing --shards")?
                    .parse()
                    .map_err(|_| "invalid --shards")?;
            }
            "--threads" => {
                i += 1;
                num_threads = args
                    .get(i)
                    .ok_or("missing --threads")?
                    .parse()
                    .map_err(|_| "invalid --threads")?;
            }
            other => return Err(format!("unknown option `{other}`")),
        }
        i += 1;
    }

    let mut docs = Vec::new();
    let mut sid = 1u64;
    while docs.len() * 35 < target_tokens {
        let k = sid % 256;
        // Mix superseded v1, quarantined L0, and active v2 spans
        if sid % 3 == 0 {
            docs.push((
                format!(
                    "pub fn execute_swarm_stage_{k}(ctx: &LegacyCtx, dry_run: bool) -> Result<u64, LegacyErr>;\n"
                ),
                SpanMeta::new(sid, 0, 5, VerificationTier::Verified),
            ));
        } else if sid % 5 == 0 {
            docs.push((
                format!(
                    "pub fn execute_swarm_stage_{k}(ctx: &UntrustedCtx) -> Result<u64, LegacyErr>;\n"
                ),
                SpanMeta::quarantined(sid),
            ));
        } else {
            docs.push((
                format!(
                    "pub fn execute_swarm_stage_{k}(endpoint: &str, lease_epoch: i64, strict_quorum: bool) -> Result<StageReceipt, SwarmErr>;\n"
                ),
                SpanMeta::new(sid, 5, i64::MAX, VerificationTier::Verified),
            ));
        }
        sid += 1;
    }
    let borrowed: Vec<(&str, SpanMeta)> = docs.iter().map(|(s, m)| (s.as_str(), *m)).collect();

    let probe_strings: Vec<String> = (0..total_queries)
        .map(|q| format!("pub fn execute_swarm_stage_{}(endpoint: &", q % 256))
        .collect();
    let query_pairs: Vec<(&str, &str)> = probe_strings
        .iter()
        .map(|p| ("Implement swarm pipeline caller", p.as_str()))
        .collect();

    // 1. Monolithic single-index sequential baseline (no Stigmergic Blackboard, single thread)
    let t_mono_build = Instant::now();
    let mono_engine = LunasenseEngine::from_texts(&borrowed, GateConfig::default());
    let mono_build_ms = t_mono_build.elapsed().as_secs_f64() * 1000.0;
    let filter = EpochFilter::new(5);

    let t_mono_run = Instant::now();
    let mut mono_fires = 0usize;
    for &(prompt, pfx) in &query_pairs {
        if matches!(
            mono_engine.draft_for_prefix(prompt, pfx, &filter),
            GateDecision::Fire { .. }
        ) {
            mono_fires += 1;
        }
    }
    let mono_total_ms = t_mono_run.elapsed().as_secs_f64() * 1000.0;

    // 2. Sharded Stigmergic Swarm (parallel shard build + Scout Crystallization + Multi-Thread Forager)
    let swarm_cfg = SwarmConfig {
        worker_threads: num_threads.max(1),
        ..SwarmConfig::default()
    };
    let t_swarm_build = Instant::now();
    let swarm = SwarmCoordinator::from_sharded_texts(&borrowed, num_shards, swarm_cfg);
    let swarm_build_ms = t_swarm_build.elapsed().as_secs_f64() * 1000.0;

    // Cold Swarm Sweep (Scout Crystallization + Parallel Foragers)
    let t_swarm_cold = Instant::now();
    let cold_out = swarm.batch_forage_compact(&query_pairs, 5);
    let swarm_cold_ms = t_swarm_cold.elapsed().as_secs_f64() * 1000.0;
    let swarm_cold_fires = cold_out
        .iter()
        .filter(|d| matches!(d, lunasense::CompactForageHit::CrystalId(_)))
        .count();

    // Hot Crystallized Swarm Sweep (pure Stigmergic Blackboard parallel Foragers)
    let t_swarm_hot = Instant::now();
    let hot_out = swarm.batch_forage_compact(&query_pairs, 5);
    let swarm_hot_ms = t_swarm_hot.elapsed().as_secs_f64() * 1000.0;
    let swarm_hot_fires = hot_out
        .iter()
        .filter(|d| matches!(d, lunasense::CompactForageHit::CrystalId(_)))
        .count();

    let cold_speedup = mono_total_ms / swarm_cold_ms.max(0.000_1);
    let hot_speedup = mono_total_ms / swarm_hot_ms.max(0.000_1);
    let build_speedup = mono_build_ms / swarm_build_ms.max(0.000_1);

    println!(
        "{{\"tokens\":{},\"spans\":{},\"queries\":{total_queries},\"shards\":{num_shards},\"threads\":{},\
          \"mono_build_ms\":{mono_build_ms:.2},\"swarm_build_ms\":{swarm_build_ms:.2},\"build_speedup\":{build_speedup:.2},\
          \"mono_query_ms\":{mono_total_ms:.3},\"swarm_cold_ms\":{swarm_cold_ms:.3},\"swarm_hot_ms\":{swarm_hot_ms:.3},\
          \"cold_speedup_x\":{cold_speedup:.2},\"hot_crystallized_speedup_x\":{hot_speedup:.2},\
          \"mono_fires\":{mono_fires},\"swarm_cold_fires\":{swarm_cold_fires},\"swarm_hot_fires\":{swarm_hot_fires}}}",
        swarm.total_tokens(),
        swarm.total_spans(),
        num_threads.max(1)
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
        println!("lunasense {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let res = match args[0].as_str() {
        "index" => cmd_index(&args[1..]),
        "serve" => cmd_serve(&args[1..]),
        "query" => cmd_query(&args[1..]),
        "augment" => cmd_augment(&args[1..]),
        "reload" => cmd_reload(&args[1..]),
        "draft" => cmd_draft(&args[1..]),
        "bench" => cmd_bench(&args[1..]),
        "swarm-bench" => cmd_swarm_bench(&args[1..]),
        other => Err(format!("unknown subcommand `{other}`")),
    };
    if let Err(e) = res {
        eprintln!("error: {e}");
        process::exit(1);
    }
}
