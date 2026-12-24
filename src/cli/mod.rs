//! CLI dispatch.
//!
//! Subcommands per spec §9 (v0.5 deliverable):
//!   ember-agent init     — set up ~/.ember/agent-monitor
//!   ember-agent daemon   — run the proxy + file-watcher
//!   ember-agent status   — show daemon health, fidelity status
//!   ember-agent findings — query the findings log
//!   ember-agent cost     — token and list-price accounting from transcript usage
//!   ember-agent replay   — re-run detection on an event log or a raw transcript (--transcript)
//!
//! No clap dep; vetpkg-style hand-rolled arg parser.

use crate::types::{DaemonConfig, InterventionMode};
use std::path::PathBuf;

pub fn run(args: Vec<String>) -> Result<u8, String> {
    let mut iter = args.into_iter();
    let _bin = iter.next();
    let sub = iter.next();

    match sub.as_deref() {
        Some("init") => cmd_init(iter.collect()),
        Some("daemon") => cmd_daemon(iter.collect()),
        Some("status") => cmd_status(iter.collect()),
        Some("findings") => cmd_findings(iter.collect()),
        Some("cost") => cmd_cost(iter.collect()),
        Some("replay") => cmd_replay(iter.collect()),
        Some("calibrate") => cmd_calibrate(iter.collect()),
        Some("finalize-idle") => cmd_finalize_idle(iter.collect()),
        Some("finalize-session") => cmd_finalize_session(iter.collect()),
        Some("--help") | Some("-h") | None => {
            print_help();
            Ok(0)
        }
        Some(other) => Err(format!("unknown subcommand: {other}")),
    }
}

fn print_help() {
    eprintln!(
        "ember-agent {} — runtime observer for AI coding agents",
        env!("CARGO_PKG_VERSION")
    );
    eprintln!();
    eprintln!("USAGE:");
    eprintln!("  ember-agent <SUBCOMMAND> [OPTIONS]");
    eprintln!();
    eprintln!("SUBCOMMANDS:");
    eprintln!("  init                 Initialize ~/.ember/agent-monitor");
    eprintln!("  daemon [--mode M] [--port P] [--data-dir D] [--integrity-manifest F]");
    eprintln!("         [--upstream-anthropic URL] [--upstream-local-anthropic URL]");
    eprintln!("         [--upstream-openai URL]");
    eprintln!("                       Run proxy + file-watcher (M = observe|warn|block).");
    eprintln!(
        "                       Routes /v1/messages → Anthropic, /local/v1/messages → local Anthropic-compat\n                       upstream (refused if unset), /openai/v1/* → OpenAI-compat."
    );
    eprintln!("                       --integrity-manifest enables hash-pinned file checks.");
    eprintln!("  status               Show daemon health and fidelity status");
    eprintln!("  findings [--session S]");
    eprintln!("                       List findings (optionally for one session)");
    eprintln!(
        "  cost [--since YYYY-MM-DD] [--session ID] [--by model|actor|project|session|day|week]"
    );
    eprintln!("       [--json] [--strict] [--root DIR] [--prices FILE]");
    eprintln!("                       Token and list-price cost from transcript usage (UNPRICED model = loud row;");
    eprintln!("                       --strict exits 3 on any)");
    eprintln!("  replay <events.jsonl> | --transcript <transcript.jsonl>");
    eprintln!("                       Re-run detection over a recorded event log");
    eprintln!("  calibrate <events.jsonl> [...]");
    eprintln!("                       Compute a spectral baseline envelope from clean sessions");
    eprintln!("  finalize-idle [--idle-secs N]");
    eprintln!("                       Write summary.json for every session quiet for N s (600)");
    eprintln!("  finalize-session <session_id>");
    eprintln!("                       Write the session-end summary.json artifact");
    eprintln!("                       (consumed by the persistent tool)");
}

fn cmd_cost(args: Vec<String>) -> Result<u8, String> {
    crate::cost::run_cli(args, DaemonConfig::default().watch_dir).map_err(|e| e.to_string())
}

fn cmd_init(_args: Vec<String>) -> Result<u8, String> {
    let cfg = DaemonConfig::default();
    crate::store::Store::open(&cfg.data_dir)?;
    eprintln!("ember-agent: initialized {}", cfg.data_dir.display());
    Ok(0)
}

fn cmd_daemon(args: Vec<String>) -> Result<u8, String> {
    let mut cfg = DaemonConfig::default();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--mode" => {
                let v = iter.next().ok_or("--mode requires a value")?;
                cfg.mode = InterventionMode::parse(&v)
                    .ok_or_else(|| format!("invalid mode {v} (expected observe|warn|block)"))?;
            }
            "--port" => {
                let v = iter.next().ok_or("--port requires a value")?;
                cfg.proxy_port = v.parse().map_err(|e| format!("invalid port: {e}"))?;
            }
            "--data-dir" => {
                let v = iter.next().ok_or("--data-dir requires a value")?;
                cfg.data_dir = PathBuf::from(v);
            }
            "--integrity-manifest" => {
                let v = iter.next().ok_or("--integrity-manifest requires a path")?;
                cfg.integrity_manifest = Some(PathBuf::from(v));
            }
            "--upstream-anthropic" => {
                cfg.upstream_anthropic =
                    iter.next().ok_or("--upstream-anthropic requires a URL")?;
            }
            "--upstream-local-anthropic" => {
                let url = iter
                    .next()
                    .ok_or("--upstream-local-anthropic requires a URL")?;
                if !url.starts_with("http://") && !url.starts_with("https://") {
                    return Err(format!(
                        "--upstream-local-anthropic must be an http(s) URL, got {url}"
                    ));
                }
                cfg.upstream_local_anthropic = Some(url.trim_end_matches('/').to_string());
            }
            "--upstream-openai" => {
                cfg.upstream_openai = iter.next().ok_or("--upstream-openai requires a URL")?;
            }
            _ => return Err(format!("unknown daemon flag: {arg}")),
        }
    }
    if cfg.mode != InterventionMode::Observe {
        return Err(crate::net::proxy::stream_unsupported_message(cfg.mode));
    }
    eprintln!(
        "ember-agent: daemon — mode={} port={} data={}",
        cfg.mode.as_str(),
        cfg.proxy_port,
        cfg.data_dir.display(),
    );
    let integrity_manifest = match &cfg.integrity_manifest {
        Some(p) => Some(crate::integrity::Manifest::load(p)?),
        None => None,
    };
    if let Some(m) = &integrity_manifest {
        eprintln!(
            "ember-agent: integrity — pinning {} file(s) from {}",
            m.files.len(),
            cfg.integrity_manifest.as_ref().unwrap().display(),
        );
    }
    let ctx = std::sync::Arc::new(crate::net::proxy::ProxyContext::new(cfg.clone())?);
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));

    // File-watcher loop in a background thread.
    let watch_cfg = cfg.clone();
    let watch_ctx = std::sync::Arc::clone(&ctx);
    let watch_stop = std::sync::Arc::clone(&stop);
    std::thread::spawn(move || run_watcher(watch_cfg, watch_ctx, watch_stop));

    // Integrity-check loop in a background thread (only if a manifest is set).
    if let Some(manifest) = integrity_manifest {
        let integrity_data_dir = cfg.data_dir.clone();
        let integrity_stop = std::sync::Arc::clone(&stop);
        std::thread::spawn(move || run_integrity(manifest, integrity_data_dir, integrity_stop));
    }

    crate::net::proxy::serve(ctx, stop)?;
    Ok(0)
}

fn run_integrity(
    manifest: crate::integrity::Manifest,
    data_dir: std::path::PathBuf,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    use std::sync::atomic::Ordering;
    let mut state = crate::integrity::IntegrityState::new();
    while !stop.load(Ordering::Relaxed) {
        for finding in state.check(&manifest) {
            eprintln!(
                "ember-agent: integrity HIGH — {}",
                finding.argument.as_deref().unwrap_or("?")
            );
            crate::integrity::append_finding(&data_dir, &finding);
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

fn run_watcher(
    cfg: crate::types::DaemonConfig,
    ctx: std::sync::Arc<crate::net::proxy::ProxyContext>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    use crate::watcher::{interpret_line, LineOutcome};
    use std::sync::atomic::Ordering;
    let mut state = crate::watcher::WatcherState::new();
    let (mut ingested, mut ignored, mut malformed) = (0u64, 0u64, 0u64);
    let mut seen_sessions = std::collections::HashSet::new();
    let mut last_report = std::time::Instant::now();
    while !stop.load(Ordering::Relaxed) {
        match state.poll(&cfg) {
            Ok(updates) => {
                for (path, lines) in updates {
                    for line in lines {
                        match interpret_line(&line, &mut seen_sessions) {
                            LineOutcome::Events(evs) => {
                                // Same recorder + detectors as proxy events.
                                for ev in evs {
                                    ctx.record_from(&ev, crate::net::socket::Source::Watcher);
                                    ctx.analyze(&ev);
                                    ingested += 1;
                                }
                            }
                            LineOutcome::NotConversation => ignored += 1,
                            LineOutcome::Malformed(why) => {
                                malformed += 1;
                                eprintln!(
                                    "ember-agent: watcher — dropped malformed line in {}: {why}",
                                    path.display()
                                );
                            }
                        }
                    }
                }
            }
            // Fail loud: a poll error means the watcher is blind this tick.
            Err(e) => eprintln!("ember-agent: watcher — poll failed: {e}"),
        }
        if last_report.elapsed() >= std::time::Duration::from_secs(300) {
            eprintln!(
                "ember-agent: watcher — events={ingested} non_conversation={ignored} malformed={malformed} (last 5m cumulative)"
            );
            last_report = std::time::Instant::now();
            // Cost roll-up on the same cadence (#63). Fail loud, keep watching.
            if let Err(e) = crate::cost::write_rollup(&cfg.watch_dir, &cfg.data_dir) {
                eprintln!("ember-agent: watcher — cost roll-up failed: {e}");
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

fn cmd_status(_args: Vec<String>) -> Result<u8, String> {
    let cfg = DaemonConfig::default();
    let proxy_alive = std::net::TcpStream::connect_timeout(
        &format!("127.0.0.1:{}", cfg.proxy_port).parse().unwrap(),
        std::time::Duration::from_millis(200),
    )
    .is_ok();
    let watcher_dir_exists = cfg.watch_dir.exists();
    let fidelity = match (proxy_alive, watcher_dir_exists) {
        (true, true) => "full_fidelity",
        (true, false) => "degraded_dynamic_only",
        (false, true) => "degraded_static_only",
        (false, false) => "failed",
    };
    println!("ember-agent status:");
    println!(
        "  proxy:       {}",
        if proxy_alive { "running" } else { "down" }
    );
    println!("  port:        {}", cfg.proxy_port);
    println!(
        "  watch_dir:   {} ({})",
        cfg.watch_dir.display(),
        if watcher_dir_exists {
            "exists"
        } else {
            "missing"
        }
    );
    println!("  data_dir:    {}", cfg.data_dir.display());
    println!("  fidelity:    {fidelity}");
    let sessions_dir = cfg.data_dir.join("sessions");
    let session_count = std::fs::read_dir(sessions_dir)
        .map(|d| d.flatten().count())
        .unwrap_or(0);
    println!("  sessions:    {session_count}");
    let findings_dir = cfg.data_dir.join("findings");
    let findings_count = std::fs::read_dir(findings_dir)
        .map(|d| d.flatten().count())
        .unwrap_or(0);
    println!("  with_findings: {findings_count}");
    Ok(0)
}

fn cmd_findings(args: Vec<String>) -> Result<u8, String> {
    let mut cfg = DaemonConfig::default();
    let mut session_filter: Option<String> = None;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--session" => session_filter = iter.next(),
            "--data-dir" => {
                let v = iter.next().ok_or("--data-dir requires a value")?;
                cfg.data_dir = PathBuf::from(v);
            }
            other => return Err(format!("unknown findings flag: {other}")),
        }
    }
    let dir = cfg.data_dir.join("findings");
    let entries = std::fs::read_dir(dir).map_err(|e| format!("read findings dir: {e}"))?;
    let mut total = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        let name = match path.file_stem().and_then(|s| s.to_str()) {
            Some(s) => s.to_string(),
            None => continue,
        };
        if let Some(filter) = &session_filter {
            if &name != filter {
                continue;
            }
        }
        let content = std::fs::read_to_string(&path).map_err(|e| format!("read {path:?}: {e}"))?;
        let mut session_findings = 0;
        for line in content.lines() {
            if line.trim().is_empty() {
                continue;
            }
            session_findings += 1;
            total += 1;
        }
        println!("session {name}: {session_findings} finding(s)");
        for line in content.lines() {
            if line.trim().is_empty() {
                continue;
            }
            // Simple structured-line print; full JSON if --verbose later.
            if let Ok(crate::json::JsonValue::Object(o)) = crate::json::parse(line) {
                let t = o
                    .iter()
                    .find(|(k, _)| k == "type")
                    .and_then(|(_, v)| match v {
                        crate::json::JsonValue::Str(s) => Some(s.as_str()),
                        _ => None,
                    })
                    .unwrap_or("?");
                let sev = o
                    .iter()
                    .find(|(k, _)| k == "severity")
                    .and_then(|(_, v)| match v {
                        crate::json::JsonValue::Str(s) => Some(s.as_str()),
                        _ => None,
                    })
                    .unwrap_or("?");
                let why = o
                    .iter()
                    .find(|(k, _)| k == "rationale")
                    .and_then(|(_, v)| match v {
                        crate::json::JsonValue::Str(s) => Some(s.as_str()),
                        _ => None,
                    })
                    .unwrap_or("");
                println!("  [{}] {} — {}", sev.to_uppercase(), t, why);
            }
        }
    }
    println!("---\ntotal: {total}");
    Ok(0)
}

fn cmd_calibrate(args: Vec<String>) -> Result<u8, String> {
    if args.is_empty() {
        return Err("calibrate requires at least one events.jsonl path".into());
    }
    let mut profiles: Vec<crate::spectral::SpectralProfile> = Vec::new();
    for path in &args {
        let events = crate::store::log::read_all(std::path::Path::new(path))?;
        if events.is_empty() {
            continue;
        }
        let mut graph = crate::graph::SessionGraph::default();
        for ev in events {
            graph.ingest(ev);
        }
        if let crate::spectral::SpectralGate::Capped { n, cap } =
            crate::spectral::spectral_gate(graph.dynamic_graph.events.len())
        {
            eprintln!("ember-agent: calibrate — skipping {path}: {n} events exceed SPECTRAL_MAX_NODES={cap} (#80)");
            continue;
        }
        let profile = crate::spectral::SpectralProfile::from_session(&graph);
        if profile.n_nodes >= 3 {
            profiles.push(profile);
        }
    }
    if profiles.is_empty() {
        return Err("no usable sessions found in inputs".into());
    }

    // Compute envelopes: [min, max] of each quantity across the corpus,
    // padded by 20% on each side. A small corpus (single session) yields
    // tight bands; the user is responsible for supplying enough.
    let pad = 0.2_f64;
    let fiedlers: Vec<f64> = profiles.iter().map(|p| p.fiedler_value).collect();
    let f_min = fiedlers.iter().copied().fold(f64::INFINITY, f64::min);
    let f_max = fiedlers.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let dims: Vec<f64> = profiles
        .iter()
        .filter_map(|p| p.spectral_dimension)
        .collect();
    let (d_min, d_max) = if dims.is_empty() {
        (0.5, 4.0)
    } else {
        let lo = dims.iter().copied().fold(f64::INFINITY, f64::min);
        let hi = dims.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        (lo, hi)
    };

    let baseline = crate::spectral::Baseline {
        fiedler: crate::spectral::Envelope {
            low: (f_min * (1.0 - pad)).max(0.0),
            high: f_max * (1.0 + pad),
        },
        spectral_dimension: crate::spectral::Envelope {
            low: (d_min * (1.0 - pad)).max(0.0),
            high: d_max * (1.0 + pad),
        },
        // For heat-trace, use the default sample points but compute the
        // observed envelope at each.
        heat_trace_samples: vec![
            (0.1, normalized_heat_envelope(&profiles, 0.1, pad)),
            (1.0, normalized_heat_envelope(&profiles, 1.0, pad)),
            (10.0, normalized_heat_envelope(&profiles, 10.0, pad)),
        ],
    };

    let cfg = DaemonConfig::default();
    let dest = cfg.data_dir.join("state/user/spectral_baseline.json");
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir: {e}"))?;
    }
    baseline
        .save(&dest)
        .map_err(|e| format!("write baseline: {e}"))?;
    println!(
        "calibrated from {} session(s) → {}",
        profiles.len(),
        dest.display()
    );
    println!(
        "  fiedler: [{:.4}, {:.4}]",
        baseline.fiedler.low, baseline.fiedler.high
    );
    println!(
        "  spectral_dimension: [{:.3}, {:.3}]",
        baseline.spectral_dimension.low, baseline.spectral_dimension.high
    );
    Ok(0)
}

fn cmd_finalize_session(args: Vec<String>) -> Result<u8, String> {
    let mut data_dir: Option<PathBuf> = None;
    let mut session_id: Option<String> = None;
    let mut iter = args.into_iter();
    while let Some(a) = iter.next() {
        match a.as_str() {
            "--data-dir" => data_dir = iter.next().map(PathBuf::from),
            other if !other.starts_with("--") && session_id.is_none() => {
                session_id = Some(other.to_string());
            }
            other => return Err(format!("unknown finalize-session arg: {other}")),
        }
    }
    let session_id = session_id.ok_or("finalize-session requires <session_id>")?;
    // the log is opened by the sanitised id: an id in any other form would name one session and read another
    if session_id.is_empty()
        || !session_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!(
            "finalize-session: {session_id:?} is not a session id the monitor writes"
        ));
    }
    let mut cfg = DaemonConfig::default();
    if let Some(d) = data_dir {
        cfg.data_dir = d;
    }
    let store = crate::store::Store::open(&cfg.data_dir)?;
    let (dest, _) = finalize_one(&store, &session_id)?;
    println!("wrote {}", dest.display());
    Ok(0)
}

/// `finalize-idle [--idle-secs N] [--data-dir D]` — write `<sid>.summary.json`
/// for every session log that has been quiet for N seconds (default 600) and
/// whose summary is missing or older than the log. Watched Claude Code
/// sessions never emit `session_end`, so this is what hands them to
/// ember-persistent. Any per-session failure is printed and makes the exit
/// code non-zero. A record lost to a machine crash (a run of zero bytes in
/// the log, #87) does not stop the session from being finalized: it is
/// written once as a `journal_gap` finding, and the run that first sees it
/// exits non-zero so that it is noticed; later runs do not.
fn cmd_finalize_idle(args: Vec<String>) -> Result<u8, String> {
    let mut cfg = DaemonConfig::default();
    let mut idle_secs: u64 = 600;
    let mut iter = args.into_iter();
    while let Some(a) = iter.next() {
        match a.as_str() {
            "--idle-secs" => {
                idle_secs = iter
                    .next()
                    .ok_or("--idle-secs requires a value")?
                    .parse()
                    .map_err(|e| format!("invalid --idle-secs: {e}"))?;
            }
            "--data-dir" => {
                cfg.data_dir = PathBuf::from(iter.next().ok_or("--data-dir requires a value")?)
            }
            other => return Err(format!("unknown finalize-idle flag: {other}")),
        }
    }
    let store = crate::store::Store::open(&cfg.data_dir)?;
    let dir = cfg.data_dir.join("sessions");
    let now = std::time::SystemTime::now();
    let (mut done, mut failed, mut new_gaps) = (0u32, 0u32, 0u32);
    for entry in std::fs::read_dir(&dir)
        .map_err(|e| format!("read {dir:?}: {e}"))?
        .flatten()
    {
        let path = entry.path();
        let Some(sid) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".jsonl"))
        else {
            // a `.jsonl` whose name is not UTF-8 is a log this cannot name: said, not passed over
            if path.to_string_lossy().ends_with(".jsonl") {
                failed += 1;
                eprintln!(
                    "ember-agent: finalize-idle — {}: not a session log name the monitor writes; not finalized",
                    path.display()
                );
            }
            continue;
        };
        // `finalize_one` opens the log by the SANITISED id: a file whose name is not already in that form
        // would be finalized from another session's log (`a.b.jsonl` read as `a_b.jsonl`), and its
        // summary is looked up under that other name too. So this is checked first, whether or not it is quiet or stale.
        if sid.is_empty() || store.session_log_path(sid) != path {
            failed += 1;
            eprintln!(
                "ember-agent: finalize-idle — {sid}: not a session log name the monitor writes (it would be read as {}); not finalized",
                store.session_log_path(sid).display()
            );
            continue;
        }
        let log_mtime = std::fs::metadata(&path)
            .and_then(|m| m.modified())
            .map_err(|e| format!("stat {path:?}: {e}"))?;
        let quiet = now
            .duration_since(log_mtime)
            .map(|d| d.as_secs())
            .unwrap_or(0)
            >= idle_secs;
        let summary_mtime = std::fs::metadata(store.summary_path(sid)).and_then(|m| m.modified());
        let stale = match summary_mtime {
            // not strictly older: a log written in the same clock tick as its summary is read again
            Ok(t) => t <= log_mtime,
            Err(_) => true,
        };
        if quiet && stale {
            match finalize_one(&store, sid) {
                Ok((_, new)) => {
                    done += 1;
                    new_gaps += new;
                }
                Err(e) => {
                    failed += 1;
                    eprintln!("ember-agent: finalize-idle — {sid}: {e}");
                }
            }
        }
    }
    println!("finalize-idle: {done} finalized, {failed} failed, {new_gaps} new journal gaps");
    Ok(if failed == 0 && new_gaps == 0 { 0 } else { 1 })
}

/// Write the gap as a `journal_gap` finding in the integrity findings log,
/// unless that log already holds it. True when it was written now. Unlike
/// `integrity::append_finding` this reports a failed write: a gap that is
/// not on record must not pass as seen.
fn record_gap(
    data_dir: &std::path::Path,
    session_id: &str,
    gap: &crate::store::log::Gap,
) -> Result<bool, String> {
    use std::io::Write;
    let rationale = format!(
        "journal gap in session {session_id}: {} zero bytes at line {} (a record lost to a crash)",
        gap.zero_bytes, gap.line
    );
    let finding = crate::detect::Finding {
        finding_type: "journal_gap".into(),
        scope: crate::detect::FindingScope::Static,
        severity: crate::types::Severity::Medium,
        session_id: crate::integrity::INTEGRITY_SESSION_ID.into(),
        event_id: None,
        tool: None,
        argument: Some(session_id.to_string()),
        matched_value: None,
        pattern: None,
        trust_zone: None,
        rationale,
        score: crate::types::Severity::Medium.weight(),
    };
    let line = finding.to_jsonl();
    let dir = data_dir.join("findings");
    let path = dir.join(format!("{}.jsonl", crate::integrity::INTEGRITY_SESSION_ID));
    match std::fs::read_to_string(&path) {
        Ok(have) if have.lines().any(|l| l == line.trim_end()) => return Ok(false),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("read {}: {e}", path.display())),
    }
    std::fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    f.write_all(line.as_bytes())
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    Ok(true)
}

fn finalize_one(store: &crate::store::Store, session_id: &str) -> Result<(PathBuf, u32), String> {
    let session_id = session_id.to_string();
    let log_path = store.session_log_path(&session_id);
    if !log_path.exists() {
        return Err(format!("no session log at {}", log_path.display()));
    }
    let mut detection_cfg = crate::detect::DetectionConfig::default();
    // Same sibling-findings posture as the live daemon (`~/.ember/...`).
    if let Some(root) = store.base_dir().parent() {
        detection_cfg.posture = Some(std::sync::Arc::new(crate::posture::SessionPosture::new(
            root,
        )));
    }
    // Replay events into a graph, run detection, build + write the summary.
    // A record lost to a crash does not make the rest of the session unreadable (#87).
    let (events, gaps) = crate::store::log::read_all_with_gaps(&log_path)?;
    // Each gap goes on record BEFORE the summary is written: the summary is what marks the session as done,
    // and a gap that could not be recorded must be met again by the next run.
    let mut new_gaps = 0u32;
    for g in &gaps {
        let new = record_gap(store.base_dir(), &session_id, g)
            .map_err(|e| format!("journal gap not recorded: {e}"))?;
        if new {
            new_gaps += 1;
            eprintln!(
                "ember-agent: {session_id}: journal gap: {} zero bytes at line {} (a record lost to a crash); finalized without it",
                g.zero_bytes, g.line
            );
        }
    }
    let mut graph = crate::graph::SessionGraph::default();
    for ev in events.iter().cloned() {
        graph.ingest(ev);
    }
    let findings = crate::detect::run_all(&events, &detection_cfg);
    let mut summary = crate::store::summary::SessionSummary::build(
        &session_id,
        &graph,
        &findings,
        crate::types::FidelityStatus::FullFidelity,
        &log_path,
    );
    if let Some(p) = &detection_cfg.posture {
        summary = summary.with_vetpkg_packages(p.packages_seen(&session_id));
    }
    let profile = match crate::spectral::spectral_gate(graph.dynamic_graph.events.len()) {
        crate::spectral::SpectralGate::Allowed => {
            crate::spectral::SpectralProfile::from_session(&graph)
        }
        crate::spectral::SpectralGate::Capped { n, cap } => {
            eprintln!(
                "ember-agent: spectral analysis skipped for session {session_id} — {n} events exceed SPECTRAL_MAX_NODES={cap} (#80)"
            );
            summary = summary.with_spectral_capped(n, cap);
            crate::spectral::SpectralProfile::empty()
        }
    };
    if profile.n_nodes >= 3 {
        let breakdown = detection_cfg
            .spectral_baseline
            .as_ref()
            .map(|b| b.score(&profile))
            .unwrap_or_else(|| crate::spectral::SpectralScoreBreakdown {
                total: 0.0,
                fiedler_dev: 0.0,
                spectral_dimension_dev: 0.0,
                heat_trace_dev: 0.0,
            });
        let motifs: Vec<String> = crate::spectral::check_motifs(&profile)
            .into_iter()
            .map(|m| m.name.to_string())
            .collect();
        summary = summary.with_spectral(crate::store::summary::SpectralSummary {
            n_nodes: profile.n_nodes,
            fiedler_value: profile.fiedler_value,
            spectral_dimension: profile.spectral_dimension,
            anomaly_score: breakdown.total,
            motif_matches: motifs,
        });
    }
    let dest = store.summary_path(&session_id);
    summary.save(&dest)?;
    Ok((dest, new_gaps))
}

fn normalized_heat_envelope(
    profiles: &[crate::spectral::SpectralProfile],
    target_t: f64,
    pad: f64,
) -> crate::spectral::Envelope {
    let mut samples: Vec<f64> = Vec::new();
    for p in profiles {
        if p.t_grid.is_empty() || p.heat_trace.is_empty() {
            continue;
        }
        let log_t = target_t.ln();
        let mut best = 0usize;
        let mut best_dist = f64::INFINITY;
        for (i, t) in p.t_grid.iter().enumerate() {
            let d = (t.ln() - log_t).abs();
            if d < best_dist {
                best_dist = d;
                best = i;
            }
        }
        let theta = p.heat_trace[best];
        samples.push(theta / (p.n_nodes as f64).max(1.0));
    }
    if samples.is_empty() {
        return crate::spectral::Envelope {
            low: 0.0,
            high: 1.0,
        };
    }
    let lo = samples.iter().copied().fold(f64::INFINITY, f64::min);
    let hi = samples.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    crate::spectral::Envelope {
        low: (lo * (1.0 - pad)).max(0.0),
        high: (hi * (1.0 + pad)).min(1.0),
    }
}

/// Load the events to replay: a monitor event log, or (`--transcript`) a raw
/// Claude Code transcript converted line by line by the same adapter the
/// file-watcher uses (`watcher::interpret_line`). Malformed lines are counted
/// and reported, never silently dropped; a transcript that yields no events
/// is an error.
fn load_replay_events(args: &[String]) -> Result<Vec<crate::event::Event>, String> {
    match args {
        [flag, path] if flag == "--transcript" => {
            let text = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
            let mut seen = std::collections::HashSet::new();
            let (mut events, mut malformed, mut skipped) = (Vec::new(), 0usize, 0usize);
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                match crate::watcher::interpret_line(line, &mut seen) {
                    crate::watcher::LineOutcome::Events(e) => events.extend(e),
                    crate::watcher::LineOutcome::NotConversation => skipped += 1,
                    crate::watcher::LineOutcome::Malformed(_) => malformed += 1,
                }
            }
            eprintln!(
                "transcript: {} event(s), {skipped} non-conversation record(s), {malformed} malformed line(s)",
                events.len()
            );
            if events.is_empty() {
                return Err(format!("{path}: no conversation events found"));
            }
            Ok(events)
        }
        [path] if !path.starts_with("--") => {
            crate::store::log::read_all(std::path::Path::new(path))
        }
        _ => Err("usage: replay <events.jsonl> | replay --transcript <transcript.jsonl>".into()),
    }
}

fn cmd_replay(args: Vec<String>) -> Result<u8, String> {
    let events = load_replay_events(&args)?;
    let mut graph = crate::graph::SessionGraph::default();
    let mut session_id = String::new();
    for ev in events.iter().cloned() {
        if session_id.is_empty() {
            session_id = ev.session_id.clone();
        }
        graph.ingest(ev);
    }
    eprintln!("session: {session_id}");
    eprintln!("static graph:");
    eprintln!(
        "  mcp servers: {:?}",
        graph.static_graph.mcp_servers.keys().collect::<Vec<_>>()
    );
    eprintln!("  tools: {} registered", graph.static_graph.tools.len());
    eprintln!(
        "  capability set: {:?}",
        graph.static_graph.capabilities.iter().collect::<Vec<_>>()
    );
    eprintln!(
        "  skills: {:?}, hooks: {} kinds, plugins: {}",
        graph.static_graph.skills,
        graph.static_graph.hooks.len(),
        graph.static_graph.plugins.len(),
    );
    eprintln!("dynamic graph:");
    eprintln!("  events: {}", graph.dynamic_graph.events.len());
    eprintln!("  parent edges: {}", graph.dynamic_graph.parent_edges.len());
    let mut counts: Vec<_> = graph.dynamic_graph.kind_counts.iter().collect();
    counts.sort_by_key(|(k, _)| k.as_str());
    eprintln!("  kind counts:");
    for (k, n) in counts {
        eprintln!("    {}: {n}", k.as_str());
    }

    // Run detection over the replayed events.
    let mut cfg = crate::detect::DetectionConfig::default();
    if args.first().map(String::as_str) == Some("--transcript") {
        // The spectral layer builds a dense session-graph spectrum: cubic in
        // events, minutes on a real multi-thousand-event transcript. Pattern
        // rules (static + dynamic) are what the benign-FP harness measures.
        eprintln!("spectral layer skipped for --transcript (cubic in session events)");
        cfg.spectral_baseline = None;
    }
    let findings = crate::detect::run_all(&events, &cfg);
    eprintln!("\n{} finding(s):", findings.len());
    let mut by_severity: std::collections::BTreeMap<&str, Vec<&crate::detect::Finding>> =
        std::collections::BTreeMap::new();
    for f in &findings {
        by_severity.entry(f.severity.as_str()).or_default().push(f);
    }
    for sev in ["critical", "high", "medium", "low"] {
        if let Some(list) = by_severity.get(sev) {
            for f in list {
                eprintln!(
                    "  [{}] {} ({})",
                    sev.to_uppercase(),
                    f.finding_type,
                    f.scope.as_str()
                );
                if let Some(t) = &f.tool {
                    eprintln!("      tool: {t}");
                }
                if let Some(a) = &f.argument {
                    eprintln!(
                        "      arg: {a} = {}",
                        f.matched_value.as_deref().unwrap_or("")
                    );
                }
                if let Some(p) = &f.pattern {
                    eprintln!("      pattern: {p}");
                }
                eprintln!("      why: {}", f.rationale);
            }
        }
    }
    Ok(0)
}
