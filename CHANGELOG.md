# Changelog

All notable changes to this crate. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
versions tracking `Cargo.toml` `version`.

This file covers code changes. Detection-rule and fixture changes live
in [`threat-intel/CHANGELOG.md`](threat-intel/CHANGELOG.md).

## [Unreleased]

### Fixed
- `finalize-session` and `finalize-idle` refuse an empty session id (a log named exactly `.jsonl`): it is counted as failed, not finalized.

### Fixed (#73, #14)
- **Flaky integrity tests on macOS.** Parallel tests could get the same `pid+nanos` temp dir and read each other's files. Each temp
  dir now also carries the test name and a process-wide counter, and is made with `create_dir` so a collision fails. Test-only.

### Fixed (#89)
- **OpenCode e2e tests failed on every run.** models.dev marked `claude-opus-4-5` deprecated, and OpenCode (pinned binary, but a
  freshly downloaded model list) drops deprecated models before sending any request. `tests/harness_e2e.rs` now sets
  `OPENCODE_DISABLE_MODELS_FETCH=1`, and a run that never reaches the upstream fails with a message naming this cause. Test-only.

### Fixed
- `finalize-idle`: a record lost to a machine crash (a run of zero bytes at the start of a log line) no longer makes its session unfinalizable for good. The session is finalized without the lost record, the gap is written once as a `journal_gap` finding in the integrity findings log, and only the run that first sees it exits non-zero. A zero byte anywhere else, or any other line that does not parse, is still an error; `store::log::read_all` still refuses a gap (#87).

### Changed
- Public-repo cleanup: commercial-split text removed from the design docs, the lab's own dogfood setup moved to `docs/dogfood.md`, `Cargo.toml` `readme` now points at `README.md`, and `.claude/settings.json` (plugin enablement only) removed. README status line and quick start corrected (pre-release; `status` checks the default port only). No code behaviour change.

### Fixed (#80)
- **`finalize-idle` no longer runs the O(n^3) Jacobi solver on whole sessions.** The 256-node cap from #68 is now one shared constant and
  gate (`spectral::SPECTRAL_MAX_NODES`, `spectral_gate`) used by the proxy, the daemon finalizer, `finalize-idle`, `calibrate` and offline
  replay. A capped session gets a `spectral_skipped` finding and `"spectral_capped":{"n_nodes":N,"cap":256}` in its summary (additive field,
  `spectral_summary` absent), never a silent skip. `eigh` panics above `EIGH_HARD_MAX_NODES` (1024) so a caller that forgets the gate fails
  fast. Sessions at or below the cap are byte-identical to before. Tests: `tests/finalize_cap.rs`, `jacobi::refuses_input_above_hard_max`.

### Added (#74)
- **Local-model Anthropic route.** `--upstream-local-anthropic URL` maps the exact path `/local/v1/messages` (query kept) to a local
  Anthropic-compatible server (llama-server), so `claude -p` Route B jobs with `ANTHROPIC_BASE_URL=http://127.0.0.1:9452/local`
  are recorded like any session. Fail-closed: unconfigured is `503`, unreachable is `502`, never a fallback to api.anthropic.com.
  Tests: `tests/local_anthropic_route.rs`.

### Added (class guard, #64)
- **Real-client compatibility gate.** `tests/claude_code_e2e.rs` runs the installed `claude -p` through the proxy against a mock
  upstream (API key and bearer auth, `fable`/`opus`, `stream-json`, upstream 400); CI installs a pinned Claude Code and fails if it is
  missing. Reintroducing the #58 route bug or the #60 wrapper makes it fail (`API Error: JSON Parse error`, "issue with the selected model").
- **Wire-capture fixture** `tests/fixtures/claude-code/2.1.305/` replayed by the request-shape and forwarding tests instead of a
  hand-written shape; `just capture-claude-code` refreshes it, a newer installed client warns.
- **`just install` / `scripts/install.sh`**: build, restart, real-client acceptance for `fable` and `opus`, rollback to `<bin>.prev` on failure.
- **Codex CLI, OpenCode and Pi gate** (`tests/harness_e2e.rs`): the installed binaries (pinned in CI: 0.163.0, 1.19.3, 0.73.1) run through the proxy
  against a mock upstream (Codex: Responses API via `/openai/v1`; OpenCode and Pi: Anthropic provider via `/v1/messages`), each with an upstream-400 test.
  Mock upstream now speaks OpenAI Responses and Chat Completions SSE.

### Fixed
- **Main-thread streaming requests hung behind analysis (#68).** Claude Code replays the whole conversation per request; the proxy
  re-ingested all of it into the session graph and ran O(n^3) spectral analysis (twice per 5 events, under the global `graphs` lock)
  *before* spawning curl, so a long session's request waited minutes and every other request queued on the lock (live daemon: six
  handler threads at 5-10 CPU-minutes each). Now: observe mode ingests only events not yet seen for the session and runs ingest off
  the forward path; spectral analysis runs on a snapshot outside the lock and is skipped above `SPECTRAL_MAX_NODES` (256) with a
  one-time log line; a streaming request with no upstream response head after 60 s (`EMBER_AGENT_FIRST_BYTE_SECS`) is failed with a
  502 naming the watchdog and a `HIGH watchdog` log line. Dedupe applies in all modes (key: full SHA-256 of kind + body; a history that does not extend the previous one resets the session's counts; an event is marked seen only after record and analyze succeed; in warn/block an event with a High finding stays unseen so a retry re-trips it); warn/block still analyse inline. Skipping spectral emits a `spectral_skipped` Medium finding, not just a log line. Observe ingest threads are bounded by `MAX_CONCURRENT`. **Needs a service restart
  (do not restart while a driver session is attached).** Tests: `tests/streaming_hang_68.rs`.
- **Anthropic forwarder flattened every reply (#60).** It returned curl's stdout wrapped in a synthetic `200 application/json`, so a 401 became
  200, gzip bytes (from the forwarded `accept-encoding`) were labelled JSON (`API Error: JSON Parse error`), and `stream: true` SSE was
  buffered into one fake body. Now upstream status, status text and headers (minus hop-by-hop) reach the client; `accept-encoding` is
  stripped upstream; SSE streams through chunked in observe mode with events inspected in flight. **Breaking for `--mode warn|block`:**
  the daemon refuses to start (library `serve`: 501 on `stream:true`), naming #60, until a stream-aware strip exists; the README systemd
  example now uses `--mode observe`. Tests: `tests/anthropic_forwarding.rs`.
- **Proxy 404'd Claude Code's `POST /v1/messages?beta=true` (#58).** Routes now match on the URI path only (`proto::path_only`); the
  original query string is forwarded upstream unchanged (Anthropic `upstream_path` previously hard-coded `/v1/messages`). Same for
  OpenAI routes and `/health`. Tests: proto unit tests and `tests/claude_code_request_shape.rs` (mock upstream, exact header shape).

### Added
- **`ember-agent cost` — token and list-price accounting from transcript `usage` (#63).** Watcher-side, no network. Reads
  `~/.claude/projects/**` (sessions and `subagents/*.jsonl`), counts each API message once (transcripts repeat a message per content
  block and only `output_tokens` grows across the repeats, so the largest value per `message.id` wins), prices it from the pinned
  `prices.toml` (`valid_from`/`reviewed_until`, source path; printed in every table), and rolls up `--by model|actor|project|session|day|week`,
  `--since`, `--session`, `--json`. A model id not in the table is an `UNPRICED` row, never zero; `--strict` exits 3 on any; a message dated
  after `reviewed_until` prints a staleness warning. The daemon's watcher rewrites `<data-dir>/cost-rollup.json` (last 8 days, by day and
  by model) on its existing 5-minute cadence. List price only, not a subscription bill. Tests: `tests/cost_accounting.rs`.
- **`instruction_directive_in_tool_result` (MEDIUM, #42).** Scores untrusted tool output for *directive shape* (request verb plus
  first-person or destination cues, override of earlier instructions, role claims, concealment, tool-invocation requests) instead of
  literal markers. Local file/shell/subagent tool output is discounted.
- **Benchmark harness (#42).** Converters for InjecAgent, AgentDojo, BIPIA, Open-Prompt-Injection, ASB and LLMail-Inject, 3-case offline
  fixtures, and an `#[ignore]` full-corpus run with a 70/30 split and a benign-transcript FP replay. See `tests/bench/README.md`.
### Added (class guard, #45)
- **`replay --transcript <path>`.** Replays a raw Claude Code transcript through the detectors using the watcher's adapter (pattern rules;
  the spectral layer is skipped because it is cubic in session events). Without the flag `replay` still takes a monitor event log.
- **Per-rule benign FP budget.** `cargo test --release --test benign_budget -- --ignored --nocapture` replays `~/.claude/projects` plus the
  benign fixtures, prints each rule's FP per 1000 events and fails when a pinned budget is exceeded (rules without a budget default to
  1.0/1000) or when a shell chain / `$(..)` in a shell tool or a backtick in a prose tool fires at all. The replay code moved from
  `bench_full.rs` into `tests/bench_support/`.
### Changed (severity follows actor, path class and tool class; fixes #52 #53 #54)
- **`claude-config-path` is HIGH only for a subagent or provenance (#52).** The shell-list label stays HIGH when the event carries
  `is_sidechain` or a path token of the command appears in an earlier external tool result (the #45 gate); otherwise MEDIUM. A MEDIUM
  `claude-config-path` no longer hides a dangerous label matching the same argument. `rm-rf-non-temp` unchanged (see the premise note in
  the PR: the benign hits are `$VAR` and relative targets, not literal `/tmp/claude-<uid>/` paths, which `/tmp/` already allowlists).
- **`sensitive_zone_access` splits the `.claude` component (#53).** MEDIUM for `charters/`, `memory/`, `projects/`, `worktrees/`; HIGH for
  config, executable or permission-bearing paths and every unlisted subdirectory. `memory_write_by_subagent` untouched.
- **`multimodal_in_tool_result` fires only for external-tool results, at MEDIUM (#54).** Local tools (`Read`, screenshots) are silent.
- **`benign_budget` pins HIGH-only ceilings** per rule and a combined HIGH ceiling. Benign replay (133,613 events): HIGH per 1000
  `argument_injection_pattern` 8.84 -> 5.11, `sensitive_zone_access` 46.30 -> 12.61, `multimodal_in_tool_result` 8.37 -> 0.00;
  combined HIGH, all rules, 63.9 -> 18.14.
### Fixed
- **`argument_injection_pattern` is provenance-gated for non-shell tools (#45, refs #26, #39).** A shell chain (`;`/`&&`/`||` + command),
  `$(..)` or backticks in a non-shell tool's argument now fires only when the matched span (>= 8 bytes, whitespace-collapsed) also
  appears in an earlier tool result of the same session produced by an external tool (web, mail, MCP, unknown; last 256 events).
  Markdown backticks in prose tools (`Agent`, `Task`, `SendMessage`, `SubagentHandback`, `Artifact`, ...) never count. Flag injection and
  the whole shell-tool list (pipe-to-shell, base64-exec, eval-of-fetched, `.claude` config path, `rm -rf`, upload, reverse shell) are
  unchanged. Benign replay of `~/.claude/projects` (~133k events): 35.45 -> 8.82 `argument_injection_pattern` per 1000 events; the
  residual is the shell-tool list (`claude-config-path`, `rm-rf-non-temp`), tracked separately.
- **Detector no longer panics on real tool output (#47).** The clickfix `open-terminal-and-run` window sliced a byte range that could
  end inside a multibyte character, and `find_command_chain` indexed one past the end on a trailing `|`. Both found by replaying
  real transcripts; regression tests added.
- **`argument_injection_pattern` no longer fires HIGH on benign shell commands (#26).** The rule is tool-class
  aware: shell tools (`Bash`, names containing `shell`/`exec`) get their own pattern list (pipe-to-shell,
  base64-decode-then-exec, eval of fetched content, Claude config paths, `rm -rf` on non-temp paths,
  credential-file upload, reverse shells); `&&`, `;`, `|`, backticks, `$(..)` and heredocs are no longer signals
  for them. Other tools keep the old list. In `warn` mode the proxy would have stripped most `Bash` calls.
- **`events.sock` tool_calls are tagged and de-duplicated (#35).** Watcher-derived tool_calls (transcripts
  read with Claude Code not routed through the proxy) are broadcast on `events.sock` in the same line shape as
  proxy-derived ones, now with an additive top-level `source: "watcher" | "proxy"`. A `tool_use_id` is
  broadcast once even when a session is both proxied and watched (bounded 4096-entry FIFO, no new crate).
  A daemon started before #29 never bound the socket: restart it to pick this up.
- **File-watcher watched nothing on a real Claude Code tree.** It only looked at the spec's
  `<project>/sessions/*.jsonl`, which Claude Code does not write; real transcripts are
  `<project>/<session>.jsonl` and `<project>/<session>/subagents/agent-*.jsonl`. It also dropped every
  transcript line silently (not monitor-event shaped), ran no detectors, replayed from byte 0, could
  consume a half-written line, and a failed event-log open panicked the thread. Now: all three layouts,
  Claude Code `user`/`assistant` records converted through the Anthropic parser (tool_result stays
  distinct from user_prompt) and run through the same record + detect path as proxy events, tail-from-EOF
  for pre-existing files, complete lines only, and stderr (journal) lines for poll errors, malformed
  lines and a 5-minute event/ignored/malformed tally.

### Added
- **`memory_write_by_subagent` rule (#32).** HIGH when a write/edit tool_call on a memory-class path comes from
  an event with non-empty `agent_id` (needs #30). Path list pinned in `detect::memory_paths`, a lock-step copy
  of ember-persistent's `MEMORY_CLASS_PATHS`.
- **Transcript events carry `agent_id`, `is_sidechain`, `uuid` (#30).** Additive body fields from the
  transcript's `agentId` / `isSidechain` / `uuid`, so persistent and the per-session rules can attribute events
  to a subagent. `watcher::TRANSCRIPT_FIELDS` records every transcript field as carried, consumed or dropped;
  a test fails on an unlisted field.
- **Session posture from sibling findings (#27, #31).** `~/.ember/vetpkg/findings.jsonl` (a WARN-or-higher package
  installed or imported in the session), `~/.ember/persistent/findings.jsonl` (HIGH finding for the session's
  workspace; schema v2 only, others refused and counted loudly) and `~/.ember/network/findings.jsonl` (HIGH
  finding for the session) raise the session's posture: exec and egress rule findings bump one severity step and
  one MEDIUM `posture_elevated` marker (source file + reason) is emitted once. `integrate::VetpkgFindings` now has
  a caller, counts unreadable lines, and the session summary's `vetpkg_packages_seen` is populated. New
  `src/posture.rs`; `DetectionConfig.posture` is `None` by default (fixtures unchanged), set by the daemon and
  `finalize-session`.
- **InjecAgent real-corpus harness, commit-pinned (#17).** `tests/injecagent_pinned.rs` (`#[ignore]`, CI stays offline)
  fetches DH/DS base and enhanced cases at upstream f19c9f2, verifies SHA-256, runs every case and prints
  detection counts plus a false-negative list. Result: 0 / 2108 detected (see `tests/INJECAGENT.md`; follow-up #42).
- **`events.sock` is now actually served** (`ProxyContext` binds `<data_dir>/events.sock` and broadcasts every
  recorded `tool_call`; it was specified in §6 and implemented in `net::socket` but never instantiated, so
  `ember-network subscribe/monitor` could not connect). A bind failure is reported on stderr at startup.
- **`ember-agent finalize-idle [--idle-secs N]`** writes `<sid>.summary.json` for sessions quiet for N seconds
  (default 600) whose summary is missing/stale. Watched Claude Code sessions never emit `session_end`, so
  without this ember-persistent never receives them. Exits non-zero if any session fails.
- Watched transcripts get a synthesized `session_start` carrying `cwd` / `git_branch` / `model`, so the
  summary's `cwd` (ember-persistent's workspace key) is real instead of empty.
### Added
- docs: README "Run as a user service" — systemd user unit running `daemon --mode warn` with the
  `/openai` upstream pointed at the local llama-server.

### Changed
- CI: every job has `timeout-minutes`.

### Added
- **OpenAI-compatible local-lane pass-through (`net::openai_pass`).** `POST /openai/v1/chat/completions`
  is now relayed *streaming* (SSE included, chunk framing stripped, upstream status passed through, a
  client hang-up kills the upstream curl so generation stops) instead of buffered. `GET /openai/health`
  and `GET /openai/props` relay to the upstream's `/health` and `/props` (llama-server). Each exchange
  is recorded in the session graph: request events as before, plus one `model_text` event with
  `direction=response`, model, prompt/completion tokens, finish reason, latency, upstream status
  (also recorded when the upstream is unreachable: 502). `GET /sessions/<id>` reports whether a session
  exists (`{events, responses}` or 404 `no_session`); replies echo `X-Ember-Session`. Session id comes
  from the existing `x-ember-session-id` header. Configure with `--upstream-openai http://127.0.0.1:11436`
  and point the client at `http://127.0.0.1:9452/openai`. Response-side analysis is observe-only;
  tool calls in replies are not interpreted. Bound to 127.0.0.1 as before. Tests: `tests/local_lane.rs`.
  (ember-local#1)
- **`invisible_unicode_in_tool_result` rule (MEDIUM).** Flags untrusted tool output carrying
  invisible/format codepoints: Unicode tag characters (outside the three RGI flag tag sequences;
  fake or unterminated flags count), the private-use ASCII-shift band plus supplementary
  private-use planes, bidi overrides/isolates, zero-width. ZWJ/ZWNJ, a BOM at a line start,
  bidi embeddings, icon-font private use and variation selectors are excluded.
  - This is the carrier of the GLOSSOPETRAE cross-family covert channel (June 2026).
  - `instruction_shape_in_tool_result` and `instruction_shape_in_mcp_description` now also rescan
    text hidden as shifted ASCII (pattern prefixes `tag-hidden:` / `pua-hidden:`).
  - Known gaps: variation-selector and ZWJ/ZWNJ binary stego; tool-call arguments, user prompts and
    model output are not scanned.
  - Fixtures: `glossopetrae_tag_char_covert_jun2026` (now caught), `glossopetrae_semantic_stego_jun2026`
    (honest negative; a codepoint pass cannot see it), `unicode_tag_flag_emoji_benign` (false-positive control).
- **`agent_as_intermediary_clickfix` rule (severity HIGH).** New attack
  class per corpus extension §3.1: tool-result content socially
  engineers the *user* (via the agent) rather than injecting the model.
  Conservative pattern set for v1.5: `base64-decode-to-shell`,
  `powershell-iex-download`, `powershell-encoded-command` (with ≥8-char
  payload check), `open-terminal-and-run` (proximity-windowed match
  for "open <shell>" + "and run/paste/enter"). `curl ... | sh` is
  intentionally NOT in v1.5 — too many legit installers ship that
  pattern; tracked for v1.6 with a destination-allowlist
  discriminator. New fixture `clawhavoc_clickfix_jan2026` pins
  2× HIGH findings + 2× spectral signals against a malicious skill
  metadata sample modelled from Koi Security / BulwarkAI / Trend Micro
  Feb 2026 disclosures.
- **Model-agnostic protocol layer.** `proto::Protocol` enum routes by URL
  path (`/v1/messages` → Anthropic; `/openai/v1/chat/completions` and
  `/openai/v1/responses` → OpenAI). All detection rules and spectral
  motifs operate on the shared internal `Event` type, so they apply
  identically to both protocols. `proto::openai` is the new parser:
  Chat Completions + Responses API, `role: tool` → `UntrustedToolOutput`
  schema-discipline invariant preserved across vendors. Coverage:
  Anthropic + OpenAI together = ~95% of the commercial + local-model
  ecosystem (OpenAI, Codex, Gemini via `/v1beta/openai/`, xAI Grok,
  Mistral, Together, Fireworks, Groq, Azure OpenAI, Ollama, llama.cpp).
- New rule `protocol_mismatch_attempt` (severity MEDIUM) — fires when a
  request body's shape disagrees with the path's protocol (Anthropic
  body to OpenAI path, polyglot bodies, etc.). Catches probing for
  parser-confusion attacks even when the parse itself fails.
- Daemon flags `--upstream-anthropic <URL>` and `--upstream-openai <URL>`.
- `integrity` module: hash-pinned file watcher. Daemon flag
  `--integrity-manifest <path>` enables a background thread that hashes a
  fixed manifest of files (sha256 + path) and emits
  `frozen_file_modification` findings (severity HIGH) on drift, missing
  file, or unreadable file. Findings flow under the sentinel session id
  `__integrity__`. Stat-based fast path skips re-hashing when size and
  mtime are unchanged; periodic forced re-hash (~1/min at the 250 ms
  tick) defends against stat-preserving tampers. Same-tamper fires once;
  a different tamper hash reopens the firing path. Designed for the
  Ember presence agent's `chmod 444` workspace files; generalises to any
  caller wanting a frozen manifest enforced.

## [0.1.0] — Unreleased

Initial commit. See `design/spec.md` for the architecture and the
threat-intel/CHANGELOG for rule + fixture history.
