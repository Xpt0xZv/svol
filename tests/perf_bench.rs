//! Opt-in `std`-only throughput, latency, and tail-ratio benchmark suite.
//!
//! Skipped by default (`#[ignore]`). Run in release mode:
//!
//! ```text
//! cargo test --release --locked --test perf_bench -- --ignored --nocapture
//! ```
//!
//! Everything is `std`-only and deterministic (fixed-seed xorshift64 fixtures, RAII temp dirs).
//! No absolute pass/fail thresholds exist here: only sanity asserts (exit codes, well-formed
//! fixtures). Numbers are reported as a stable, machine-greppable table (`PERF|...`,
//! `MARGINAL|...`, `RATIO|...`, `FLAG|...`); progress noise is prefixed with `# `.
//!
//! Tunables (environment variables, all optional):
//!
//! | variable                   | default      | meaning                                               |
//! |----------------------------|--------------|-------------------------------------------------------|
//! | `SVOL_BENCH_SECTIONS`      | `lib,cli,dir,lsp` | comma list of sections to run                    |
//! | `SVOL_BENCH_SIZES_MIB`     | `1,10,50`    | fixture sizes (marginal needs both 10 and 50)         |
//! | `SVOL_BENCH_KINDS`         | all four     | subset of `catalog,utf8_entity,namespace_heavy,deep_256` |
//! | `SVOL_BENCH_RUNS`          | `15`         | minimum timed runs per case                           |
//! | `SVOL_BENCH_MIN_MS`        | `1000`       | minimum timed wall time per case                      |
//! | `SVOL_BENCH_MAX_MS`        | `4000`       | soft cap per case (stops after >= 3 runs)             |
//! | `SVOL_BENCH_FILTER`        | (none)       | only run cases whose id contains this substring       |
//! | `SVOL_BENCH_TMPDIR`        | OS temp dir  | parent directory for the directory fixtures           |
//! | `SVOL_BENCH_ALLOW_DEBUG`   | unset        | run even without `--release` (numbers are meaningless)|
//!
//! Methodology: 3 warm-up runs, then timed runs until both `RUNS` and `MIN_MS` are met (bounded
//! by `MAX_MS`). Every timed closure goes through `std::hint::black_box`. The marginal 10 -> 50 MiB
//! throughput `(bytes50 - bytes10) / (p50_50 - p50_10)` cancels the fixed process-spawn floor.

use std::collections::BTreeMap;
use std::fs;
use std::hint::black_box;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use svol::lsp::LspServer;
use svol::{
    check_xml, check_xml_with_scratch, format_xml, format_xml_with_scratch, lint_xml,
    lint_xml_with_scratch, Config, EngineScratch,
};

const MIB: usize = 1024 * 1024;
const WARMUPS: usize = 3;
const FLAG_RATIO: f64 = 1.35;

// ---------------------------------------------------------------------------------------
// Deterministic fixtures
// ---------------------------------------------------------------------------------------

/// Fixed-seed xorshift64 PRNG.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        // splitmix64 finalizer so adjacent seeds give unrelated streams; never zero.
        let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        Self(if z == 0 { 1 } else { z })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % (n.max(1) as u64)) as usize
    }
}

const WORDS: &[&str] = &[
    "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliet",
    "kilo", "lima", "mike", "november", "oscar", "papa", "quebec", "romeo", "sierra", "tango",
];

const UTF8_WORDS: &[&str] = &[
    "caf\u{e9}",
    "na\u{ef}ve",
    "\u{65e5}\u{672c}\u{8a9e}",
    "\u{43f}\u{440}\u{438}\u{432}\u{435}\u{442}",
    "\u{1f600}smile",
    "\u{5d1}\u{5d3}\u{5d9}\u{5e7}\u{5d4}",
    "z\u{200b}w",
    "\u{3b1}\u{3b2}\u{3b3}",
];

fn words(rng: &mut Rng, pool: &[&str], n: usize, out: &mut String) {
    for i in 0..n {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(pool[rng.below(pool.len())]);
    }
}

/// `catalog`: element-heavy records with attributes, mixed content, comments, CDATA, PIs.
fn gen_catalog(target: usize, seed: u64) -> Vec<u8> {
    let mut rng = Rng::new(seed);
    let mut s = String::with_capacity(target + 4096);
    s.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    s.push_str("<catalog xmlns=\"urn:svol:catalog\" xmlns:x=\"urn:svol:x\">");
    let mut n = 0usize;
    while s.len() < target {
        s.push_str(&format!(
            "<book id=\"bk{n}\" genre=\"{}\" x:rank=\"{}\" lang=\"en\">",
            WORDS[rng.below(WORDS.len())],
            rng.below(1000)
        ));
        s.push_str("<author>");
        words(&mut rng, WORDS, 2, &mut s);
        s.push_str("</author><title>");
        words(&mut rng, WORDS, 4, &mut s);
        s.push_str(&format!(
            "</title><price>{}.{:02}</price><description>",
            rng.below(100),
            rng.below(100)
        ));
        words(&mut rng, WORDS, 12, &mut s);
        s.push_str(" &amp; ");
        words(&mut rng, WORDS, 6, &mut s);
        s.push_str("</description>");
        match rng.below(6) {
            0 => s.push_str("<!-- editorial note -->"),
            1 => s.push_str("<![CDATA[raw <markup> & stuff]]>"),
            2 => s.push_str("<?review pending?>"),
            3 => s.push_str("<p>Hello <b>bold</b> and <i>italic</i> tail.</p>"),
            4 => s.push_str("<pre xml:space=\"preserve\">  keep \n   this  </pre>"),
            _ => s.push_str("<empty/><also></also>"),
        }
        s.push_str("</book>");
        n += 1;
    }
    s.push_str("</catalog>\n");
    s.into_bytes()
}

/// `utf8_entity`: multi-byte text and attribute values with built-in and numeric references.
fn gen_utf8_entity(target: usize, seed: u64) -> Vec<u8> {
    let mut rng = Rng::new(seed);
    let mut s = String::with_capacity(target + 4096);
    s.push_str("<doc>");
    while s.len() < target {
        s.push_str("<row label=\"");
        words(&mut rng, UTF8_WORDS, 2, &mut s);
        s.push_str(" &lt;&amp;&quot;&#233;&#x1F600;\" n=\"&apos;x&apos;\">");
        words(&mut rng, UTF8_WORDS, 6, &mut s);
        s.push_str(" &amp; &lt;tag&gt; &#x65E5;&#26412; ");
        words(&mut rng, UTF8_WORDS, 3, &mut s);
        s.push_str("</row>");
    }
    s.push_str("</doc>\n");
    s.into_bytes()
}

/// `namespace_heavy`: 8 root prefixes, per-element local `xmlns:lK`, default-namespace rebinding.
fn gen_namespace_heavy(target: usize, seed: u64) -> Vec<u8> {
    let mut rng = Rng::new(seed);
    let mut s = String::with_capacity(target + 4096);
    s.push_str("<root xmlns=\"urn:ns:default\"");
    for i in 0..8 {
        s.push_str(&format!(" xmlns:n{i}=\"urn:ns:{i}\""));
    }
    s.push('>');
    let mut k = 0usize;
    while s.len() < target {
        let p = rng.below(8);
        let q = rng.below(8);
        s.push_str(&format!(
            "<n{p}:item xmlns:l{k}=\"urn:loc:{k}\" l{k}:v=\"1\" n{q}:w=\"2\" id=\"i{k}\">"
        ));
        s.push_str(&format!(
            "<l{k}:leaf xmlns=\"urn:ns:rebound{}\" n{q}:z=\"{}\">",
            k % 5,
            rng.below(100)
        ));
        words(&mut rng, WORDS, 3, &mut s);
        s.push_str(&format!("</l{k}:leaf></n{p}:item>"));
        k += 1;
    }
    s.push_str("</root>\n");
    s.into_bytes()
}

/// `deep_256`: compact chains of 256 nested elements (257 deep with the root). The attribute
/// payload keeps the formatted expansion near 3-4x so a 50 MiB fixture stays below the 256 MiB
/// output cap while still producing > 128 MiB of indented output.
fn gen_deep_256(target: usize, seed: u64) -> Vec<u8> {
    let mut rng = Rng::new(seed);
    let mut pad = String::new();
    words(&mut rng, WORDS, 30, &mut pad);
    let mut s = String::with_capacity(target + 128 * 1024);
    s.push_str("<root>");
    let mut chain = 0usize;
    while s.len() < target {
        for d in 0..256 {
            s.push_str(&format!("<e{} a=\"{pad}\">", d % 10));
        }
        s.push_str(&format!("<leaf>chain {chain}</leaf>"));
        for d in (0..256).rev() {
            s.push_str(&format!("</e{}>", d % 10));
        }
        chain += 1;
    }
    s.push_str("</root>\n");
    s.into_bytes()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Catalog,
    Utf8Entity,
    NamespaceHeavy,
    Deep256,
}

impl Kind {
    const ALL: [Kind; 4] = [
        Kind::Catalog,
        Kind::Utf8Entity,
        Kind::NamespaceHeavy,
        Kind::Deep256,
    ];

    fn name(self) -> &'static str {
        match self {
            Kind::Catalog => "catalog",
            Kind::Utf8Entity => "utf8_entity",
            Kind::NamespaceHeavy => "namespace_heavy",
            Kind::Deep256 => "deep_256",
        }
    }

    /// Raw generator output (compact for `deep_256`).
    fn generate(self, target: usize, seed: u64) -> Vec<u8> {
        match self {
            Kind::Catalog => gen_catalog(target, seed),
            Kind::Utf8Entity => gen_utf8_entity(target, seed),
            Kind::NamespaceHeavy => gen_namespace_heavy(target, seed),
            Kind::Deep256 => gen_deep_256(target, seed),
        }
    }

    /// Benchmark fixture: already-formatted bytes (so `check` exits 0 and exercises the full
    /// compare path) for every kind except `deep_256`, which stays compact so the formatter
    /// expands it (>64-128 MiB output / tail-latency stress case; `check` exits 1).
    fn fixture(self, target: usize, seed: u64) -> Vec<u8> {
        let raw = self.generate(target, seed);
        match self {
            Kind::Deep256 => raw,
            _ => format_xml(&raw, &Config::default())
                .unwrap_or_else(|e| panic!("{} fixture must format: {e:?}", self.name())),
        }
    }

    /// Exit code `svol check` must return on [`Kind::fixture`].
    fn check_exit(self) -> i32 {
        i32::from(self == Kind::Deep256)
    }
}

// ---------------------------------------------------------------------------------------
// RAII temp dir (atomic creation, nonce retry, cleanup on drop)
// ---------------------------------------------------------------------------------------

static NONCE: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let base = std::env::var_os("SVOL_BENCH_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let pid = u64::from(std::process::id());
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let mut rng = Rng::new(nanos ^ (pid << 32) ^ NONCE.fetch_add(1, Ordering::Relaxed));
        for _ in 0..64 {
            let path = base.join(format!("svol_bench_{tag}_{pid}_{:016x}", rng.next_u64()));
            match fs::create_dir(&path) {
                Ok(()) => return Self { path },
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("create temp dir {}: {e}", path.display()),
            }
        }
        panic!(
            "could not create a unique temp dir under {}",
            base.display()
        );
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

// ---------------------------------------------------------------------------------------
// Measurement harness
// ---------------------------------------------------------------------------------------

struct Settings {
    min_runs: usize,
    min_dur: Duration,
    max_dur: Duration,
    filter: Option<String>,
}

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(default)
}

impl Settings {
    fn from_env() -> Self {
        Self {
            min_runs: env_usize("SVOL_BENCH_RUNS", 15).max(1),
            min_dur: Duration::from_millis(env_usize("SVOL_BENCH_MIN_MS", 1000) as u64),
            max_dur: Duration::from_millis(env_usize("SVOL_BENCH_MAX_MS", 4000) as u64),
            filter: std::env::var("SVOL_BENCH_FILTER")
                .ok()
                .filter(|f| !f.is_empty()),
        }
    }

    fn wants(&self, id: &str) -> bool {
        match self.filter.as_deref() {
            Some(f) => id.contains(f),
            None => true,
        }
    }

    /// 3 warm-ups, then timed runs until `min_runs` AND `min_dur` are met, bounded by
    /// `max_dur` (never fewer than 3 timed runs). Returns per-run milliseconds.
    fn measure<F: FnMut()>(&self, cap: Option<Duration>, mut f: F) -> Vec<f64> {
        for _ in 0..WARMUPS {
            f();
        }
        let max_dur = cap.map_or(self.max_dur, |c| c.min(self.max_dur));
        let start = Instant::now();
        let mut samples = Vec::with_capacity(self.min_runs.max(32));
        loop {
            let t = Instant::now();
            f();
            samples.push(t.elapsed().as_secs_f64() * 1e3);
            let elapsed = start.elapsed();
            let n = samples.len();
            if n >= self.min_runs && elapsed >= self.min_dur {
                break;
            }
            if elapsed >= max_dur && n >= 3 {
                break;
            }
        }
        samples
    }
}

#[derive(Clone, Debug)]
struct Stats {
    n: usize,
    min: f64,
    p50: f64,
    p95: f64,
}

/// Nearest-rank percentile on a sorted slice (`q` in `(0, 1]`).
fn percentile(sorted: &[f64], q: f64) -> f64 {
    let n = sorted.len();
    let rank = ((q * n as f64).ceil() as usize).clamp(1, n);
    sorted[rank - 1]
}

fn stats(samples: &[f64]) -> Stats {
    assert!(!samples.is_empty(), "no samples");
    let mut s = samples.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).expect("no NaN timings"));
    Stats {
        n: s.len(),
        min: s[0],
        p50: percentile(&s, 0.5),
        p95: percentile(&s, 0.95),
    }
}

#[derive(Clone, Debug)]
struct Record {
    section: &'static str,
    kind: String,
    op: String,
    size_mib: usize,
    bytes: usize,
    stats: Stats,
}

impl Record {
    fn mibps(&self) -> f64 {
        (self.bytes as f64 / MIB as f64) / (self.stats.p50 / 1e3)
    }

    fn tail_ratio(&self) -> f64 {
        self.stats.p95 / self.stats.p50
    }
}

struct Bench {
    settings: Settings,
    records: Vec<Record>,
}

impl Bench {
    #[allow(clippy::too_many_arguments)]
    fn run<F: FnMut()>(
        &mut self,
        section: &'static str,
        kind: &str,
        op: &str,
        size_mib: usize,
        bytes: usize,
        cap: Option<Duration>,
        f: F,
    ) {
        let id = format!("{section}/{kind}/{op}/{size_mib}");
        if !self.settings.wants(&id) {
            return;
        }
        let samples = self.settings.measure(cap, f);
        let rec = Record {
            section,
            kind: kind.to_string(),
            op: op.to_string(),
            size_mib,
            bytes,
            stats: stats(&samples),
        };
        println!(
            "# {id}: n={} min={:.3} p50={:.3} p95={:.3} ms  {:.1} MiB/s",
            rec.stats.n,
            rec.stats.min,
            rec.stats.p50,
            rec.stats.p95,
            rec.mibps()
        );
        self.records.push(rec);
    }
}

fn wants_section(name: &str) -> bool {
    match std::env::var("SVOL_BENCH_SECTIONS") {
        Ok(v) if !v.trim().is_empty() => v.split(',').any(|s| s.trim() == name),
        _ => true,
    }
}

fn sizes_mib() -> Vec<usize> {
    let raw = std::env::var("SVOL_BENCH_SIZES_MIB").unwrap_or_else(|_| "1,10,50".to_string());
    let mut v: Vec<usize> = raw
        .split(',')
        .filter_map(|s| s.trim().parse::<usize>().ok())
        .filter(|&s| s > 0 && s <= 90)
        .collect();
    v.sort_unstable();
    v.dedup();
    assert!(!v.is_empty(), "SVOL_BENCH_SIZES_MIB yielded no usable size");
    v
}

fn kinds() -> Vec<Kind> {
    match std::env::var("SVOL_BENCH_KINDS") {
        Ok(v) if !v.trim().is_empty() => Kind::ALL
            .into_iter()
            .filter(|k| v.split(',').any(|s| s.trim() == k.name()))
            .collect(),
        _ => Kind::ALL.to_vec(),
    }
}

// ---------------------------------------------------------------------------------------
// CLI subprocess helpers
// ---------------------------------------------------------------------------------------

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_svol")
}

/// Runs `svol <args>` feeding `input` on stdin (from a scoped thread, no copy) and draining
/// stdout without retaining it. Returns the exit code and bytes written to stdout.
fn run_stdin(args: &[&str], input: &[u8]) -> (i32, usize) {
    let mut child = Command::new(bin())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn svol");
    let mut stdin = child.stdin.take().expect("stdin pipe");
    let mut stdout = child.stdout.take().expect("stdout pipe");
    let mut total = 0usize;
    std::thread::scope(|s| {
        s.spawn(move || {
            let _ = stdin.write_all(input);
        });
        let mut sink = vec![0u8; MIB];
        loop {
            match stdout.read(&mut sink) {
                Ok(0) | Err(_) => break,
                Ok(n) => total += n,
            }
        }
    });
    let status = child.wait().expect("wait svol");
    (status.code().unwrap_or(-1), total)
}

/// Runs `svol <args>` with stdin closed, draining stdout; returns exit code and stdout bytes.
fn run_paths(args: &[String]) -> (i32, usize) {
    let mut child = Command::new(bin())
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn svol");
    let mut stdout = child.stdout.take().expect("stdout pipe");
    let mut sink = vec![0u8; MIB];
    let mut total = 0usize;
    loop {
        match stdout.read(&mut sink) {
            Ok(0) | Err(_) => break,
            Ok(n) => total += n,
        }
    }
    let status = child.wait().expect("wait svol");
    (status.code().unwrap_or(-1), total)
}

// ---------------------------------------------------------------------------------------
// Section: library paths + single-file CLI (stdin)
// ---------------------------------------------------------------------------------------

fn bench_single_file(b: &mut Bench, sizes: &[usize], kinds: &[Kind], do_lib: bool, do_cli: bool) {
    let cfg = Config::default();
    for &kind in kinds {
        for &mib in sizes {
            let t0 = Instant::now();
            let x = kind.fixture(mib * MIB, 0x5EED_0000 + mib as u64);
            let bytes = x.len();
            // Sanity (outside timing): well-formed; `check` result matches the kind's contract.
            assert!(
                lint_xml(&x, &cfg).is_empty(),
                "{} fixture lints clean",
                kind.name()
            );
            let out = format_xml(&x, &cfg).expect("fixture formats");
            let out_len = out.len();
            assert_eq!(
                check_xml(&x, &cfg).expect("fixture checks"),
                kind.check_exit() == 0,
                "{} check contract",
                kind.name()
            );
            assert_eq!(
                out == x,
                kind.check_exit() == 0,
                "{} format equivalence",
                kind.name()
            );
            println!(
                "# fixture {}@{mib}MiB: {} bytes -> {} bytes formatted (x{:.2}), built in {:.2}s",
                kind.name(),
                bytes,
                out_len,
                out_len as f64 / bytes as f64,
                t0.elapsed().as_secs_f64()
            );
            drop(out);
            let name = kind.name();

            if do_lib {
                b.run("lib", name, "lint", mib, bytes, None, || {
                    black_box(lint_xml(black_box(&x), black_box(&cfg)));
                });
                b.run("lib", name, "check", mib, bytes, None, || {
                    black_box(check_xml(black_box(&x), black_box(&cfg)).ok());
                });
                b.run("lib", name, "fmt", mib, bytes, None, || {
                    black_box(format_xml(black_box(&x), black_box(&cfg)).ok());
                });
                if mib == 10 {
                    // Steady-state worker path (directory mode reuses one scratch per thread).
                    let mut scratch = EngineScratch::new();
                    b.run("lib", name, "lint_scratch", mib, bytes, None, || {
                        black_box(lint_xml_with_scratch(
                            black_box(&x),
                            black_box(&cfg),
                            &mut scratch,
                        ));
                    });
                    let mut scratch = EngineScratch::new();
                    b.run("lib", name, "check_scratch", mib, bytes, None, || {
                        black_box(
                            check_xml_with_scratch(black_box(&x), black_box(&cfg), &mut scratch)
                                .ok(),
                        );
                    });
                    let mut scratch = EngineScratch::new();
                    b.run("lib", name, "fmt_scratch", mib, bytes, None, || {
                        let r =
                            format_xml_with_scratch(black_box(&x), black_box(&cfg), &mut scratch);
                        black_box(r.map(<[u8]>::len).ok());
                    });
                }
            }

            if do_cli {
                let want_check = kind.check_exit();
                b.run("cli", name, "lint", mib, bytes, None, || {
                    let (code, out) = run_stdin(&["lint", "-"], &x);
                    assert_eq!((code, out), (0, 0), "svol lint -");
                });
                b.run("cli", name, "check", mib, bytes, None, || {
                    let (code, out) = run_stdin(&["check", "-"], &x);
                    assert_eq!((code, out), (want_check, 0), "svol check -");
                });
                b.run("cli", name, "fmt", mib, bytes, None, || {
                    let (code, out) = run_stdin(&["fmt", "-"], &x);
                    assert_eq!((code, out), (0, out_len), "svol fmt -");
                });
                if mib == 10 {
                    b.run("cli", name, "fmt_check_flag", mib, bytes, None, || {
                        let (code, out) = run_stdin(&["fmt", "--check", "-"], &x);
                        assert_eq!((code, out), (want_check, 0), "svol fmt --check -");
                    });
                    b.run("cli", name, "fmt_sort", mib, bytes, None, || {
                        let (code, _) = run_stdin(&["fmt", "--sort-attributes", "-"], &x);
                        assert_eq!(code, 0, "svol fmt --sort-attributes -");
                    });
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------
// Section: directory (1,005 files, ~152 MiB; uniform and skewed)
// ---------------------------------------------------------------------------------------

const DIR_FILES: usize = 1005;
const DIR_TOTAL_BYTES: usize = 152 * MIB;
const DIR_SUBDIRS: usize = 10;

/// Per-file target sizes. Uniform: equal split. Skewed (same total, same file count):
/// 1 x 24 MiB, 4 x 8 MiB, 20 x 2 MiB, 80 x 0.5 MiB and 900 small files sharing the rest.
fn dir_sizes(skewed: bool) -> Vec<usize> {
    if !skewed {
        return vec![DIR_TOTAL_BYTES / DIR_FILES; DIR_FILES];
    }
    let mut v = Vec::with_capacity(DIR_FILES);
    v.push(24 * MIB);
    v.resize(v.len() + 4, 8 * MIB);
    v.resize(v.len() + 20, 2 * MIB);
    v.resize(v.len() + 80, MIB / 2);
    let used: usize = v.iter().sum();
    let small = (DIR_TOTAL_BYTES - used) / (DIR_FILES - v.len());
    v.resize(DIR_FILES, small);
    debug_assert_eq!(v.len(), DIR_FILES);
    v
}

/// Writes the directory fixture; returns total bytes written. Files are already formatted,
/// so `svol check <dir>` exits 0. Deterministic interleaving of sizes across subdirectories.
fn build_dir(root: &Path, skewed: bool) -> usize {
    for d in 0..DIR_SUBDIRS {
        fs::create_dir(root.join(format!("d{d:02}"))).expect("mkdir subdir");
    }
    let kinds = [Kind::Catalog, Kind::Utf8Entity, Kind::NamespaceHeavy];
    let mut total = 0usize;
    for (i, size) in dir_sizes(skewed).into_iter().enumerate() {
        let kind = kinds[i % kinds.len()];
        // Formatting grows the raw output ~11%; scale the request so the directory totals ~152 MiB.
        let bytes = kind.fixture(size / 100 * 95, 0xD1D1_0000 + i as u64);
        total += bytes.len();
        let path = root
            .join(format!("d{:02}", i % DIR_SUBDIRS))
            .join(format!("f{i:04}_{}.xml", kind.name()));
        fs::write(&path, &bytes).expect("write dir fixture");
    }
    total
}

fn bench_dirs(b: &mut Bench) {
    let default_threads = std::thread::available_parallelism().map_or(0, |n| n.get());
    println!("# dir: available_parallelism={default_threads}");
    let thread_sweep: [Option<&str>; 6] = [
        Some("1"),
        Some("4"),
        Some("8"),
        Some("16"),
        Some("32"),
        None,
    ];
    for (layout, skewed) in [("uniform", false), ("skewed", true)] {
        let dir = TempDir::new(layout);
        let t0 = Instant::now();
        let total = build_dir(&dir.path, skewed);
        let total_mib = total / MIB;
        println!(
            "# dir {layout}: {DIR_FILES} files, {total} bytes ({total_mib} MiB), built in {:.2}s",
            t0.elapsed().as_secs_f64()
        );
        let root = dir.path.to_string_lossy().into_owned();
        // Directory cases are expensive; bound each to ~3 s (>= 3 runs).
        let cap = Some(Duration::from_millis(3000));
        for mode in ["lint", "check"] {
            for threads in thread_sweep {
                let tag = threads.map_or("jdefault".to_string(), |t| format!("j{t}"));
                let op = format!("{mode}@{tag}");
                let mut args = vec![mode.to_string()];
                if let Some(t) = threads {
                    args.push("-j".into());
                    args.push(t.to_string());
                }
                args.push(root.clone());
                b.run("dir", layout, &op, total_mib, total, cap, || {
                    let (code, out) = run_paths(&args);
                    assert_eq!((code, out), (0, 0), "svol {mode} <dir> ({layout}, {tag})");
                });
            }
        }
        // One formatting pass at the default thread count (stdout drained, 150+ MiB piped).
        let args = vec!["fmt".to_string(), root.clone()];
        b.run("dir", layout, "fmt@jdefault", total_mib, total, cap, || {
            let (code, out) = run_paths(&args);
            assert_eq!(code, 0, "svol fmt <dir> ({layout})");
            black_box(out);
        });
    }
}

// ---------------------------------------------------------------------------------------
// Section: LSP (1 MiB JSON frames), in-process and over `svol lsp` stdio
// ---------------------------------------------------------------------------------------

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + s.len() / 16 + 8);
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

fn did_open(uri: &str, text: &str) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{{\"textDocument\":{{\"uri\":\"{uri}\",\"languageId\":\"xml\",\"version\":1,\"text\":\"{}\"}}}}}}",
        json_escape(text)
    )
}

fn did_change_range(uri: &str, version: u32, line: usize, ch: usize, text: &str) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didChange\",\"params\":{{\"textDocument\":{{\"uri\":\"{uri}\",\"version\":{version}}},\"contentChanges\":[{{\"range\":{{\"start\":{{\"line\":{line},\"character\":{ch}}},\"end\":{{\"line\":{line},\"character\":{}}}}},\"text\":\"{text}\"}}]}}}}",
        ch + 1
    )
}

fn formatting_request(uri: &str, id: u32) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"textDocument/formatting\",\"params\":{{\"textDocument\":{{\"uri\":\"{uri}\"}},\"options\":{{\"tabSize\":2,\"insertSpaces\":true}}}}}}"
    )
}

/// Locates the (line, UTF-16 column) of the first ASCII digit following `id="bk` in `text`.
fn find_digit_position(text: &str) -> (usize, usize) {
    let needle = "id=\"bk";
    let at = text.find(needle).expect("catalog has id=\"bk") + needle.len();
    let line = text[..at].matches('\n').count();
    let line_start = text[..at].rfind('\n').map_or(0, |p| p + 1);
    let col = text[line_start..at].encode_utf16().count();
    assert!(text.as_bytes()[at].is_ascii_digit());
    (line, col)
}

fn write_frame<W: Write>(w: &mut W, payload: &str) {
    write!(w, "Content-Length: {}\r\n\r\n", payload.len()).expect("write header");
    w.write_all(payload.as_bytes()).expect("write payload");
    w.flush().expect("flush frame");
}

fn read_frame<R: BufRead>(r: &mut R, buf: &mut Vec<u8>) -> usize {
    let mut len = None;
    let mut line = String::new();
    loop {
        line.clear();
        assert!(
            r.read_line(&mut line).expect("read header") > 0,
            "server closed stdout"
        );
        let t = line.trim_end_matches(['\r', '\n']);
        if t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                len = Some(v.trim().parse::<usize>().expect("content-length"));
            }
        }
    }
    let len = len.expect("Content-Length header");
    buf.resize(len, 0);
    r.read_exact(buf).expect("read body");
    len
}

fn bench_lsp(b: &mut Bench) {
    let cat_raw = gen_catalog(MIB * 88 / 100, 0x15_9001);
    let cat_text = String::from_utf8(cat_raw).expect("utf-8");
    // `messy`: single-line-ish document that needs reformatting; `pretty`: already formatted.
    let messy = cat_text.replace("><", ">\n\n   <");
    let pretty = String::from_utf8(format_xml(cat_text.as_bytes(), &Config::default()).unwrap())
        .expect("utf-8");
    let utf8 = String::from_utf8(gen_utf8_entity(MIB, 0x15_9002)).expect("utf-8");
    let (line, col) = find_digit_position(&pretty);
    let digit = pretty.as_bytes()[pretty.find("id=\"bk").unwrap() + 6] as char;
    let (u_messy, u_pretty, u_utf8) = ("file:///m.xml", "file:///p.xml", "file:///u.xml");
    let bytes = pretty.len();

    // ---- in-process: LspServer::handle_message with a reusable output buffer ----
    let open_messy = did_open(u_messy, &messy);
    let open_pretty = did_open(u_pretty, &pretty);
    let open_utf8 = did_open(u_utf8, &utf8);
    let swap = if digit == '7' { '3' } else { '7' };
    let change_a = did_change_range(u_pretty, 2, line, col, &swap.to_string());
    let change_b = did_change_range(u_pretty, 3, line, col, &digit.to_string());
    let fmt_messy = formatting_request(u_messy, 7);
    let fmt_noop = formatting_request(u_pretty, 8);

    let mut server = LspServer::new(Config::default());
    let mut out: Vec<u8> = Vec::with_capacity(4 * MIB);
    for p in [&open_messy, &open_pretty] {
        server.handle_message(p, &mut out).expect("open");
    }
    out.clear();
    server.handle_message(&fmt_messy, &mut out).expect("fmt");
    assert!(
        String::from_utf8_lossy(&out).contains("newText"),
        "messy doc must produce edits"
    );
    out.clear();
    server
        .handle_message(&fmt_noop, &mut out)
        .expect("fmt noop");
    assert!(
        String::from_utf8_lossy(&out).contains("\"result\":[]"),
        "pretty doc is a no-op"
    );

    b.run(
        "lsp",
        "catalog_inproc",
        "didOpen",
        1,
        messy.len(),
        None,
        || {
            out.clear();
            black_box(server.handle_message(black_box(&open_messy), &mut out).ok());
        },
    );
    b.run("lsp", "utf8_inproc", "didOpen", 1, utf8.len(), None, || {
        out.clear();
        black_box(server.handle_message(black_box(&open_utf8), &mut out).ok());
    });
    // Re-open the pretty doc so the alternating edits below always start from the original.
    server
        .handle_message(&open_pretty, &mut out)
        .expect("reopen");
    let mut flip = false;
    b.run("lsp", "catalog_inproc", "didChange", 1, bytes, None, || {
        out.clear();
        let p = if flip { &change_b } else { &change_a };
        flip = !flip;
        black_box(server.handle_message(black_box(p), &mut out).ok());
        assert!(
            out.windows(11).any(|w| w == b"diagnostics"),
            "didChange publishes diagnostics"
        );
    });
    if flip {
        // Leave the document in its original state for the formatting cases.
        server.handle_message(&change_b, &mut out).expect("restore");
    }
    b.run(
        "lsp",
        "catalog_inproc",
        "formatting",
        1,
        messy.len(),
        None,
        || {
            out.clear();
            black_box(server.handle_message(black_box(&fmt_messy), &mut out).ok());
        },
    );
    b.run(
        "lsp",
        "catalog_inproc",
        "formatting_noop",
        1,
        bytes,
        None,
        || {
            out.clear();
            black_box(server.handle_message(black_box(&fmt_noop), &mut out).ok());
        },
    );

    // ---- over stdio: spawn `svol lsp`, measure frame round trips ----
    if !b.settings.wants("lsp/catalog_stdio") {
        return;
    }
    let mut child = Command::new(bin())
        .arg("lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn svol lsp");
    let mut w = child.stdin.take().expect("stdin");
    let mut r = BufReader::with_capacity(MIB, child.stdout.take().expect("stdout"));
    let mut buf = Vec::new();
    write_frame(
        &mut w,
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}",
    );
    read_frame(&mut r, &mut buf);
    assert!(String::from_utf8_lossy(&buf).contains("documentFormattingProvider"));
    write_frame(
        &mut w,
        "{\"jsonrpc\":\"2.0\",\"method\":\"initialized\",\"params\":{}}",
    );
    write_frame(&mut w, &open_pretty);
    read_frame(&mut r, &mut buf);
    write_frame(&mut w, &open_messy);
    read_frame(&mut r, &mut buf);

    b.run(
        "lsp",
        "catalog_stdio",
        "didOpen",
        1,
        messy.len(),
        None,
        || {
            write_frame(&mut w, black_box(&open_messy));
            black_box(read_frame(&mut r, &mut buf));
        },
    );
    b.run(
        "lsp",
        "catalog_stdio",
        "formatting",
        1,
        messy.len(),
        None,
        || {
            write_frame(&mut w, black_box(&fmt_messy));
            let n = read_frame(&mut r, &mut buf);
            assert!(
                n > messy.len() / 2,
                "formatting response carries the new text"
            );
        },
    );
    b.run(
        "lsp",
        "catalog_stdio",
        "formatting_noop",
        1,
        bytes,
        None,
        || {
            write_frame(&mut w, black_box(&fmt_noop));
            black_box(read_frame(&mut r, &mut buf));
        },
    );
    write_frame(
        &mut w,
        "{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"shutdown\"}",
    );
    read_frame(&mut r, &mut buf);
    write_frame(&mut w, "{\"jsonrpc\":\"2.0\",\"method\":\"exit\"}");
    drop(w);
    let status = child.wait().expect("wait lsp");
    assert!(status.success(), "svol lsp exits cleanly: {status:?}");
}

// ---------------------------------------------------------------------------------------
// Reporting
// ---------------------------------------------------------------------------------------

type GroupKey = (&'static str, String, String);

fn report(records: &[Record], total: Duration) {
    println!();
    println!(
        "BENCH_BEGIN|schema=1|profile={}|os={}|arch={}|cpus={}",
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        },
        std::env::consts::OS,
        std::env::consts::ARCH,
        std::thread::available_parallelism().map_or(0, |n| n.get()),
    );
    println!("PERF_HEADER|section|kind|op|size_mib|bytes|n|min_ms|p50_ms|p95_ms|p95_over_p50|mibps_p50|flags");
    for r in records {
        let mut flags = Vec::new();
        if r.tail_ratio() > FLAG_RATIO {
            flags.push("TAIL");
        }
        if r.stats.n < 15 {
            flags.push("LOWN");
        }
        println!(
            "PERF|{}|{}|{}|{}|{}|{}|{:.3}|{:.3}|{:.3}|{:.3}|{:.1}|{}",
            r.section,
            r.kind,
            r.op,
            r.size_mib,
            r.bytes,
            r.stats.n,
            r.stats.min,
            r.stats.p50,
            r.stats.p95,
            r.tail_ratio(),
            r.mibps(),
            if flags.is_empty() {
                "-".to_string()
            } else {
                flags.join(",")
            }
        );
    }

    // Marginal 10 -> 50 MiB throughput (cancels the process-spawn / fixed floor).
    let mut groups: BTreeMap<GroupKey, BTreeMap<usize, &Record>> = BTreeMap::new();
    for r in records {
        groups
            .entry((r.section, r.kind.clone(), r.op.clone()))
            .or_default()
            .insert(r.size_mib, r);
    }
    println!("MARGINAL_HEADER|section|kind|op|mibps_marginal_10_to_50|floor_ms_est");
    let mut marginal: BTreeMap<GroupKey, f64> = BTreeMap::new();
    for (key, by_size) in &groups {
        if let (Some(a), Some(c)) = (by_size.get(&10), by_size.get(&50)) {
            let d_ms = c.stats.p50 - a.stats.p50;
            let d_mib = (c.bytes as f64 - a.bytes as f64) / MIB as f64;
            if d_ms > 0.0 && d_mib > 0.0 {
                let mibps = d_mib / (d_ms / 1e3);
                // Intercept of the 2-point line: estimated fixed cost per invocation.
                let floor = a.stats.p50 - (a.bytes as f64 / MIB as f64) / mibps * 1e3;
                println!(
                    "MARGINAL|{}|{}|{}|{:.1}|{:.2}",
                    key.0, key.1, key.2, mibps, floor
                );
                marginal.insert(key.clone(), mibps);
            } else {
                println!("MARGINAL|{}|{}|{}|n/a|n/a", key.0, key.1, key.2);
            }
        }
    }

    // check / lint throughput ratios (marginal 10->50 MiB and per-size p50 MiB/s).
    println!("RATIO_HEADER|section|kind|variant|metric|check_over_lint");
    for (key, by_size) in &groups {
        let (section, kind, op) = key;
        let Some(variant) = op.strip_prefix("check") else {
            continue;
        };
        if !variant.is_empty() && !variant.starts_with('@') {
            continue;
        }
        let lint_key = (*section, kind.clone(), format!("lint{variant}"));
        let Some(lint_sizes) = groups.get(&lint_key) else {
            continue;
        };
        let variant_label = if variant.is_empty() {
            "-"
        } else {
            &variant[1..]
        };
        if let (Some(&cm), Some(&lm)) = (marginal.get(key), marginal.get(&lint_key)) {
            println!(
                "RATIO|{section}|{kind}|{variant_label}|marginal_10_50|{:.3}",
                cm / lm
            );
        }
        for (size, c) in by_size {
            if let Some(l) = lint_sizes.get(size) {
                println!(
                    "RATIO|{section}|{kind}|{variant_label}|p50_{size}mib|{:.3}",
                    c.mibps() / l.mibps()
                );
            }
        }
    }

    // Tail flags (p95/p50 > 1.35) in one greppable block.
    for r in records.iter().filter(|r| r.tail_ratio() > FLAG_RATIO) {
        println!(
            "FLAG|TAIL|{}|{}|{}|{}|p95_over_p50={:.3}",
            r.section,
            r.kind,
            r.op,
            r.size_mib,
            r.tail_ratio()
        );
    }
    println!(
        "BENCH_END|records={}|total_s={:.1}",
        records.len(),
        total.as_secs_f64()
    );
}

// ---------------------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------------------

/// The single benchmark entry point. One `#[test]` on purpose: the libtest harness runs
/// distinct tests in parallel threads, which would corrupt timings.
#[test]
#[ignore = "benchmark: cargo test --release --locked --test perf_bench -- --ignored --nocapture"]
fn perf_bench() {
    if cfg!(debug_assertions) && std::env::var_os("SVOL_BENCH_ALLOW_DEBUG").is_none() {
        println!(
            "perf_bench: SKIPPED (debug build). Use: cargo test --release --locked --test perf_bench -- --ignored --nocapture"
        );
        return;
    }
    let started = Instant::now();
    let mut bench = Bench {
        settings: Settings::from_env(),
        records: Vec::new(),
    };
    let sizes = sizes_mib();
    let kinds = kinds();
    let (lib, cli) = (wants_section("lib"), wants_section("cli"));
    if lib || cli {
        bench_single_file(&mut bench, &sizes, &kinds, lib, cli);
    }
    if wants_section("dir") {
        bench_dirs(&mut bench);
    }
    if wants_section("lsp") {
        bench_lsp(&mut bench);
    }
    assert!(
        !bench.records.is_empty() || bench.settings.filter.is_some(),
        "no benchmark case ran"
    );
    report(&bench.records, started.elapsed());
}

// ---------------------------------------------------------------------------------------
// Always-on, sub-second self-tests of the harness (guards fixtures and statistics so the
// benchmark can never silently measure the wrong thing).
// ---------------------------------------------------------------------------------------

#[test]
fn bench_percentiles_and_stats_are_nearest_rank() {
    let v: Vec<f64> = (1..=20).map(f64::from).collect();
    assert_eq!(percentile(&v, 0.5), 10.0);
    assert_eq!(percentile(&v, 0.95), 19.0);
    assert_eq!(percentile(&v, 1.0), 20.0);
    assert_eq!(percentile(&v[..1], 0.95), 1.0);
    let s = stats(&[5.0, 1.0, 3.0]);
    assert_eq!((s.n, s.min, s.p50, s.p95), (3, 1.0, 3.0, 5.0));
}

#[test]
fn bench_fixtures_are_deterministic_wellformed_and_check_contract_holds() {
    let cfg = Config::default();
    let mut scratch = EngineScratch::new();
    for kind in Kind::ALL {
        let a = kind.fixture(24 * 1024, 42);
        let b = kind.fixture(24 * 1024, 42);
        assert!(a == b, "{}: deterministic", kind.name());
        assert!(
            a != kind.fixture(24 * 1024, 43),
            "{}: seed matters",
            kind.name()
        );
        assert!(a.len() >= 24 * 1024, "{}: reaches target size", kind.name());
        assert!(
            lint_xml(&a, &cfg).is_empty(),
            "{}: well-formed",
            kind.name()
        );
        let out = format_xml(&a, &cfg).unwrap();
        let want_formatted = kind.check_exit() == 0;
        assert_eq!(
            out == a,
            want_formatted,
            "{}: format equivalence",
            kind.name()
        );
        assert_eq!(
            check_xml(&a, &cfg).unwrap(),
            want_formatted,
            "{}: check_xml contract",
            kind.name()
        );
        assert_eq!(
            check_xml_with_scratch(&a, &cfg, &mut scratch).unwrap(),
            want_formatted,
            "{}: check_xml_with_scratch contract",
            kind.name()
        );
        if kind == Kind::Deep256 {
            let expansion = out.len() as f64 / a.len() as f64;
            assert!(
                (2.0..6.0).contains(&expansion),
                "deep_256 expansion {expansion:.2} must keep 50 MiB under the 256 MiB output cap"
            );
        }
    }
}

#[test]
fn bench_directory_fixture_sizing_and_lsp_helpers() {
    for skewed in [false, true] {
        let sizes = dir_sizes(skewed);
        assert_eq!(sizes.len(), DIR_FILES);
        let total: usize = sizes.iter().sum();
        assert!(
            total <= DIR_TOTAL_BYTES && DIR_TOTAL_BYTES - total < DIR_FILES,
            "skewed={skewed}: total {total}"
        );
    }
    let sk = dir_sizes(true);
    assert_eq!(
        (sk[0], sk.iter().max().copied()),
        (24 * MIB, Some(24 * MIB))
    );
    assert!(*sk.last().unwrap() < 64 * 1024, "tail files are small");

    // LSP helpers: escape round trip through the real server on a tiny document.
    let text = "<a b=\"1\">\n\t\"q\" \\ \u{e9}\u{1f600}</a>\n";
    let esc = json_escape(text);
    assert!(!esc.contains('\n') && !esc.contains('\t'));
    let mut server = LspServer::new(Config::default());
    let mut out = Vec::new();
    server
        .handle_message(&did_open("file:///t.xml", text), &mut out)
        .unwrap();
    assert!(String::from_utf8_lossy(&out).contains("\"diagnostics\":[]"));
    assert_eq!(server.get_document("file:///t.xml"), Some(text));
    let (line, col) = find_digit_position("<x>\n<b id=\"bk0\"/>");
    assert_eq!((line, col), (1, 9));
    out.clear();
    server
        .handle_message(&formatting_request("file:///t.xml", 3), &mut out)
        .unwrap();
    assert!(String::from_utf8_lossy(&out).contains("\"id\":3"));
}
