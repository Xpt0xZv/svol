# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - 2026-12-27

### Added
- Zero-output-allocation XML format verification (`check_xml`, `check_xml_with_scratch` via `OutputSink::Compare`), enabling `svol check` to validate and verify byte-identical formatting for files and stdin in a single pass without allocating a formatted output buffer (#17).
- Opt-in `std`-only throughput and latency benchmark suite (`tests/perf_bench.rs`) and differential parity/regression suite (`tests/perf_parity.rs`) verifying byte-exact equivalence across `format_xml*`, `lint_xml*`, `check_xml*`, and the CLI (#17).

### Changed
- Added `EngineScratch` frame-pool reuse across elements and invocations (bounded by `MAX_RETAINED_SCRATCH_BYTES` and `MAX_DEPTH`) and 256-entry ASCII lookup tables (`ASCII_NAME_START_LUT`, `ASCII_NAME_CHAR_LUT`) with UTF-8 fallback for XML Name/QName validation (#17).
- Improved CLI multi-file throughput and memory behavior via Longest Processing Time (`size_hint` descending) worker scheduling with deterministic output ordering, `PARALLEL_BYTES_THRESHOLD` (256 KiB) gating for small workloads, SMT-aware default thread sizing on `x86_64`, and `try_reserve_exact` with bounded capacity shrinkage in `read_file_bounded_into` (#17).

### Fixed
- Removed the invalid `pip` ecosystem entry from `.github/dependabot.yml` for zero-dependency maturin builds (#13).

### Security
- Updated full-length 40-character commit SHA pins across CI, CodeQL, release, and Scorecard workflows: `github/codeql-action` to `v4.39.7` (addressing `GHSA-r4rr-x8p7-qv2x` and updating the default CodeQL CLI bundle to `2.27.7` for `GHSA-xxjw-29hm-5vc9`), `taiki-e/install-action` to `v2.91.3`, `softprops/action-gh-release` to `v3.0.6`, and `dtolnay/rust-toolchain` (`v1`) (#13, #16, #19).
- Split release SLSA provenance attestation (`attest-release` with `contents: read`, `id-token: write`, and `attestations: write` in the dedicated `github-release-attest` environment) from GitHub Release publishing (`github-release` with `contents: write` only in the `github-release` environment), with deterministic `LC_ALL=C` `SHA256SUMS` recomputation and fail-closed `EXPECTED_SUMS_DIGEST` handoff (#19).
- Configured `taiki-e/install-action` with `fallback: none` and explicit `checksum: true` to enforce manifest checksum verification and avoid `cargo-binstall` token fallback (#19).
- Expanded `tests/release_governance.rs` to enforce Dependabot config validity, pairwise distinct release deployment environments, attestation/release job isolation, `SHA256SUMS` digest handoff and step ordering, per-step `install-action` checksum enforcement, `continue-on-error` rejection, and dual-license (`LICENSE-MIT` and `LICENSE-APACHE`) archive packaging (#13, #19).

## [0.1.0] - 2026-12-04

### Added
- Zero-dependency (`std`-only) single-pass, non-recursive XML 1.0 (Fifth Edition) + Namespaces in XML 1.0 streaming engine (`lint_xml`, `format_xml`, `Config`) with scratch-reusing variants (`EngineScratch`, `lint_xml_with_scratch`, `format_xml_with_scratch`).
- SIMD-accelerated byte scanning for XML text, CDATA, and attribute values with runtime AVX2 detection on `x86_64`, baseline NEON on `aarch64`, and SWAR fallback.
- Monotonic `LineColCursor` and single-pass `utf16_range_to_byte_offsets` utilities for O(1) amortized line/column and UTF-16 LSP coordinate resolution.
- CLI (`svol`) supporting `lint`, `fmt`/`format`, `check`, and `lsp` subcommands, stdin processing (`-` or no path), multi-threaded bounded directory traversal (`-j`/`--threads`), attribute sorting (`-s`/`--sort-attributes`), strict DOCTYPE rejection (`--strict`/`--disallow-doctype`), configurable indentation/line-width, and `text`/`json` diagnostic formats.
- Built-in pure-`std` Language Server Protocol (`svol lsp`) stdio server supporting `initialize`, `initialized`, `textDocument/didOpen`, `textDocument/didChange` (incremental UTF-16 & full sync), `textDocument/didSave`, `textDocument/didClose`, `textDocument/formatting`, `shutdown`, and `exit`.
- Atomic in-place file replacement (`atomic_replace_file`) and bounded regular-file readers (`read_file_bounded`, `read_file_bounded_into`).
- Support for XML family extensions: `xml`, `xsd`, `xsl`, `xslt`, `svg`, `plist`, `xhtml`, `csproj`, `pom`.
- Rust library doc-tests, end-to-end CLI/LSP integration tests, and adversarial security test suite (`tests/security_adversarial.rs`) including exhaustive 256-byte AVX2/NEON/SWAR differential parity verification.
- Dual licensing under `MIT OR Apache-2.0`.

### Changed
- **Zero-waste compute architecture**:
  - Eliminated O(T * N) start/empty-tag rescanning and O(D * N) diagnostic rescanning via `LineColCursor` and lazy error-path opening-tag coordinate resolution, alongside lazy `KeySet` allocation, `StreamingEngine::attrs_scratch` buffer reuse, skipped empty/unprefixed attribute passes, borrowed namespace lookups, SIMD-accelerated CDATA scanning, and allocation-free diagnostic/JSON formatting.
  - Added per-worker scratch buffer reuse (`WorkerScratch` / `EngineScratch` / `read_file_bounded_into`), syscall-lean directory traversal (`DirEntry::file_type()` pre-filtering and single-root canonicalization bypass), and no-op write elimination (`svol fmt --write` skips `atomic_replace_file` when formatted output is unchanged).
  - Hardened LSP hot paths with zero-double-copy `BufRead::fill_buf` framing, zero-allocation unescaped JSON key matching, single-pass incremental UTF-16 range resolution, redundant document clone/re-lint elimination on `didChange`/`didSave`, and no-op `textDocument/formatting` (`"result":[]`) when already formatted.

### Security
- `#![forbid(unsafe_code)]` module sandboxing across `error`, `lsp`, and the `svol` binary (`main.rs`), paired with `#![deny(unsafe_op_in_unsafe_fn)]` at the crate root (`lib.rs`) to isolate `unsafe` strictly to the AVX2/NEON SIMD byte scanners in `lexer.rs`, verified by exhaustive 256-byte (`0x00..=0xFF`) AVX2/NEON/SWAR differential parity tests.
- Hardened against XXE and Billion Laughs entity expansion by disallowing external/parameter entities (`E011_EXTERNAL_ENTITY_DISALLOWED`) and custom entity expansion (`E012_CUSTOM_ENTITY_DISALLOWED`), with optional strict DOCTYPE rejection (`--strict` / `--disallow-doctype`).
- Bounded resource consumption without recursion (`CWE-400` / `CWE-407`): 100 MiB default max input, 256 MiB max output (`BoundedVecRefSink` strict capacity cap and 4 MiB idle worker buffer shrinkage), 512 max element nesting depth, 50 max diagnostics per document, 64 max directory walk depth, and 100,000 max discovered files.
- Symlink and special-file protection (`CWE-59` / `CWE-367`) in file reading, directory traversal, and atomic replacement.
- Terminal escape, control character, and BiDi override sanitization (`sanitize_for_terminal`) across all emitted diagnostics and paths (`CWE-150` / `CWE-451`).
- Hardened LSP `Content-Length` framing and UTF-16 incremental sync (`CWE-444` / `CWE-400` / `CWE-125`): rejects duplicate `Content-Length` headers, `Transfer-Encoding`, oversized headers, upfront pre-allocation OOM, inverted/out-of-bounds ranges, and UTF-16 surrogate-pair splits (`utf16_range_to_byte_offsets`).

[Unreleased]: https://github.com/Xpt0xZv/svol/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/Xpt0xZv/svol/releases/tag/v0.1.1
[0.1.0]: https://github.com/Xpt0xZv/svol/releases/tag/v0.1.0
