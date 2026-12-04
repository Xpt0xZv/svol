# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

[Unreleased]: https://github.com/Xpt0xZv/svol/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Xpt0xZv/svol/releases/tag/v0.1.0
