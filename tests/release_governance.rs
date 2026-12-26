#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

const EXPECTED_SPDX_LICENSE: &str = "MIT OR Apache-2.0";
const EXPECTED_REPO_URL: &str = "https://github.com/Xpt0xZv/svol";
const EXPECTED_CRATES_IO_OWNER_LOGIN: &str = "xpt0xzv";
const EXPECTED_RELEASE_TAG_GUARD: &str =
    "github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')";
const EXPECTED_RELEASE_CONCURRENCY_GROUP: &str =
    "${{ github.workflow }}-${{ github.event_name }}-${{ github.ref }}";

const EXPECTED_CARGO_INCLUDE: &[&str] = &[
    "/src/**",
    "/Cargo.toml",
    "/Cargo.lock",
    "/README.md",
    "/LICENSE-APACHE",
    "/LICENSE-MIT",
    "/CHANGELOG.md",
];

const EXPECTED_WORKFLOW_FILES: &[&str] = &["ci.yml", "codeql.yml", "release.yml", "scorecard.yml"];
const EXPECTED_DEPENDABOT_ECOSYSTEMS: &[&str] = &["cargo", "github-actions"];

const EXPECTED_CI_CODE_CHANGED_TOKENS: &[&str] = &[
    "src/",
    "tests/",
    "Cargo\\.toml$",
    "Cargo\\.lock$",
    "pyproject\\.toml$",
    "\\.github/workflows/",
    "SECURITY\\.md$",
    "CHANGELOG\\.md$",
    "README\\.md$",
    "LICENSE-",
];

const APPROVED_PERMISSIVE_SPDX_LICENSES: &[&str] = &[
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Zlib",
    "Unicode-3.0",
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn is_valid_semver(version: &str) -> bool {
    let (core, pre) = match version.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (version, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    for part in parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if part.len() > 1 && part.starts_with('0') {
            return false;
        }
    }
    if let Some(pre_str) = pre {
        if pre_str.is_empty() {
            return false;
        }
        for ident in pre_str.split('.') {
            if ident.is_empty()
                || !ident
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return false;
            }
        }
    }
    true
}

fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else if b == b'"' {
            in_double = true;
        } else if b == b'\'' {
            in_single = true;
        } else if b == b'#' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

#[derive(Debug, Default)]
struct ParsedToml {
    sections: BTreeMap<String, BTreeMap<String, String>>,
    section_headers: Vec<String>,
}

fn parse_simple_toml(content: &str) -> Result<ParsedToml, String> {
    let mut parsed = ParsedToml::default();
    let mut current_section = String::new();
    let mut pending_array_key: Option<String> = None;
    let mut pending_array_buf = String::new();
    let mut bracket_depth: i32 = 0;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if let Some(key) = pending_array_key.take() {
            pending_array_buf.push(' ');
            pending_array_buf.push_str(line);
            bracket_depth += count_brackets_outside_quotes(line);
            if bracket_depth <= 0 {
                parsed
                    .sections
                    .entry(current_section.clone())
                    .or_default()
                    .insert(key, pending_array_buf.trim().to_string());
                pending_array_buf.clear();
            } else {
                pending_array_key = Some(key);
            }
            continue;
        }

        if line.starts_with("[[") && line.ends_with("]]") && line.len() > 4 {
            let name = line[2..line.len() - 2].trim();
            let indexed_name = format!("[[{}#{}]]", name, parsed.section_headers.len());
            parsed.section_headers.push(indexed_name.clone());
            current_section = indexed_name;
            parsed.sections.entry(current_section.clone()).or_default();
            continue;
        }

        if line.starts_with('[') && line.ends_with(']') && line.len() > 2 {
            let name = line[1..line.len() - 1].trim().to_string();
            parsed.section_headers.push(name.clone());
            current_section = name;
            parsed.sections.entry(current_section.clone()).or_default();
            continue;
        }

        let Some((raw_k, raw_v)) = line.split_once('=') else {
            return Err(format!(
                "TOML line {line_no}: expected key = value, got `{line}`"
            ));
        };
        let key = raw_k.trim().to_string();
        let val = raw_v.trim();
        let delta = count_brackets_outside_quotes(val);
        if val.starts_with('[') && delta > 0 {
            bracket_depth = delta;
            pending_array_buf = val.to_string();
            pending_array_key = Some(key);
        } else {
            parsed
                .sections
                .entry(current_section.clone())
                .or_default()
                .insert(key, val.to_string());
        }
    }

    if let Some(key) = pending_array_key {
        return Err(format!("unclosed array value for key `{key}`"));
    }
    Ok(parsed)
}

fn count_brackets_outside_quotes(s: &str) -> i32 {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut depth = 0i32;
    for b in s.bytes() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else if b == b'"' {
            in_double = true;
        } else if b == b'\'' {
            in_single = true;
        } else if b == b'[' {
            depth += 1;
        } else if b == b']' {
            depth -= 1;
        }
    }
    depth
}

fn unquote_toml_str(val: &str) -> Option<&str> {
    let trimmed = val.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        Some(&trimmed[1..trimmed.len() - 1])
    } else {
        None
    }
}

fn parse_toml_inline_table_str_field<'a>(val: &'a str, target_key: &str) -> Option<&'a str> {
    let inner = val.trim().strip_prefix('{')?.strip_suffix('}')?.trim();
    if inner.is_empty() {
        return None;
    }
    let bytes = inner.as_bytes();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for i in 0..=bytes.len() {
        if i < bytes.len() {
            let b = bytes[i];
            if in_quotes {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_quotes = false;
                }
                continue;
            }
            if b == b'"' {
                in_quotes = true;
                continue;
            }
            if b != b',' {
                continue;
            }
        }
        let pair = inner[start..i].trim();
        start = i + 1;
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=')?;
        if k.trim() == target_key {
            return unquote_toml_str(v);
        }
    }
    None
}

fn parse_toml_string_array(val: &str) -> Result<Vec<String>, String> {
    let trimmed = val.trim();
    if !trimmed.starts_with('[') || !trimmed.ends_with(']') {
        return Err(format!("expected TOML array `[...]`, got `{trimmed}`"));
    }
    let inner = trimmed[1..trimmed.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut saw_quoted = false;
    let mut escaped = false;

    for ch in inner.chars() {
        if in_quotes {
            if escaped {
                current.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
                saw_quoted = true;
            } else {
                current.push(ch);
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == ',' {
            if saw_quoted {
                items.push(current.clone());
                current.clear();
                saw_quoted = false;
            } else if !current.trim().is_empty() {
                return Err(format!("non-string element in TOML array: `{trimmed}`"));
            }
        } else if !ch.is_whitespace() && !saw_quoted {
            return Err(format!(
                "unexpected token `{ch}` in TOML string array `{trimmed}`"
            ));
        }
    }
    if in_quotes {
        return Err(format!("unterminated string in TOML array `{trimmed}`"));
    }
    if saw_quoted {
        items.push(current);
    }
    Ok(items)
}

fn is_forbidden_cargo_dep_path(raw_path: &str) -> bool {
    let compact: String = raw_path.chars().filter(|c| !c.is_whitespace()).collect();
    let normalized = compact.trim_start_matches("[[").trim_end_matches("]]");
    let normalized = normalized.split('#').next().unwrap_or(normalized);
    if normalized == "dev-dependencies" || normalized == "build-dependencies" {
        return true;
    }
    for kind in ["dependencies", "dev-dependencies", "build-dependencies"] {
        let prefix = format!("{kind}.");
        let suffix = format!(".{kind}");
        let infix = format!(".{kind}.");
        if normalized.starts_with(&prefix)
            || normalized.ends_with(&suffix)
            || normalized.contains(&infix)
        {
            return true;
        }
    }
    false
}

fn validate_manifests_and_changelog(
    cargo_toml: &str,
    cargo_lock: &str,
    pyproject_toml: &str,
    changelog: &str,
) -> Result<String, String> {
    let cargo = parse_simple_toml(cargo_toml)?;
    let pkg = cargo
        .sections
        .get("package")
        .ok_or_else(|| "Cargo.toml missing `[package]`".to_string())?;

    let cargo_name = pkg
        .get("name")
        .and_then(|v| unquote_toml_str(v))
        .ok_or_else(|| "Cargo.toml missing `[package].name`".to_string())?;
    if cargo_name != "svol" {
        return Err(format!("expected package name `svol`, got `{cargo_name}`"));
    }

    let cargo_ver = pkg
        .get("version")
        .and_then(|v| unquote_toml_str(v))
        .ok_or_else(|| "Cargo.toml missing `[package].version`".to_string())?;
    if !is_valid_semver(cargo_ver) {
        return Err(format!(
            "Cargo.toml version `{cargo_ver}` is not valid SemVer"
        ));
    }

    let cargo_license = pkg
        .get("license")
        .and_then(|v| unquote_toml_str(v))
        .ok_or_else(|| "Cargo.toml missing `[package].license`".to_string())?;
    if cargo_license != EXPECTED_SPDX_LICENSE {
        return Err(format!(
            "Cargo.toml `[package].license` must equal `{EXPECTED_SPDX_LICENSE}`, got `{cargo_license}`"
        ));
    }

    if pkg.contains_key("build") {
        return Err("Cargo.toml `[package]` must not specify a `build` script".to_string());
    }
    if pkg.contains_key("exclude") {
        return Err(
            "Cargo.toml `[package]` must use fail-closed `include` allowlist without `exclude`"
                .to_string(),
        );
    }

    let raw_include = pkg.get("include").ok_or_else(|| {
        "Cargo.toml `[package]` missing fail-closed `include` allowlist".to_string()
    })?;
    let include_items = parse_toml_string_array(raw_include)?;
    if include_items != EXPECTED_CARGO_INCLUDE {
        return Err(format!(
            "Cargo.toml `[package].include` mismatch: expected {:?}, got {:?}",
            EXPECTED_CARGO_INCLUDE, include_items
        ));
    }

    // Zero external Rust dependencies across all Cargo.toml sections, sub-tables, and dotted keys
    for header in &cargo.section_headers {
        if is_forbidden_cargo_dep_path(header) {
            return Err(format!(
                "forbidden dependency section `[{header}]` in Cargo.toml"
            ));
        }
    }
    for (section_name, entries) in &cargo.sections {
        for key in entries.keys() {
            if key == "dependencies"
                || key == "dev-dependencies"
                || key == "build-dependencies"
                || is_forbidden_cargo_dep_path(key)
            {
                return Err(format!(
                    "forbidden dependency key `{key}` in Cargo.toml section `[{section_name}]`"
                ));
            }
        }
    }
    if let Some(deps) = cargo.sections.get("dependencies") {
        if !deps.is_empty() {
            return Err(format!(
                "Cargo.toml `[dependencies]` must be empty (std-only), found: {:?}",
                deps.keys().collect::<Vec<_>>()
            ));
        }
    }

    // Cargo.lock must contain solely the root `svol` package with matching version
    let lock = parse_simple_toml(cargo_lock)?;
    let lock_pkgs: Vec<&BTreeMap<String, String>> = lock
        .sections
        .iter()
        .filter(|(k, _)| k.starts_with("[[package#"))
        .map(|(_, v)| v)
        .collect();
    if lock_pkgs.len() != 1 {
        return Err(format!(
            "Cargo.lock must contain exactly 1 `[[package]]` (svol), found {}",
            lock_pkgs.len()
        ));
    }
    let lock_name = lock_pkgs[0]
        .get("name")
        .and_then(|v| unquote_toml_str(v))
        .unwrap_or("");
    let lock_ver = lock_pkgs[0]
        .get("version")
        .and_then(|v| unquote_toml_str(v))
        .unwrap_or("");
    if lock_name != "svol" || lock_ver != cargo_ver {
        return Err(format!(
            "Cargo.lock root package mismatch: expected svol {cargo_ver}, got {lock_name} {lock_ver}"
        ));
    }
    if lock_pkgs[0].contains_key("dependencies") {
        return Err("Cargo.lock `svol` entry must not declare external dependencies".to_string());
    }

    // pyproject.toml parity & zero Python runtime dependencies
    let py = parse_simple_toml(pyproject_toml)?;
    let project = py
        .sections
        .get("project")
        .ok_or_else(|| "pyproject.toml missing `[project]`".to_string())?;
    let py_name = project
        .get("name")
        .and_then(|v| unquote_toml_str(v))
        .ok_or_else(|| "pyproject.toml missing `[project].name`".to_string())?;
    if py_name != "svol" {
        return Err(format!("pyproject.toml name mismatch: `{py_name}`"));
    }
    let py_ver = project
        .get("version")
        .and_then(|v| unquote_toml_str(v))
        .ok_or_else(|| "pyproject.toml missing `[project].version`".to_string())?;
    if py_ver != cargo_ver {
        return Err(format!(
            "version mismatch: Cargo.toml={cargo_ver} vs pyproject.toml={py_ver}"
        ));
    }
    let py_license = project
        .get("license")
        .and_then(|v| parse_toml_inline_table_str_field(v, "text"))
        .ok_or_else(|| {
            "pyproject.toml missing `[project].license = { text = \"...\" }`".to_string()
        })?;
    if py_license != EXPECTED_SPDX_LICENSE {
        return Err(format!(
            "pyproject.toml `[project].license.text` must equal `{EXPECTED_SPDX_LICENSE}`, got `{py_license}`"
        ));
    }
    let py_deps_raw = project
        .get("dependencies")
        .ok_or_else(|| "pyproject.toml missing `[project].dependencies = []`".to_string())?;
    let py_deps = parse_toml_string_array(py_deps_raw)?;
    if !py_deps.is_empty() {
        return Err(format!(
            "pyproject.toml `[project].dependencies` must be empty, got {py_deps:?}"
        ));
    }

    let maturin = py
        .sections
        .get("tool.maturin")
        .ok_or_else(|| "pyproject.toml missing `[tool.maturin]`".to_string())?;
    if maturin.get("bindings").and_then(|v| unquote_toml_str(v)) != Some("bin") {
        return Err("pyproject.toml `[tool.maturin].bindings` must be `\"bin\"`".to_string());
    }
    if maturin.get("locked").map(|s| s.as_str()) != Some("true") {
        return Err("pyproject.toml `[tool.maturin].locked` must be `true`".to_string());
    }
    if maturin.get("strip").map(|s| s.as_str()) != Some("true") {
        return Err("pyproject.toml `[tool.maturin].strip` must be `true`".to_string());
    }

    // CHANGELOG.md heading & tag link parity
    let expected_heading_prefix = format!("## [{cargo_ver}] - ");
    let has_heading = changelog.lines().any(|line| {
        if let Some(date_part) = line.strip_prefix(&expected_heading_prefix) {
            is_iso_date(date_part.trim())
        } else {
            false
        }
    });
    if !has_heading {
        return Err(format!(
            "CHANGELOG.md missing release heading `{expected_heading_prefix}YYYY-MM-DD`"
        ));
    }

    let expected_link = format!("[{cargo_ver}]: {EXPECTED_REPO_URL}/releases/tag/v{cargo_ver}");
    if !changelog.lines().any(|line| line.trim() == expected_link) {
        return Err(format!(
            "CHANGELOG.md missing release tag reference link `{expected_link}`"
        ));
    }

    Ok(cargo_ver.to_string())
}

fn is_iso_date(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() == 10
        && bytes[0..4].iter().all(|b| b.is_ascii_digit())
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(|b| b.is_ascii_digit())
        && bytes[7] == b'-'
        && bytes[8..10].iter().all(|b| b.is_ascii_digit())
}

fn strip_yaml_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for i in 0..bytes.len() {
        let b = bytes[i];
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else if b == b'"' {
            in_double = true;
        } else if b == b'\'' {
            in_single = true;
        } else if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            return &s[..i];
        }
    }
    s
}

fn unquote_yaml_scalar(s: &str) -> &str {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

fn is_40_char_lowercase_hex(s: &str) -> bool {
    s.len() == 40
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_yaml_block_indicator(val: &str) -> bool {
    let bytes = val.trim().as_bytes();
    let Some((&first, rest)) = bytes.split_first() else {
        return false;
    };
    if first != b'|' && first != b'>' {
        return false;
    }
    let mut saw_chomp = false;
    let mut saw_digit = false;
    for &b in rest {
        if (b == b'-' || b == b'+') && !saw_chomp {
            saw_chomp = true;
        } else if (b'1'..=b'9').contains(&b) && !saw_digit {
            saw_digit = true;
        } else {
            return false;
        }
    }
    true
}

fn detect_unclosed_yaml_quote(val: &str) -> Result<Option<u8>, &'static str> {
    let bytes = val.trim().as_bytes();
    let Some((&quote, rest)) = bytes.split_first() else {
        return Ok(None);
    };
    if quote == b'"' {
        let mut escaped = false;
        for (idx, &b) in rest.iter().enumerate() {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                if !rest[idx + 1..].iter().all(|c| c.is_ascii_whitespace()) {
                    return Err("unexpected trailing tokens after double-quoted YAML scalar");
                }
                return Ok(None);
            }
        }
        Ok(Some(b'"'))
    } else if quote == b'\'' {
        let mut i = 0usize;
        while i < rest.len() {
            if rest[i] == b'\'' {
                if i + 1 < rest.len() && rest[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                if !rest[i + 1..].iter().all(|c| c.is_ascii_whitespace()) {
                    return Err("unexpected trailing tokens after single-quoted YAML scalar");
                }
                return Ok(None);
            }
            i += 1;
        }
        Ok(Some(b'\''))
    } else {
        Ok(None)
    }
}

fn yaml_quote_closes_on_continuation_line(raw_line: &str, quote: u8) -> Result<bool, &'static str> {
    let bytes = raw_line.as_bytes();
    if quote == b'"' {
        let mut escaped = false;
        for (idx, &b) in bytes.iter().enumerate() {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                let rest = strip_yaml_comment(&raw_line[idx + 1..]).trim();
                if !rest.is_empty() {
                    return Err("unexpected trailing tokens after closing `\"` in `run:` scalar");
                }
                return Ok(true);
            }
        }
        Ok(false)
    } else {
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                let rest = strip_yaml_comment(&raw_line[i + 1..]).trim();
                if !rest.is_empty() {
                    return Err("unexpected trailing tokens after closing `'` in `run:` scalar");
                }
                return Ok(true);
            }
            i += 1;
        }
        Ok(false)
    }
}

#[derive(Clone, Copy, Debug)]
enum ActiveScalar {
    Block {
        base_indent: usize,
        content_indent: Option<usize>,
        is_run: bool,
    },
    QuotedRun {
        base_indent: usize,
        quote: u8,
        start_line: usize,
    },
    PlainRun {
        key_col: usize,
    },
}

fn validate_workflow_common(file_name: &str, content: &str) -> Result<(), String> {
    let mut has_top_level_empty_permissions = false;
    let mut active_scalar: Option<ActiveScalar> = None;
    // Active checkout step tracking: (step_dash_indent, saw_persist_credentials_false, start_line)
    let mut pending_checkout: Option<(usize, bool, usize)> = None;
    let mut saw_any_uses = false;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;

        if let Some(state) = active_scalar {
            match state {
                ActiveScalar::QuotedRun {
                    base_indent,
                    quote,
                    start_line,
                } => {
                    if raw_line.contains("${{") {
                        return Err(format!(
                            "{file_name}:{line_no}: forbidden `${{{{` interpolation inside quoted `run:` script"
                        ));
                    }
                    if raw_line.trim().is_empty() {
                        continue;
                    }
                    let indent = raw_line.bytes().take_while(|&b| b == b' ').count();
                    if indent <= base_indent {
                        return Err(format!(
                            "{file_name}:{start_line}: unclosed or under-indented multiline quoted `run:` scalar at line {line_no}"
                        ));
                    }
                    let closed = yaml_quote_closes_on_continuation_line(raw_line, quote)
                        .map_err(|msg| format!("{file_name}:{line_no}: {msg}"))?;
                    if closed {
                        active_scalar = None;
                    }
                    continue;
                }
                ActiveScalar::Block {
                    base_indent,
                    content_indent,
                    is_run,
                } => {
                    if raw_line.trim().is_empty() {
                        continue;
                    }
                    let indent = raw_line.bytes().take_while(|&b| b == b' ').count();
                    match content_indent {
                        None => {
                            if indent > base_indent {
                                if is_run && raw_line.contains("${{") {
                                    return Err(format!(
                                        "{file_name}:{line_no}: forbidden `${{{{` interpolation inside `run:` script"
                                    ));
                                }
                                active_scalar = Some(ActiveScalar::Block {
                                    base_indent,
                                    content_indent: Some(indent),
                                    is_run,
                                });
                                continue;
                            }
                            active_scalar = None;
                        }
                        Some(ci) => {
                            if indent >= ci {
                                if is_run && raw_line.contains("${{") {
                                    return Err(format!(
                                        "{file_name}:{line_no}: forbidden `${{{{` interpolation inside `run:` script"
                                    ));
                                }
                                continue;
                            }
                            active_scalar = None;
                        }
                    }
                }
                ActiveScalar::PlainRun { key_col } => {
                    if raw_line.trim().is_empty() {
                        continue;
                    }
                    let indent = raw_line.bytes().take_while(|&b| b == b' ').count();
                    if indent > key_col {
                        if raw_line.contains("${{") {
                            return Err(format!(
                                "{file_name}:{line_no}: forbidden `${{{{` interpolation inside `run:` script"
                            ));
                        }
                        continue;
                    }
                    active_scalar = None;
                }
            }
        }

        let trimmed_start = raw_line.trim_start_matches(' ');
        if trimmed_start.starts_with('\t') {
            return Err(format!(
                "{file_name}:{line_no}: forbidden tab indentation in workflow YAML"
            ));
        }
        if trimmed_start.is_empty() || trimmed_start.starts_with('#') {
            continue;
        }

        let indent = raw_line.len() - trimmed_start.len();
        let clean = strip_yaml_comment(trimmed_start).trim_end();
        if clean.is_empty() {
            continue;
        }

        // Check if an active `actions/checkout` step just ended without `persist-credentials: false`
        if let Some((step_indent, saw_persist_false, checkout_line)) = pending_checkout {
            let step_ended =
                indent < step_indent || (indent == step_indent && clean.starts_with("- "));
            if step_ended {
                if !saw_persist_false {
                    return Err(format!(
                        "{file_name}:{checkout_line}: `actions/checkout` step missing `persist-credentials: false`"
                    ));
                }
                pending_checkout = None;
            }
        }

        if indent == 0 {
            if let Some((raw_top_k, raw_top_v)) = clean.split_once(':') {
                if unquote_yaml_scalar(raw_top_k) == "permissions" {
                    if raw_top_v.trim() == "{}" {
                        has_top_level_empty_permissions = true;
                    } else {
                        return Err(format!(
                            "{file_name}:{line_no}: top-level `permissions` must be `{{}}`, got `{}`",
                            raw_top_v.trim()
                        ));
                    }
                }
            }
        }

        // Normalize optional sequence dash (`- key: val` vs `key: val`)
        let (key_col, mapping_part, step_dash_indent) =
            if let Some(after_dash) = clean.strip_prefix("- ") {
                let extra_spaces = after_dash.len() - after_dash.trim_start_matches(' ').len();
                (
                    indent + 2 + extra_spaces,
                    after_dash.trim_start_matches(' '),
                    Some(indent),
                )
            } else {
                (indent, clean, None)
            };

        if step_dash_indent.is_some()
            && (mapping_part.starts_with('{') || mapping_part.starts_with('['))
        {
            return Err(format!(
                "{file_name}:{line_no}: flow-style sequence item `{mapping_part}` is disallowed"
            ));
        }

        if let Some((raw_key, raw_val)) = mapping_part.split_once(':') {
            let key = unquote_yaml_scalar(raw_key);
            let val = raw_val.trim();
            let base_indent = step_dash_indent.unwrap_or(indent);

            // Track `persist-credentials: false` inside an active checkout step
            if key == "persist-credentials" {
                if let Some((_, ref mut saw_persist_false, checkout_line)) = pending_checkout {
                    if unquote_yaml_scalar(val) == "false" {
                        *saw_persist_false = true;
                    } else {
                        return Err(format!(
                            "{file_name}:{line_no}: `actions/checkout` (from line {checkout_line}) sets `persist-credentials: {val}` instead of `false`"
                        ));
                    }
                }
            }

            if key == "uses" {
                saw_any_uses = true;
                let unquoted = unquote_yaml_scalar(val);
                let Some((action_ref, rev)) = unquoted.split_once('@') else {
                    return Err(format!(
                        "{file_name}:{line_no}: `uses: {unquoted}` missing `@<40-char-sha>` pin"
                    ));
                };
                if action_ref.is_empty()
                    || !action_ref.contains('/')
                    || action_ref.starts_with('.')
                    || action_ref.starts_with("docker://")
                {
                    return Err(format!(
                        "{file_name}:{line_no}: disallowed action reference `{unquoted}`"
                    ));
                }
                if !is_40_char_lowercase_hex(rev) {
                    return Err(format!(
                        "{file_name}:{line_no}: `uses: {unquoted}` must be pinned to a 40-char lowercase hex commit SHA"
                    ));
                }
                if action_ref == "actions/checkout" {
                    let step_indent = step_dash_indent.unwrap_or_else(|| indent.saturating_sub(2));
                    pending_checkout = Some((step_indent, false, line_no));
                }
            } else if key == "run" {
                if val.is_empty() {
                    return Err(format!(
                        "{file_name}:{line_no}: empty `run:` key without explicit command or `|` block scalar"
                    ));
                }
                if val.contains("${{") {
                    return Err(format!(
                        "{file_name}:{line_no}: forbidden `${{{{` interpolation inside inline `run:` script"
                    ));
                }
                if is_yaml_block_indicator(val) {
                    active_scalar = Some(ActiveScalar::Block {
                        base_indent,
                        content_indent: None,
                        is_run: true,
                    });
                } else {
                    let unclosed_quote = detect_unclosed_yaml_quote(val)
                        .map_err(|msg| format!("{file_name}:{line_no}: {msg}"))?;
                    if let Some(quote) = unclosed_quote {
                        active_scalar = Some(ActiveScalar::QuotedRun {
                            base_indent,
                            quote,
                            start_line: line_no,
                        });
                    } else {
                        active_scalar = Some(ActiveScalar::PlainRun { key_col });
                    }
                }
            } else if is_yaml_block_indicator(val) {
                active_scalar = Some(ActiveScalar::Block {
                    base_indent,
                    content_indent: None,
                    is_run: false,
                });
            }
        }
    }

    if let Some(ActiveScalar::QuotedRun { start_line, .. }) = active_scalar {
        return Err(format!(
            "{file_name}:{start_line}: unclosed multiline quoted `run:` scalar at EOF"
        ));
    }

    if let Some((_, saw_persist_false, checkout_line)) = pending_checkout {
        if !saw_persist_false {
            return Err(format!(
                "{file_name}:{checkout_line}: `actions/checkout` step missing `persist-credentials: false`"
            ));
        }
    }

    if !has_top_level_empty_permissions {
        return Err(format!(
            "{file_name}: missing top-level `permissions: {{}}` default-deny declaration"
        ));
    }
    if !saw_any_uses {
        return Err(format!("{file_name}: expected at least one `uses:` step"));
    }
    Ok(())
}

#[derive(Debug, Default)]
struct StepSummary {
    id: Option<String>,
    if_cond: Option<String>,
    uses: Option<String>,
    continue_on_error: Option<String>,
    env: BTreeMap<String, String>,
    run_inline: Option<String>,
    run_body: Vec<String>,
}

#[derive(Debug, Default)]
struct JobSummary {
    if_cond: Option<String>,
    continue_on_error: Option<String>,
    needs: Vec<String>,
    permissions: BTreeMap<String, String>,
    environment_name: Option<String>,
    outputs: BTreeMap<String, String>,
    matrix_includes: Vec<BTreeMap<String, String>>,
    steps: Vec<StepSummary>,
    raw_lines: Vec<String>,
}

fn coe_disabled(val: Option<&str>) -> bool {
    match val {
        None => true,
        Some(s) => s.eq_ignore_ascii_case("false"),
    }
}

fn active_run_lines(run_body: &[String]) -> impl Iterator<Item = &str> {
    run_body
        .iter()
        .map(String::as_str)
        .filter(|l| !l.trim_start().starts_with('#'))
}

fn parse_inline_yaml_list(val: &str) -> Vec<String> {
    let trimmed = val.trim();
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        inner
            .split(',')
            .map(unquote_yaml_scalar)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect()
    } else if trimmed.is_empty() {
        Vec::new()
    } else {
        vec![unquote_yaml_scalar(trimmed).to_string()]
    }
}

fn parse_top_level_concurrency_group(content: &str) -> Option<String> {
    let mut in_concurrency = false;
    let mut block_scalar_indent: Option<usize> = None;

    for raw_line in content.lines() {
        if let Some(parent_indent) = block_scalar_indent {
            if raw_line.trim().is_empty() {
                continue;
            }
            let indent = raw_line.bytes().take_while(|&b| b == b' ').count();
            if indent > parent_indent {
                continue;
            }
            block_scalar_indent = None;
        }
        let trimmed_start = raw_line.trim_start_matches(' ');
        if trimmed_start.is_empty() || trimmed_start.starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - trimmed_start.len();
        let clean = strip_yaml_comment(trimmed_start).trim_end();
        if clean.is_empty() {
            continue;
        }
        if let Some((_, raw_val)) = clean.split_once(':') {
            if is_yaml_block_indicator(raw_val.trim()) {
                block_scalar_indent = Some(indent);
            }
        }
        if indent == 0 {
            in_concurrency = clean == "concurrency:";
            continue;
        }
        if in_concurrency && indent == 2 {
            if let Some(rest) = clean.strip_prefix("group:") {
                return Some(unquote_yaml_scalar(rest).to_string());
            }
        }
    }
    None
}

fn apply_step_field(step: &mut StepSummary, key: &str, val: &str) -> bool {
    match key {
        "id" => {
            step.id = Some(unquote_yaml_scalar(val).to_string());
            false
        }
        "if" => {
            step.if_cond = Some(unquote_yaml_scalar(val).to_string());
            false
        }
        "uses" => {
            step.uses = Some(unquote_yaml_scalar(val).to_string());
            false
        }
        "continue-on-error" => {
            step.continue_on_error = Some(unquote_yaml_scalar(val).to_string());
            false
        }
        "run" => {
            if is_yaml_block_indicator(val) {
                true
            } else {
                step.run_inline = Some(unquote_yaml_scalar(val).to_string());
                false
            }
        }
        _ => false,
    }
}

fn parse_workflow_jobs(content: &str) -> BTreeMap<String, JobSummary> {
    let mut jobs: BTreeMap<String, JobSummary> = BTreeMap::new();
    let mut in_jobs = false;
    let mut current_job: Option<String> = None;
    let mut sub_section: Option<&'static str> = None;
    let mut in_matrix_include = false;
    let mut in_step_env = false;
    // (base_indent, content_indent, is_step_run_block)
    let mut block_scalar: Option<(usize, Option<usize>, bool)> = None;

    for raw_line in content.lines() {
        if let Some((base_indent, content_indent, is_step_run)) = block_scalar {
            if raw_line.trim().is_empty() {
                continue;
            }
            let indent = raw_line.bytes().take_while(|&b| b == b' ').count();
            let still_in_block = match content_indent {
                None => indent > base_indent,
                Some(ci) => indent >= ci,
            };
            if still_in_block {
                let next_ci = content_indent.or(Some(indent));
                block_scalar = Some((base_indent, next_ci, is_step_run));
                if let Some(ref job_name) = current_job {
                    if let Some(job) = jobs.get_mut(job_name) {
                        job.raw_lines.push(raw_line.to_string());
                        if is_step_run {
                            if let Some(step) = job.steps.last_mut() {
                                step.run_body.push(raw_line.to_string());
                            }
                        }
                    }
                }
                continue;
            }
            block_scalar = None;
        }

        let trimmed_start = raw_line.trim_start_matches(' ');
        if trimmed_start.is_empty() || trimmed_start.starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - trimmed_start.len();
        let clean = strip_yaml_comment(trimmed_start).trim_end();
        if clean.is_empty() {
            continue;
        }

        if indent == 0 {
            in_jobs = clean == "jobs:";
            current_job = None;
            sub_section = None;
            in_matrix_include = false;
            in_step_env = false;
            continue;
        }
        if !in_jobs {
            continue;
        }

        if indent == 2 {
            if let Some(job_id) = clean.strip_suffix(':') {
                let name = unquote_yaml_scalar(job_id).to_string();
                jobs.entry(name.clone()).or_default();
                current_job = Some(name);
                sub_section = None;
                in_matrix_include = false;
                in_step_env = false;
            }
            continue;
        }

        let Some(ref job_name) = current_job else {
            continue;
        };
        let Some(job) = jobs.get_mut(job_name) else {
            continue;
        };
        job.raw_lines.push(clean.to_string());

        let mut entered_step_run_block = false;

        if indent == 4 {
            in_matrix_include = false;
            in_step_env = false;
            if let Some((k, v)) = clean.split_once(':') {
                let key = unquote_yaml_scalar(k);
                let val = v.trim();
                match key {
                    "if" => {
                        job.if_cond = Some(unquote_yaml_scalar(val).to_string());
                        sub_section = None;
                    }
                    "continue-on-error" => {
                        job.continue_on_error = Some(unquote_yaml_scalar(val).to_string());
                        sub_section = None;
                    }
                    "needs" => {
                        if val.is_empty() {
                            sub_section = Some("needs");
                        } else {
                            job.needs.extend(parse_inline_yaml_list(val));
                            sub_section = None;
                        }
                    }
                    "permissions" => {
                        if val == "{}" {
                            job.permissions.clear();
                            sub_section = None;
                        } else if val.is_empty() {
                            sub_section = Some("permissions");
                        } else {
                            job.permissions
                                .insert("*".to_string(), unquote_yaml_scalar(val).to_string());
                            sub_section = None;
                        }
                    }
                    "environment" => {
                        if val.is_empty() {
                            sub_section = Some("environment");
                        } else {
                            job.environment_name = Some(unquote_yaml_scalar(val).to_string());
                            sub_section = None;
                        }
                    }
                    "outputs" => {
                        if val.is_empty() {
                            sub_section = Some("outputs");
                        } else {
                            sub_section = None;
                        }
                    }
                    "strategy" => {
                        sub_section = Some("strategy");
                    }
                    "steps" => {
                        sub_section = Some("steps");
                    }
                    _ => {
                        sub_section = None;
                    }
                }
            }
            if let Some((_, raw_val)) = clean.split_once(':') {
                if is_yaml_block_indicator(raw_val.trim()) {
                    block_scalar = Some((indent, None, false));
                }
            }
            continue;
        }

        match sub_section {
            Some("needs") if indent >= 6 => {
                if let Some(item) = clean.strip_prefix("- ") {
                    job.needs.push(unquote_yaml_scalar(item).to_string());
                }
            }
            Some("permissions") if indent == 6 => {
                if let Some((k, v)) = clean.split_once(':') {
                    job.permissions.insert(
                        unquote_yaml_scalar(k).to_string(),
                        unquote_yaml_scalar(v).to_string(),
                    );
                }
            }
            Some("environment") if indent == 6 => {
                if let Some((k, v)) = clean.split_once(':') {
                    if unquote_yaml_scalar(k) == "name" {
                        job.environment_name = Some(unquote_yaml_scalar(v).to_string());
                    }
                }
            }
            Some("outputs") if indent == 6 => {
                if let Some((k, v)) = clean.split_once(':') {
                    job.outputs.insert(
                        unquote_yaml_scalar(k).to_string(),
                        unquote_yaml_scalar(v).to_string(),
                    );
                }
            }
            Some("strategy") => {
                if indent == 8 && clean == "include:" {
                    in_matrix_include = true;
                } else if indent <= 8 && !clean.starts_with("- ") {
                    in_matrix_include = false;
                } else if in_matrix_include && indent >= 10 {
                    if let Some(after_dash) = clean.strip_prefix("- ") {
                        let mut entry = BTreeMap::new();
                        if let Some((k, v)) = after_dash.split_once(':') {
                            entry.insert(
                                unquote_yaml_scalar(k).to_string(),
                                unquote_yaml_scalar(v).to_string(),
                            );
                        }
                        job.matrix_includes.push(entry);
                    } else if let Some((k, v)) = clean.split_once(':') {
                        if let Some(last) = job.matrix_includes.last_mut() {
                            last.insert(
                                unquote_yaml_scalar(k).to_string(),
                                unquote_yaml_scalar(v).to_string(),
                            );
                        }
                    }
                }
            }
            Some("steps") => {
                if indent == 6 {
                    in_step_env = false;
                    if let Some(after_dash) = clean.strip_prefix("- ") {
                        let mut step = StepSummary::default();
                        if let Some((k, v)) = after_dash.trim_start_matches(' ').split_once(':') {
                            entered_step_run_block =
                                apply_step_field(&mut step, unquote_yaml_scalar(k), v.trim());
                        }
                        job.steps.push(step);
                    }
                } else if indent == 8 {
                    in_step_env = false;
                    if let Some((k, v)) = clean.split_once(':') {
                        let key = unquote_yaml_scalar(k);
                        let val = v.trim();
                        if key == "env" && val.is_empty() {
                            in_step_env = true;
                        } else if let Some(step) = job.steps.last_mut() {
                            entered_step_run_block = apply_step_field(step, key, val);
                        }
                    }
                } else if indent == 10 && in_step_env {
                    if let Some((k, v)) = clean.split_once(':') {
                        if let Some(step) = job.steps.last_mut() {
                            step.env.insert(
                                unquote_yaml_scalar(k).to_string(),
                                unquote_yaml_scalar(v).to_string(),
                            );
                        }
                    }
                }
            }
            _ => {}
        }

        if let Some((_, raw_val)) = clean.split_once(':') {
            if is_yaml_block_indicator(raw_val.trim()) {
                block_scalar = Some((indent, None, entered_step_run_block));
            }
        }
    }

    jobs
}

#[derive(Debug, Default)]
struct InstallActionStep {
    dash_indent: usize,
    key_indent: Option<usize>,
    uses_line: Option<usize>,
    saw_with: bool,
    in_with: bool,
    with_key_indent: Option<usize>,
    bad_with: Option<(usize, String)>,
    saw_fallback: bool,
    fallback_val: Option<String>,
    bad_fallback: Option<(usize, String)>,
    saw_checksum: bool,
    checksum_val: Option<String>,
    bad_checksum: Option<(usize, String)>,
}

fn finish_install_action_step(job_name: &str, step: InstallActionStep) -> Result<bool, String> {
    let Some(uses_line) = step.uses_line else {
        return Ok(false);
    };
    if let Some((line_no, msg)) = step.bad_with {
        return Err(format!(
            "release.yml:{line_no}: `{job_name}` `taiki-e/install-action` (from line {uses_line}): {msg}"
        ));
    }
    if let Some((line_no, msg)) = step.bad_fallback {
        return Err(format!(
            "release.yml:{line_no}: `{job_name}` `taiki-e/install-action` (from line {uses_line}): {msg}"
        ));
    }
    if !step.saw_with || !step.saw_fallback || step.fallback_val.as_deref() != Some("none") {
        return Err(format!(
            "release.yml:{uses_line}: `{job_name}` `taiki-e/install-action` step must set `with.fallback: none`"
        ));
    }
    if let Some((line_no, msg)) = step.bad_checksum {
        return Err(format!(
            "release.yml:{line_no}: `{job_name}` `taiki-e/install-action` (from line {uses_line}): {msg}"
        ));
    }
    if !step.saw_checksum || step.checksum_val.as_deref() != Some("true") {
        return Err(format!(
            "release.yml:{uses_line}: `{job_name}` `taiki-e/install-action` step must set `with.checksum: true`, got {:?}",
            step.checksum_val
        ));
    }
    Ok(true)
}

fn validate_install_action_steps(content: &str) -> Result<(), String> {
    let mut in_jobs = false;
    let mut current_job: Option<String> = None;
    let mut job_prop_indent: Option<usize> = None;
    let mut steps_key_indent: Option<usize> = None;
    let mut current_step: Option<InstallActionStep> = None;
    let mut block_scalar: Option<(usize, Option<usize>)> = None;
    let mut build_binaries_count = 0usize;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        if let Some((base_indent, content_indent)) = block_scalar {
            if raw_line.trim().is_empty() {
                continue;
            }
            let indent = raw_line.bytes().take_while(|&b| b == b' ').count();
            let still_in_block = match content_indent {
                None => indent > base_indent,
                Some(ci) => indent >= ci,
            };
            if still_in_block {
                block_scalar = Some((base_indent, content_indent.or(Some(indent))));
                continue;
            }
            block_scalar = None;
        }

        let trimmed_start = raw_line.trim_start_matches(' ');
        if trimmed_start.is_empty() || trimmed_start.starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - trimmed_start.len();
        let clean = strip_yaml_comment(trimmed_start).trim_end();
        if clean.is_empty() {
            continue;
        }
        let is_seq_item = clean == "-" || clean.starts_with("- ");

        if indent == 0 {
            if let Some(step) = current_step.take() {
                let job = current_job.as_deref().unwrap_or("");
                if finish_install_action_step(job, step)? && job == "build-binaries" {
                    build_binaries_count += 1;
                }
            }
            in_jobs = clean == "jobs:";
            current_job = None;
            job_prop_indent = None;
            steps_key_indent = None;
            continue;
        }
        if !in_jobs {
            continue;
        }

        if indent == 2 {
            if let Some(step) = current_step.take() {
                let job = current_job.as_deref().unwrap_or("");
                if finish_install_action_step(job, step)? && job == "build-binaries" {
                    build_binaries_count += 1;
                }
            }
            job_prop_indent = None;
            steps_key_indent = None;
            if let Some(job_id) = clean.strip_suffix(':') {
                current_job = Some(unquote_yaml_scalar(job_id).to_string());
            } else {
                current_job = None;
            }
            continue;
        }

        if let Some(si) = steps_key_indent {
            if indent < si || (indent == si && !is_seq_item) {
                if let Some(step) = current_step.take() {
                    let job = current_job.as_deref().unwrap_or("");
                    if finish_install_action_step(job, step)? && job == "build-binaries" {
                        build_binaries_count += 1;
                    }
                }
                steps_key_indent = None;
            }
        }

        if current_step.is_none() && indent > 2 && !is_seq_item && job_prop_indent.is_none() {
            job_prop_indent = Some(indent);
        }

        let (key_col, mapping_part, step_dash_indent) = if clean == "-" {
            (indent, "", Some(indent))
        } else if let Some(after_dash) = clean.strip_prefix("- ") {
            let trimmed_after = after_dash.trim_start_matches(' ');
            let extra_spaces = after_dash.len() - trimmed_after.len();
            (indent + 2 + extra_spaces, trimmed_after, Some(indent))
        } else {
            (indent, clean, None)
        };

        if step_dash_indent.is_some()
            && (mapping_part.starts_with('{') || mapping_part.starts_with('['))
        {
            return Err(format!(
                "release.yml:{line_no}: flow-style sequence item `{mapping_part}` is disallowed"
            ));
        }

        if let Some(si) = steps_key_indent {
            if let Some(dash_indent) = step_dash_indent {
                let starts_new_step = match current_step {
                    None => dash_indent >= si,
                    Some(ref step) => dash_indent <= step.dash_indent,
                };
                if starts_new_step {
                    if let Some(step) = current_step.take() {
                        let job = current_job.as_deref().unwrap_or("");
                        if finish_install_action_step(job, step)? && job == "build-binaries" {
                            build_binaries_count += 1;
                        }
                    }
                    let init_key_indent = if mapping_part.is_empty() {
                        None
                    } else {
                        Some(key_col)
                    };
                    current_step = Some(InstallActionStep {
                        dash_indent,
                        key_indent: init_key_indent,
                        ..InstallActionStep::default()
                    });
                }
            }
        }

        if let Some(ref mut step) = current_step {
            if step.in_with {
                let wi = step.with_key_indent.unwrap_or(step.dash_indent);
                if indent <= wi {
                    step.in_with = false;
                    step.with_key_indent = None;
                } else if clean.starts_with('{')
                    || clean.starts_with('&')
                    || clean.starts_with('*')
                    || clean.starts_with('!')
                    || clean.starts_with('?')
                {
                    if step.bad_with.is_none() {
                        step.bad_with =
                            Some((line_no, format!("disallowed `with:` construct `{clean}`")));
                    }
                    continue;
                }
            }
        }

        if let Some((raw_key, raw_val)) = mapping_part.split_once(':') {
            let key = unquote_yaml_scalar(raw_key);
            let val = raw_val.trim();

            if current_step.is_none()
                && !is_seq_item
                && job_prop_indent == Some(key_col)
                && key.eq_ignore_ascii_case("steps")
            {
                if !val.is_empty() {
                    return Err(format!(
                        "release.yml:{line_no}: non-block `steps:` value `{val}` is disallowed"
                    ));
                }
                steps_key_indent = Some(key_col);
                continue;
            }

            if let Some(ref mut step) = current_step {
                if indent > step.dash_indent || step_dash_indent == Some(step.dash_indent) {
                    let step_ki = *step.key_indent.get_or_insert(key_col);
                    if step.in_with {
                        let wi = step.with_key_indent.unwrap_or(step_ki);
                        if key_col <= wi {
                            step.in_with = false;
                            step.with_key_indent = None;
                        } else if key.eq_ignore_ascii_case("fallback") {
                            if step.saw_fallback {
                                if step.bad_fallback.is_none() {
                                    step.bad_fallback =
                                        Some((line_no, "duplicate `fallback:` key".to_string()));
                                }
                            } else {
                                step.saw_fallback = true;
                                if is_yaml_block_indicator(val) {
                                    step.bad_fallback = Some((
                                        line_no,
                                        "block-scalar `fallback:` is disallowed".to_string(),
                                    ));
                                } else {
                                    match detect_unclosed_yaml_quote(val) {
                                        Ok(Some(_)) => {
                                            step.bad_fallback = Some((
                                                line_no,
                                                format!(
                                                    "unclosed quoted `fallback:` scalar `{val}`"
                                                ),
                                            ));
                                        }
                                        Err(msg) => {
                                            step.bad_fallback = Some((
                                                line_no,
                                                format!("invalid `fallback:`: {msg}"),
                                            ));
                                        }
                                        Ok(None) => {
                                            let unq = unquote_yaml_scalar(val);
                                            if unq != "none" {
                                                step.bad_fallback = Some((
                                                    line_no,
                                                    format!(
                                                        "`fallback` must be `none`, got `{val}`"
                                                    ),
                                                ));
                                            }
                                            step.fallback_val = Some(unq.to_string());
                                        }
                                    }
                                }
                            }
                        } else if key.eq_ignore_ascii_case("checksum") {
                            if step.saw_checksum {
                                if step.bad_checksum.is_none() {
                                    step.bad_checksum =
                                        Some((line_no, "duplicate `checksum:` key".to_string()));
                                }
                            } else {
                                step.saw_checksum = true;
                                if is_yaml_block_indicator(val) {
                                    step.bad_checksum = Some((
                                        line_no,
                                        "block-scalar `checksum:` is disallowed".to_string(),
                                    ));
                                } else {
                                    match detect_unclosed_yaml_quote(val) {
                                        Ok(Some(_)) => {
                                            step.bad_checksum = Some((
                                                line_no,
                                                format!(
                                                    "unclosed quoted `checksum:` scalar `{val}`"
                                                ),
                                            ));
                                        }
                                        Err(msg) => {
                                            step.bad_checksum = Some((
                                                line_no,
                                                format!("invalid `checksum:`: {msg}"),
                                            ));
                                        }
                                        Ok(None) => {
                                            let unq = unquote_yaml_scalar(val);
                                            if unq != "true" {
                                                step.bad_checksum = Some((
                                                    line_no,
                                                    format!(
                                                        "`checksum` must be `true`, got `{val}`"
                                                    ),
                                                ));
                                            }
                                            step.checksum_val = Some(unq.to_string());
                                        }
                                    }
                                }
                            }
                        }
                    } else if key_col == step_ki {
                        if key.eq_ignore_ascii_case("uses") {
                            match detect_unclosed_yaml_quote(val) {
                                Ok(Some(_)) => {
                                    return Err(format!(
                                        "release.yml:{line_no}: unclosed quoted `uses:` scalar `{val}`"
                                    ));
                                }
                                Err(msg) => {
                                    return Err(format!(
                                        "release.yml:{line_no}: invalid `uses:` scalar `{val}`: {msg}"
                                    ));
                                }
                                Ok(None) => {}
                            }
                            let target = unquote_yaml_scalar(val);
                            let is_install_action = target
                                .split_once('@')
                                .map(|(action_ref, _)| {
                                    action_ref.eq_ignore_ascii_case("taiki-e/install-action")
                                })
                                .unwrap_or(false);
                            if is_install_action {
                                step.uses_line = Some(line_no);
                            }
                        } else if key.eq_ignore_ascii_case("with") {
                            if step.saw_with {
                                if step.bad_with.is_none() {
                                    step.bad_with =
                                        Some((line_no, "duplicate `with:` block".to_string()));
                                }
                            } else {
                                step.saw_with = true;
                                if !val.is_empty() {
                                    step.bad_with = Some((
                                        line_no,
                                        format!("non-block `with:` value `{val}` is disallowed"),
                                    ));
                                } else {
                                    step.in_with = true;
                                    step.with_key_indent = Some(key_col);
                                }
                            }
                        }
                    }
                }
            }

            if is_yaml_block_indicator(val) {
                let block_base = if key == "run" {
                    step_dash_indent.unwrap_or(indent)
                } else {
                    key_col
                };
                block_scalar = Some((block_base, None));
            }
        }
    }

    if let Some(step) = current_step {
        let job = current_job.as_deref().unwrap_or("");
        if finish_install_action_step(job, step)? && job == "build-binaries" {
            build_binaries_count += 1;
        }
    }

    if build_binaries_count < 1 {
        return Err(
            "release.yml `build-binaries` must contain at least one validated `taiki-e/install-action` step"
                .to_string(),
        );
    }
    Ok(())
}

fn validate_ci_workflow(content: &str) -> Result<(), String> {
    validate_workflow_common("ci.yml", content)?;

    let jobs = parse_workflow_jobs(content);
    let hygiene = jobs
        .get("supply-chain-hygiene")
        .ok_or_else(|| "ci.yml missing `supply-chain-hygiene` job".to_string())?;

    if !hygiene
        .raw_lines
        .iter()
        .any(|line| line.contains("core.quotePath=false"))
    {
        return Err(
            "ci.yml `supply-chain-hygiene` must pass `-c core.quotePath=false` to `git diff`"
                .to_string(),
        );
    }

    let regex_line = hygiene
        .raw_lines
        .iter()
        .find(|line| line.contains("\"${file}\" =~"))
        .ok_or_else(|| {
            "ci.yml `supply-chain-hygiene` missing `code_changed` file-matching regex".to_string()
        })?;

    for token in EXPECTED_CI_CODE_CHANGED_TOKENS {
        if !regex_line.contains(token) {
            return Err(format!(
                "ci.yml `code_changed` regex missing required pattern `{token}` in `{}`",
                regex_line.trim()
            ));
        }
    }

    let has_unconditional_governance_test = hygiene.steps.iter().any(|step| {
        step.if_cond.is_none()
            && (step.run_inline.as_deref() == Some("cargo test --locked --test release_governance")
                || step
                    .run_body
                    .iter()
                    .any(|l| l.trim() == "cargo test --locked --test release_governance"))
    });
    if !has_unconditional_governance_test {
        return Err(
            "ci.yml `supply-chain-hygiene` must unconditionally run `cargo test --locked --test release_governance`"
                .to_string(),
        );
    }

    // Dependency Review must enforce an explicit permissive SPDX `allow-licenses` allowlist
    let dep_review = jobs
        .get("dependency-review")
        .ok_or_else(|| "ci.yml missing `dependency-review` job".to_string())?;
    let allow_licenses_raw = dep_review
        .raw_lines
        .iter()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if unquote_yaml_scalar(k) == "allow-licenses" {
                Some(v.trim())
            } else {
                None
            }
        })
        .ok_or_else(|| {
            "ci.yml `dependency-review` must configure explicit `allow-licenses` allowlist"
                .to_string()
        })?;

    let cleaned_list = allow_licenses_raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(allow_licenses_raw);
    let parsed_licenses: Vec<&str> = cleaned_list
        .split(',')
        .map(unquote_yaml_scalar)
        .filter(|s| !s.is_empty())
        .collect();
    if parsed_licenses.is_empty() {
        return Err("ci.yml `dependency-review` `allow-licenses` must not be empty".to_string());
    }
    for spdx in &parsed_licenses {
        if !APPROVED_PERMISSIVE_SPDX_LICENSES.contains(spdx) {
            return Err(format!(
                "ci.yml `dependency-review` `allow-licenses` contains non-approved or copyleft license `{spdx}`"
            ));
        }
    }

    Ok(())
}

fn validate_release_workflow(content: &str) -> Result<(), String> {
    validate_workflow_common("release.yml", content)?;

    if content.contains("crates-io-auth-action") {
        return Err("release.yml must not reference `rust-lang/crates-io-auth-action`".to_string());
    }

    // Event-scoped concurrency group prevents workflow_dispatch from colliding with tag push runs
    let concurrency_group = parse_top_level_concurrency_group(content)
        .ok_or_else(|| "release.yml missing top-level `concurrency.group`".to_string())?;
    if concurrency_group != EXPECTED_RELEASE_CONCURRENCY_GROUP {
        return Err(format!(
            "release.yml `concurrency.group` must equal `{EXPECTED_RELEASE_CONCURRENCY_GROUP}`, got `{concurrency_group}`"
        ));
    }

    let jobs = parse_workflow_jobs(content);

    // 0. verify-release-gate must run full test suite (`cargo test --locked --all-targets`)
    let gate = jobs
        .get("verify-release-gate")
        .ok_or_else(|| "release.yml missing `verify-release-gate` job".to_string())?;
    let has_full_test_gate = gate.steps.iter().any(|step| {
        step.if_cond.is_none()
            && (step.run_inline.as_deref() == Some("cargo test --locked --all-targets")
                || step
                    .run_body
                    .iter()
                    .any(|l| l.trim() == "cargo test --locked --all-targets"))
    });
    if !has_full_test_gate {
        return Err(
            "release.yml `verify-release-gate` must unconditionally run `cargo test --locked --all-targets`"
                .to_string(),
        );
    }

    // All four attest/publish/release jobs must enforce exact push tag guard
    for publish_job_name in [
        "attest-release",
        "github-release",
        "publish-pypi",
        "publish-crates-io",
    ] {
        let j = jobs
            .get(publish_job_name)
            .ok_or_else(|| format!("release.yml missing `{publish_job_name}` job"))?;
        if j.if_cond.as_deref() != Some(EXPECTED_RELEASE_TAG_GUARD) {
            return Err(format!(
                "release.yml `{publish_job_name}.if` must equal `{EXPECTED_RELEASE_TAG_GUARD}`, got {:?}",
                j.if_cond
            ));
        }
    }

    // 1. validate-pypi-dists must verify LICENSE-MIT & LICENSE-APACHE without unpinned `pip install twine`
    let pypi_val = jobs
        .get("validate-pypi-dists")
        .ok_or_else(|| "release.yml missing `validate-pypi-dists` job".to_string())?;
    for bad_pattern in ["pip install", "twine"] {
        if pypi_val.raw_lines.iter().any(|l| l.contains(bad_pattern)) {
            return Err(format!(
                "release.yml `validate-pypi-dists` must not use unpinned `{bad_pattern}`"
            ));
        }
    }
    for req_lic in ["LICENSE-MIT", "LICENSE-APACHE"] {
        if !pypi_val.raw_lines.iter().any(|l| l.contains(req_lic)) {
            return Err(format!(
                "release.yml `validate-pypi-dists` must verify bundled `{req_lic}`"
            ));
        }
    }

    // 1b. Every `taiki-e/install-action` step across all jobs must set `with.fallback: none`
    //     (and `checksum: true` if present) without duplicate/non-block `with:` or `fallback:`
    validate_install_action_steps(content)?;

    // 2a. attest-release must hold attestation scopes only (no `contents: write`) in dedicated `github-release-attest` environment
    let attest_release = jobs
        .get("attest-release")
        .ok_or_else(|| "release.yml missing `attest-release` job".to_string())?;
    if attest_release.environment_name.as_deref() != Some("github-release-attest") {
        return Err(format!(
            "release.yml `attest-release` must target `environment: github-release-attest`, got {:?}",
            attest_release.environment_name
        ));
    }
    for required_need in [
        "verify-release-gate",
        "build-binaries",
        "validate-pypi-dists",
    ] {
        if !attest_release.needs.iter().any(|n| n == required_need) {
            return Err(format!(
                "release.yml `attest-release.needs` missing `{required_need}` (found {:?})",
                attest_release.needs
            ));
        }
    }
    if attest_release.permissions.len() != 3
        || attest_release
            .permissions
            .get("contents")
            .map(String::as_str)
            != Some("read")
        || attest_release
            .permissions
            .get("id-token")
            .map(String::as_str)
            != Some("write")
        || attest_release
            .permissions
            .get("attestations")
            .map(String::as_str)
            != Some("write")
    {
        return Err(format!(
            "release.yml `attest-release.permissions` must be strictly `contents: read`, `id-token: write`, `attestations: write`, got {:?}",
            attest_release.permissions
        ));
    }
    if attest_release
        .outputs
        .get("sha256sums_digest")
        .map(String::as_str)
        != Some("${{ steps.checksums.outputs.sha256sums_digest }}")
    {
        return Err(format!(
            "release.yml `attest-release.outputs.sha256sums_digest` must equal `${{{{ steps.checksums.outputs.sha256sums_digest }}}}`, got {:?}",
            attest_release.outputs.get("sha256sums_digest")
        ));
    }
    if !coe_disabled(attest_release.continue_on_error.as_deref()) {
        return Err(format!(
            "release.yml `attest-release` must not set `continue-on-error: {:?}`",
            attest_release.continue_on_error
        ));
    }
    let attest_checksum_idx = attest_release
        .steps
        .iter()
        .position(|step| {
            step.if_cond.is_none()
                && coe_disabled(step.continue_on_error.as_deref())
                && step.id.as_deref() == Some("checksums")
                && active_run_lines(&step.run_body).any(|l| l.contains("LC_ALL=C"))
                && active_run_lines(&step.run_body).any(|l| l.contains("sha256sum -c"))
                && active_run_lines(&step.run_body).any(|l| l.contains("^[0-9a-f]{64}$"))
                && active_run_lines(&step.run_body).any(|l| l.contains("sha256sums_digest="))
                && active_run_lines(&step.run_body).any(|l| l.contains("GITHUB_OUTPUT"))
        })
        .ok_or_else(|| {
            "release.yml `attest-release` must contain an unconditional non-continue-on-error `id: checksums` step computing and validating `sha256sums_digest` under `LC_ALL=C` into `GITHUB_OUTPUT`"
                .to_string()
        })?;
    let attest_action_idx = attest_release
        .steps
        .iter()
        .position(|step| {
            step.uses
                .as_deref()
                .map(|u| u.contains("attest-build-provenance@"))
                .unwrap_or(false)
        })
        .ok_or_else(|| {
            "release.yml `attest-release` must invoke `actions/attest-build-provenance`".to_string()
        })?;
    if attest_checksum_idx >= attest_action_idx {
        return Err(
            "release.yml `attest-release` `id: checksums` step must precede `actions/attest-build-provenance`"
                .to_string(),
        );
    }
    if attest_release
        .raw_lines
        .iter()
        .any(|l| l.contains("softprops/action-gh-release"))
    {
        return Err(
            "release.yml `attest-release` must NOT invoke `softprops/action-gh-release`"
                .to_string(),
        );
    }

    // 2b. github-release must gate on verify-release-gate, build-binaries, validate-pypi-dists, AND attest-release
    //     with strictly `contents: write` in `github-release` environment and digest verification
    let gh_release = jobs
        .get("github-release")
        .ok_or_else(|| "release.yml missing `github-release` job".to_string())?;
    if gh_release.environment_name.as_deref() != Some("github-release") {
        return Err(format!(
            "release.yml `github-release` must target `environment: github-release`, got {:?}",
            gh_release.environment_name
        ));
    }
    for required_need in [
        "verify-release-gate",
        "build-binaries",
        "validate-pypi-dists",
        "attest-release",
    ] {
        if !gh_release.needs.iter().any(|n| n == required_need) {
            return Err(format!(
                "release.yml `github-release.needs` missing `{required_need}` (found {:?})",
                gh_release.needs
            ));
        }
    }
    if gh_release.permissions.contains_key("id-token")
        || gh_release.permissions.contains_key("attestations")
    {
        return Err(format!(
            "release.yml `github-release` must NOT grant `id-token` or `attestations`, got {:?}",
            gh_release.permissions
        ));
    }
    if gh_release.permissions.len() != 1
        || gh_release.permissions.get("contents").map(String::as_str) != Some("write")
    {
        return Err(format!(
            "release.yml `github-release.permissions` must be strictly `contents: write`, got {:?}",
            gh_release.permissions
        ));
    }
    if !coe_disabled(gh_release.continue_on_error.as_deref()) {
        return Err(format!(
            "release.yml `github-release` must not set `continue-on-error: {:?}`",
            gh_release.continue_on_error
        ));
    }
    let gh_verify_idx = gh_release
        .steps
        .iter()
        .position(|step| {
            step.if_cond.is_none()
                && coe_disabled(step.continue_on_error.as_deref())
                && step.env.get("EXPECTED_SUMS_DIGEST").map(String::as_str)
                    == Some("${{ needs.attest-release.outputs.sha256sums_digest }}")
                && active_run_lines(&step.run_body).any(|l| l.contains("LC_ALL=C"))
                && active_run_lines(&step.run_body).any(|l| l.contains("sha256sum -c"))
                && active_run_lines(&step.run_body).any(|l| l.contains("EXPECTED_SUMS_DIGEST"))
                && active_run_lines(&step.run_body).any(|l| l.contains("^[0-9a-f]{64}$"))
                && active_run_lines(&step.run_body).any(|l| l.contains("actual_digest"))
                && active_run_lines(&step.run_body).any(|l| {
                    l.contains("!=")
                        && l.contains("actual_digest")
                        && l.contains("EXPECTED_SUMS_DIGEST")
                })
        })
        .ok_or_else(|| {
            "release.yml `github-release` must contain an unconditional non-continue-on-error step binding `EXPECTED_SUMS_DIGEST` from `needs.attest-release.outputs.sha256sums_digest` and verifying `LC_ALL=C`, `sha256sum -c`, `^[0-9a-f]{64}$`, and `actual_digest != EXPECTED_SUMS_DIGEST`"
                .to_string()
        })?;
    let gh_publish_idx = gh_release
        .steps
        .iter()
        .position(|step| {
            step.uses
                .as_deref()
                .map(|u| u.contains("action-gh-release@"))
                .unwrap_or(false)
        })
        .ok_or_else(|| {
            "release.yml `github-release` must invoke `softprops/action-gh-release`".to_string()
        })?;
    if gh_verify_idx >= gh_publish_idx {
        return Err(
            "release.yml `github-release` `EXPECTED_SUMS_DIGEST` verify step must precede `softprops/action-gh-release`"
                .to_string(),
        );
    }
    if gh_release
        .raw_lines
        .iter()
        .any(|l| l.contains("actions/attest-build-provenance"))
    {
        return Err(
            "release.yml `github-release` must NOT invoke `actions/attest-build-provenance`"
                .to_string(),
        );
    }

    // 2c. build-binaries must package LICENSE-MIT and LICENSE-APACHE in both 7z and tar archives
    let build_binaries = jobs
        .get("build-binaries")
        .ok_or_else(|| "release.yml missing `build-binaries` job".to_string())?;
    let has_license_packaging = build_binaries.steps.iter().any(|step| {
        step.if_cond.is_none()
            && coe_disabled(step.continue_on_error.as_deref())
            && active_run_lines(&step.run_body).any(|l| {
                l.contains("7z") && l.contains("LICENSE-MIT") && l.contains("LICENSE-APACHE")
            })
            && active_run_lines(&step.run_body).any(|l| {
                l.contains("tar") && l.contains("LICENSE-MIT") && l.contains("LICENSE-APACHE")
            })
    });
    if !has_license_packaging {
        return Err(
            "release.yml `build-binaries` must unconditionally package `LICENSE-MIT` and `LICENSE-APACHE` in both `7z` and `tar` archives"
                .to_string(),
        );
    }

    // 3. publish-crates-io restricted to environment: crates-io + CARGO_REGISTRY_TOKEN + contents: read ONLY (no id-token: write)
    //    and verifies repository ownership, `/owners` (`xpt0xzv`), and `yanked` on crates.io HTTP 200
    let crates_io = jobs
        .get("publish-crates-io")
        .ok_or_else(|| "release.yml missing `publish-crates-io` job".to_string())?;
    if crates_io.environment_name.as_deref() != Some("crates-io") {
        return Err(format!(
            "release.yml `publish-crates-io` must target `environment: crates-io`, got {:?}",
            crates_io.environment_name
        ));
    }
    for required_need in ["verify-release-gate", "github-release"] {
        if !crates_io.needs.iter().any(|n| n == required_need) {
            return Err(format!(
                "release.yml `publish-crates-io.needs` missing `{required_need}`"
            ));
        }
    }
    if crates_io.permissions.contains_key("id-token") {
        return Err(
            "release.yml `publish-crates-io` must NOT grant `id-token` permission".to_string(),
        );
    }
    if crates_io.permissions.len() != 1
        || crates_io.permissions.get("contents").map(String::as_str) != Some("read")
    {
        return Err(format!(
            "release.yml `publish-crates-io.permissions` must be strictly `contents: read`, got {:?}",
            crates_io.permissions
        ));
    }
    let has_registry_token_binding = crates_io
        .raw_lines
        .iter()
        .any(|line| line.trim() == "CARGO_REGISTRY_TOKEN: ${{ secrets.CARGO_REGISTRY_TOKEN }}");
    if !has_registry_token_binding {
        return Err(
            "release.yml `publish-crates-io` must bind `CARGO_REGISTRY_TOKEN: ${{ secrets.CARGO_REGISTRY_TOKEN }}`"
                .to_string(),
        );
    }
    let has_cargo_publish_locked = crates_io
        .raw_lines
        .iter()
        .any(|line| line.contains("cargo publish --locked"));
    if !has_cargo_publish_locked {
        return Err(
            "release.yml `publish-crates-io` must invoke `cargo publish --locked`".to_string(),
        );
    }
    let has_crate_metadata_endpoint = crates_io
        .raw_lines
        .iter()
        .any(|line| line.contains("https://crates.io/api/v1/crates/svol\""));
    let has_repo_ownership_check = crates_io
        .raw_lines
        .iter()
        .any(|line| line.contains(EXPECTED_REPO_URL) && line.contains("expected_repo"))
        && crates_io
            .raw_lines
            .iter()
            .any(|line| line.contains("get(\"repository\")"));
    if !has_crate_metadata_endpoint || !has_repo_ownership_check {
        return Err(format!(
            "release.yml `publish-crates-io` must verify `{EXPECTED_REPO_URL}` repository ownership on crates.io HTTP 200"
        ));
    }

    let has_owners_endpoint = crates_io
        .raw_lines
        .iter()
        .any(|line| line.contains("/api/v1/crates/svol/owners"));
    let has_owner_login_check = crates_io
        .raw_lines
        .iter()
        .any(|line| line.contains(EXPECTED_CRATES_IO_OWNER_LOGIN))
        && crates_io
            .raw_lines
            .iter()
            .any(|line| line.contains("get(\"kind\")") && line.contains("\"user\""));
    if !has_owners_endpoint || !has_owner_login_check {
        return Err(format!(
            "release.yml `publish-crates-io` must verify `/api/v1/crates/svol/owners` user `{EXPECTED_CRATES_IO_OWNER_LOGIN}` on HTTP 200"
        ));
    }

    let has_yanked_check = crates_io
        .raw_lines
        .iter()
        .any(|line| line.contains("get(\"yanked\")"))
        && crates_io
            .raw_lines
            .iter()
            .any(|line| line.contains("yanked is not False"));
    if !has_yanked_check {
        return Err(
            "release.yml `publish-crates-io` must verify `yanked is False` on crates.io HTTP 200"
                .to_string(),
        );
    }

    // 4. publish-pypi restricted to environment: pypi + validate-pypi-dists & github-release needs
    let pypi = jobs
        .get("publish-pypi")
        .ok_or_else(|| "release.yml missing `publish-pypi` job".to_string())?;
    if pypi.environment_name.as_deref() != Some("pypi") {
        return Err(format!(
            "release.yml `publish-pypi` must target `environment: pypi`, got {:?}",
            pypi.environment_name
        ));
    }
    for required_need in ["validate-pypi-dists", "github-release"] {
        if !pypi.needs.iter().any(|n| n == required_need) {
            return Err(format!(
                "release.yml `publish-pypi.needs` missing `{required_need}`"
            ));
        }
    }

    // All four release/attest/publish environments must be pairwise distinct
    let release_envs = [
        attest_release.environment_name.as_deref().unwrap_or(""),
        gh_release.environment_name.as_deref().unwrap_or(""),
        pypi.environment_name.as_deref().unwrap_or(""),
        crates_io.environment_name.as_deref().unwrap_or(""),
    ];
    let distinct_envs: BTreeSet<&str> = release_envs.iter().copied().collect();
    if distinct_envs.len() != 4 {
        return Err(format!(
            "release.yml release/attest/publish environments must be pairwise distinct, got {release_envs:?}"
        ));
    }

    // 5. build-wheels must run ARM64 Linux targets on native `ubuntu-24.04-arm`
    let build_wheels = jobs
        .get("build-wheels")
        .ok_or_else(|| "release.yml missing `build-wheels` job".to_string())?;
    if build_wheels.matrix_includes.len() != 8 {
        return Err(format!(
            "release.yml `build-wheels` expected 8 matrix entries, found {}",
            build_wheels.matrix_includes.len()
        ));
    }

    let mut seen_aarch64_linux_targets = Vec::new();
    for entry in &build_wheels.matrix_includes {
        let target = entry.get("target").map(String::as_str).unwrap_or("");
        let os = entry.get("os").map(String::as_str).unwrap_or("");
        if target.starts_with("aarch64-unknown-linux-") {
            if os != "ubuntu-24.04-arm" {
                return Err(format!(
                    "release.yml `build-wheels` target `{target}` must use `os: ubuntu-24.04-arm`, got `{os}`"
                ));
            }
            seen_aarch64_linux_targets.push(target.to_string());
        }
    }
    seen_aarch64_linux_targets.sort();
    if seen_aarch64_linux_targets
        != vec![
            "aarch64-unknown-linux-gnu".to_string(),
            "aarch64-unknown-linux-musl".to_string(),
        ]
    {
        return Err(format!(
            "release.yml `build-wheels` missing expected ARM64 Linux targets, found {seen_aarch64_linux_targets:?}"
        ));
    }

    Ok(())
}

fn validate_security_policy(security_md: &str, version: &str) -> Result<(), String> {
    if security_md.contains("crates-io-auth-action") {
        return Err(
            "SECURITY.md must not claim `crates.io` uses `rust-lang/crates-io-auth-action`"
                .to_string(),
        );
    }

    // Ensure crates.io publishing lines do not falsely claim OIDC / Trusted Publishing
    let mut found_crates_io_publish_doc = false;
    for (idx, line) in security_md.lines().enumerate() {
        let line_no = idx + 1;
        if line.contains("crates.io") {
            let lower = line.to_ascii_lowercase();
            if lower.contains("oidc") || lower.contains("trusted publish") {
                return Err(format!(
                    "SECURITY.md:{line_no}: false claim that `crates.io` uses OIDC/Trusted Publishing: `{line}`"
                ));
            }
            if line.contains("CARGO_REGISTRY_TOKEN")
                && line.contains("`crates-io`")
                && line.contains("contents: read")
                && line.contains("cargo publish --locked")
            {
                found_crates_io_publish_doc = true;
            }
        }
    }
    if !found_crates_io_publish_doc {
        return Err(
            "SECURITY.md must accurately document `crates.io` publishing via `CARGO_REGISTRY_TOKEN`, `crates-io` environment (`contents: read`), and `cargo publish --locked`"
                .to_string(),
        );
    }

    // Supported minor series alignment (e.g. `0.1.0` -> `| \`0.1.x\` | Yes |`)
    let mut parts = version.split('.');
    let major = parts.next().unwrap_or("0");
    let minor = parts.next().unwrap_or("1");
    let expected_series = format!("`{major}.{minor}.x`");
    if !security_md.contains(&expected_series) {
        return Err(format!(
            "SECURITY.md Supported Versions table missing active series {expected_series}"
        ));
    }

    Ok(())
}

#[derive(Debug, Default)]
struct DependabotGroup {
    saw_patterns: bool,
    pattern_count: usize,
    has_wildcard_pattern: bool,
    has_wildcard_exclude: bool,
}

#[derive(Debug)]
enum DependabotGroupSub {
    None,
    Patterns { seq_indent: Option<usize> },
    ExcludePatterns { seq_indent: Option<usize> },
    Other { sub_indent: Option<usize> },
}

#[derive(Debug)]
enum DependabotEntrySub {
    None,
    Schedule {
        sub_indent: Option<usize>,
        saw_any_key: bool,
    },
    Cooldown {
        sub_indent: Option<usize>,
        saw_any_key: bool,
    },
    Groups {
        group_indent: Option<usize>,
        prop_indent: Option<usize>,
        seen_names: BTreeSet<String>,
        current_group: Option<(String, usize, DependabotGroup)>,
        group_sub: DependabotGroupSub,
    },
    Other,
}

#[derive(Debug)]
struct DependabotUpdateEntry {
    start_line: usize,
    map_indent: Option<usize>,
    ecosystem: Option<String>,
    directory: Option<String>,
    saw_schedule: bool,
    schedule_interval: Option<String>,
    saw_cooldown: bool,
    cooldown_default_days: Option<i64>,
    saw_groups: bool,
    groups: Vec<DependabotGroup>,
    sub: DependabotEntrySub,
}

impl DependabotUpdateEntry {
    fn new(start_line: usize) -> Self {
        Self {
            start_line,
            map_indent: None,
            ecosystem: None,
            directory: None,
            saw_schedule: false,
            schedule_interval: None,
            saw_cooldown: false,
            cooldown_default_days: None,
            saw_groups: false,
            groups: Vec::new(),
            sub: DependabotEntrySub::None,
        }
    }
}

fn parse_clean_yaml_scalar(raw: &str, line_no: usize) -> Result<&str, String> {
    let trimmed = raw.trim();
    match detect_unclosed_yaml_quote(trimmed) {
        Ok(Some(_)) => {
            return Err(format!(
                "dependabot.yml:{line_no}: unclosed quoted YAML scalar `{trimmed}`"
            ));
        }
        Err(msg) => {
            return Err(format!("dependabot.yml:{line_no}: {msg} in `{trimmed}`"));
        }
        Ok(None) => {}
    }
    if !trimmed.starts_with('"')
        && !trimmed.starts_with('\'')
        && (trimmed.starts_with('*') || trimmed.starts_with('&') || trimmed.starts_with('!'))
    {
        return Err(format!(
            "dependabot.yml:{line_no}: YAML anchors, aliases, tags, or unquoted `{trimmed}` are forbidden"
        ));
    }
    Ok(unquote_yaml_scalar(trimmed))
}

fn parse_yaml_int(raw: &str, field: &str, line_no: usize) -> Result<i64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('"') || trimmed.starts_with('\'') {
        return Err(format!(
            "dependabot.yml:{line_no}: `{field}` must be an unquoted integer, got `{trimmed}`"
        ));
    }
    trimmed.parse::<i64>().map_err(|_| {
        format!("dependabot.yml:{line_no}: `{field}` must be an integer, got `{trimmed}`")
    })
}

fn parse_strict_yaml_flow_list(val: &str, line_no: usize) -> Result<Vec<String>, String> {
    let inner = val
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| format!("dependabot.yml:{line_no}: expected `[...]` list, got `{val}`"))?
        .trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = inner.as_bytes();
    let mut items = Vec::new();
    let mut start = 0usize;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else if b == b'"' {
            in_double = true;
        } else if b == b'\'' {
            in_single = true;
        } else if b == b',' {
            let raw_elem = inner[start..i].trim();
            if raw_elem.is_empty() {
                return Err(format!(
                    "dependabot.yml:{line_no}: empty element in flow sequence `{val}`"
                ));
            }
            let parsed = parse_clean_yaml_scalar(raw_elem, line_no)?;
            if parsed.is_empty() {
                return Err(format!(
                    "dependabot.yml:{line_no}: empty string in flow sequence `{val}`"
                ));
            }
            items.push(parsed.to_string());
            start = i + 1;
        }
        i += 1;
    }
    if in_double || in_single {
        return Err(format!(
            "dependabot.yml:{line_no}: unclosed quote in flow sequence `{val}`"
        ));
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        let parsed = parse_clean_yaml_scalar(tail, line_no)?;
        if parsed.is_empty() {
            return Err(format!(
                "dependabot.yml:{line_no}: empty string in flow sequence `{val}`"
            ));
        }
        items.push(parsed.to_string());
    }
    Ok(items)
}

fn finalize_dependabot_entry_sub(
    entry: &mut DependabotUpdateEntry,
    line_no: usize,
) -> Result<(), String> {
    match std::mem::replace(&mut entry.sub, DependabotEntrySub::None) {
        DependabotEntrySub::None | DependabotEntrySub::Other => Ok(()),
        DependabotEntrySub::Schedule { saw_any_key, .. } => {
            if !saw_any_key {
                return Err(format!(
                    "dependabot.yml:{line_no}: empty `schedule:` mapping"
                ));
            }
            Ok(())
        }
        DependabotEntrySub::Cooldown { saw_any_key, .. } => {
            if !saw_any_key {
                return Err(format!(
                    "dependabot.yml:{line_no}: empty `cooldown:` mapping"
                ));
            }
            Ok(())
        }
        DependabotEntrySub::Groups {
            current_group,
            group_sub,
            ..
        } => {
            let Some((grp_name, grp_line, grp)) = current_group else {
                return Err(format!("dependabot.yml:{line_no}: empty `groups:` mapping"));
            };
            if matches!(group_sub, DependabotGroupSub::Patterns { .. }) && grp.pattern_count == 0 {
                return Err(format!(
                    "dependabot.yml:{grp_line}: group `{grp_name}` has empty `patterns:` sequence"
                ));
            }
            if grp.has_wildcard_exclude {
                return Err(format!(
                    "dependabot.yml:{grp_line}: group `{grp_name}` `exclude-patterns` must not contain `\"*\"`"
                ));
            }
            entry.groups.push(grp);
            Ok(())
        }
    }
}

fn process_dependabot_entry_key(
    entry: &mut DependabotUpdateEntry,
    clean: &str,
    line_no: usize,
) -> Result<(), String> {
    if clean == "-" || clean.starts_with("- ") {
        return Err(format!(
            "dependabot.yml:{line_no}: unexpected sequence item `{clean}` inside update mapping"
        ));
    }
    let Some((raw_key, raw_val)) = clean.split_once(':') else {
        return Err(format!(
            "dependabot.yml:{line_no}: expected `key: value` in update entry, got `{clean}`"
        ));
    };
    let key = parse_clean_yaml_scalar(raw_key, line_no)?;
    if key.is_empty() || key == "<<" {
        return Err(format!(
            "dependabot.yml:{line_no}: invalid or forbidden key `{raw_key}` in update entry"
        ));
    }
    let val = raw_val.trim();
    match key {
        "package-ecosystem" => {
            if entry.ecosystem.is_some() {
                return Err(format!(
                    "dependabot.yml:{line_no}: duplicate `package-ecosystem` key in update entry"
                ));
            }
            if val.is_empty() {
                return Err(format!(
                    "dependabot.yml:{line_no}: `package-ecosystem` value must not be empty"
                ));
            }
            let eco = parse_clean_yaml_scalar(val, line_no)?;
            if eco.is_empty() {
                return Err(format!(
                    "dependabot.yml:{line_no}: `package-ecosystem` must not be empty"
                ));
            }
            entry.ecosystem = Some(eco.to_string());
        }
        "directory" => {
            if entry.directory.is_some() {
                return Err(format!(
                    "dependabot.yml:{line_no}: duplicate `directory` key in update entry"
                ));
            }
            if val.is_empty() {
                return Err(format!(
                    "dependabot.yml:{line_no}: `directory` value must not be empty"
                ));
            }
            let dir = parse_clean_yaml_scalar(val, line_no)?;
            entry.directory = Some(dir.to_string());
        }
        "directories" => {
            return Err(format!(
                "dependabot.yml:{line_no}: `directories` list is forbidden; use `directory: \"/\"`"
            ));
        }
        "schedule" => {
            if entry.saw_schedule {
                return Err(format!(
                    "dependabot.yml:{line_no}: duplicate `schedule` key in update entry"
                ));
            }
            if !val.is_empty() {
                return Err(format!(
                    "dependabot.yml:{line_no}: `schedule` must be a block mapping, got `{val}`"
                ));
            }
            entry.saw_schedule = true;
            entry.sub = DependabotEntrySub::Schedule {
                sub_indent: None,
                saw_any_key: false,
            };
        }
        "cooldown" => {
            if entry.saw_cooldown {
                return Err(format!(
                    "dependabot.yml:{line_no}: duplicate `cooldown` key in update entry"
                ));
            }
            if !val.is_empty() {
                return Err(format!(
                    "dependabot.yml:{line_no}: `cooldown` must be a block mapping, got `{val}`"
                ));
            }
            entry.saw_cooldown = true;
            entry.sub = DependabotEntrySub::Cooldown {
                sub_indent: None,
                saw_any_key: false,
            };
        }
        "groups" => {
            if entry.saw_groups {
                return Err(format!(
                    "dependabot.yml:{line_no}: duplicate `groups` key in update entry"
                ));
            }
            if !val.is_empty() {
                return Err(format!(
                    "dependabot.yml:{line_no}: `groups` must be a block mapping, got `{val}`"
                ));
            }
            entry.saw_groups = true;
            entry.sub = DependabotEntrySub::Groups {
                group_indent: None,
                prop_indent: None,
                seen_names: BTreeSet::new(),
                current_group: None,
                group_sub: DependabotGroupSub::None,
            };
        }
        "open-pull-requests-limit" => {
            let limit = parse_yaml_int(val, "open-pull-requests-limit", line_no)?;
            if limit < 1 {
                return Err(format!(
                    "dependabot.yml:{line_no}: `open-pull-requests-limit` must be >= 1, got {limit}"
                ));
            }
        }
        "insecure-external-code-execution" => {
            let policy = parse_clean_yaml_scalar(val, line_no)?;
            if policy != "deny" {
                return Err(format!(
                    "dependabot.yml:{line_no}: `insecure-external-code-execution` must not be `{policy}`"
                ));
            }
        }
        _ => {
            if val.is_empty() {
                entry.sub = DependabotEntrySub::Other;
            } else if !val.starts_with('[') && !val.starts_with('{') {
                let _ = parse_clean_yaml_scalar(val, line_no)?;
            }
        }
    }
    Ok(())
}

fn process_dependabot_entry_sub(
    entry: &mut DependabotUpdateEntry,
    indent: usize,
    clean: &str,
    line_no: usize,
) -> Result<(), String> {
    match entry.sub {
        DependabotEntrySub::None => Err(format!(
            "dependabot.yml:{line_no}: unexpected indented line `{clean}` under scalar field"
        )),
        DependabotEntrySub::Other => {
            if let Some((rk, rv)) = clean.trim_start_matches("- ").split_once(':') {
                let _ = parse_clean_yaml_scalar(rk, line_no)?;
                let v = rv.trim();
                if !v.is_empty() && !v.starts_with('[') && !v.starts_with('{') {
                    let _ = parse_clean_yaml_scalar(v, line_no)?;
                }
            } else if let Some(item) = clean.strip_prefix("- ") {
                let _ = parse_clean_yaml_scalar(item, line_no)?;
            }
            Ok(())
        }
        DependabotEntrySub::Schedule {
            ref mut sub_indent,
            ref mut saw_any_key,
        } => {
            let si = *sub_indent.get_or_insert(indent);
            if indent != si {
                return Err(format!(
                    "dependabot.yml:{line_no}: unexpected indentation inside `schedule:` (expected {si}, got {indent})"
                ));
            }
            if clean == "-" || clean.starts_with("- ") {
                return Err(format!(
                    "dependabot.yml:{line_no}: expected mapping key inside `schedule:`, got `{clean}`"
                ));
            }
            let Some((raw_key, raw_val)) = clean.split_once(':') else {
                return Err(format!(
                    "dependabot.yml:{line_no}: expected `key: value` inside `schedule:`, got `{clean}`"
                ));
            };
            let key = parse_clean_yaml_scalar(raw_key, line_no)?;
            let val = raw_val.trim();
            if val.is_empty() {
                return Err(format!(
                    "dependabot.yml:{line_no}: `schedule.{key}` must not be empty"
                ));
            }
            *saw_any_key = true;
            let parsed_val = parse_clean_yaml_scalar(val, line_no)?;
            if key == "interval" {
                if entry.schedule_interval.is_some() {
                    return Err(format!(
                        "dependabot.yml:{line_no}: duplicate `schedule.interval` key"
                    ));
                }
                entry.schedule_interval = Some(parsed_val.to_string());
            }
            Ok(())
        }
        DependabotEntrySub::Cooldown {
            ref mut sub_indent,
            ref mut saw_any_key,
        } => {
            let si = *sub_indent.get_or_insert(indent);
            if indent < si {
                return Err(format!(
                    "dependabot.yml:{line_no}: under-indented line inside `cooldown:` (expected >= {si}, got {indent})"
                ));
            }
            if indent > si {
                if let Some(item) = clean.strip_prefix("- ") {
                    let _ = parse_clean_yaml_scalar(item, line_no)?;
                    return Ok(());
                }
                return Err(format!(
                    "dependabot.yml:{line_no}: unexpected nested line `{clean}` inside `cooldown:`"
                ));
            }
            if clean == "-" || clean.starts_with("- ") {
                return Err(format!(
                    "dependabot.yml:{line_no}: expected mapping key inside `cooldown:`, got `{clean}`"
                ));
            }
            let Some((raw_key, raw_val)) = clean.split_once(':') else {
                return Err(format!(
                    "dependabot.yml:{line_no}: expected `key: value` inside `cooldown:`, got `{clean}`"
                ));
            };
            let key = parse_clean_yaml_scalar(raw_key, line_no)?;
            let val = raw_val.trim();
            *saw_any_key = true;
            match key {
                "default-days" => {
                    if entry.cooldown_default_days.is_some() {
                        return Err(format!(
                            "dependabot.yml:{line_no}: duplicate `cooldown.default-days` key"
                        ));
                    }
                    let days = parse_yaml_int(val, "cooldown.default-days", line_no)?;
                    entry.cooldown_default_days = Some(days);
                }
                "semver-major-days" | "semver-minor-days" | "semver-patch-days" => {
                    let days = parse_yaml_int(val, key, line_no)?;
                    if days < 3 {
                        return Err(format!(
                            "dependabot.yml:{line_no}: `cooldown.{key}` ({days}) must be >= 3"
                        ));
                    }
                }
                "exclude" => {
                    return Err(format!(
                        "dependabot.yml:{line_no}: `cooldown.exclude` is forbidden"
                    ));
                }
                "include" => {
                    if !val.is_empty() {
                        let _ = parse_strict_yaml_flow_list(val, line_no)?;
                    }
                }
                _ => {
                    return Err(format!(
                        "dependabot.yml:{line_no}: unknown `cooldown` key `{key}`"
                    ));
                }
            }
            Ok(())
        }
        DependabotEntrySub::Groups {
            ref mut group_indent,
            ref mut prop_indent,
            ref mut seen_names,
            ref mut current_group,
            ref mut group_sub,
        } => {
            let gi = *group_indent.get_or_insert(indent);
            if indent < gi {
                return Err(format!(
                    "dependabot.yml:{line_no}: under-indented line inside `groups:` (expected >= {gi}, got {indent})"
                ));
            }
            if indent == gi {
                if let Some((prev_name, prev_line, prev_grp)) = current_group.take() {
                    if matches!(group_sub, DependabotGroupSub::Patterns { .. })
                        && prev_grp.pattern_count == 0
                    {
                        return Err(format!(
                            "dependabot.yml:{prev_line}: group `{prev_name}` has empty `patterns:` sequence"
                        ));
                    }
                    if prev_grp.has_wildcard_exclude {
                        return Err(format!(
                            "dependabot.yml:{prev_line}: group `{prev_name}` `exclude-patterns` must not contain `\"*\"`"
                        ));
                    }
                    entry.groups.push(prev_grp);
                }
                *prop_indent = None;
                *group_sub = DependabotGroupSub::None;

                if clean == "-" || clean.starts_with("- ") {
                    return Err(format!(
                        "dependabot.yml:{line_no}: expected group name mapping under `groups:`, got `{clean}`"
                    ));
                }
                let Some((raw_gname, raw_gval)) = clean.split_once(':') else {
                    return Err(format!(
                        "dependabot.yml:{line_no}: expected `<group-name>:` under `groups:`, got `{clean}`"
                    ));
                };
                if !raw_gval.trim().is_empty() {
                    return Err(format!(
                        "dependabot.yml:{line_no}: group `{}` must be a block mapping, got `{}`",
                        raw_gname.trim(),
                        raw_gval.trim()
                    ));
                }
                let gname = parse_clean_yaml_scalar(raw_gname, line_no)?;
                if gname.is_empty() || gname == "<<" {
                    return Err(format!(
                        "dependabot.yml:{line_no}: invalid group name `{raw_gname}`"
                    ));
                }
                if !seen_names.insert(gname.to_string()) {
                    return Err(format!(
                        "dependabot.yml:{line_no}: duplicate group name `{gname}` under `groups:`"
                    ));
                }
                *current_group = Some((gname.to_string(), line_no, DependabotGroup::default()));
                return Ok(());
            }

            let Some((ref grp_name, _, ref mut grp)) = current_group else {
                return Err(format!(
                    "dependabot.yml:{line_no}: unexpected line `{clean}` under `groups:` without group header"
                ));
            };
            let pi = *prop_indent.get_or_insert(indent);
            if indent < pi {
                return Err(format!(
                    "dependabot.yml:{line_no}: inconsistent indentation in group `{grp_name}` (expected >= {pi}, got {indent})"
                ));
            }

            let is_seq_item = clean == "-" || clean.starts_with("- ");
            let belongs_to_sub = indent > pi
                || (indent == pi && is_seq_item && !matches!(group_sub, DependabotGroupSub::None));

            if belongs_to_sub {
                match group_sub {
                    DependabotGroupSub::None => {
                        return Err(format!(
                            "dependabot.yml:{line_no}: unexpected indented line `{clean}` in group `{grp_name}`"
                        ));
                    }
                    DependabotGroupSub::Patterns { ref mut seq_indent } => {
                        let si = *seq_indent.get_or_insert(indent);
                        if indent != si {
                            return Err(format!(
                                "dependabot.yml:{line_no}: inconsistent indentation in `patterns` of group `{grp_name}`"
                            ));
                        }
                        let Some(after_dash) = clean.strip_prefix("- ") else {
                            return Err(format!(
                                "dependabot.yml:{line_no}: expected `- \"<pattern>\"` item in `patterns`, got `{clean}`"
                            ));
                        };
                        let pat = parse_clean_yaml_scalar(after_dash, line_no)?;
                        if pat.is_empty() {
                            return Err(format!(
                                "dependabot.yml:{line_no}: empty pattern in group `{grp_name}`"
                            ));
                        }
                        grp.pattern_count += 1;
                        if pat == "*" {
                            grp.has_wildcard_pattern = true;
                        }
                    }
                    DependabotGroupSub::ExcludePatterns { ref mut seq_indent } => {
                        let si = *seq_indent.get_or_insert(indent);
                        if indent != si {
                            return Err(format!(
                                "dependabot.yml:{line_no}: inconsistent indentation in `exclude-patterns` of group `{grp_name}`"
                            ));
                        }
                        let Some(after_dash) = clean.strip_prefix("- ") else {
                            return Err(format!(
                                "dependabot.yml:{line_no}: expected `- \"<pattern>\"` in `exclude-patterns`, got `{clean}`"
                            ));
                        };
                        let pat = parse_clean_yaml_scalar(after_dash, line_no)?;
                        if pat == "*" {
                            grp.has_wildcard_exclude = true;
                        }
                    }
                    DependabotGroupSub::Other { ref mut sub_indent } => {
                        let si = *sub_indent.get_or_insert(indent);
                        if indent < si {
                            return Err(format!(
                                "dependabot.yml:{line_no}: inconsistent indentation in group `{grp_name}`"
                            ));
                        }
                        if let Some(after_dash) = clean.strip_prefix("- ") {
                            let _ = parse_clean_yaml_scalar(after_dash, line_no)?;
                        } else if let Some((rk, rv)) = clean.split_once(':') {
                            let _ = parse_clean_yaml_scalar(rk, line_no)?;
                            if !rv.trim().is_empty() {
                                let _ = parse_clean_yaml_scalar(rv, line_no)?;
                            }
                        }
                    }
                }
                return Ok(());
            }

            if matches!(group_sub, DependabotGroupSub::Patterns { .. }) && grp.pattern_count == 0 {
                return Err(format!(
                    "dependabot.yml:{line_no}: empty `patterns:` sequence in group `{grp_name}`"
                ));
            }
            if is_seq_item {
                return Err(format!(
                    "dependabot.yml:{line_no}: expected property mapping in group `{grp_name}`, got `{clean}`"
                ));
            }
            let Some((raw_pkey, raw_pval)) = clean.split_once(':') else {
                return Err(format!(
                    "dependabot.yml:{line_no}: expected `key: value` in group `{grp_name}`, got `{clean}`"
                ));
            };
            let pkey = parse_clean_yaml_scalar(raw_pkey, line_no)?;
            let pval = raw_pval.trim();
            match pkey {
                "patterns" => {
                    if grp.saw_patterns {
                        return Err(format!(
                            "dependabot.yml:{line_no}: duplicate `patterns` key in group `{grp_name}`"
                        ));
                    }
                    grp.saw_patterns = true;
                    if pval.is_empty() {
                        *group_sub = DependabotGroupSub::Patterns { seq_indent: None };
                    } else if pval.starts_with('[') && pval.ends_with(']') {
                        let items = parse_strict_yaml_flow_list(pval, line_no)?;
                        if items.is_empty() {
                            return Err(format!(
                                "dependabot.yml:{line_no}: `patterns` in group `{grp_name}` must not be empty"
                            ));
                        }
                        for pat in items {
                            grp.pattern_count += 1;
                            if pat == "*" {
                                grp.has_wildcard_pattern = true;
                            }
                        }
                        *group_sub = DependabotGroupSub::None;
                    } else {
                        return Err(format!(
                            "dependabot.yml:{line_no}: `patterns` in group `{grp_name}` must be a YAML list, got `{pval}`"
                        ));
                    }
                }
                "exclude-patterns" => {
                    if pval.is_empty() {
                        *group_sub = DependabotGroupSub::ExcludePatterns { seq_indent: None };
                    } else if pval.starts_with('[') && pval.ends_with(']') {
                        for pat in parse_strict_yaml_flow_list(pval, line_no)? {
                            if pat == "*" {
                                grp.has_wildcard_exclude = true;
                            }
                        }
                        *group_sub = DependabotGroupSub::None;
                    } else {
                        return Err(format!(
                            "dependabot.yml:{line_no}: `exclude-patterns` in group `{grp_name}` must be a YAML list"
                        ));
                    }
                }
                _ => {
                    if pval.is_empty() {
                        *group_sub = DependabotGroupSub::Other { sub_indent: None };
                    } else {
                        if pval.starts_with('[') && pval.ends_with(']') {
                            let _ = parse_strict_yaml_flow_list(pval, line_no)?;
                        } else {
                            let _ = parse_clean_yaml_scalar(pval, line_no)?;
                        }
                        *group_sub = DependabotGroupSub::None;
                    }
                }
            }
            Ok(())
        }
    }
}

fn validate_dependabot_config(content: &str) -> Result<(), String> {
    let mut saw_version = false;
    let mut saw_updates = false;
    let mut in_updates = false;
    let mut updates_seq_indent: Option<usize> = None;
    let mut current_entry: Option<DependabotUpdateEntry> = None;
    let mut entries: Vec<DependabotUpdateEntry> = Vec::new();
    let mut total_lines = 0usize;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        total_lines = line_no;
        let trimmed_start = raw_line.trim_start_matches(' ');
        if trimmed_start.starts_with('\t') {
            return Err(format!(
                "dependabot.yml:{line_no}: forbidden tab indentation"
            ));
        }
        if trimmed_start.is_empty() || trimmed_start.starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - trimmed_start.len();
        let clean = strip_yaml_comment(trimmed_start).trim_end();
        if clean.is_empty() {
            continue;
        }
        if clean.contains('\r') {
            return Err(format!(
                "dependabot.yml:{line_no}: forbidden bare carriage return"
            ));
        }

        let is_seq_line = clean == "-" || clean.starts_with("- ");

        if in_updates {
            if indent == 0 && !is_seq_line {
                if let Some(mut prev) = current_entry.take() {
                    finalize_dependabot_entry_sub(&mut prev, line_no)?;
                    entries.push(prev);
                }
                in_updates = false;
            } else {
                let seq_indent = match updates_seq_indent {
                    Some(si) => si,
                    None => {
                        if !is_seq_line {
                            return Err(format!(
                                "dependabot.yml:{line_no}: expected `- ` sequence item under `updates:`, got `{clean}`"
                            ));
                        }
                        updates_seq_indent = Some(indent);
                        indent
                    }
                };

                if indent < seq_indent {
                    return Err(format!(
                        "dependabot.yml:{line_no}: under-indented line in `updates:` (expected >= {seq_indent}, got {indent})"
                    ));
                }
                if indent == seq_indent {
                    if !is_seq_line {
                        return Err(format!(
                            "dependabot.yml:{line_no}: expected `- ` sequence item under `updates:`, got `{clean}`"
                        ));
                    }
                    if let Some(mut prev) = current_entry.take() {
                        finalize_dependabot_entry_sub(&mut prev, line_no)?;
                        entries.push(prev);
                    }
                    let mut entry = DependabotUpdateEntry::new(line_no);
                    if let Some(after_dash) = clean.strip_prefix("- ") {
                        let trimmed_after = after_dash.trim_start_matches(' ');
                        if !trimmed_after.is_empty() {
                            let extra = after_dash.len() - trimmed_after.len();
                            entry.map_indent = Some(indent + 2 + extra);
                            process_dependabot_entry_key(&mut entry, trimmed_after, line_no)?;
                        }
                    }
                    current_entry = Some(entry);
                    continue;
                }

                let Some(ref mut entry) = current_entry else {
                    return Err(format!(
                        "dependabot.yml:{line_no}: unexpected indented line `{clean}` in `updates:`"
                    ));
                };
                let map_indent = *entry.map_indent.get_or_insert(indent);
                if indent < map_indent {
                    return Err(format!(
                        "dependabot.yml:{line_no}: under-indented line in update entry (expected >= {map_indent}, got {indent})"
                    ));
                }
                if indent == map_indent {
                    finalize_dependabot_entry_sub(entry, line_no)?;
                    process_dependabot_entry_key(entry, clean, line_no)?;
                } else {
                    process_dependabot_entry_sub(entry, indent, clean, line_no)?;
                }
                continue;
            }
        }

        if indent != 0 {
            return Err(format!(
                "dependabot.yml:{line_no}: unexpected indented line `{clean}` outside `updates:`"
            ));
        }
        if is_seq_line {
            return Err(format!(
                "dependabot.yml:{line_no}: unexpected top-level sequence item `{clean}`"
            ));
        }
        let Some((raw_top_k, raw_top_v)) = clean.split_once(':') else {
            return Err(format!(
                "dependabot.yml:{line_no}: expected top-level `key: value`, got `{clean}`"
            ));
        };
        let top_key = parse_clean_yaml_scalar(raw_top_k, line_no)?;
        let top_val = raw_top_v.trim();
        match top_key {
            "version" => {
                if saw_version {
                    return Err(format!(
                        "dependabot.yml:{line_no}: duplicate top-level `version` key"
                    ));
                }
                let ver = parse_yaml_int(top_val, "version", line_no)?;
                if ver != 2 {
                    return Err(format!(
                        "dependabot.yml:{line_no}: top-level `version` must be `2`, got `{ver}`"
                    ));
                }
                saw_version = true;
            }
            "updates" => {
                if saw_updates {
                    return Err(format!(
                        "dependabot.yml:{line_no}: duplicate top-level `updates` key"
                    ));
                }
                if !top_val.is_empty() {
                    return Err(format!(
                        "dependabot.yml:{line_no}: top-level `updates` must be a block sequence, got `{top_val}`"
                    ));
                }
                saw_updates = true;
                in_updates = true;
                updates_seq_indent = None;
            }
            _ => {
                return Err(format!(
                    "dependabot.yml:{line_no}: unexpected top-level key `{top_key}`"
                ));
            }
        }
    }

    if let Some(mut last) = current_entry.take() {
        finalize_dependabot_entry_sub(&mut last, total_lines.max(1))?;
        entries.push(last);
    }

    if !saw_version {
        return Err("dependabot.yml: missing top-level `version: 2`".to_string());
    }
    if !saw_updates || entries.is_empty() {
        return Err("dependabot.yml: missing or empty top-level `updates:` sequence".to_string());
    }

    let mut seen_ecosystems: BTreeSet<String> = BTreeSet::new();
    for entry in &entries {
        let line_no = entry.start_line;
        let eco = entry.ecosystem.as_deref().ok_or_else(|| {
            format!("dependabot.yml:{line_no}: update entry missing `package-ecosystem`")
        })?;
        if !EXPECTED_DEPENDABOT_ECOSYSTEMS.contains(&eco) {
            return Err(format!(
                "dependabot.yml:{line_no}: disallowed `package-ecosystem: {eco}` (expected only `github-actions` and `cargo`)"
            ));
        }
        if !seen_ecosystems.insert(eco.to_string()) {
            return Err(format!(
                "dependabot.yml:{line_no}: duplicate `package-ecosystem: {eco}` entry"
            ));
        }

        if entry.directory.as_deref() != Some("/") {
            return Err(format!(
                "dependabot.yml:{line_no}: ecosystem `{eco}` must set `directory: \"/\"`, got {:?}",
                entry.directory
            ));
        }
        if entry.schedule_interval.as_deref() != Some("weekly") {
            return Err(format!(
                "dependabot.yml:{line_no}: ecosystem `{eco}` must set `schedule.interval: \"weekly\"`, got {:?}",
                entry.schedule_interval
            ));
        }
        let Some(days) = entry.cooldown_default_days else {
            return Err(format!(
                "dependabot.yml:{line_no}: ecosystem `{eco}` missing `cooldown.default-days` (must be >= 3)"
            ));
        };
        if days < 3 {
            return Err(format!(
                "dependabot.yml:{line_no}: ecosystem `{eco}` sets weak `cooldown.default-days: {days}` (must be >= 3)"
            ));
        }
        if !entry.groups.iter().any(|g| g.has_wildcard_pattern) {
            return Err(format!(
                "dependabot.yml:{line_no}: ecosystem `{eco}` must configure a `groups` entry containing `patterns` with `\"*\"`"
            ));
        }
    }

    for &required in EXPECTED_DEPENDABOT_ECOSYSTEMS {
        if !seen_ecosystems.contains(required) {
            return Err(format!(
                "dependabot.yml: missing required `package-ecosystem: {required}` in `updates`"
            ));
        }
    }

    Ok(())
}

fn find_forbidden_build_rs(root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut found = Vec::new();
    // (dir_path, is_fuzz_root)
    let mut stack = vec![(root.to_path_buf(), false)];
    while let Some((dir, is_fuzz_root)) = stack.pop() {
        let is_repo_root = dir == root;
        let entries =
            fs::read_dir(&dir).map_err(|e| format!("failed to read {}: {e}", dir.display()))?;
        for entry_res in entries {
            let entry = entry_res.map_err(|e| format!("dir entry error: {e}"))?;
            let file_type = entry
                .file_type()
                .map_err(|e| format!("file_type error: {e}"))?;
            if file_type.is_symlink() {
                continue;
            }
            let name = entry.file_name();
            if file_type.is_dir() {
                let name_str = name.to_string_lossy();
                if name_str == ".git"
                    || name_str == "target"
                    || name_str.starts_with(".venv")
                    || (is_fuzz_root && matches!(name_str.as_ref(), "corpus" | "artifacts"))
                {
                    continue;
                }
                let child_is_fuzz_root = is_repo_root && name_str == "fuzz";
                stack.push((entry.path(), child_is_fuzz_root));
            } else if file_type.is_file() && name == "build.rs" {
                found.push(entry.path());
            }
        }
    }
    Ok(found)
}

#[cfg(not(miri))]
struct TempDirGuard(PathBuf);

#[cfg(not(miri))]
impl TempDirGuard {
    fn create_unique(prefix: &str) -> Self {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for nonce in 0u64..10_000 {
            let candidate = base.join(format!("{prefix}_{pid}_{nonce}"));
            match fs::create_dir(&candidate) {
                Ok(()) => return Self(candidate),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!(
                    "failed to create atomic temp dir {}: {e}",
                    candidate.display()
                ),
            }
        }
        panic!("exhausted atomic temp dir nonces for prefix `{prefix}`");
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(not(miri))]
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reads workspace manifests, workflows, and directory tree from host filesystem"
)]
fn test_live_repository_release_and_supply_chain_governance() {
    let root = repo_root();

    // 1. Forbidden build.rs scan across the entire repository tree
    let build_scripts = find_forbidden_build_rs(&root).expect("repository walk succeeds");
    assert!(
        build_scripts.is_empty(),
        "forbidden build.rs files found: {build_scripts:?}"
    );

    // 2. Manifests, lockfile, license parity, fail-closed Cargo include allowlist, and CHANGELOG parity
    let cargo_toml =
        fs::read_to_string(root.join("Cargo.toml")).expect("read Cargo.toml from repo root");
    let cargo_lock =
        fs::read_to_string(root.join("Cargo.lock")).expect("read Cargo.lock from repo root");
    let pyproject_toml = fs::read_to_string(root.join("pyproject.toml"))
        .expect("read pyproject.toml from repo root");
    let changelog =
        fs::read_to_string(root.join("CHANGELOG.md")).expect("read CHANGELOG.md from repo root");

    let verified_version =
        validate_manifests_and_changelog(&cargo_toml, &cargo_lock, &pyproject_toml, &changelog)
            .expect("manifest, lockfile, license, and CHANGELOG invariants must hold");
    assert_eq!(
        verified_version,
        env!("CARGO_PKG_VERSION"),
        "compiled CARGO_PKG_VERSION must match Cargo.toml"
    );

    // Verify every concrete file referenced in Cargo.toml `include` exists on disk
    for entry in EXPECTED_CARGO_INCLUDE {
        let rel = entry.trim_start_matches('/');
        if let Some(dir_prefix) = rel.strip_suffix("/**") {
            assert!(
                root.join(dir_prefix).is_dir(),
                "included directory `{dir_prefix}` must exist"
            );
        } else {
            assert!(root.join(rel).is_file(), "included file `{rel}` must exist");
        }
    }

    // 3. GitHub Actions workflow supply-chain invariants across all `.github/workflows/*.yml`
    let workflows_dir = root.join(".github").join("workflows");
    let mut workflow_files = Vec::new();
    for entry in fs::read_dir(&workflows_dir).expect("read .github/workflows") {
        let entry = entry.expect("workflow dir entry");
        let path = entry.path();
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if matches!(ext, "yml" | "yaml") {
            let file_name = entry.file_name().to_string_lossy().to_string();
            let wf_content = fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("failed reading {}: {e}", path.display()));
            validate_workflow_common(&file_name, &wf_content)
                .unwrap_or_else(|err| panic!("workflow governance failure: {err}"));
            if file_name == "ci.yml" {
                validate_ci_workflow(&wf_content)
                    .unwrap_or_else(|err| panic!("ci.yml governance failure: {err}"));
            } else if file_name == "release.yml" {
                validate_release_workflow(&wf_content)
                    .unwrap_or_else(|err| panic!("release.yml governance failure: {err}"));
            }
            workflow_files.push(file_name);
        }
    }
    workflow_files.sort();
    for expected_wf in EXPECTED_WORKFLOW_FILES {
        assert!(
            workflow_files.iter().any(|f| f == expected_wf),
            "missing expected workflow `{expected_wf}` in {workflow_files:?}"
        );
    }

    // 4. SECURITY.md alignment with release.yml and active version series
    let security_md =
        fs::read_to_string(root.join("SECURITY.md")).expect("read SECURITY.md from repo root");
    validate_security_policy(&security_md, &verified_version)
        .expect("SECURITY.md must align with release.yml and crate version");

    // 5. Dependabot configuration governance (.github/dependabot.yml)
    let dependabot_yml = fs::read_to_string(root.join(".github").join("dependabot.yml"))
        .expect("read .github/dependabot.yml from repo root");
    validate_dependabot_config(&dependabot_yml)
        .expect(".github/dependabot.yml supply-chain invariants must hold");
}

#[test]
fn test_adversarial_governance_validators_reject_regressions() {
    let valid_cargo = "\
[package]\r\n\
name = \"svol\"\r\n\
version = \"0.1.0\"\r\n\
license = \"MIT OR Apache-2.0\"\r\n\
include = [\r\n\
    \"/src/**\",\r\n\
    \"/Cargo.toml\",\r\n\
    \"/Cargo.lock\",\r\n\
    \"/README.md\",\r\n\
    \"/LICENSE-APACHE\",\r\n\
    \"/LICENSE-MIT\",\r\n\
    \"/CHANGELOG.md\",\r\n\
]\r\n\
[dependencies]\r\n";

    let valid_lock = "\
version = 4\r\n\
[[package]]\r\n\
name = \"svol\"\r\n\
version = \"0.1.0\"\r\n";

    let valid_py = "\
[project]\r\n\
name = \"svol\"\r\n\
version = \"0.1.0\"\r\n\
license = { text = \"MIT OR Apache-2.0\" }\r\n\
dependencies = []\r\n\
[tool.maturin]\r\n\
bindings = \"bin\"\r\n\
strip = true\r\n\
locked = true\r\n";

    let valid_changelog = "\
# Changelog\r\n\
## [0.1.0] - 2026-12-04\r\n\
[0.1.0]: https://github.com/Xpt0xZv/svol/releases/tag/v0.1.0\r\n";

    assert_eq!(
        validate_manifests_and_changelog(valid_cargo, valid_lock, valid_py, valid_changelog)
            .expect("baseline fixtures valid"),
        "0.1.0"
    );

    // Version drift between Cargo.toml and pyproject.toml
    let drifted_py = valid_py.replace("version = \"0.1.0\"", "version = \"0.1.1\"");
    assert!(validate_manifests_and_changelog(
        valid_cargo,
        valid_lock,
        &drifted_py,
        valid_changelog
    )
    .unwrap_err()
    .contains("version mismatch"));

    // License drift in Cargo.toml or pyproject.toml
    let drifted_cargo_lic =
        valid_cargo.replace("license = \"MIT OR Apache-2.0\"", "license = \"MIT\"");
    assert!(validate_manifests_and_changelog(
        &drifted_cargo_lic,
        valid_lock,
        valid_py,
        valid_changelog
    )
    .unwrap_err()
    .contains("[package].license"));
    let drifted_py_lic = valid_py.replace(
        "license = { text = \"MIT OR Apache-2.0\" }",
        "license = { text = \"Apache-2.0\" }",
    );
    assert!(validate_manifests_and_changelog(
        valid_cargo,
        valid_lock,
        &drifted_py_lic,
        valid_changelog
    )
    .unwrap_err()
    .contains("[project].license"));

    // CHANGELOG heading drift
    let drifted_changelog = valid_changelog.replace("## [0.1.0]", "## [0.0.9]");
    assert!(validate_manifests_and_changelog(
        valid_cargo,
        valid_lock,
        valid_py,
        &drifted_changelog
    )
    .unwrap_err()
    .contains("CHANGELOG.md missing release heading"));

    // Fail-closed Cargo.toml include allowlist regression (e.g. leaking `/tests/**` or switching to `exclude`)
    let leaky_include =
        valid_cargo.replace("\"/CHANGELOG.md\",", "\"/CHANGELOG.md\", \"/tests/**\",");
    assert!(validate_manifests_and_changelog(
        &leaky_include,
        valid_lock,
        valid_py,
        valid_changelog
    )
    .unwrap_err()
    .contains("include"));
    let exclude_only = valid_cargo.replace("include = [", "exclude = [");
    assert!(
        validate_manifests_and_changelog(&exclude_only, valid_lock, valid_py, valid_changelog)
            .unwrap_err()
            .contains("exclude")
    );

    // External crate smuggled in [dependencies], [dev-dependencies], sub-tables, or Cargo.lock
    let cargo_with_dep = format!("{valid_cargo}serde = \"1.0\"\n");
    assert!(validate_manifests_and_changelog(
        &cargo_with_dep,
        valid_lock,
        valid_py,
        valid_changelog
    )
    .unwrap_err()
    .contains("[dependencies]"));
    let cargo_with_dev_dep = format!("{valid_cargo}\n[dev-dependencies]\nproptest = \"1\"\n");
    assert!(validate_manifests_and_changelog(
        &cargo_with_dev_dep,
        valid_lock,
        valid_py,
        valid_changelog
    )
    .unwrap_err()
    .contains("dev-dependencies"));

    for subtable_dep in [
        "[dependencies.serde]\nversion = \"1.0\"\n",
        "[dev-dependencies.proptest]\nversion = \"1.0\"\n",
        "[build-dependencies.cc]\nversion = \"1.0\"\n",
        "[target.'cfg(unix)'.dependencies.libc]\nversion = \"0.2\"\n",
    ] {
        let smuggled = format!("{valid_cargo}\n{subtable_dep}");
        assert!(
            validate_manifests_and_changelog(&smuggled, valid_lock, valid_py, valid_changelog)
                .unwrap_err()
                .contains("forbidden dependency"),
            "failed to reject sub-table dependency: {subtable_dep}"
        );
    }

    let lock_with_dep =
        format!("{valid_lock}\n[[package]]\nname = \"libc\"\nversion = \"0.2.0\"\n");
    assert!(validate_manifests_and_changelog(
        valid_cargo,
        &lock_with_dep,
        valid_py,
        valid_changelog
    )
    .unwrap_err()
    .contains("Cargo.lock"));

    // Workflow adversarial checks: unpinned SHA, uppercase hex SHA, missing persist-credentials,
    // missing top-level permissions: {}, quoted keys, `- run: |`, `|2`, multiline & unclosed quoted `run:`
    let valid_wf = r#"name: Sample
permissions: {}
jobs:
  check:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - name: Safe script
        env:
          REF: ${{ github.ref }}
        run: |
          echo "${REF}"
"#;
    validate_workflow_common("sample.yml", valid_wf).expect("baseline workflow valid");

    // Tag ref instead of 40-char lowercase hex SHA
    let tag_pinned = valid_wf.replace("3d3c42e5aac5ba805825da76410c181273ba90b1", "v7.0.1");
    assert!(validate_workflow_common("sample.yml", &tag_pinned)
        .unwrap_err()
        .contains("40-char lowercase hex"));

    // Quoted `"uses"` key with unpinned ref rejected
    let quoted_uses = valid_wf.replace(
        "- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
        "- \"uses\": actions/checkout@v7.0.1",
    );
    assert!(validate_workflow_common("sample.yml", &quoted_uses)
        .unwrap_err()
        .contains("40-char lowercase hex"));

    // Quoted `"run"` key with expression interpolation rejected
    let quoted_run_inj = valid_wf.replace(
        "        run: |\n          echo \"${REF}\"\n",
        "        'run': echo ${{ github.ref }}\n",
    );
    assert!(validate_workflow_common("sample.yml", &quoted_run_inj)
        .unwrap_err()
        .contains("forbidden `${{`"));

    // `- run: |` with script body indented at column 8 (> dash indent 6, == key_col 8) rejected
    let dash_run_block_inj = valid_wf.replace(
        "      - name: Safe script\n        env:\n          REF: ${{ github.ref }}\n        run: |\n          echo \"${REF}\"\n",
        "      - run: |\n        echo ${{ github.event.pull_request.title }}\n",
    );
    assert!(validate_workflow_common("sample.yml", &dash_run_block_inj)
        .unwrap_err()
        .contains("forbidden `${{`"));

    // Explicit `|2` block indentation indicator rejected when interpolating `${{`
    let numbered_block_inj = valid_wf.replace(
        "        run: |\n          echo \"${REF}\"\n",
        "        run: |2\n          echo ${{ github.ref }}\n",
    );
    assert!(validate_workflow_common("sample.yml", &numbered_block_inj)
        .unwrap_err()
        .contains("forbidden `${{`"));

    // Multiline double-quoted `run:` scalar with `${{` on continuation line rejected
    let multiline_quoted_inj = valid_wf.replace(
        "        run: |\n          echo \"${REF}\"\n",
        "        run: \"echo hello\n          ${{ github.event.issue.title }}\"\n",
    );
    assert!(
        validate_workflow_common("sample.yml", &multiline_quoted_inj)
            .unwrap_err()
            .contains("forbidden `${{`")
    );

    // Unclosed multiline quoted `run:` scalar rejected at EOF
    let unclosed_quoted_run = valid_wf.replace(
        "        run: |\n          echo \"${REF}\"\n",
        "        run: \"echo unclosed\n          echo still_open\n",
    );
    assert!(validate_workflow_common("sample.yml", &unclosed_quoted_run)
        .unwrap_err()
        .contains("unclosed multiline quoted `run:`"));

    // Uppercase hex SHA rejected
    let upper_sha = valid_wf.replace(
        "3d3c42e5aac5ba805825da76410c181273ba90b1",
        "3D3C42E5AAC5BA805825DA76410C181273BA90B1",
    );
    assert!(validate_workflow_common("sample.yml", &upper_sha)
        .unwrap_err()
        .contains("40-char lowercase hex"));

    // Missing persist-credentials: false on actions/checkout
    let no_persist = valid_wf.replace("          persist-credentials: false\n", "");
    assert!(validate_workflow_common("sample.yml", &no_persist)
        .unwrap_err()
        .contains("persist-credentials: false"));

    // Missing top-level permissions: {}
    let write_all_perms = valid_wf.replace("permissions: {}", "\"permissions\": write-all");
    assert!(validate_workflow_common("sample.yml", &write_all_perms)
        .unwrap_err()
        .contains("permissions"));

    // Expression injection inside multiline `run: |`
    let multiline_inj = valid_wf.replace("echo \"${REF}\"", "echo \"${{ github.ref }}\"");
    assert!(validate_workflow_common("sample.yml", &multiline_inj)
        .unwrap_err()
        .contains("forbidden `${{`"));

    // Expression injection on continuation line of plain `run:` scalar (no `|`)
    let plain_continuation_inj = valid_wf.replace(
        "        run: |\n          echo \"${REF}\"\n",
        "        run: echo safe\n          echo ${{ github.event.head_commit.message }}\n",
    );
    assert!(
        validate_workflow_common("sample.yml", &plain_continuation_inj)
            .unwrap_err()
            .contains("forbidden `${{`")
    );

    // CI & Release workflow regressions + atomic temp_dir find_forbidden_build_rs pruning check
    #[cfg(not(miri))]
    {
        let ci_yml = fs::read_to_string(repo_root().join(".github/workflows/ci.yml")).unwrap();

        // Regression: omitting SECURITY.md from code_changed regex
        let narrow_ci_regex = ci_yml.replace("|SECURITY\\.md$", "");
        assert!(validate_ci_workflow(&narrow_ci_regex)
            .unwrap_err()
            .contains("SECURITY\\.md$"));

        // Regression: gating release_governance test behind code_changed == 'true'
        let gated_gov_step = ci_yml
            .replace(
                "      - name: Run release governance invariants\n        run: cargo test --locked --test release_governance",
                "      - name: Run release governance invariants\n        if: steps.changes.outputs.code_changed == 'true'\n        run: cargo test --locked --test release_governance",
            )
            .replace(
                "      - name: Run release governance invariants\r\n        run: cargo test --locked --test release_governance",
                "      - name: Run release governance invariants\r\n        if: steps.changes.outputs.code_changed == 'true'\r\n        run: cargo test --locked --test release_governance",
            );
        assert!(validate_ci_workflow(&gated_gov_step)
            .unwrap_err()
            .contains("release_governance"));

        // Regression: copyleft licenses added to dependency-review `allow-licenses` or replacing with `deny-licenses`
        for copyleft in ["GPL-3.0", "AGPL-3.0", "LGPL-2.1", "MPL-2.0"] {
            let copyleft_ci = ci_yml.replace(
                "allow-licenses: MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, Unicode-3.0",
                &format!("allow-licenses: MIT, Apache-2.0, {copyleft}"),
            );
            assert!(
                validate_ci_workflow(&copyleft_ci)
                    .unwrap_err()
                    .contains("allow-licenses"),
                "failed to reject copyleft license `{copyleft}`"
            );
        }
        let deny_only_ci = ci_yml.replace(
            "allow-licenses: MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, Unicode-3.0",
            "deny-licenses: GPL-3.0, AGPL-3.0",
        );
        assert!(validate_ci_workflow(&deny_only_ci)
            .unwrap_err()
            .contains("allow-licenses"));

        let release_yml =
            fs::read_to_string(repo_root().join(".github/workflows/release.yml")).unwrap();

        // Regression: non-event-scoped concurrency group
        let bad_concurrency = release_yml.replace(
            "group: ${{ github.workflow }}-${{ github.event_name }}-${{ github.ref }}",
            "group: ${{ github.workflow }}-${{ github.ref }}",
        );
        assert!(validate_release_workflow(&bad_concurrency)
            .unwrap_err()
            .contains("concurrency.group"));

        // Regression: removing tag push guard on attest-release
        let missing_tag_guard = release_yml.replacen(
            "if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')",
            "if: startsWith(github.ref, 'refs/tags/v')",
            1,
        );
        assert!(validate_release_workflow(&missing_tag_guard)
            .unwrap_err()
            .contains("attest-release.if"));

        // Regression: removing cargo test --locked --all-targets from verify-release-gate
        let missing_test_gate = release_yml.replace(
            "cargo test --locked --all-targets",
            "cargo check --locked --all-targets",
        );
        assert!(validate_release_workflow(&missing_test_gate)
            .unwrap_err()
            .contains("cargo test --locked --all-targets"));

        // Regression: missing LICENSE-APACHE check in validate-pypi-dists
        let missing_lic_check = release_yml.replace("\"LICENSE-APACHE\"", "\"README.md\"");
        assert!(validate_release_workflow(&missing_lic_check)
            .unwrap_err()
            .contains("LICENSE-APACHE"));

        // Regression: removing repository ownership, `/owners` (`xpt0xzv`), or `yanked` verification on crates.io HTTP 200
        let missing_repo_check =
            release_yml.replace("crate_obj.get(\"repository\")", "crate_obj.get(\"name\")");
        assert!(validate_release_workflow(&missing_repo_check)
            .unwrap_err()
            .contains("repository ownership"));

        let missing_owners_check = release_yml.replace("xpt0xzv", "other-user");
        assert!(validate_release_workflow(&missing_owners_check)
            .unwrap_err()
            .contains("/api/v1/crates/svol/owners"));

        let missing_yanked_check = release_yml.replace("yanked is not False", "yanked is not None");
        assert!(validate_release_workflow(&missing_yanked_check)
            .unwrap_err()
            .contains("yanked"));

        // Regression: dropping validate-pypi-dists from attest-release needs
        let missing_pypi_gate = release_yml.replace(
            "needs: [verify-release-gate, build-binaries, validate-pypi-dists]",
            "needs: [verify-release-gate, build-binaries]",
        );
        assert!(validate_release_workflow(&missing_pypi_gate)
            .unwrap_err()
            .contains("validate-pypi-dists"));

        // Regression: (a) adding id-token: write to github-release
        let gh_release_id_token = release_yml
            .replace(
                "    permissions:\n      contents: write\n    steps:",
                "    permissions:\n      contents: write\n      id-token: write\n    steps:",
            )
            .replace(
                "    permissions:\r\n      contents: write\r\n    steps:",
                "    permissions:\r\n      contents: write\r\n      id-token: write\r\n    steps:",
            );
        assert!(validate_release_workflow(&gh_release_id_token)
            .unwrap_err()
            .contains("id-token"));

        // Regression: (b) removing attest-release from github-release needs
        let missing_attest_need = release_yml.replace(
            "needs: [verify-release-gate, build-binaries, validate-pypi-dists, attest-release]",
            "needs: [verify-release-gate, build-binaries, validate-pypi-dists]",
        );
        assert!(validate_release_workflow(&missing_attest_need)
            .unwrap_err()
            .contains("attest-release"));

        // Regression: (c) removing environment: from attest-release or github-release, or sharing env
        let attest_no_env = release_yml
            .replace(
                "    environment:\n      name: github-release-attest\n    permissions:\n      contents: read",
                "    permissions:\n      contents: read",
            )
            .replace(
                "    environment:\r\n      name: github-release-attest\r\n    permissions:\r\n      contents: read",
                "    permissions:\r\n      contents: read",
            );
        assert!(validate_release_workflow(&attest_no_env)
            .unwrap_err()
            .contains("`attest-release` must target `environment: github-release-attest`"));
        let shared_attest_env =
            release_yml.replace("name: github-release-attest", "name: github-release");
        assert!(validate_release_workflow(&shared_attest_env)
            .unwrap_err()
            .contains("github-release-attest"));
        let gh_release_no_env = release_yml
            .replace(
                "    environment:\n      name: github-release\n      url: https://github.com/Xpt0xZv/svol/releases\n",
                "",
            )
            .replace(
                "    environment:\r\n      name: github-release\r\n      url: https://github.com/Xpt0xZv/svol/releases\r\n",
                "",
            );
        assert!(validate_release_workflow(&gh_release_no_env)
            .unwrap_err()
            .contains("`github-release` must target `environment: github-release`"));

        // Regression: (d) removing fallback: none or hardening violations on taiki-e/install-action
        let missing_fallback_none = release_yml
            .replace("          fallback: none\n", "")
            .replace("          fallback: none\r\n", "");
        assert!(validate_release_workflow(&missing_fallback_none)
            .unwrap_err()
            .contains("fallback: none"));

        let second_install_no_fallback = format!(
            "{release_yml}\n      - name: Extra install\n        uses: taiki-e/install-action@501bf3595e5fdb7b77ce4ef5d2296dfecfe6602c\n        with:\n          tool: ripgrep\n"
        );
        assert!(validate_release_workflow(&second_install_no_fallback)
            .unwrap_err()
            .contains("fallback: none"));

        let dash_install_no_fallback = format!(
            "{release_yml}\n      - uses: taiki-e/install-action@501bf3595e5fdb7b77ce4ef5d2296dfecfe6602c\n        with:\n          tool: ripgrep\n"
        );
        assert!(validate_release_workflow(&dash_install_no_fallback)
            .unwrap_err()
            .contains("fallback: none"));

        let env_fallback_spoof = release_yml
            .replace(
                "        with:\n          tool: cargo-zigbuild\n          fallback: none",
                "        env:\n          fallback: none\n        with:\n          tool: cargo-zigbuild",
            )
            .replace(
                "        with:\r\n          tool: cargo-zigbuild\r\n          fallback: none",
                "        env:\r\n          fallback: none\r\n        with:\r\n          tool: cargo-zigbuild",
            );
        assert!(validate_release_workflow(&env_fallback_spoof)
            .unwrap_err()
            .contains("fallback: none"));

        let checksum_false =
            release_yml.replace("          checksum: true", "          checksum: false");
        assert!(validate_release_workflow(&checksum_false)
            .unwrap_err()
            .contains("checksum"));

        // F-369f88b6: dropping checksum: true from taiki-e/install-action must fail
        let missing_checksum_true = release_yml
            .replace("          checksum: true\n", "")
            .replace("          checksum: true\r\n", "");
        assert!(validate_release_workflow(&missing_checksum_true)
            .unwrap_err()
            .contains("checksum: true"));

        let dup_fallback = release_yml.replace(
            "          fallback: none",
            "          fallback: none\n          fallback: cargo-binstall",
        );
        assert!(validate_release_workflow(&dup_fallback)
            .unwrap_err()
            .contains("duplicate `fallback:`"));

        let flow_install_with = release_yml
            .replace(
                "        with:\n          tool: cargo-zigbuild\n          fallback: none\n          checksum: true",
                "        with: { tool: cargo-zigbuild, fallback: none, checksum: true }",
            )
            .replace(
                "        with:\r\n          tool: cargo-zigbuild\r\n          fallback: none\r\n          checksum: true",
                "        with: { tool: cargo-zigbuild, fallback: none, checksum: true }",
            );
        assert!(validate_release_workflow(&flow_install_with)
            .unwrap_err()
            .contains("non-block `with:`"));

        // F-1f333f0e: 6-space-indented job props with unhardened step, and unclosed `"none`
        let six_space_unhardened = format!(
            "{release_yml}\n  extra-job:\n      runs-on: ubuntu-latest\n      steps:\n        - uses: taiki-e/install-action@501bf3595e5fdb7b77ce4ef5d2296dfecfe6602c\n          with:\n            tool: ripgrep\n"
        );
        assert!(validate_release_workflow(&six_space_unhardened)
            .unwrap_err()
            .contains("fallback: none"));
        let unclosed_fallback_quote = release_yml.replace("fallback: none", "fallback: \"none");
        assert!(validate_release_workflow(&unclosed_fallback_quote)
            .unwrap_err()
            .contains("unclosed quoted"));

        // F-545133de: flow-style sequence item `- { uses: taiki-e/install-action@..., with: { checksum: false } }`
        let flow_install_seq_item = format!(
            "{release_yml}\n      - {{ uses: taiki-e/install-action@501bf3595e5fdb7b77ce4ef5d2296dfecfe6602c, with: {{ checksum: false }} }}\n"
        );
        assert!(
            validate_workflow_common("release.yml", &flow_install_seq_item)
                .unwrap_err()
                .contains("flow-style sequence item")
        );
        assert!(validate_install_action_steps(&flow_install_seq_item)
            .unwrap_err()
            .contains("flow-style sequence item"));

        // Regression: (e) missing outputs.sha256sums_digest or weakened digest verification
        let missing_attest_output = release_yml
            .replace(
                "    outputs:\n      sha256sums_digest: ${{ steps.checksums.outputs.sha256sums_digest }}\n",
                "",
            )
            .replace(
                "    outputs:\r\n      sha256sums_digest: ${{ steps.checksums.outputs.sha256sums_digest }}\r\n",
                "",
            );
        assert!(validate_release_workflow(&missing_attest_output)
            .unwrap_err()
            .contains("sha256sums_digest"));

        let dropped_gh_regex = release_yml.replace(
            "if [[ ! \"${EXPECTED_SUMS_DIGEST}\" =~ ^[0-9a-f]{64}$ ]]",
            "if [[ -z \"${EXPECTED_SUMS_DIGEST}\" ]]",
        );
        assert!(validate_release_workflow(&dropped_gh_regex)
            .unwrap_err()
            .contains("^[0-9a-f]{64}$"));

        let dropped_gh_cmp = release_yml.replace(
            "if [[ \"${actual_digest}\" != \"${EXPECTED_SUMS_DIGEST}\" ]]",
            "if [[ -z \"${actual_digest}\" ]]",
        );
        assert!(validate_release_workflow(&dropped_gh_cmp)
            .unwrap_err()
            .contains("actual_digest != EXPECTED_SUMS_DIGEST"));

        // F-2aa5250b / F-f15b51be: swapped step order, continue-on-error: true, and commented-out `!=`
        let attest_step_marker = "      - name: Attest SLSA Build Provenance\n";
        let attest_step_marker_crlf = "      - name: Attest SLSA Build Provenance\r\n";
        let swapped_attest = if let Some((head, rest)) = release_yml.split_once(attest_step_marker)
        {
            let gen_marker = "      - name: Generate SHA256SUMS\n";
            let (before_gen, from_gen) = head.split_once(gen_marker).unwrap();
            let gh_marker = "\n  github-release:\n";
            let (attest_step, after_attest) = rest.split_once(gh_marker).unwrap();
            format!(
                "{before_gen}{attest_step_marker}{attest_step}\n{gen_marker}{from_gen}{gh_marker}{after_attest}"
            )
        } else {
            let (head, rest) = release_yml.split_once(attest_step_marker_crlf).unwrap();
            let gen_marker = "      - name: Generate SHA256SUMS\r\n";
            let (before_gen, from_gen) = head.split_once(gen_marker).unwrap();
            let gh_marker = "\r\n  github-release:\r\n";
            let (attest_step, after_attest) = rest.split_once(gh_marker).unwrap();
            format!(
                "{before_gen}{attest_step_marker_crlf}{attest_step}\r\n{gen_marker}{from_gen}{gh_marker}{after_attest}"
            )
        };
        assert!(validate_release_workflow(&swapped_attest)
            .unwrap_err()
            .contains("must precede `actions/attest-build-provenance`"));

        let coe_true_step = release_yml
            .replace(
                "      - name: Generate SHA256SUMS\n        id: checksums",
                "      - name: Generate SHA256SUMS\n        continue-on-error: true\n        id: checksums",
            )
            .replace(
                "      - name: Generate SHA256SUMS\r\n        id: checksums",
                "      - name: Generate SHA256SUMS\r\n        continue-on-error: true\r\n        id: checksums",
            );
        assert!(validate_release_workflow(&coe_true_step)
            .unwrap_err()
            .contains("non-continue-on-error"));

        let coe_true_job = release_yml
            .replace(
                "  github-release:\n    name: Publish GitHub Release",
                "  github-release:\n    name: Publish GitHub Release\n    continue-on-error: true",
            )
            .replace(
                "  github-release:\r\n    name: Publish GitHub Release",
                "  github-release:\r\n    name: Publish GitHub Release\r\n    continue-on-error: true",
            );
        assert!(validate_release_workflow(&coe_true_job)
            .unwrap_err()
            .contains("continue-on-error"));

        let commented_gh_cmp = release_yml.replace(
            "if [[ \"${actual_digest}\" != \"${EXPECTED_SUMS_DIGEST}\" ]]; then",
            "# if [[ \"${actual_digest}\" != \"${EXPECTED_SUMS_DIGEST}\" ]]; then",
        );
        assert!(validate_release_workflow(&commented_gh_cmp)
            .unwrap_err()
            .contains("actual_digest != EXPECTED_SUMS_DIGEST"));

        // F-e064ecf7: dropping LICENSE-APACHE from 7z archive packaging line must fail
        let missing_zip_apache = release_yml.replace(
            "7z a -tzip \"../dist/${pkg_name}.zip\" svol.exe README.md LICENSE-MIT LICENSE-APACHE",
            "7z a -tzip \"../dist/${pkg_name}.zip\" svol.exe README.md LICENSE-MIT",
        );
        assert!(validate_release_workflow(&missing_zip_apache)
            .unwrap_err()
            .contains("LICENSE-APACHE"));

        // Regression: adding id-token: write to publish-crates-io
        let crates_io_id_token = release_yml.replace(
            "    environment:\n      name: crates-io\n      url: https://crates.io/crates/svol\n    permissions:\n      contents: read",
            "    environment:\n      name: crates-io\n      url: https://crates.io/crates/svol\n    permissions:\n      contents: read\n      id-token: write",
        ).replace(
            "    environment:\r\n      name: crates-io\r\n      url: https://crates.io/crates/svol\r\n    permissions:\r\n      contents: read",
            "    environment:\r\n      name: crates-io\r\n      url: https://crates.io/crates/svol\r\n    permissions:\r\n      contents: read\r\n      id-token: write",
        );
        assert!(validate_release_workflow(&crates_io_id_token)
            .unwrap_err()
            .contains("id-token"));

        // Regression: reverting ARM64 wheel runner to ubuntu-latest
        let wrong_arm_runner = release_yml.replace("os: ubuntu-24.04-arm", "os: ubuntu-latest");
        assert!(validate_release_workflow(&wrong_arm_runner)
            .unwrap_err()
            .contains("ubuntu-24.04-arm"));

        // Verify find_forbidden_build_rs skips .git, target, .venv*, fuzz/corpus, and fuzz/artifacts
        // using atomic fs::create_dir with nonce retry
        let tmp_guard = TempDirGuard::create_unique("svol_gov_walk");
        let tmp = tmp_guard.path();
        for skipped_dir in [
            ".git",
            "target",
            ".venv",
            ".venv-twine",
            "fuzz/corpus",
            "fuzz/artifacts",
        ] {
            let dir_path = tmp.join(skipped_dir);
            fs::create_dir_all(&dir_path).unwrap();
            fs::write(dir_path.join("build.rs"), b"fn main() {}\n").unwrap();
        }
        assert!(
            find_forbidden_build_rs(tmp).unwrap().is_empty(),
            "pruned directories must not report build.rs"
        );
        let live_fuzz_build = tmp.join("fuzz").join("build.rs");
        fs::write(&live_fuzz_build, b"fn main() {}\n").unwrap();
        assert_eq!(find_forbidden_build_rs(tmp).unwrap(), vec![live_fuzz_build]);

        // Live .github/dependabot.yml mutation checks
        let live_dep = fs::read_to_string(repo_root().join(".github/dependabot.yml")).unwrap();
        validate_dependabot_config(&live_dep).expect("live .github/dependabot.yml valid");
        let live_dep_weak_cooldown = live_dep.replace("default-days: 3", "default-days: 2");
        assert!(validate_dependabot_config(&live_dep_weak_cooldown)
            .unwrap_err()
            .contains("cooldown.default-days"));
        let live_dep_no_wildcard = live_dep.replace("- \"*\"", "- \"actions/*\"");
        assert!(validate_dependabot_config(&live_dep_no_wildcard)
            .unwrap_err()
            .contains("patterns"));
    }

    // SECURITY.md regressions
    let valid_sec = "\
| `0.1.x` | Yes |\n\
- Package publishing to PyPI (`pypa/gh-action-pypi-publish`) uses secretless OIDC Trusted Publishing.\n\
- Package publishing to `crates.io` (`cargo publish --locked`) is restricted to the protected `crates-io` GitHub environment (`permissions: contents: read`) using an environment-scoped `CARGO_REGISTRY_TOKEN` secret.\n";
    validate_security_policy(valid_sec, "0.1.0").expect("valid SECURITY.md fixture");

    let sec_false_action = format!("{valid_sec}\nUses `rust-lang/crates-io-auth-action`.\n");
    assert!(validate_security_policy(&sec_false_action, "0.1.0")
        .unwrap_err()
        .contains("crates-io-auth-action"));

    let sec_false_oidc =
        "- Package publishing to PyPI and `crates.io` uses secretless OIDC Trusted Publishing in `crates-io` (`contents: read`, `CARGO_REGISTRY_TOKEN`, `cargo publish --locked`).\n| `0.1.x` | Yes |\n";
    assert!(validate_security_policy(sec_false_oidc, "0.1.0")
        .unwrap_err()
        .contains("OIDC/Trusted Publishing"));

    // Dependabot (.github/dependabot.yml) governance positive & adversarial negative tests
    let valid_dependabot = concat!(
        "# Dependabot v2 configuration\r\n",
        "version: 2 # schema version\r\n",
        "updates:\r\n",
        "  - package-ecosystem: \"github-actions\"\r\n",
        "    directory: \"/\"\r\n",
        "    schedule:\r\n",
        "      interval: \"weekly\"\r\n",
        "    open-pull-requests-limit: 5\r\n",
        "    commit-message:\r\n",
        "      prefix: \"ci(deps)\"\r\n",
        "    cooldown:\r\n",
        "      default-days: 3\r\n",
        "    groups:\r\n",
        "      github-actions:\r\n",
        "        patterns:\r\n",
        "          - \"*\"\r\n",
        "\r\n",
        "  - package-ecosystem: \"cargo\"\r\n",
        "    directory: \"/\"\r\n",
        "    schedule:\r\n",
        "      interval: \"weekly\"\r\n",
        "    open-pull-requests-limit: 5\r\n",
        "    commit-message:\r\n",
        "      prefix: \"chore(deps)\"\r\n",
        "    cooldown:\r\n",
        "      default-days: 3\r\n",
        "    groups:\r\n",
        "      cargo-dependencies:\r\n",
        "        patterns:\r\n",
        "          - \"*\"\r\n",
    );
    validate_dependabot_config(valid_dependabot).expect("baseline dependabot fixture valid");

    // Reversed ecosystem order, single-quoted scalars, inline `patterns: ['*']`, and default-days > 3 valid
    let alt_valid_dependabot = r#"version: 2
updates:
  - package-ecosystem: 'cargo'
    directory: '/'
    schedule:
      interval: weekly
    cooldown:
      default-days: 7
    groups:
      all-cargo:
        patterns: ['*']
  - directory: /
    package-ecosystem: github-actions
    schedule:
      interval: 'weekly'
    cooldown:
      default-days: 5
    groups:
      all-gha:
        patterns:
          - '*'
"#;
    validate_dependabot_config(alt_valid_dependabot)
        .expect("reordered/single-quoted/flow-list dependabot fixture valid");

    // 1. Reject `pip` ecosystem (replacing `cargo` OR appended alongside `github-actions` + `cargo`)
    let dep_pip_replace = valid_dependabot.replace("\"cargo\"", "\"pip\"");
    assert!(validate_dependabot_config(&dep_pip_replace)
        .unwrap_err()
        .contains("disallowed `package-ecosystem: pip`"));
    let dep_pip_extra = format!(
        "{valid_dependabot}\n  - package-ecosystem: \"pip\"\n    directory: \"/\"\n    schedule:\n      interval: \"weekly\"\n    cooldown:\n      default-days: 3\n    groups:\n      pip-deps:\n        patterns:\n          - \"*\"\n"
    );
    assert!(validate_dependabot_config(&dep_pip_extra)
        .unwrap_err()
        .contains("disallowed `package-ecosystem: pip`"));

    // 2. Reject unknown ecosystems (`npm`, `docker`, `gomod`) and quoted-key smuggling
    for unknown_eco in ["npm", "docker", "gomod"] {
        let mutated = valid_dependabot.replace("\"cargo\"", &format!("\"{unknown_eco}\""));
        assert!(
            validate_dependabot_config(&mutated)
                .unwrap_err()
                .contains(&format!("disallowed `package-ecosystem: {unknown_eco}`")),
            "failed to reject unknown ecosystem `{unknown_eco}`"
        );
    }
    let dep_quoted_key_pip = valid_dependabot.replace(
        "- package-ecosystem: \"cargo\"",
        "- 'package-ecosystem': 'pip'",
    );
    assert!(validate_dependabot_config(&dep_quoted_key_pip)
        .unwrap_err()
        .contains("disallowed `package-ecosystem: pip`"));

    // 3. Reject duplicate ecosystems (duplicate `cargo` replacing `github-actions` or 3 entries)
    let dep_dup_only = valid_dependabot.replace("\"github-actions\"", "\"cargo\"");
    assert!(validate_dependabot_config(&dep_dup_only)
        .unwrap_err()
        .contains("duplicate `package-ecosystem: cargo`"));
    let dep_dup_third = format!(
        "{valid_dependabot}\n  - package-ecosystem: \"cargo\"\n    directory: \"/\"\n    schedule:\n      interval: \"weekly\"\n    cooldown:\n      default-days: 3\n    groups:\n      extra:\n        patterns:\n          - \"*\"\n"
    );
    assert!(validate_dependabot_config(&dep_dup_third)
        .unwrap_err()
        .contains("duplicate `package-ecosystem: cargo`"));

    // 4. Reject missing `github-actions` or missing `cargo`
    let cargo_idx = valid_dependabot
        .find("  - package-ecosystem: \"cargo\"")
        .unwrap();
    let only_gha = &valid_dependabot[..cargo_idx];
    assert!(validate_dependabot_config(only_gha)
        .unwrap_err()
        .contains("missing required `package-ecosystem: cargo`"));
    let only_cargo = format!("version: 2\nupdates:\n{}", &valid_dependabot[cargo_idx..]);
    assert!(validate_dependabot_config(&only_cargo)
        .unwrap_err()
        .contains("missing required `package-ecosystem: github-actions`"));

    // 5. Reject missing or wrong `version`
    assert!(
        validate_dependabot_config(&valid_dependabot.replace("version: 2", "version: 1"))
            .unwrap_err()
            .contains("version")
    );
    assert!(
        validate_dependabot_config(&valid_dependabot.replace("version: 2", "version: \"2\""))
            .unwrap_err()
            .contains("version")
    );
    assert!(validate_dependabot_config(
        &valid_dependabot.replace("version: 2 # schema version\r\n", "")
    )
    .unwrap_err()
    .contains("missing top-level `version: 2`"));

    // 6. Reject wrong/missing `directory` or `schedule.interval`
    assert!(validate_dependabot_config(&valid_dependabot.replacen(
        "directory: \"/\"",
        "directory: \"/sub\"",
        1
    ))
    .unwrap_err()
    .contains("directory"));
    assert!(validate_dependabot_config(&valid_dependabot.replacen(
        "directory: \"/\"",
        "directories: [\"/\"]",
        1
    ))
    .unwrap_err()
    .contains("directories"));
    assert!(validate_dependabot_config(&valid_dependabot.replacen(
        "interval: \"weekly\"",
        "interval: \"daily\"",
        1
    ))
    .unwrap_err()
    .contains("schedule.interval"));

    // 7. Reject missing or weak `cooldown.default-days` (< 3, negative, commented out, semver override, exclude)
    for bad_days in ["2", "1", "0", "-1", "\"3\""] {
        let mutated =
            valid_dependabot.replacen("default-days: 3", &format!("default-days: {bad_days}"), 1);
        assert!(
            validate_dependabot_config(&mutated)
                .unwrap_err()
                .contains("cooldown.default-days"),
            "failed to reject default-days: {bad_days}"
        );
    }
    let no_cooldown =
        valid_dependabot.replacen("    cooldown:\r\n      default-days: 3\r\n", "", 1);
    assert!(validate_dependabot_config(&no_cooldown)
        .unwrap_err()
        .contains("missing `cooldown.default-days`"));
    let commented_cooldown =
        valid_dependabot.replacen("default-days: 3", "default-days: 2 # default-days: 3", 1);
    assert!(validate_dependabot_config(&commented_cooldown)
        .unwrap_err()
        .contains("cooldown.default-days"));
    let weak_semver_patch = valid_dependabot.replacen(
        "      default-days: 3\r\n",
        "      default-days: 3\r\n      semver-patch-days: 1\r\n",
        1,
    );
    assert!(validate_dependabot_config(&weak_semver_patch)
        .unwrap_err()
        .contains("semver-patch-days"));
    let cooldown_exclude = valid_dependabot.replacen(
        "      default-days: 3\r\n",
        "      default-days: 3\r\n      exclude: [\"*\"]\r\n",
        1,
    );
    assert!(validate_dependabot_config(&cooldown_exclude)
        .unwrap_err()
        .contains("cooldown.exclude"));

    // 8. Reject missing `groups`, missing `patterns`, missing `"*"`, unquoted `*` alias, or `exclude-patterns: ["*"]`
    let no_groups = valid_dependabot.replacen(
        "    groups:\r\n      github-actions:\r\n        patterns:\r\n          - \"*\"\r\n",
        "",
        1,
    );
    assert!(validate_dependabot_config(&no_groups)
        .unwrap_err()
        .contains("groups"));
    let narrow_pattern = valid_dependabot.replacen("- \"*\"", "- \"serde*\"", 1);
    assert!(validate_dependabot_config(&narrow_pattern)
        .unwrap_err()
        .contains("patterns"));
    let empty_flow_patterns =
        valid_dependabot.replacen("patterns:\r\n          - \"*\"", "patterns: []", 1);
    assert!(validate_dependabot_config(&empty_flow_patterns)
        .unwrap_err()
        .contains("must not be empty"));
    let commented_wildcard = valid_dependabot.replacen("- \"*\"", "- \"actions/*\" # - \"*\"", 1);
    assert!(validate_dependabot_config(&commented_wildcard)
        .unwrap_err()
        .contains("patterns"));
    let unquoted_alias_star = valid_dependabot.replacen("- \"*\"", "- *", 1);
    assert!(validate_dependabot_config(&unquoted_alias_star)
        .unwrap_err()
        .contains("unquoted `*`"));
    let neutralized_group = valid_dependabot.replacen(
        "          - \"*\"\r\n",
        "          - \"*\"\r\n        exclude-patterns:\r\n          - \"*\"\r\n",
        1,
    );
    assert!(validate_dependabot_config(&neutralized_group)
        .unwrap_err()
        .contains("exclude-patterns"));

    // 9. Reject disabled PR limit (`open-pull-requests-limit: 0`), `insecure-external-code-execution: allow`, tabs, & duplicate keys
    let zero_pr_limit = valid_dependabot.replacen(
        "open-pull-requests-limit: 5",
        "open-pull-requests-limit: 0",
        1,
    );
    assert!(validate_dependabot_config(&zero_pr_limit)
        .unwrap_err()
        .contains("open-pull-requests-limit"));
    let insecure_exec = valid_dependabot.replacen(
        "    directory: \"/\"\r\n",
        "    directory: \"/\"\r\n    insecure-external-code-execution: \"allow\"\r\n",
        1,
    );
    assert!(validate_dependabot_config(&insecure_exec)
        .unwrap_err()
        .contains("insecure-external-code-execution"));
    let tab_indented =
        valid_dependabot.replacen("  - package-ecosystem:", "\t- package-ecosystem:", 1);
    assert!(validate_dependabot_config(&tab_indented)
        .unwrap_err()
        .contains("tab indentation"));
    let duplicate_dir_key = valid_dependabot.replacen(
        "    directory: \"/\"\r\n",
        "    directory: \"/\"\r\n    directory: \"/other\"\r\n",
        1,
    );
    assert!(validate_dependabot_config(&duplicate_dir_key)
        .unwrap_err()
        .contains("duplicate `directory`"));
}
