//! WP0 differential parity suite (ADR-0001 s6).
//!
//! Pins the CURRENT observable behaviour of `format_xml*`, `lint_xml*` and the `svol`
//! CLI before the v0.1.1 hot-path work (WP1-WP5). Every later work package must keep
//! this file green without edits to the expected values.
//!
//! * The future `check_xml` does not exist yet; the check invariant is expressed through
//!   [`check_oracle`], which WP2 swaps for `check_xml` (single call site).
//! * All fixtures are deterministic (fixed-seed xorshift64); no clocks, no sleeps.
//! * Sizes are scaled down under `cfg!(miri)`; process spawning is gated by
//!   `#[cfg(not(miri))]`.

use std::collections::BTreeSet;

use svol::{
    format_xml, format_xml_with_scratch, lint_xml, lint_xml_with_scratch, Config, EngineScratch,
    XmlError, XmlErrorKind, MAX_DEPTH,
};

// ---------------------------------------------------------------------------------------
// Deterministic helpers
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

/// `full` normally, `miri` when running under Miri.
fn scale(full: usize, miri: usize) -> usize {
    if cfg!(miri) {
        miri
    } else {
        full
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

fn messy_ws(rng: &mut Rng, messy: bool, out: &mut String) {
    if !messy {
        return;
    }
    match rng.below(5) {
        0 => {}
        1 => out.push(' '),
        2 => out.push_str("\n\n   "),
        3 => out.push_str("\r\n\t"),
        _ => out.push('\n'),
    }
}

/// ADR s5 `catalog` fixture (element-heavy, mixed content, comments, CDATA, PIs).
fn catalog(target: usize, messy: bool, seed: u64) -> Vec<u8> {
    let mut rng = Rng::new(seed);
    let mut s = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    messy_ws(&mut rng, messy, &mut s);
    s.push_str("<catalog xmlns=\"urn:svol:catalog\" xmlns:x=\"urn:svol:x\">");
    let mut n = 0usize;
    while s.len() < target {
        messy_ws(&mut rng, messy, &mut s);
        s.push_str(&format!(
            "<book id=\"bk{n}\" genre=\"{}\" x:rank=\"{}\" lang=\"en\">",
            WORDS[rng.below(WORDS.len())],
            rng.below(1000)
        ));
        messy_ws(&mut rng, messy, &mut s);
        s.push_str("<author>");
        words(&mut rng, WORDS, 2, &mut s);
        s.push_str("</author>");
        messy_ws(&mut rng, messy, &mut s);
        s.push_str("<title>");
        words(&mut rng, WORDS, 4, &mut s);
        s.push_str("</title>");
        messy_ws(&mut rng, messy, &mut s);
        s.push_str(&format!(
            "<price>{}.{:02}</price>",
            rng.below(100),
            rng.below(100)
        ));
        messy_ws(&mut rng, messy, &mut s);
        s.push_str("<description>");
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
        messy_ws(&mut rng, messy, &mut s);
        s.push_str("</book>");
        n += 1;
    }
    messy_ws(&mut rng, messy, &mut s);
    s.push_str("</catalog>");
    if !messy {
        s.push('\n');
    }
    s.into_bytes()
}

/// ADR s5 `utf8_entity` fixture (multi-byte text, built-in and numeric references).
fn utf8_entity(target: usize, messy: bool, seed: u64) -> Vec<u8> {
    let mut rng = Rng::new(seed);
    let mut s = String::from("<doc>");
    while s.len() < target {
        messy_ws(&mut rng, messy, &mut s);
        s.push_str("<row label=\"");
        words(&mut rng, UTF8_WORDS, 2, &mut s);
        s.push_str(" &lt;&amp;&quot;&#233;&#x1F600;\" n=\"&apos;x&apos;\">");
        words(&mut rng, UTF8_WORDS, 6, &mut s);
        s.push_str(" &amp; &lt;tag&gt; &#x65E5;&#26412; ");
        words(&mut rng, UTF8_WORDS, 3, &mut s);
        s.push_str("</row>");
    }
    messy_ws(&mut rng, messy, &mut s);
    s.push_str("</doc>");
    if !messy {
        s.push('\n');
    }
    s.into_bytes()
}

/// ADR s5 `namespace_heavy` fixture (prefix churn, nested rebinding, many `xmlns`).
fn namespace_heavy(target: usize, messy: bool, seed: u64) -> Vec<u8> {
    let mut rng = Rng::new(seed);
    let mut s = String::from("<root xmlns=\"urn:ns:default\"");
    for i in 0..8 {
        s.push_str(&format!(" xmlns:n{i}=\"urn:ns:{i}\""));
    }
    s.push('>');
    let mut k = 0usize;
    while s.len() < target {
        messy_ws(&mut rng, messy, &mut s);
        let p = rng.below(8);
        let q = rng.below(8);
        s.push_str(&format!(
            "<n{p}:item xmlns:l{k}=\"urn:loc:{k}\" l{k}:v=\"1\" n{q}:w=\"2\" id=\"i{k}\">"
        ));
        messy_ws(&mut rng, messy, &mut s);
        s.push_str(&format!(
            "<l{k}:leaf xmlns=\"urn:ns:rebound{}\" n{q}:z=\"{}\">",
            k % 5,
            rng.below(100)
        ));
        words(&mut rng, WORDS, 3, &mut s);
        s.push_str(&format!("</l{k}:leaf>"));
        messy_ws(&mut rng, messy, &mut s);
        s.push_str(&format!("</n{p}:item>"));
        k += 1;
    }
    messy_ws(&mut rng, messy, &mut s);
    s.push_str("</root>");
    if !messy {
        s.push('\n');
    }
    s.into_bytes()
}

/// ADR s5 `deep_256` fixture: chains of 256 nested elements carrying attribute payload so
/// the formatted output expands (indent) without exceeding the 256 MiB output cap at 50 MiB.
fn deep_256(target: usize, messy: bool, seed: u64) -> Vec<u8> {
    let mut rng = Rng::new(seed);
    let mut s = String::from("<root>");
    let mut pad = String::new();
    words(&mut rng, WORDS, 30, &mut pad);
    let mut chain = 0usize;
    while s.len() < target {
        for d in 0..256 {
            s.push_str(&format!("<e{} a=\"{pad}\">", d % 10));
            if messy && d % 64 == 0 {
                s.push('\n');
            }
        }
        s.push_str(&format!("<leaf>chain {chain}</leaf>"));
        for d in (0..256).rev() {
            s.push_str(&format!("</e{}>", d % 10));
        }
        chain += 1;
    }
    s.push_str("</root>");
    if !messy {
        s.push('\n');
    }
    s.into_bytes()
}

/// Small deterministic corpus of valid documents: `(name, bytes)`.
fn fixtures(target: usize) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = Vec::new();
    for (i, messy) in [true, false].into_iter().enumerate() {
        let tag = if messy { "messy" } else { "pretty" };
        let seed = 0x9E37_79B9_7F4A_7C15 ^ (i as u64);
        v.push((format!("catalog/{tag}"), catalog(target, messy, seed)));
        v.push((
            format!("utf8_entity/{tag}"),
            utf8_entity(target, messy, seed),
        ));
        v.push((
            format!("namespace_heavy/{tag}"),
            namespace_heavy(target, messy, seed),
        ));
        v.push((format!("deep_256/{tag}"), deep_256(target, messy, seed)));
    }
    v
}

fn configs() -> Vec<(&'static str, Config)> {
    vec![
        ("default", Config::default()),
        (
            "sort",
            Config {
                sort_attributes: true,
                ..Config::default()
            },
        ),
        (
            "tabs",
            Config {
                use_tabs: true,
                ..Config::default()
            },
        ),
        (
            "indent4_lw40",
            Config {
                indent_width: 4,
                line_width: 40,
                ..Config::default()
            },
        ),
        (
            "indent0_lw20_sort",
            Config {
                indent_width: 0,
                line_width: 20,
                sort_attributes: true,
                ..Config::default()
            },
        ),
        (
            "strict",
            Config {
                disallow_doctype: true,
                ..Config::default()
            },
        ),
    ]
}

/// Check invariant oracle: `Ok(true)` iff `x` is well-formed AND already byte-identical to
/// its formatted form. **WP2 swaps this body for `svol::check_xml(x, c)`.**
fn check_oracle(x: &[u8], c: &Config) -> Result<bool, Vec<XmlError>> {
    format_xml(x, c).map(|o| o == x)
}

/// Compact, stable rendering of diagnostics: `CODE@line:col:byte_offset`.
fn render(errs: &[XmlError]) -> Vec<String> {
    errs.iter()
        .map(|e| format!("{}@{}:{}:{}", e.code(), e.line, e.column, e.byte_offset))
        .collect()
}

fn nest(n: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(n * 7);
    for _ in 0..n {
        v.extend_from_slice(b"<a>");
    }
    for _ in 0..n {
        v.extend_from_slice(b"</a>");
    }
    v
}

// ---------------------------------------------------------------------------------------
// 1. Idempotency + check invariant on valid fixtures x configs
// ---------------------------------------------------------------------------------------

#[test]
fn fmt_idempotent_and_check_invariant_on_fixtures() {
    let target = scale(96 * 1024, 3 * 1024);
    for (name, x) in fixtures(target) {
        for (cname, cfg) in configs() {
            let ctx = format!("{name} [{cname}]");
            assert!(
                lint_xml(&x, &cfg).is_empty(),
                "{ctx}: fixture must lint clean"
            );
            let o1 = format_xml(&x, &cfg).unwrap_or_else(|e| panic!("{ctx}: {:?}", render(&e)));
            assert!(
                std::str::from_utf8(&o1).is_ok(),
                "{ctx}: output must be UTF-8"
            );
            assert_eq!(o1.last(), Some(&b'\n'), "{ctx}: output ends with LF");
            let o2 = format_xml(&o1, &cfg).unwrap_or_else(|e| panic!("{ctx}: {:?}", render(&e)));
            assert!(o1 == o2, "{ctx}: fmt(fmt(x)) != fmt(x)");
            assert!(
                lint_xml(&o1, &cfg).is_empty(),
                "{ctx}: formatted output must lint clean"
            );
            // Check invariant.
            assert_eq!(
                check_oracle(&o1, &cfg).ok(),
                Some(true),
                "{ctx}: check(fmt(x))"
            );
            assert_eq!(
                check_oracle(&x, &cfg).ok(),
                Some(x == o1),
                "{ctx}: check(x) == (x == fmt(x))"
            );
            if name.ends_with("/messy") {
                assert!(x != o1, "{ctx}: messy fixture must be reformatted");
            }
        }
    }
}

// ---------------------------------------------------------------------------------------
// 2. Adversarial snapshot table (current behaviour, observed by running the suite)
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Expect {
    /// Formats cleanly; `check` result (`true` == already formatted).
    Ok { already_formatted: bool },
    /// Fails; exact `CODE@line:col:offset` list.
    Err(&'static [&'static str]),
}

struct Case {
    name: String,
    input: Vec<u8>,
    config: Config,
    expect: Expect,
}

fn case(name: &str, input: &[u8], expect: Expect) -> Case {
    Case {
        name: name.to_string(),
        input: input.to_vec(),
        config: Config::default(),
        expect,
    }
}

fn ok(already_formatted: bool) -> Expect {
    Expect::Ok { already_formatted }
}

fn snapshot_cases() -> Vec<Case> {
    let mut v = vec![
        // Degenerate / structure
        case("empty", b"", Expect::Err(&["E030_MISSING_ROOT_ELEMENT@1:1:0"])),
        case("ws_only", b"  \n", Expect::Err(&["E030_MISSING_ROOT_ELEMENT@2:1:3"])),
        case(
            "only_comment",
            b"<!-- x -->",
            Expect::Err(&["E030_MISSING_ROOT_ELEMENT@1:11:10"]),
        ),
        case("two_roots", b"<a/><b/>", Expect::Err(&["E031_MULTIPLE_ROOT_ELEMENTS@1:5:4"])),
        case("text_outside", b"x<a/>", Expect::Err(&["E032_CONTENT_OUTSIDE_ROOT@1:1:0"])),
        case("mismatch", b"<a><b></a>", Expect::Err(&["E028_MISMATCHED_CLOSING_TAG@1:7:6"])),
        case("dup_attr", b"<a b=\"1\" b=\"2\"/>", Expect::Err(&["E024_DUPLICATE_ATTRIBUTE@1:10:9"])),
        case("lt_in_attr", b"<a b=\"<\"/>", Expect::Err(&["E033_UNESCAPED_LT_IN_ATTRIBUTE@1:7:6"])),
        case("xml_space_bogus", b"<a xml:space=\"bogus\"/>", Expect::Err(&["E034_INVALID_XML_SPACE@1:15:14"])),
        case("xmlns_xml_prefix", b"<a xmlns:xml=\"urn:x\"/>", Expect::Err(&["E027_INVALID_NAMESPACE_DECL@1:4:3"])),
        case("xmlns_empty_prefixed", b"<a xmlns:p=\"\"/>", Expect::Err(&["E027_INVALID_NAMESPACE_DECL@1:4:3"])),
        case("pi_xml_misplaced", b"<a><?xml x?></a>", Expect::Err(&["E007_MISPLACED_XML_DECL@1:4:3"])),
        // Invalid UTF-8 everywhere
        case("utf8_bad_text", b"<a>\xFF</a>", Expect::Err(&["E005_INVALID_UTF8@1:4:3"])),
        case("utf8_bad_attr", b"<a b=\"\xFF\"/>", Expect::Err(&["E005_INVALID_UTF8@1:7:6"])),
        case("utf8_bad_comment", b"<a><!-- \xC0\x80 --></a>", Expect::Err(&["E005_INVALID_UTF8@1:9:8"])),
        case("utf8_bad_name", b"<a\xFF/>", Expect::Err(&["E005_INVALID_UTF8@1:3:2"])),
        case("utf8_truncated_eof", b"<a>\xE2\x82", Expect::Err(&["E005_INVALID_UTF8@1:4:3"])),
        case("utf8_surrogate", b"<a>\xED\xA0\x80</a>", Expect::Err(&["E005_INVALID_UTF8@1:4:3"])),
        case("utf8_bad_after_root", b"<a/>\xFF", Expect::Err(&["E005_INVALID_UTF8@1:5:4"])),
        // BOMs and encodings
        case("bom8", b"\xEF\xBB\xBF<a/>", ok(false)),
        case("bom8_decl", b"\xEF\xBB\xBF<?xml version=\"1.0\"?>\n<a/>\n", ok(false)),
        case("bom8_twice", b"\xEF\xBB\xBF\xEF\xBB\xBF<a/>", Expect::Err(&["E032_CONTENT_OUTSIDE_ROOT@1:2:3"])),
        case("bom16le", b"\xFF\xFE<\0a\0/\0>\0", Expect::Err(&["E004_UNSUPPORTED_ENCODING@1:1:0"])),
        case("bom16be", b"\xFE\xFF\0<\0a\0/\0>", Expect::Err(&["E004_UNSUPPORTED_ENCODING@1:1:0"])),
        case("bom32le", b"\xFF\xFE\0\0<\0\0\0a\0\0\0/\0\0\0>\0\0\0", Expect::Err(&["E004_UNSUPPORTED_ENCODING@1:1:0"])),
        case("bom32be", b"\0\0\xFE\xFF\0\0\0<\0\0\0a\0\0\0/\0\0\0>", Expect::Err(&["E004_UNSUPPORTED_ENCODING@1:1:0"])),
        case("utf16_without_bom", b"<\0a\0/\0>\0", Expect::Err(&["E015_INVALID_NAME@1:2:1"])),
        case("decl_encoding_utf16", b"<?xml version=\"1.0\" encoding=\"UTF-16\"?><a/>", Expect::Err(&["E004_UNSUPPORTED_ENCODING@1:31:30"])),
        // DOCTYPE / entities
        case("doctype_system", b"<!DOCTYPE a SYSTEM \"x.dtd\"><a/>", Expect::Err(&["E011_EXTERNAL_ENTITY_DISALLOWED@1:13:12"])),
        case("doctype_public", b"<!DOCTYPE a PUBLIC \"-//X\" \"x.dtd\"><a/>", Expect::Err(&["E011_EXTERNAL_ENTITY_DISALLOWED@1:13:12"])),
        case("doctype_internal_ok", b"<!DOCTYPE a [<!ELEMENT a (#PCDATA)>]><a>x</a>\n", ok(false)),
        case("entity_system_internal_subset", b"<!DOCTYPE a [<!ENTITY x SYSTEM \"f\">]><a/>", Expect::Err(&["E011_EXTERNAL_ENTITY_DISALLOWED@1:14:13"])),
        case("pe_ref_in_dtd", b"<!DOCTYPE a [ %pe; ]><a/>", Expect::Err(&["E011_EXTERNAL_ENTITY_DISALLOWED@1:15:14"])),
        case("pe_decl_then_ref", b"<!DOCTYPE a [ <!ENTITY % pe \"x\"> %pe; ]><a/>", Expect::Err(&["E011_EXTERNAL_ENTITY_DISALLOWED@1:24:23"])),
        case("pe_ref_in_content_is_text", b"<a>%pe;</a>", ok(false)),
        case("pe_ref_in_attr_is_text", b"<a b=\"%pe;\"/>", ok(false)),
        case("lol9_without_dtd", b"<a>&lol9;</a>", Expect::Err(&["E012_CUSTOM_ENTITY_DISALLOWED@1:4:3"])),
        case(
            "lol_chain_with_dtd",
            b"<!DOCTYPE lolz [<!ENTITY lol \"lol\"><!ENTITY lol1 \"&lol;&lol;\">]><lolz>&lol1;</lolz>",
            Expect::Err(&["E012_CUSTOM_ENTITY_DISALLOWED@1:71:70"]),
        ),
        // Character data / references
        case("charref_nul_text", b"<a>&#0;</a>", Expect::Err(&["E018_INVALID_CHAR_REF@1:4:3"])),
        case("charref_nul_attr", b"<a b=\"&#0;\"/>", Expect::Err(&["E018_INVALID_CHAR_REF@1:7:6"])),
        case("charref_too_big", b"<a>&#x110000;</a>", Expect::Err(&["E018_INVALID_CHAR_REF@1:4:3"])),
        case("raw_nul_text", b"<a>\0</a>", Expect::Err(&["E017_INVALID_CHAR@1:4:3"])),
        case("cdata_end_in_text", b"<a>]]></a>", Expect::Err(&["E023_CDATA_END_IN_TEXT@1:4:3"])),
        case("cdata_end_in_attr_is_ok", b"<a b=\"]]>\"/>", ok(false)),
        case("cdata_ok", b"<a><![CDATA[x]]></a>", ok(false)),
        case("cdata_unterminated", b"<a><![CDATA[x</a>", Expect::Err(&["E013_UNEXPECTED_EOF@1:4:3"])),
        // Trailing newline handling
        case("no_trailing_newline", b"<a>x</a>", ok(false)),
        case("single_trailing_newline", b"<a>x</a>\n", ok(true)),
        case("double_trailing_newline", b"<a>x</a>\n\n", ok(false)),
        case("crlf_document", b"<a>\r\n<b/>\r\n</a>\r\n", ok(false)),
        case("xml_decl_formatted", b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<a/>\n", ok(true)),
        case("comment_pi_after_root", b"<a/><!-- c -->\n<?pi x?>\n", ok(false)),
        // Depth boundary (MAX_DEPTH == 512)
        case("depth_511", &nest(MAX_DEPTH - 1), ok(false)),
        case("depth_512", &nest(MAX_DEPTH), ok(false)),
        case("depth_513", &nest(MAX_DEPTH + 1), Expect::Err(&["E003_MAX_DEPTH_EXCEEDED@1:1537:1536"])),
    ];
    // Config-driven limits.
    let mut c = case(
        "input_limit_4",
        b"<a>x</a>\n",
        Expect::Err(&["E001_INPUT_TOO_LARGE@1:1:0"]),
    );
    c.config.max_input_bytes = 4;
    v.push(c);
    let mut c = case(
        "strict_doctype",
        b"<!DOCTYPE a><a/>",
        Expect::Err(&["E009_DISALLOWED_DOCTYPE@1:1:0"]),
    );
    c.config.disallow_doctype = true;
    v.push(c);
    let mut c = case(
        "custom_max_depth_2",
        &nest(3),
        Expect::Err(&["E003_MAX_DEPTH_EXCEEDED@1:7:6"]),
    );
    c.config.max_depth = 2;
    v.push(c);
    v
}

#[test]
fn adversarial_snapshot_table() {
    let mut failures = Vec::new();
    for c in snapshot_cases() {
        let lint = render(&lint_xml(&c.input, &c.config));
        let fmt = format_xml(&c.input, &c.config);
        let matches = match (&fmt, &c.expect) {
            (Ok(o), Expect::Ok { already_formatted }) => (o == &c.input) == *already_formatted,
            (Err(e), Expect::Err(want)) => render(e)
                .iter()
                .map(String::as_str)
                .eq(want.iter().copied()),
            _ => false,
        };
        if !matches {
            let got = fmt.as_ref().map(|o| o == &c.input).map_err(|e| render(e));
            failures.push(format!(
                "{}: expected {:?}, got {:?}",
                c.name, c.expect, got
            ));
        }
        // lint and format must agree (diagnostics are produced by the same engine).
        match &fmt {
            Ok(_) => {
                if !lint.is_empty() {
                    failures.push(format!("{}: fmt OK but lint reported {lint:?}", c.name));
                }
            }
            Err(e) => {
                if render(e) != lint {
                    failures.push(format!("{}: lint {lint:?} != fmt {:?}", c.name, render(e)));
                }
            }
        }
        // check oracle agrees with fmt.
        let chk = check_oracle(&c.input, &c.config);
        match (&fmt, &chk) {
            (Ok(o), Ok(b)) => assert_eq!(*b, o == &c.input, "{}", c.name),
            (Err(a), Err(b)) => assert_eq!(a, b, "{}", c.name),
            _ => failures.push(format!("{}: check/fmt disagree", c.name)),
        }
    }
    assert!(
        failures.is_empty(),
        "snapshot drift:\n{}",
        failures.join("\n")
    );
}

#[test]
fn golden_outputs_for_edge_documents() {
    let cfg = Config::default();
    let g = |input: &[u8]| String::from_utf8(format_xml(input, &cfg).unwrap()).unwrap();
    // BOM is stripped from output; missing trailing newline is added; CRLF is normalised.
    assert_eq!(g(b"\xEF\xBB\xBF<a/>"), "<a/>\n");
    assert_eq!(g(b"<a>x</a>"), "<a>x</a>\n");
    assert_eq!(g(b"<a>x</a>\n\n"), "<a>x</a>\n");
    assert_eq!(g(b"<a b=\"]]>\"/>"), "<a b=\"]]>\"/>\n");
    assert_eq!(g(b"<a>%pe;</a>"), "<a>%pe;</a>\n");
    assert_eq!(g(b"<a><![CDATA[x]]></a>"), "<a><![CDATA[x]]></a>\n");
    assert_eq!(
        g(b"<a>\r\n<b/>\r\n</a>\r\n"),
        "<a>\n  <b/>\n</a>\n",
        "CRLF input is normalised to LF"
    );
}

// ---------------------------------------------------------------------------------------
// 3. E002 (`max_output_bytes`) boundary behaviour
// ---------------------------------------------------------------------------------------

#[test]
fn output_limit_boundary_is_exact() {
    // `<a>x</a>\n` formats to exactly 9 bytes.
    for (input, len) in [(&b"<a>x</a>\n"[..], 9usize), (&b"<a>x</a>"[..], 9)] {
        let ok = Config {
            max_output_bytes: len,
            ..Config::default()
        };
        assert_eq!(format_xml(input, &ok).unwrap().len(), len);
        let tight = Config {
            max_output_bytes: len - 1,
            ..Config::default()
        };
        let errs = format_xml(input, &tight).unwrap_err();
        assert!(!errs.is_empty());
        assert!(
            errs.iter().all(|e| e.kind == XmlErrorKind::OutputTooLarge),
            "only E002 expected, got {:?}",
            render(&errs)
        );
        assert_eq!(render(&errs[..1]), ["E002_OUTPUT_TOO_LARGE@1:5:4"]);
        // lint never produces output, so it is unaffected by max_output_bytes.
        assert!(lint_xml(input, &tight).is_empty());
    }
}

#[test]
fn output_limit_scan_on_deep_256_is_deterministic_and_scratch_safe() {
    let x = deep_256(scale(24 * 1024, 4 * 1024), true, 7);
    let full = format_xml(&x, &Config::default()).unwrap();
    assert!(full.len() > x.len(), "deep_256 must expand");
    let mut scratch = EngineScratch::new();
    for limit in [full.len(), full.len() - 1, full.len() / 2, 1, 0] {
        let cfg = Config {
            max_output_bytes: limit,
            ..Config::default()
        };
        let fresh = format_xml(&x, &cfg);
        match &fresh {
            Ok(o) => {
                assert_eq!(limit, full.len(), "only the exact limit may succeed");
                assert!(o == &full);
            }
            Err(e) => {
                assert!(limit < full.len());
                assert!(!e.is_empty());
                assert!(e.iter().all(|d| d.kind == XmlErrorKind::OutputTooLarge));
            }
        }
        // Deterministic on repeat, identical through a dirty scratch.
        assert_eq!(
            fresh,
            format_xml(&x, &cfg),
            "limit {limit}: repeat run differs"
        );
        let via_scratch = format_xml_with_scratch(&x, &cfg, &mut scratch).map(|o| o.to_vec());
        assert_eq!(fresh, via_scratch, "limit {limit}: dirty scratch differs");
        assert_eq!(
            check_oracle(&x, &cfg).map_err(|e| render(&e)),
            fresh.map(|o| o == x).map_err(|e| render(&e)),
            "limit {limit}: check oracle"
        );
    }
}

// ---------------------------------------------------------------------------------------
// 4. Fresh vs reused / dirty EngineScratch byte identity
// ---------------------------------------------------------------------------------------

fn full_corpus() -> Vec<(String, Vec<u8>, Config)> {
    let mut v: Vec<(String, Vec<u8>, Config)> = Vec::new();
    for (n, x) in fixtures(scale(48 * 1024, 2 * 1024)) {
        v.push((n, x, Config::default()));
    }
    for c in snapshot_cases() {
        v.push((c.name, c.input, c.config));
    }
    v
}

#[test]
fn scratch_reuse_is_byte_identical_to_fresh_in_any_order() {
    let corpus = full_corpus();
    let mut rng = Rng::new(0xC0FF_EE00_DEAD_BEEF);
    let mut scratch = EngineScratch::new();
    let rounds = scale(4, 1);
    for round in 0..rounds {
        // Fisher-Yates with the fixed-seed PRNG.
        let mut order: Vec<usize> = (0..corpus.len()).collect();
        for i in (1..order.len()).rev() {
            order.swap(i, rng.below(i + 1));
        }
        for idx in order {
            let (name, x, cfg) = &corpus[idx];
            let ctx = format!("round {round} {name}");
            // Interleave lint and format on the same dirty scratch.
            let lint_fresh = lint_xml(x, cfg);
            let lint_dirty = lint_xml_with_scratch(x, cfg, &mut scratch);
            assert_eq!(lint_fresh, lint_dirty, "{ctx}: lint diagnostics");
            let fresh = format_xml(x, cfg);
            let dirty = format_xml_with_scratch(x, cfg, &mut scratch).map(|o| o.to_vec());
            assert_eq!(fresh, dirty, "{ctx}: format result");
            // Check invariant computed on the dirty path equals the fresh oracle.
            let chk_dirty =
                format_xml_with_scratch(x, cfg, &mut scratch).map(|o| o == x.as_slice());
            assert_eq!(
                check_oracle(x, cfg).map_err(|e| render(&e)),
                chk_dirty.map_err(|e| render(&e)),
                "{ctx}: check parity"
            );
        }
    }
}

#[test]
fn scratch_survives_large_then_small_and_error_then_ok() {
    let big_len = scale(5 * 1024 * 1024, 64 * 1024); // > 4 MiB triggers the idle shrink path
    let big = catalog(big_len, true, 99);
    let small = b"<a>x</a>\n".to_vec();
    let bad = b"<a><b></a>".to_vec();
    let cfg = Config::default();
    let mut scratch = EngineScratch::new();

    let big_fresh = format_xml(&big, &cfg).unwrap();
    let got = format_xml_with_scratch(&big, &cfg, &mut scratch).unwrap();
    assert!(got == big_fresh.as_slice());
    // The next run on the same scratch must not leak a single byte of the previous output.
    let got = format_xml_with_scratch(&small, &cfg, &mut scratch).unwrap();
    assert_eq!(got, small.as_slice());
    assert!(format_xml_with_scratch(&bad, &cfg, &mut scratch).is_err());
    let got = format_xml_with_scratch(&small, &cfg, &mut scratch).unwrap();
    assert_eq!(got, small.as_slice());
    // lint after a failed format must not resurface stale diagnostics.
    assert!(lint_xml_with_scratch(&small, &cfg, &mut scratch).is_empty());
    assert_eq!(
        render(&lint_xml_with_scratch(&bad, &cfg, &mut scratch)),
        ["E028_MISMATCHED_CLOSING_TAG@1:7:6"]
    );
    assert!(lint_xml_with_scratch(&small, &cfg, &mut scratch).is_empty());
}

// ---------------------------------------------------------------------------------------
// 5. Determinism (including across threads)
// ---------------------------------------------------------------------------------------

#[test]
fn lint_and_format_are_deterministic_across_runs_and_threads() {
    let x = catalog(scale(32 * 1024, 2 * 1024), true, 5);
    let mut bad = x.clone();
    let cut = bad.len() / 2;
    bad.truncate(cut);
    let cfg = Config {
        sort_attributes: true,
        ..Config::default()
    };
    let want_fmt = format_xml(&x, &cfg).unwrap();
    let want_lint = lint_xml(&bad, &cfg);
    assert!(!want_lint.is_empty(), "truncated fixture must fail");
    let iters = scale(10, 2);
    std::thread::scope(|s| {
        let handles: Vec<_> = (0..4)
            .map(|_| {
                s.spawn(|| {
                    let mut scratch = EngineScratch::new();
                    for _ in 0..iters {
                        assert!(format_xml(&x, &cfg).unwrap() == want_fmt);
                        assert!(
                            format_xml_with_scratch(&x, &cfg, &mut scratch).unwrap()
                                == want_fmt.as_slice()
                        );
                        assert_eq!(lint_xml(&bad, &cfg), want_lint);
                        assert_eq!(lint_xml_with_scratch(&bad, &cfg, &mut scratch), want_lint);
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().expect("worker panicked");
        }
    });
}

// ---------------------------------------------------------------------------------------
// 6. Scale-sensitive adversarial inputs (attribute / namespace tiers)
// ---------------------------------------------------------------------------------------

#[test]
fn very_large_attribute_value() {
    let n = scale(1024 * 1024, 8 * 1024);
    let mut x = b"<a v=\"".to_vec();
    x.resize(x.len() + n, b'x');
    x.extend_from_slice(b"\"/>");
    let cfg = Config::default();
    assert!(lint_xml(&x, &cfg).is_empty());
    let o = format_xml(&x, &cfg).unwrap();
    assert!(
        o == [x.as_slice(), b"\n"].concat(),
        "large attribute is preserved verbatim"
    );
    assert_eq!(check_oracle(&o, &cfg).ok(), Some(true));
    // Same attribute with an embedded invalid byte at the very end.
    let mut bad = x.clone();
    let at = 6 + n - 1;
    bad[at] = 0xFF;
    assert_eq!(
        render(&lint_xml(&bad, &cfg)),
        [format!("E005_INVALID_UTF8@1:{}:{}", at + 1, at)]
    );
}

#[test]
fn thousands_of_attributes_and_namespace_declarations() {
    let n_attr = scale(10_000, 300);
    let n_ns = scale(2_000, 100);
    let cfg = Config::default();
    let sort = Config {
        sort_attributes: true,
        ..Config::default()
    };

    // 10k unique attributes (reverse order so sorting is observable).
    let mut x = String::from("<a");
    for i in (0..n_attr).rev() {
        x.push_str(&format!(" k{i}=\"{i}\""));
    }
    x.push_str("/>");
    assert!(lint_xml(x.as_bytes(), &cfg).is_empty());
    let o = format_xml(x.as_bytes(), &cfg).unwrap();
    let os = format_xml(x.as_bytes(), &sort).unwrap();
    assert!(
        o != os,
        "sorting must change a reverse-ordered attribute list"
    );
    assert_eq!(os.len(), o.len(), "sorting never changes byte length");
    assert_eq!(
        format_xml(&os, &sort).unwrap(),
        os,
        "sorted output is idempotent"
    );
    assert_eq!(
        format_xml(&o, &cfg).unwrap(),
        o,
        "unsorted output is idempotent"
    );
    // Duplicate attribute appended at the very end (raw duplicate in the 3rd KeySet tier).
    let mut dup = x.clone();
    dup.truncate(dup.len() - 2);
    dup.push_str(" k0=\"dup\"/>");
    let errs = lint_xml(dup.as_bytes(), &cfg);
    assert_eq!(errs.len(), 1);
    assert_eq!(errs[0].kind, XmlErrorKind::DuplicateAttribute);
    assert_eq!(errs[0].byte_offset, dup.len() - "k0=\"dup\"/>".len());

    // 2k xmlns declarations + attributes using each prefix.
    let mut x = String::from("<root");
    for i in 0..n_ns {
        x.push_str(&format!(" xmlns:p{i}=\"urn:p:{i}\""));
    }
    for i in 0..n_ns {
        x.push_str(&format!(" p{i}:v=\"{i}\""));
    }
    x.push_str("><child");
    for i in (0..n_ns).step_by(7) {
        x.push_str(&format!(" p{i}:w=\"1\""));
    }
    x.push_str("/></root>");
    assert!(lint_xml(x.as_bytes(), &cfg).is_empty());
    let o = format_xml(x.as_bytes(), &cfg).unwrap();
    assert_eq!(format_xml(&o, &cfg).unwrap(), o);
    let os = format_xml(x.as_bytes(), &sort).unwrap();
    assert_eq!(format_xml(&os, &sort).unwrap(), os);

    // Two prefixes bound to the same URI colliding on the same local name -> E025,
    // reported even when the 2k-entry table is in its hashed tier.
    let mut clash = String::from("<root");
    for i in 0..n_ns {
        clash.push_str(&format!(" xmlns:p{i}=\"urn:p:{i}\""));
    }
    clash.push_str(" xmlns:alias=\"urn:p:0\" p0:v=\"1\" alias:v=\"2\"/>");
    let errs = lint_xml(clash.as_bytes(), &cfg);
    assert_eq!(errs.len(), 1);
    assert_eq!(errs[0].kind, XmlErrorKind::DuplicateExpandedAttribute);
    // Undeclared prefix after the churn.
    let mut undecl = x.clone();
    undecl = undecl.replace("<child", "<child zz:q=\"1\"");
    let errs = lint_xml(undecl.as_bytes(), &cfg);
    assert_eq!(errs.len(), 1);
    assert_eq!(errs[0].kind, XmlErrorKind::UndeclaredPrefix);
}

#[test]
fn deep_documents_format_and_stay_idempotent() {
    // deep_256 chains are 257 levels deep (root + 256); also exercise the exact cap.
    let cfg = Config::default();
    for depth in [255usize, 256, MAX_DEPTH - 1, MAX_DEPTH] {
        let x = nest(depth);
        let o = format_xml(&x, &cfg).unwrap_or_else(|e| panic!("depth {depth}: {:?}", render(&e)));
        assert_eq!(
            format_xml(&o, &cfg).unwrap(),
            o,
            "depth {depth}: idempotent"
        );
        assert_eq!(check_oracle(&o, &cfg).ok(), Some(true));
        // Output grows quadratically with indentation: 2 lines per level.
        assert!(o.len() > depth * depth, "depth {depth}: indented output");
    }
}

// ---------------------------------------------------------------------------------------
// 7. Seeded mutation differential (lint == fmt-Err, idempotency, scratch, check)
// ---------------------------------------------------------------------------------------

const INTERESTING: &[&[u8]] = &[
    b"<",
    b">",
    b"&",
    b"\"",
    b"'",
    b"/",
    b"!",
    b"-",
    b"--",
    b"]",
    b"]]>",
    b"?",
    b" ",
    b"\n",
    b"\r",
    b"\t",
    b"\0",
    b"\xFF",
    b"\xC3",
    b"\xE2\x82\xAC",
    b"a",
    b"x",
    b":",
    b"=",
    b"<![CDATA[",
    b"<!--",
    b"&#",
    b"&#x",
    b"%",
    b"<?",
    b"xmlns",
    b"xml:space=\"preserve\"",
    b"\xEF\xBB\xBF",
];

fn mutation_seeds() -> Vec<Vec<u8>> {
    vec![
        b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<root a=\"1\" b='2'>\n  <p>Hello <b>w</b>!</p>\n  <!-- c -->\n  <![CDATA[x < y]]>\n  <e/>\n</root>\n".to_vec(),
        b"<r xmlns=\"urn:d\" xmlns:p=\"urn:p\"><p:a p:x=\"1\" y=\"2\"><p:b xmlns:p=\"urn:q\" p:x=\"3\"/></p:a></r>".to_vec(),
        b"<!DOCTYPE d [<!ELEMENT d (#PCDATA)><!ATTLIST d a CDATA #IMPLIED>]><d a=\"v\">t &amp; &#x41; &#66;</d>".to_vec(),
        b"<a><pre xml:space=\"preserve\">  x \n  y </pre><b>t</b><?pi data?></a>\n".to_vec(),
        "<doc>caf\u{e9} \u{65e5}\u{672c} &#x1F600;<x a=\"\u{3b1}\"/></doc>".as_bytes().to_vec(),
    ]
}

/// `true` if the document contains a comment or a non-prolog processing instruction.
fn has_comment_or_pi(x: &[u8]) -> bool {
    let count = |needle: &[u8]| x.windows(needle.len()).filter(|w| *w == needle).count();
    count(b"<!--") > 0 || count(b"<?") > count(b"<?xml ")
}

/// Characterization of a PRE-EXISTING formatter bug (reported to @developer, out of WP0
/// scope; ADR non-goal "changing formatter bytes"): a comment or PI that directly follows
/// inline content inside a mixed-content element is emitted with indentation and a trailing
/// newline *inside* the element's text, so every pass appends two more whitespace bytes
/// (`fmt -w` then `check` never converges). The FIRST-pass bytes are pinned here only so
/// the perf work packages cannot change them; the fix must update these goldens together
/// with un-ignoring `known_bug_comment_pi_in_mixed_content_is_not_idempotent`.
#[test]
fn known_bug_first_pass_bytes_are_pinned() {
    let cfg = Config::default();
    let g = |input: &str| String::from_utf8(format_xml(input.as_bytes(), &cfg).unwrap()).unwrap();
    assert_eq!(
        g("<r>g<b>x</b><!-- c --></r>"),
        "<r>g<b>x</b>  <!-- c -->\n</r>\n"
    );
    assert_eq!(
        g("<r>g<b>x</b><?pi d?></r>"),
        "<r>g<b>x</b>  <?pi d?>\n</r>\n"
    );
    assert_eq!(
        g("<r>g<b>x</b><!-- c --><x/></r>"),
        "<r>g<b>x</b>  <!-- c -->\n<x/></r>\n"
    );
    // Second pass keeps growing (documented, not asserted as desirable).
    assert_eq!(
        g("<r>g<b>x</b>  <!-- c -->\n</r>\n"),
        "<r>g<b>x</b>    <!-- c -->\n</r>\n"
    );
}

#[test]
#[ignore = "KNOWN BUG (pre-existing): comment/PI after inline content in mixed content is not idempotent"]
fn known_bug_comment_pi_in_mixed_content_is_not_idempotent() {
    let cfg = Config::default();
    for input in [
        "<r>g<b>x</b><!-- c --></r>",
        "<r>g<b>x</b><?pi d?></r>",
        "<r>g<b/><!-- c --><x/></r>",
    ] {
        let o1 = format_xml(input.as_bytes(), &cfg).unwrap();
        let o2 = format_xml(&o1, &cfg).unwrap();
        assert!(o1 == o2, "fmt not idempotent for {input:?}");
        assert_eq!(
            check_oracle(&o1, &cfg).ok(),
            Some(true),
            "check(fmt(x)) for {input:?}"
        );
    }
}

fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut v = seed.to_vec();
    for _ in 0..(1 + rng.below(3)) {
        let len = v.len();
        match rng.below(6) {
            0 if len > 0 => {
                let i = rng.below(len);
                v[i] = INTERESTING[rng.below(INTERESTING.len())][0];
            }
            1 if len > 0 => {
                let i = rng.below(len);
                let j = (i + 1 + rng.below(8)).min(len);
                v.drain(i..j);
            }
            2 => {
                let i = rng.below(len + 1);
                let ins = INTERESTING[rng.below(INTERESTING.len())];
                v.splice(i..i, ins.iter().copied());
            }
            3 if len > 4 => {
                let i = rng.below(len - 2);
                let j = (i + 1 + rng.below(16)).min(len);
                let chunk = v[i..j].to_vec();
                let at = rng.below(len + 1);
                v.splice(at..at, chunk);
            }
            4 if len > 1 => {
                let keep = rng.below(len);
                v.truncate(keep);
            }
            _ => {
                let i = rng.below(len + 1);
                v.insert(i, b'\n');
            }
        }
    }
    v
}

#[test]
fn seeded_mutation_differential() {
    let iterations = scale(4000, 40);
    let cfgs = [
        Config::default(),
        Config {
            sort_attributes: true,
            use_tabs: true,
            ..Config::default()
        },
    ];
    let seeds = mutation_seeds();
    let mut rng = Rng::new(0x1234_5678_9ABC_DEF1);
    let mut scratch = EngineScratch::new();
    let mut ok_count = 0usize;
    let mut skipped_known_bug = 0usize;
    let mut err_kinds: BTreeSet<&'static str> = BTreeSet::new();
    for it in 0..iterations {
        let base = &seeds[it % seeds.len()];
        let x = mutate(&mut rng, base);
        let cfg = &cfgs[it % cfgs.len()];
        let ctx = format!("iter {it} input {:?}", String::from_utf8_lossy(&x));
        let lint = lint_xml(&x, cfg);
        let fmt = format_xml(&x, cfg);
        let dirty_lint = lint_xml_with_scratch(&x, cfg, &mut scratch);
        let dirty_fmt = format_xml_with_scratch(&x, cfg, &mut scratch).map(|o| o.to_vec());
        assert_eq!(lint, dirty_lint, "{ctx}: lint scratch");
        assert_eq!(fmt, dirty_fmt, "{ctx}: fmt scratch");
        match &fmt {
            Ok(o) => {
                ok_count += 1;
                assert!(lint.is_empty(), "{ctx}: fmt ok but lint failed");
                let again = format_xml(o, cfg).unwrap_or_else(|e| {
                    panic!("{ctx}: formatted output re-fails {:?}", render(&e))
                });
                if has_comment_or_pi(&x) {
                    // KNOWN BUG (see `known_bug_*` tests): comments/PIs next to inline content
                    // break idempotency. Excluded here so the differential stays meaningful.
                    skipped_known_bug += 1;
                } else {
                    assert!(&again == o, "{ctx}: not idempotent");
                }
                assert_eq!(check_oracle(&x, cfg).ok(), Some(*o == x), "{ctx}: check");
            }
            Err(e) => {
                assert_eq!(e, &lint, "{ctx}: lint != fmt diagnostics");
                assert!(!e.is_empty());
                assert!(e.len() <= cfg.max_diagnostics.max(1));
                for d in e {
                    err_kinds.insert(d.kind.code());
                    assert!(d.line >= 1 && d.column >= 1, "{ctx}: 1-based coordinates");
                    assert!(d.end_offset >= d.byte_offset, "{ctx}: span");
                    assert!(d.byte_offset <= x.len(), "{ctx}: offset in range");
                }
            }
        }
    }
    if !cfg!(miri) {
        assert!(
            ok_count - skipped_known_bug > 100,
            "mutator should keep documents valid ({ok_count} ok, {skipped_known_bug} skipped)"
        );
        assert!(
            err_kinds.len() >= 8,
            "mutator should reach varied diagnostics: {err_kinds:?}"
        );
    }
}

// ---------------------------------------------------------------------------------------
// 8. CLI parity (process spawning: skipped under Miri)
// ---------------------------------------------------------------------------------------

#[cfg(not(miri))]
mod cli {
    use super::*;
    use std::ffi::OsStr;
    use std::fs;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    use svol::sanitize_for_terminal;

    static NONCE: AtomicU64 = AtomicU64::new(0);

    /// RAII temp dir created atomically with `fs::create_dir` (nonce retry); removed on drop.
    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            let base = std::env::temp_dir();
            let pid = u64::from(std::process::id());
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            let mut rng = Rng::new(nanos ^ (pid << 32) ^ NONCE.fetch_add(1, Ordering::Relaxed));
            for _ in 0..64 {
                let path = base.join(format!("svol_parity_{tag}_{pid}_{:016x}", rng.next_u64()));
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

    #[derive(Debug, PartialEq, Eq, Clone)]
    struct Captured {
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        code: Option<i32>,
    }

    fn run_svol<S: AsRef<OsStr>>(args: &[S], stdin: Option<&[u8]>) -> Captured {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_svol"));
        cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
        cmd.stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
        let mut child = cmd.spawn().expect("spawn svol");
        let writer = stdin.map(|data| {
            let mut handle = child.stdin.take().expect("stdin pipe");
            let data = data.to_vec();
            std::thread::spawn(move || {
                // The child may exit before reading everything; ignore EPIPE.
                let _ = handle.write_all(&data);
            })
        });
        let out = child.wait_with_output().expect("wait svol");
        if let Some(w) = writer {
            w.join().expect("stdin writer");
        }
        Captured {
            stdout: out.stdout,
            stderr: out.stderr,
            code: out.status.code(),
        }
    }

    fn write(path: &Path, bytes: &[u8]) {
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).expect("mkdir");
        }
        fs::write(path, bytes).expect("write fixture");
    }

    /// Mixed / skewed corpus. Big files sort both first (`a_`) and last (`z_`) within the
    /// directory so any dispatch-order change would reorder completion, not output.
    fn build_corpus(root: &Path, with_invalid: bool) {
        let big = scale(768 * 1024, 0);
        write(&root.join("a_big_skew.xml"), &catalog(big, true, 11));
        write(
            &root.join("z_big_skew.xml"),
            &namespace_heavy(big / 2, false, 12),
        );
        let mut rng = Rng::new(0xABCD);
        for i in 0..40usize {
            let size = 256 + rng.below(4096);
            let bytes = match i % 4 {
                0 => catalog(size, i % 8 == 0, i as u64 + 100),
                1 => utf8_entity(size, true, i as u64 + 100),
                2 => namespace_heavy(size, i % 8 == 2, i as u64 + 100),
                _ => deep_256(size, false, i as u64 + 100),
            };
            write(&root.join(format!("m_{i:02}.xml")), &bytes);
        }
        write(
            &root.join("sub/deeper/c_ns.xsd"),
            &namespace_heavy(2048, true, 5),
        );
        write(&root.join("sub/g_bom.xhtml"), b"\xEF\xBB\xBF<html/>");
        write(&root.join("sub/pretty.svg"), b"<svg>\n  <g/>\n</svg>\n");
        // Ignored entries (unsupported extension, skipped directory names).
        write(&root.join("notes.txt"), b"<not-xml");
        write(&root.join(".git/skip.xml"), b"<broken");
        write(&root.join("target/skip.xml"), b"<broken");
        write(&root.join("node_modules/skip.xml"), b"<broken");
        if with_invalid {
            write(&root.join("sub/d_mismatch.xml"), b"<a><b></a>");
            write(&root.join("sub/e_bad_utf8.svg"), b"<a>\xFF</a>");
            write(&root.join("sub/f_empty.plist"), b"");
            write(&root.join("sub/h_depth513.pom"), &nest(MAX_DEPTH + 1));
            write(&root.join("sub/i_utf16.csproj"), b"\xFF\xFE<\0a\0/\0>\0");
            write(
                &root.join("sub/deeper/j_dtd.xml"),
                b"<!DOCTYPE a SYSTEM \"x\"><a/>",
            );
        }
    }

    fn j(n: &str) -> [&str; 2] {
        ["-j", n]
    }

    #[test]
    fn thread_count_sweep_is_byte_identical_on_skewed_mixed_directory() {
        let dir = TempDir::new("sweep");
        build_corpus(&dir.path, true);
        let root = dir.path.to_string_lossy().into_owned();
        let modes: [&[&str]; 6] = [
            &["lint"],
            &["lint", "--format", "json"],
            &["check"],
            &["fmt"],
            &["fmt", "--sort-attributes"],
            &["fmt", "--strict", "--tab"],
        ];
        for mode in modes {
            let run = |threads: Option<&str>| {
                let mut args: Vec<&str> = mode.to_vec();
                if let Some(n) = threads {
                    args.extend(j(n));
                }
                args.push(&root);
                run_svol(&args, None)
            };
            let base = run(Some("1"));
            assert_eq!(base.code, Some(1), "{mode:?}: invalid files => exit 1");
            assert!(!base.stderr.is_empty(), "{mode:?}: diagnostics on stderr");
            for n in [Some("2"), Some("16"), Some("32"), None] {
                let got = run(n);
                assert_eq!(got.code, base.code, "{mode:?} -j {n:?}: exit code");
                assert!(
                    got.stderr == base.stderr,
                    "{mode:?} -j {n:?}: stderr differs"
                );
                assert!(
                    got.stdout == base.stdout,
                    "{mode:?} -j {n:?}: stdout differs"
                );
            }
            // Ignored paths never show up in output.
            let err = String::from_utf8_lossy(&base.stderr);
            assert!(
                !err.contains("skip.xml") && !err.contains("notes.txt"),
                "{mode:?}"
            );
        }
    }

    #[test]
    fn stderr_diagnostics_follow_directory_walk_order_for_every_thread_count() {
        let dir = TempDir::new("order");
        build_corpus(&dir.path, true);
        let root = dir.path.to_string_lossy().into_owned();
        let base = run_svol(&["lint", "-j", "1", &root], None);
        let text = String::from_utf8_lossy(&base.stderr).into_owned();
        // Every invalid file appears, in a stable order, each exactly once with its code.
        let expect = [
            ("d_mismatch.xml", "E028_MISMATCHED_CLOSING_TAG"),
            ("e_bad_utf8.svg", "E005_INVALID_UTF8"),
            ("f_empty.plist", "E030_MISSING_ROOT_ELEMENT"),
            ("h_depth513.pom", "E003_MAX_DEPTH_EXCEEDED"),
            ("i_utf16.csproj", "E004_UNSUPPORTED_ENCODING"),
            ("j_dtd.xml", "E011_EXTERNAL_ENTITY_DISALLOWED"),
        ];
        let mut positions = Vec::new();
        for (file, code) in expect {
            let line = text
                .lines()
                .find(|l| l.contains(file))
                .unwrap_or_else(|| panic!("missing diagnostic for {file}:\n{text}"));
            assert!(line.contains(code), "{file}: {line}");
            assert_eq!(
                text.matches(file).count(),
                1,
                "{file}: exactly one diagnostic"
            );
            positions.push(text.find(file).unwrap());
        }
        // Within one directory files are visited in DESCENDING path order (current walker
        // behaviour: `entries` is sorted descending and files are inserted as iterated).
        // d..i live in `sub/` and must therefore be reported i, h, f, e, d; `j_dtd.xml`
        // lives in `sub/deeper/`, visited after its parent's files.
        let order: Vec<&str> = {
            let mut idx: Vec<(usize, &str)> = positions
                .iter()
                .zip(expect.iter())
                .map(|(p, (f, _))| (*p, *f))
                .collect();
            idx.sort();
            idx.into_iter().map(|(_, f)| f).collect()
        };
        assert_eq!(
            order,
            [
                "i_utf16.csproj",
                "h_depth513.pom",
                "f_empty.plist",
                "e_bad_utf8.svg",
                "d_mismatch.xml",
                "j_dtd.xml"
            ]
        );
    }

    #[test]
    fn stdin_and_file_modes_are_identical_per_file_and_match_the_library() {
        let dir = TempDir::new("stdin");
        build_corpus(&dir.path, true);
        let mut files: Vec<PathBuf> = Vec::new();
        for sub in ["", "sub", "sub/deeper"] {
            let d = dir.path.join(sub);
            let mut names: Vec<PathBuf> = fs::read_dir(&d)
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| p.is_file())
                .collect();
            names.sort();
            // Keep the matrix quick: every sub/** file, plus a handful of top-level ones.
            let take = if sub.is_empty() { 8 } else { names.len() };
            files.extend(names.into_iter().take(take));
        }
        // Make sure the two skewed giants are in the matrix.
        files.push(dir.path.join("a_big_skew.xml"));
        files.sort();
        files.dedup();
        assert!(files.len() >= 15, "matrix too small: {}", files.len());

        let cfg = Config::default();
        for path in files {
            let bytes = fs::read(&path).unwrap();
            let label = path.to_string_lossy().into_owned();
            for mode in ["lint", "check", "fmt"] {
                let from_file = run_svol(&[mode, &label], None);
                let from_stdin = run_svol(&[mode, "--stdin-filepath", &label, "-"], Some(&bytes));
                let ctx = format!("{mode} {label}");
                assert_eq!(from_file.code, from_stdin.code, "{ctx}: exit code");
                assert!(from_file.stderr == from_stdin.stderr, "{ctx}: stderr");
                assert!(from_file.stdout == from_stdin.stdout, "{ctx}: stdout");

                // ...and both equal the library oracle.
                let shown = sanitize_for_terminal(&label);
                let (want_code, want_err, want_out): (i32, String, Vec<u8>) = match mode {
                    "lint" => {
                        let errs = lint_xml(&bytes, &cfg);
                        let e: String = errs.iter().map(|d| format!("{shown}:{d}\n")).collect();
                        (i32::from(!errs.is_empty()), e, Vec::new())
                    }
                    "check" => match check_oracle(&bytes, &cfg) {
                        Ok(true) => (0, String::new(), Vec::new()),
                        Ok(false) => (1, format!("{shown}: would be reformatted\n"), Vec::new()),
                        Err(errs) => (
                            1,
                            errs.iter().map(|d| format!("{shown}:{d}\n")).collect(),
                            Vec::new(),
                        ),
                    },
                    _ => match format_xml(&bytes, &cfg) {
                        Ok(o) => (0, String::new(), o),
                        Err(errs) => (
                            1,
                            errs.iter().map(|d| format!("{shown}:{d}\n")).collect(),
                            Vec::new(),
                        ),
                    },
                };
                assert_eq!(from_file.code, Some(want_code), "{ctx}: exit vs library");
                assert_eq!(
                    String::from_utf8_lossy(&from_file.stderr),
                    want_err,
                    "{ctx}: stderr vs library"
                );
                assert!(from_file.stdout == want_out, "{ctx}: stdout vs library");
            }
        }
    }

    #[test]
    fn stdin_default_label_and_empty_input() {
        let r = run_svol(&["lint"], Some(b""));
        assert_eq!(r.code, Some(1));
        assert!(r.stdout.is_empty());
        let want = format!("<stdin>:{}\n", lint_xml(b"", &Config::default())[0]);
        assert_eq!(String::from_utf8_lossy(&r.stderr), want);
        // `-` and no-path forms are the same.
        assert_eq!(
            run_svol(&["fmt", "-"], Some(b"<a/>")),
            run_svol(&["fmt"], Some(b"<a/>"))
        );
        assert_eq!(run_svol(&["fmt"], Some(b"<a/>")).stdout, b"<a/>\n");
        // Stdin check/lint on adversarial bytes never succeeds silently.
        for bad in [&b"\xFF"[..], b"\xEF\xBB\xBF", b"\0", b"<a>&#0;</a>"] {
            assert_eq!(run_svol(&["check"], Some(bad)).code, Some(1));
            assert_eq!(run_svol(&["lint"], Some(bad)).code, Some(1));
        }
    }

    #[test]
    fn write_mode_is_thread_count_independent_and_idempotent() {
        let a = TempDir::new("w1");
        let b = TempDir::new("w32");
        build_corpus(&a.path, false);
        build_corpus(&b.path, false);
        let ra = a.path.to_string_lossy().into_owned();
        let rb = b.path.to_string_lossy().into_owned();
        let one = run_svol(&["fmt", "--write", "-j", "1", &ra], None);
        let many = run_svol(&["fmt", "--write", "-j", "32", &rb], None);
        assert_eq!((one.code, &one.stderr), (Some(0), &Vec::new()));
        assert_eq!((many.code, &many.stderr), (Some(0), &Vec::new()));
        assert!(one.stdout.is_empty() && many.stdout.is_empty());

        let cfg = Config::default();
        let mut compared = 0usize;
        let mut stack = vec![PathBuf::new()];
        while let Some(rel) = stack.pop() {
            for entry in fs::read_dir(a.path.join(&rel)).unwrap() {
                let entry = entry.unwrap();
                let rel_path = rel.join(entry.file_name());
                if entry.path().is_dir() {
                    stack.push(rel_path);
                    continue;
                }
                let got_a = fs::read(a.path.join(&rel_path)).unwrap();
                let got_b = fs::read(b.path.join(&rel_path)).unwrap();
                assert!(got_a == got_b, "{}: -j1 vs -j32 differ", rel_path.display());
                let is_xml = svol::is_supported_xml_path(&rel_path)
                    && !rel_path.components().any(|c| {
                        matches!(
                            c.as_os_str().to_str(),
                            Some(".git" | "target" | "node_modules")
                        )
                    });
                if is_xml {
                    compared += 1;
                    assert_eq!(
                        check_oracle(&got_a, &cfg).ok(),
                        Some(true),
                        "{}",
                        rel_path.display()
                    );
                } else {
                    // Unsupported extension / skipped directory: untouched.
                    assert!(
                        got_a.starts_with(b"<not-xml") || got_a.starts_with(b"<broken"),
                        "{}",
                        rel_path.display()
                    );
                }
            }
        }
        assert!(compared >= 40, "only {compared} files compared");
        // A second pass changes nothing and `check` is now clean for any thread count.
        let again = run_svol(&["fmt", "--write", "-j", "4", &ra], None);
        assert_eq!(again.code, Some(0));
        for n in ["1", "16"] {
            let c = run_svol(&["check", "-j", n, &ra], None);
            assert_eq!((c.code, c.stderr.len(), c.stdout.len()), (Some(0), 0, 0));
        }
    }

    #[test]
    fn invalid_utf8_and_bom_files_report_identically_for_all_modes() {
        let dir = TempDir::new("badbytes");
        write(&dir.path.join("bad.xml"), b"<a>\xFF</a>");
        write(&dir.path.join("bom16.xml"), b"\xFF\xFE<\0a\0/\0>\0");
        write(
            &dir.path.join("bom32.xml"),
            b"\xFF\xFE\0\0<\0\0\0a\0\0\0/\0\0\0>\0\0\0",
        );
        write(&dir.path.join("bom8.xml"), b"\xEF\xBB\xBF<a/>");
        let root = dir.path.to_string_lossy().into_owned();
        for mode in ["lint", "check", "fmt"] {
            let base = run_svol(&[mode, "-j", "1", &root], None);
            assert_eq!(base.code, Some(1), "{mode}");
            let err = String::from_utf8_lossy(&base.stderr);
            assert!(err.contains("E005_INVALID_UTF8"), "{mode}: {err}");
            assert_eq!(
                err.matches("E004_UNSUPPORTED_ENCODING").count(),
                2,
                "{mode}: {err}"
            );
            for n in ["2", "32"] {
                assert_eq!(
                    run_svol(&[mode, "-j", n, &root], None),
                    base,
                    "{mode} -j {n}"
                );
            }
        }
        // BOM-prefixed UTF-8 lints clean but is always "would be reformatted" (BOM is stripped).
        let bom = dir.path.join("bom8.xml").to_string_lossy().into_owned();
        assert_eq!(run_svol(&["lint", &bom], None).code, Some(0));
        let c = run_svol(&["check", &bom], None);
        assert_eq!(c.code, Some(1));
        assert_eq!(
            String::from_utf8_lossy(&c.stderr),
            format!("{bom}: would be reformatted\n")
        );
        assert_eq!(run_svol(&["fmt", &bom], None).stdout, b"<a/>\n");
    }
}
