//! Tests of the `tools/report-viewer.html` viewer (self-contained, offline, no build). What it shows is tested by using the
//! page (`tests/viewer_page.mjs`, under Node). Only what a person cannot see is read from the file: the network, the
//! Content-Security-Policy and the APIs that turn text into markup.

use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn viewer() -> String {
    let path = root().join("tools").join("report-viewer.html");
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("could not read {}: {e}", path.display()))
}

/// The directives of the CSP, in order.
fn csp(html: &str) -> Vec<(String, String)> {
    let marker = "<meta http-equiv=\"Content-Security-Policy\" content=\"";
    assert_eq!(html.matches(marker).count(), 1, "there must be one CSP");
    let policy = &html[html.find(marker).unwrap() + marker.len()..];
    policy[..policy.find('"').unwrap()]
        .split(';')
        .map(|d| d.trim().split_once(' ').unwrap())
        .map(|(name, values)| (name.to_string(), values.to_string()))
        .collect()
}

/// The whole policy, so that nothing can be added to it or dropped from it unseen.
#[test]
fn viewer_csp_allows_its_own_script_style_and_fonts_and_nothing_else() {
    let html = viewer();
    let pinned = |body: String| {
        use sha2::{Digest, Sha256};
        format!("'sha256-{}'", base64(&Sha256::digest(body.as_bytes())))
    };
    let expected = [
        ("default-src", "'none'".to_string()),
        ("script-src", pinned(element_body(&html, "script"))),
        ("style-src", pinned(element_body(&html, "style"))),
        ("font-src", "data:".to_string()),
        ("connect-src", "'none'".to_string()),
        ("base-uri", "'none'".to_string()),
        ("form-action", "'none'".to_string()),
    ]
    .map(|(name, values)| (name.to_string(), values));
    assert_eq!(
        csp(&html),
        expected,
        "after editing the script or the style, copy the expected hash"
    );
    // The stylesheet hash is enough only without inline styles.
    for needle in ["style=", "setAttribute('style'", ".style."] {
        assert!(!html.contains(needle), "{needle} is not allowed");
    }
}

#[test]
fn viewer_loads_nothing_from_elsewhere() {
    let html = viewer().to_lowercase();
    // `//` also starts a comment: one that is quoted or in `url(` is an address without a scheme.
    for needle in [
        "http://", "https://", "ws://", "wss://", "\"//", "'//", "`//", "url(//", "url(\"//",
    ] {
        assert!(!html.contains(needle), "the viewer contains `{needle}`");
    }
    for api in [
        "fetch(",
        "xmlhttprequest",
        "sendbeacon",
        "websocket",
        "eventsource",
        "<link",
        "<img",
        "<iframe",
        "@import",
    ] {
        assert!(!html.contains(api), "the viewer uses `{api}`");
    }
    for (at, _) in html.match_indices("url(") {
        assert!(
            html[at..].starts_with("url(data:font/woff2;base64,"),
            "{}",
            &html[at..at + 40]
        );
    }
}

#[test]
fn viewer_stays_small() {
    let len = viewer().len();
    assert!(len <= 156 * 1024, "the viewer weighs {len} B (cap 156 KiB)");
}

#[test]
fn viewer_never_builds_html_from_strings_or_evals_code() {
    let html = viewer();
    // The needles are built in two parts so this file does not contain them.
    let banned = [
        concat!("inner", "HTML"),
        concat!("outer", "HTML"),
        concat!("insertAdjacent", "HTML"),
        concat!("document.", "write"),
        concat!("ev", "al("),
        concat!("new ", "Function"),
    ];
    for needle in banned {
        assert!(!html.contains(needle), "the viewer contains `{needle}`");
    }
}

// ---------- CSP hashes and script/stylesheet guards ----------

fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = (chunk[0] as u32) << 16
            | (*chunk.get(1).unwrap_or(&0) as u32) << 8
            | *chunk.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Exact content of the only `tag` element, with newlines normalized as the HTML parser does.
fn element_body(html: &str, tag: &str) -> String {
    let html = html.replace("\r\n", "\n");
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    assert_eq!(
        html.matches(&format!("<{tag}")).count(),
        1,
        "one <{tag}> only"
    );
    let start = html.find(&open).unwrap() + open.len();
    let end = html[start..].find(&close).unwrap() + start;
    html[start..end].to_string()
}

#[test]
fn viewer_blocks_dom_injection_and_navigation_apis() {
    let html = viewer();
    for needle in [
        "createContextualFragment",
        "DOMParser",
        "srcdoc",
        ".href",
        ".src =",
        "createElement('a'",
        "window.open",
        "location.assign",
        "location.replace",
        "location =",
        "import(",
    ] {
        assert!(!html.contains(needle), "the viewer contains `{needle}`");
    }
    // setAttribute only with names from a closed list: never href, src or on*.
    for (i, _) in html.match_indices("setAttribute(") {
        let arg = &html[i + "setAttribute(".len()..];
        let name = arg.trim_start_matches(['\'', '"']);
        let name = &name[..name.find(['\'', '"']).unwrap()];
        assert!(
            !(name.starts_with("on") || ["href", "src", "srcset", "xlink:href"].contains(&name)),
            "setAttribute({name}) is not allowed"
        );
    }
}

#[test]
fn viewer_hostile_fixture_is_valid_json_with_the_nasty_cases() {
    let dir = root().join("tests").join("fixtures").join("viewer");
    let text = std::fs::read_to_string(dir.join("report-hostile.json")).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["schema"], "sentihelx.report/1");
    let findings = v["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f["test_id"] == "__proto__"));
    assert!(findings
        .iter()
        .any(|f| f["verdict"].as_str().unwrap().len() > 4000));
    assert!(text.contains("\\u202e") && text.contains("\\udb40\\udc41"));
}

const HARNESS: &str = r#"
import fs from 'node:fs';
import vm from 'node:vm';
import path from 'node:path';
const [html, dir] = process.argv.slice(2);
const src = fs.readFileSync(html, 'utf8').replace(/\r\n/g, '\n');
const m = src.match(/<script>([\s\S]*?)<\/script>/);
const logs = [];
const ctx = { console: { log: (s) => logs.push(String(s)), error: (s) => logs.push(String(s)) }, location: { search: '?selftest' } };
vm.createContext(ctx);
const api = vm.runInContext(m[1] + '\n;({ validate, analyze, headlineOf })', ctx);
let n = 0;
for (const f of fs.readdirSync(dir)) {
  if (!f.endsWith('.json') || f === 'report-broken.json') continue;
  const d = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
  const e = api.validate(d);
  if (e) { logs.push('FAIL fixture ' + f + ': ' + e); continue; }
  api.headlineOf(api.analyze(d));
  n++;
}
logs.push('fixtures: ' + n + ' OK');
console.log(logs.join('\n'));
"#;

#[test]
fn viewer_script_runs_selftest_and_loads_every_fixture_under_node() {
    let dir = tempfile::tempdir().unwrap();
    let harness = dir.path().join("harness.mjs");
    std::fs::write(&harness, HARNESS).unwrap();
    let out = match std::process::Command::new("node")
        .arg(&harness)
        .arg(root().join("tools").join("report-viewer.html"))
        .arg(root().join("tests").join("fixtures").join("viewer"))
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            assert!(
                std::env::var_os("CI").is_none(),
                "in CI `node` is mandatory and is not on the PATH ({e}); the viewer JS did not run"
            );
            eprintln!("skipped: no `node` on the PATH ({e}); the viewer JS did not run");
            return;
        }
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "node failed:\n{stdout}\n{stderr}");
    assert!(!stdout.contains("FAIL"), "{stdout}");
    let line = stdout
        .lines()
        .find(|l| l.starts_with("selftest: "))
        .unwrap_or_else(|| panic!("no selftest line:\n{stdout}"));
    let (a, b) = line["selftest: ".len()..].split_once('/').unwrap();
    assert!(
        b.ends_with(" OK") && a == b.trim_end_matches(" OK"),
        "{line}"
    );
    assert!(stdout.contains("fixtures: 5 OK"), "{stdout}");
}

// ---------- non-text keys and load races ----------

const HARNESS_KEYS: &str = r#"
import fs from 'node:fs';
import vm from 'node:vm';
const src = fs.readFileSync(process.argv[2], 'utf8').replace(/\r\n/g, '\n');
const m = src.match(/<script>([\s\S]*?)<\/script>/);
const ctx = { console: { log() {}, error() {} }, location: { search: '' } };
vm.createContext(ctx);
const api = vm.runInContext(m[1] + '\n;({ validate })', ctx);
const bad = [{ toString: null }, { valueOf: null, toString: null }, [], 5, null, true, {}];
const base = (o) => Object.assign({ id: 'a#1', test_id: 'a', category: 'c', severity: 'high', status: 'ran', status_reason: null, vulnerable: true, verdict: 'v', label: null, source: null, rationale: null, fix: null, reference: null, cwe: null }, o);
const doc = (f) => ({ schema: 'sentihelx.report/1', generated_at: 'x', target: { url: 'u', fingerprint: 'f' }, findings: [f] });
const counts = { fixed: 0, new: 0, persisting: 0, not_comparable: 0, clean: 0, no_verdict: 0 };
const withBase = (t) => Object.assign(doc(base({})), { baseline: { generated_at: null, fingerprint: 'f', fingerprint_matches: true, counts, tests: [t] } });
const optional = ['label', 'source', 'status_reason', 'rationale', 'fix', 'reference', 'cwe'];
let n = 0;
const fails = [];
const probe = (name, d) => {
  let r;
  try { r = api.validate(d); } catch (e) { fails.push(name + ' throws ' + e.message); return; }
  if (typeof r !== 'string') fails.push(name + ' passes validation'); else n++;
};
for (const v of bad) {
  const j = JSON.stringify(v);
  for (const field of ['id', 'test_id', 'category', 'severity', 'status', 'verdict', 'vulnerable', ...optional]) {
    if (v === null && optional.includes(field)) continue;
    if (v === true && field === 'vulnerable') continue;
    probe(field + '=' + j, doc(base({ [field]: v })));
  }
  probe('schema=' + j, Object.assign(doc(base({})), { schema: v }));
  if (!Array.isArray(v)) probe('findings=' + j, Object.assign(doc(base({})), { findings: v }));
  probe('baseline.test_id=' + j, withBase({ test_id: v, class: 'new' }));
  probe('baseline.class=' + j, withBase({ test_id: 'a', class: v }));
  probe('root=' + j, v);
}
console.log(fails.length ? 'FAIL keys: ' + fails.join(' | ') : 'keys: ' + n + ' OK');
"#;

const HARNESS_RACE: &str = r#"
import fs from 'node:fs';
import vm from 'node:vm';
const src = fs.readFileSync(process.argv[2], 'utf8').replace(/\r\n/g, '\n');
const m = src.match(/<script>([\s\S]*?)<\/script>/);
const inputs = [{ disabled: false }];
let live = false;
const doc = { querySelectorAll: () => (live ? inputs : []), addEventListener() {}, getElementById: () => ({}), body: { setAttribute() {}, removeAttribute() {} }, documentElement: {} };
const ctx = { console: { log() {}, error() {} }, location: { search: '' }, document: doc, setTimeout };
vm.createContext(ctx);
vm.runInContext(m[1], ctx);
live = true;
const calls = [];
ctx.showText = (t) => calls.push('ok:' + t);
ctx.error = (t) => calls.push('err:' + t);
const delay = (ms) => new Promise((r) => setTimeout(r, ms));
const file = (ms, v, fail, size = 10) => ({ size, text: () => new Promise((res, rej) => setTimeout(() => (fail ? rej(new Error('x')) : res(v)), ms)) });
const out = [];
const testCase = async (name, a, b, expected) => {
  calls.length = 0;
  inputs[0].disabled = false;
  const pa = ctx.readFile(a);
  await delay(10);
  const pb = ctx.readFile(b);
  await Promise.all([pa, pb]);
  await delay(5);
  const ok = JSON.stringify(calls) === JSON.stringify(expected) && inputs[0].disabled === false;
  out.push((ok ? 'OK ' : 'FAIL ') + name + ' ' + JSON.stringify(calls) + ' disabled=' + inputs[0].disabled);
};
await testCase('A slow, B fast: B wins', file(80, 'A'), file(5, 'B'), ['ok:B']);
await testCase('late failure of A does not clobber B', file(80, 'A', true), file(5, 'B'), ['ok:B']);
await testCase('B exceeds the cap: A is invalidated', file(80, 'A'), file(5, 'B', false, 5 * 1024 * 1024), ['err:The file is too large']);
await testCase('failure of B stays with B', file(5, 'A'), file(30, 'B', true), ['ok:A', 'err:Could not read the file']);
console.log(out.join('\n'));
"#;

fn run_node(harness: &str, extra: &[PathBuf]) -> Option<String> {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("h.mjs");
    std::fs::write(&file, harness).unwrap();
    let out = match std::process::Command::new("node")
        .arg(&file)
        .arg(root().join("tools").join("report-viewer.html"))
        .args(extra)
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            assert!(
                std::env::var_os("CI").is_none(),
                "in CI `node` is mandatory and is not on the PATH ({e})"
            );
            eprintln!("skipped: no `node` on the PATH ({e})");
            return None;
        }
    };
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        out.status.success(),
        "node failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Some(stdout)
}

/// Runs one case of `tests/viewer_page.mjs`.
fn use_page(case: &str) {
    let harness = std::fs::read_to_string(root().join("tests").join("viewer_page.mjs")).unwrap();
    let fixtures = root().join("tests").join("fixtures").join("viewer");
    let Some(stdout) = run_node(&harness, &[fixtures, PathBuf::from(case)]) else {
        return;
    };
    assert!(
        stdout.starts_with(&format!("{case}: ")) && stdout.trim_end().ends_with(" checks OK"),
        "{stdout}"
    );
}

#[test]
fn viewer_opens_a_chosen_or_dropped_report() {
    use_page("loading");
}

#[test]
fn viewer_says_why_a_file_did_not_open_and_recovers() {
    use_page("errors");
}

#[test]
fn viewer_headline_says_what_the_report_found_and_when() {
    use_page("headline");
}

#[test]
fn viewer_finding_shows_its_evidence_and_its_fix() {
    use_page("finding");
}

#[test]
fn viewer_lists_every_check_in_the_group_it_belongs_to() {
    use_page("groups");
}

#[test]
fn viewer_closing_counts_what_fail_on_would() {
    use_page("closing");
}

#[test]
fn viewer_compares_with_the_baseline() {
    use_page("baseline");
}

#[test]
fn viewer_shows_a_hostile_report_as_text() {
    use_page("hostile");
}

/// The rules of the stylesheet that broke a screen before, or would without a test above noticing: Node has no
/// layout. The rest of the looks is checked in a browser.
#[test]
fn viewer_styles_keep_what_a_past_bug_or_a_keyboard_needs() {
    let css = element_body(&viewer(), "style");
    let rule = |css: &str, selector: &str| -> String {
        let at = css
            .find(&format!("{selector}{{"))
            .unwrap_or_else(|| panic!("{selector} is missing"));
        css[at..at + css[at..].find('}').unwrap()].to_string()
    };
    // Without it, the empty, error and report screens show at once.
    assert!(rule(&css, "[hidden]").contains("display:none!important"));
    // The command made the page wider than a phone, and so did the row of severities. It wraps, so all of it is read.
    assert!(rule(&css, ".command").contains("overflow-wrap:anywhere"));
    assert!(!rule(&css, ".command").contains("nowrap"));
    assert!(!css.contains("max-content)"));
    assert!(rule(&css, "\n:focus-visible").contains("outline:2px solid"));
    // Forced colors drop backgrounds: the gauges looked empty.
    let forced = &css[css.find("@media (forced-colors:active)").unwrap()..];
    assert!(rule(
        forced,
        ".seg.l,.dist .seg.l,.action .seg.l,.review .seg.l,.fp .seg.l,.lamp.action.top .seg.l"
    )
    .contains("background:CanvasText"));
}

#[test]
fn viewer_validation_never_throws_on_non_text_keys() {
    let Some(stdout) = run_node(HARNESS_KEYS, &[]) else {
        return;
    };
    assert!(!stdout.contains("FAIL"), "{stdout}");
    assert!(
        stdout.contains("keys: ") && stdout.contains(" OK"),
        "{stdout}"
    );
}

#[test]
fn viewer_stale_loads_never_overwrite_the_latest_one() {
    let Some(stdout) = run_node(HARNESS_RACE, &[]) else {
        return;
    };
    assert!(!stdout.contains("FAIL"), "{stdout}");
    assert_eq!(stdout.matches("OK ").count(), 4, "{stdout}");
}

// ---------- issue keys ----------

/// Renders reports into a minimal fake DOM and returns the text nodes, so what reaches the page is observable:
/// keys must arrive as text (never markup), invisible characters visible, and malformed `issues` ignored.
const HARNESS_ISSUES: &str = r#"
import fs from 'node:fs';
import vm from 'node:vm';
const src = fs.readFileSync(process.argv[2], 'utf8').replace(/\r\n/g, '\n');
const m = src.match(/<script>([\s\S]*?)<\/script>/);
const tags = new Set();
const markup = [];
class Node {
  constructor(tag, text) { this.tag = tag; this.text = text; this.children = []; this.on = {}; }
  addEventListener(type, fn) { this.on[type] = fn; }
  scrollIntoView() { this.scrolled = true; }
  all(test, out = []) { if (test(this)) out.push(this); for (const c of this.children) c.all(test, out); return out; }
  append(...c) { this.children.push(...c); }
  replaceChildren(...c) { this.children = c; }
  setAttribute(name, value) { this[name] = value; }
  focus() {}
  set textContent(v) { this.children = [new Node('#text', String(v))]; }
  set innerHTML(v) { markup.push(v); }
  texts(out = []) { if (this.tag === '#text') out.push(this.text); for (const c of this.children) c.texts(out); return out; }
}
let mounts = {};
const document = {
  createElement: (t) => { tags.add(t); return new Node(t); },
  createTextNode: (t) => new Node('#text', String(t)),
  getElementById: (id) => (mounts[id] ||= new Node('div')),
  querySelectorAll: () => [], addEventListener() {},
  body: { setAttribute() {}, removeAttribute() {} },
};
const ctx = { console: { log() {}, error() {} }, location: { search: '' }, document, Node, window: { scrollTo() {} } };
vm.createContext(ctx);
const api = vm.runInContext(m[1] + '\n;({ validate, renderReport })', ctx);
const render = (d) => {
  const invalid = api.validate(d);
  if (invalid) return ['INVALID ' + invalid];
  mounts = {};
  api.renderReport(d);
  return mounts.report.texts();
};
const finding = (o) => Object.assign({ id: 'a#1', test_id: 'a', category: 'c', severity: 'high', status: 'ran', status_reason: null, vulnerable: true, verdict: 'VULNERABLE: x', label: null, source: null, rationale: null, fix: null, reference: null }, o);
const report = (f, baseline) => Object.assign({ schema: 'sentihelx.report/1', generated_at: 'x', target: { url: 'u', fingerprint: 'f' }, findings: [finding(f)] }, baseline ? { baseline } : {});
const counts = { fixed: 0, new: 1, persisting: 0, not_comparable: 0, clean: 0, no_verdict: 0 };
const baseline = (o, t) => Object.assign({ generated_at: null, fingerprint: 'f', fingerprint_matches: true, counts, tests: [Object.assign({ test_id: 'a', class: 'new' }, t)] }, o);
const hostile = '<img src=x onerror=alert(1)>\u202e';
const shown = '<img src=x onerror=alert(1)>\\u202e';
const fails = [];
const check = (name, ok, seen) => { if (!ok) fails.push(name + ': ' + JSON.stringify(seen)); };

let t = render(report({ issues: [hostile, '/.env'] }, baseline({ issues_compared: false }, { new: [hostile], fixed: ['/.git/HEAD'], not_comparable: ['/metrics'] })));
check('detail keys', t.includes('Issues') && t.includes(shown + ', /.env'), t);
check('comparison keys', t.includes('new: ' + shown + '; fixed: /.git/HEAD; not comparable: /metrics'), t);
check('notice', t.some((s) => s.includes('no issue keys')), t);
check('raw control character', !t.some((s) => s.includes('\u202e')), t);

t = render(report({}, baseline({}, {})));
check('report without keys', !t.includes('Issues') && !t.some((s) => s.includes('no issue keys') || s.startsWith('new:')), t);
t = render(report({ issues: [] }, baseline({ issues_compared: true }, {})));
check('compared by key', !t.includes('Issues') && !t.some((s) => s.includes('no issue keys')), t);

t = render(report({ issues: ['x'] }, baseline({}, { class: 'persisting' })));
check('persisting is excused', t.includes('For --fail-on, at each severity or above, without what persists since the baseline: ') && t.includes('high 0') && t.some((s) => s.includes('left probes without an answer')), t);
t = render(report({}));
check('no baseline', t.includes('If you use --fail-on, at each severity or above: ') && t.includes('high 1') && !t.some((s) => s.includes('not persisting') || s.includes('left probes')), t);

for (const status of ['not_run', 'timed_out']) {
  t = render(report({ status, vulnerable: false }));
  check('no check ran: ' + status, t.some((s) => s.startsWith('End of report. No check finished: --fail-on exits with code 5.')) && !t.some((s) => s.includes('Nothing requires') || s.includes('do not change the exit code') || s.includes('If you use --fail-on')), t);
}

for (const bad of ['abc', 5, null, true, { length: 1 }, [1, null, {}, { toString: null }, ['x']]]) {
  try {
    t = render(report({ issues: bad }, baseline({ issues_compared: 'no' }, { new: bad, fixed: bad, not_comparable: bad })));
    check('malformed ' + JSON.stringify(bad), !t.includes('Issues') && !t.some((s) => s.startsWith('new:') || s.startsWith('INVALID') || s.includes('no issue keys')), t);
  } catch (e) { fails.push('malformed ' + JSON.stringify(bad) + ' throws ' + e.message); }
}
// The panel: one lamp per check in report order, and each one opens its own row, inside the clean list too.
{
  mounts = {};
  const mixed = report({});
  mixed.findings = [
    finding({ id: 'ok#1', test_id: 'ok', vulnerable: false, verdict: 'OK: fine', authenticated: true }),
    finding({ id: 'low#1', test_id: 'low', severity: 'low', verdict: 'VULNERABLE: seen | a note' }),
    finding({ id: 'nr#1', test_id: 'nr', status: 'not_run', vulnerable: false, verdict: '', status_reason: 'why' }),
    finding({ id: 'crit#1', test_id: 'crit', severity: 'critical', label: 'needs_review', source: 'llm_unavailable' }),
  ];
  api.renderReport(mixed);
  const root = mounts.report;
  const lamps = root.all((n) => n.tag === 'button');
  const seen = lamps.map((b) => b.className + ' ' + b.texts().join('/'));
  check('lamps', seen.join() === 'lamp clean top ok/Clean,lamp action low/Requires action/low,lamp noverdict top nr/Not run/high,lamp review top crit/To review/critical', seen);
  const rows = root.all((n) => n.className === 'row');
  const named = (id) => rows.find((n) => n.texts().includes(id + '#1 \u00b7 c' + (id === 'crit' ? ' \u00b7 source llm_unavailable \u00b7 raw label needs_review' : '')));
  const box = root.all((n) => n.className === 'cleanbox')[0];
  check('worst comes open', rows.filter((n) => n.open).length === 1 && named('low').open, rows.map((n) => n.open));
  check('clean starts closed', box.open === false, box.open);
  check('open row marks its lamp', lamps[1]['data-open'] === 'true', lamps[1]['data-open']);
  check('a lamp is a jump, not a disclosure', lamps.every((b) => !('aria-expanded' in b)), lamps.map((b) => b['aria-expanded']));
  lamps[0].on.click();
  check('clean lamp opens its row and the list', box.open && named('ok').open && named('ok').scrolled, [box.open, named('ok').open]);
  lamps[3].on.click();
  check('review lamp opens its row', named('crit').open && !named('nr').open, rows.map((n) => n.open));
  named('low').open = false;
  named('low').on.toggle();
  check('lamp follows its row', lamps[1]['data-open'] === 'false' && lamps[2]['data-open'] === 'false', lamps.map((b) => b['data-open']));
  t = root.texts();
  check('credential marker in the clean list', t.includes('Sent with the target credential'), t);
  check('verdict and its notes', t.includes('seen') && t.includes('a note') && t.includes('Not run: why'), t);
}
check('markup', markup.length === 0 && !['img', 'script', 'iframe'].some((x) => tags.has(x)), [markup, [...tags]]);
console.log(fails.length ? 'FAIL issues: ' + fails.join(' | ') : 'issues: OK');
"#;

#[test]
fn viewer_shows_issue_keys_as_text_and_reports_without_them_as_before() {
    let Some(stdout) = run_node(HARNESS_ISSUES, &[]) else {
        return;
    };
    assert!(stdout.contains("issues: OK"), "{stdout}");
}

/// The empty state lists the checks by hand: it must follow the catalog, in the same order and with the same severity.
#[test]
fn viewer_empty_panel_follows_the_catalog() {
    let html = viewer();
    let between = |text: &str, open: &str| -> String {
        let at = text
            .find(open)
            .unwrap_or_else(|| panic!("{open} is missing: {text}"))
            + open.len();
        text[at..at + text[at..].find('<').unwrap()].to_string()
    };
    let shown: Vec<(String, String)> = html
        .lines()
        .filter(|l| l.contains("class=\"lamp ask\""))
        .map(|l| {
            assert!(between(l, "class=\"q\">").ends_with('?'), "{l}");
            (between(l, "class=\"id\">"), between(l, "class=\"level\">"))
        })
        .collect();
    let text = std::fs::read_to_string(root().join("catalog.toml")).unwrap();
    let catalog: toml::Table = toml::from_str(&text).unwrap();
    let expected: Vec<(String, String)> = catalog["test"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            let field = |k: &str| t[k].as_str().unwrap().to_string();
            (field("id"), field("severity"))
        })
        .collect();
    assert_eq!(shown, expected);
    let n = expected.len();
    assert!(html.contains(&format!("The {n} questions it asks")));
    assert!(html.contains(&format!("runs {n} low-impact security checks")));
}
