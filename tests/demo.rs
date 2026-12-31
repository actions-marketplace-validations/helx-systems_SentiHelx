//! What the README promises about `sentihelx demo`, run for real, and that `scripts/demo_target.py` still gives the same.
//! In CI Python and Node are mandatory; elsewhere a test without them passes without running (`--nocapture` says so).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(path: &str) -> String {
    std::fs::read_to_string(root().join(path))
        .unwrap()
        .replace("\r\n", "\n")
}

/// `None` (skip) without the program, except in CI.
fn found(names: &[&'static str]) -> Option<&'static str> {
    let program = names.iter().copied().find(|name| {
        Command::new(name)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    });
    assert!(
        program.is_some() || std::env::var_os("CI").is_none(),
        "in CI {names:?} is mandatory and none runs"
    );
    if program.is_none() {
        eprintln!("skipped: none of {names:?} runs");
    }
    program
}

fn run_in(dir: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_sentihelx"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("SENTIHELX_") {
            command.env_remove(name);
        }
    }
    command
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

struct Demo {
    server: Child,
    url: String,
    dir: tempfile::TempDir,
}

impl Drop for Demo {
    fn drop(&mut self) {
        let _ = self.server.kill();
        let _ = self.server.wait();
    }
}

impl Demo {
    fn start(python: &str, fixed: bool) -> Demo {
        // The server takes its own port: one picked here could go to another test before it starts.
        let mut server = Command::new(python)
            .arg(root().join("scripts").join("demo_target.py"))
            .args(["--port", "0"])
            .args(fixed.then_some("--fixed"))
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut ready = String::new();
        let stdout = server.stdout.take().unwrap();
        BufReader::new(stdout).read_line(&mut ready).unwrap();
        let url = ready.split_once("listening on ").map(|(_, url)| url.trim());
        let url = url.unwrap_or_else(|| panic!("the demo did not start: {ready:?}"));
        Demo {
            url: url.to_owned(),
            server,
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn run(&self, args: &[&str]) -> Output {
        run_in(self.dir.path(), args)
    }

    fn init(&self) {
        let out = self.run(&["init", &self.url, "--i-own-this"]);
        assert!(out.status.success(), "{out:?}");
    }

    fn use_example(&self) {
        let example = read("targets.example.toml");
        let listed = "url = \"http://127.0.0.1:3000\"";
        assert_eq!(example.matches(listed).count(), 1);
        let targets = example.replace(listed, &format!("url = \"{}\"", self.url));
        std::fs::write(self.dir.path().join("targets.toml"), targets).unwrap();
    }
}

fn promises(sentence: &str) {
    assert!(
        read("README.md").contains(sentence),
        "the demo now gives another result; the README should say: {sentence}"
    );
}

/// `sentihelx demo` in an empty folder: what it prints and the only file it writes.
fn built_in(extra: &[&str]) -> (String, String) {
    let dir = tempfile::tempdir().unwrap();
    let out = run_in(dir.path(), &[&["demo"], extra].concat());
    assert!(out.status.success(), "{out:?}");
    let written: Vec<PathBuf> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|f| f.unwrap().path())
        .collect();
    let [report] = &written[..] else {
        panic!("wrote {written:?}");
    };
    let name = report.file_stem().unwrap();
    assert_eq!(name, "sentihelx-demo-report");
    (
        String::from_utf8(out.stderr).unwrap(),
        std::fs::read_to_string(report).unwrap(),
    )
}

#[test]
fn readme_shows_what_the_demo_gives() {
    let (seen, report) = built_in(&[]);
    let lines: Vec<&str> = seen
        .lines()
        .filter(|l| l.contains("/12] ") && l.contains("... ") || l.starts_with("Result: "))
        .collect();
    assert_eq!(lines.len(), 13, "{seen}");
    promises(&format!("```\n{}\n```", lines.join("\n")));
    assert!(report.contains(lines[12]), "{report}");

    let (fixed, _) = built_in(&["--fixed"]);
    let result = fixed.lines().find(|l| l.starts_with("Result: ")).unwrap();
    promises(&format!("`{result}`"));
    assert!(result.starts_with("Result: 0 problems"), "{result}");
}

/// Each message the README explains is one that the command prints.
#[test]
fn readme_explains_messages_that_exist() {
    let Some(python) = found(&["python3", "python"]) else {
        return;
    };
    let mut demo = Demo::start(python, false);
    let unlisted = demo.run(&["scan", &demo.url, "--yes"]);
    demo.init();
    let scanned = demo.run(&["scan", &demo.url, "--yes"]);
    // Port 1: nobody listens there, and no parallel test can be given it as a free port.
    demo.url = "http://127.0.0.1:1".to_owned();
    demo.init();
    let refused = demo.run(&["scan", &demo.url, "--yes", "--only", "headers"]);
    // A server that takes the connection and never answers.
    let mute = TcpListener::bind("127.0.0.1:0").unwrap();
    demo.url = format!("http://{}", mute.local_addr().unwrap());
    demo.init();
    let quick = ["--yes", "--only", "methods", "--timeout", "1"];
    let hung = demo.run(&[&["scan", &demo.url], &quick[..]].concat());
    let printed = [unlisted, scanned, refused, hung].map(|o| String::from_utf8(o.stderr).unwrap());

    let readme = read("README.md");
    let table = readme.split("| Message | What to do |\n|---|---|\n").nth(1);
    let table = table.unwrap().split("\n\n").next().unwrap();
    let quoted: Vec<&str> = table
        .lines()
        .flat_map(|row| {
            row.split(" | ")
                .next()
                .unwrap()
                .split('`')
                .skip(1)
                .step_by(2)
        })
        .map(|quote| quote.split("...").next().unwrap())
        .collect();
    assert_eq!(quoted.len(), 7, "{quoted:?}");
    for message in quoted {
        let seen = printed.iter().any(|text| text.contains(message));
        assert!(seen, "nothing prints {message}: {printed:?}");
    }
}

/// The example that says it is fixed is: the same addresses as in `demo::tests`, against the Python one.
#[test]
fn the_fixed_python_login_only_goes_to_its_own_pages() {
    let Some(python) = found(&["python3", "python"]) else {
        return;
    };
    let demo = Demo::start(python, true);
    let goes_to = |next: &str| {
        let mut stream = TcpStream::connect(demo.url.strip_prefix("http://").unwrap()).unwrap();
        write!(stream, "GET /login?next={next} HTTP/1.0\r\n\r\n").unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        let location = answer.lines().find_map(|l| l.strip_prefix("Location: "));
        location.unwrap_or_else(|| panic!("{answer}")).to_owned()
    };
    assert_eq!(goes_to("/account%3Ftab=1"), "/account?tab=1");
    for other in [
        "https://evil.example/x",
        "//evil.example/x",
        "///evil.example/x",
        "/%5Cevil.example/x",
        "/%09/evil.example/x",
        "/%0A/evil.example/x",
        "%5C%5Cevil.example/x",
        "javascript:alert(1)",
        "evil.example",
        "%20/account",
    ] {
        assert_eq!(goes_to(other), "/", "{other}");
    }
}

/// Every run starts its own site and nothing is left: the port of the run before is closed, and a `targets.toml` that is
/// already in the folder stays as it was.
#[test]
fn the_demo_leaves_nothing_running_and_does_not_touch_targets_toml() {
    let dir = tempfile::tempdir().unwrap();
    let mine = dir.path().join("targets.toml");
    std::fs::write(&mine, "not even valid").unwrap();
    // Nothing that configures a scan reaches it either.
    std::fs::write(dir.path().join("sentihelx.toml"), "not even valid").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_sentihelx"))
        .current_dir(dir.path())
        .arg("demo")
        .env("SENTIHELX_CATALOG", "missing.toml")
        .env("SENTIHELX_TARGETS", "missing.toml")
        .env("SENTIHELX_REPORT", "other.md")
        .env("SENTIHELX_LLM_CMD", "missing-program")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let seen = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{seen}");
    assert!(seen.contains("Result: 12 problems"), "{seen}");
    assert!(seen.ends_with("then sentihelx scan <url>\n"), "{seen}");
    assert!(!dir.path().join("other.md").exists());
    assert_eq!(std::fs::read_to_string(&mine).unwrap(), "not even valid");
    let port = seen.split("http://127.0.0.1:").nth(1).unwrap();
    let port: String = port.chars().take_while(char::is_ascii_digit).collect();
    let addr = format!("127.0.0.1:{port}").parse().unwrap();
    assert!(TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_err());
    // There is no way to point it at anything else.
    let other = run_in(dir.path(), &["demo", "http://127.0.0.1:9"]);
    assert_eq!(other.status.code(), Some(2), "{other:?}");
}

/// The two demos cannot drift apart: same result, issues and verdict in each check.
#[test]
fn the_python_demo_gives_the_same_as_the_built_in_one() {
    let Some(python) = found(&["python3", "python"]) else {
        return;
    };
    let rows = |report: &str| -> Vec<String> {
        let report: serde_json::Value = serde_json::from_str(report).unwrap();
        let findings = report["findings"].as_array().unwrap();
        findings
            .iter()
            .map(|f| {
                format!(
                    "{} {} {} {} {}",
                    f["test_id"], f["outcome"], f["issues"], f["status_reason"], f["verdict"]
                )
            })
            .collect()
    };
    for fixed in [false, true] {
        let demo = Demo::start(python, fixed);
        demo.use_example();
        let out = demo.run(&["scan", &demo.url, "--yes", "--format", "json"]);
        assert!(out.status.success(), "{out:?}");
        let python = std::fs::read_to_string(demo.dir.path().join("sentihelx-report.json"));
        let extra = ["--format", "json", "--fixed"];
        let (_, own) = built_in(&extra[..if fixed { 3 } else { 2 }]);
        assert_eq!(rows(&own), rows(&python.unwrap()), "fixed: {fixed}");
    }
}

/// Each command the viewer shows writes a report that the viewer opens: first the demo, which needs no site, then the
/// scan. A `--report` lost in the page, or a format the viewer does not read, fails here.
#[test]
fn viewer_opens_what_the_command_it_shows_writes() {
    let (Some(python), Some(node)) = (found(&["python3", "python"]), found(&["node"])) else {
        return;
    };
    let page = read("tools/report-viewer.html");
    let shown: Vec<&str> = page
        .split("<p class=\"command")
        .skip(1)
        .map(|from| &from[from.find('>').unwrap() + 1..from.find('<').unwrap()])
        .collect();
    let [built_in_demo, scan] = shown[..] else {
        panic!("the demo and the scan commands, in that order: {shown:?}");
    };
    assert!(
        built_in_demo.starts_with("sentihelx demo "),
        "{built_in_demo}"
    );
    assert!(scan.contains(" --report "), "{scan}");

    let demo = Demo::start(python, false);
    demo.init();
    let empty = tempfile::tempdir().unwrap();
    for (command, dir, found) in [
        (built_in_demo, empty.path(), 12),
        (scan, demo.dir.path(), 10),
    ] {
        let mut args: Vec<&str> = command
            .split(' ')
            .skip(1)
            .map(|word| if word == "URL" { &demo.url } else { word })
            .collect();
        if command == scan {
            args.push("--yes");
        }
        let out = run_in(dir, &args);
        assert!(out.status.success(), "{command}: {out:?}");
        let written: Vec<PathBuf> = std::fs::read_dir(dir)
            .unwrap()
            .map(|f| f.unwrap().path())
            .filter(|f| !f.ends_with("targets.toml"))
            .collect();
        let [report] = &written[..] else {
            panic!("{command} wrote {written:?}");
        };

        let out = Command::new(node)
            .arg(root().join("tests").join("viewer_page.mjs"))
            .arg(root().join("tools").join("report-viewer.html"))
            .arg(report)
            .arg("opens")
            .output()
            .unwrap();
        let seen = String::from_utf8_lossy(&out.stdout);
        // Without an LLM, every finding is left for a person.
        let headline = format!("headline: {found} vulnerable to review by hand");
        assert!(
            seen.contains(&headline) && seen.contains("checks OK"),
            "{command}: {seen}{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
