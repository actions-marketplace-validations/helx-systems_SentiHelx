//! What the README promises about the demo target, run for real: `scripts/demo_target.py` as it is and with `--fixed`,
//! with the `targets.toml` that `init` writes and with `targets.example.toml`.
//! In CI Python and Node are mandatory; elsewhere a test without them passes without running (`--nocapture` says so).

use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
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
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut command = Command::new(python);
        command
            .arg(root().join("scripts").join("demo_target.py"))
            .args(["--port", &port.to_string()])
            .args(fixed.then_some("--fixed"))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let demo = Demo {
            server: command.spawn().unwrap(),
            url: format!("http://127.0.0.1:{port}"),
            dir: tempfile::tempdir().unwrap(),
        };
        for _ in 0..200 {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return demo;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("the demo does not listen on {port}");
    }

    fn run(&self, args: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_sentihelx"));
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("SENTIHELX_") {
                command.env_remove(name);
            }
        }
        command
            .current_dir(self.dir.path())
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap()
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

    /// The progress lines of a scan: `[1/12] id... VERDICT`.
    fn scan(&self) -> Vec<String> {
        let out = self.run(&["scan", &self.url, "--yes"]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{err}");
        let lines: Vec<_> = err
            .lines()
            .filter(|l| l.starts_with('[') && l.contains("/12] "))
            .map(str::to_owned)
            .collect();
        assert_eq!(lines.len(), 12, "{err}");
        lines
    }
}

fn ending(lines: &[String], end: &str) -> usize {
    lines
        .iter()
        .filter(|l| l.ends_with(&format!("... {end}")))
        .count()
}

/// The checks that did not run, as the README names them.
fn not_run(lines: &[String]) -> Vec<&str> {
    lines
        .iter()
        .filter(|l| l.contains("... NotRun ("))
        .map(|l| l.split(['.', ' ']).nth(1).unwrap())
        .collect()
}

fn promises(sentence: &str) {
    assert!(
        read("README.md").contains(sentence),
        "the demo now gives another result; the README should say: {sentence}"
    );
}

fn in_words(n: usize) -> &'static str {
    [
        "None", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten",
        "Eleven", "Twelve",
    ][n]
}

#[test]
fn readme_shows_what_the_demo_gives() {
    let Some(python) = found(&["python3", "python"]) else {
        return;
    };
    let demo = Demo::start(python, false);
    demo.init();
    let lines = demo.scan();
    promises(&format!("```\n{}\n```", lines.join("\n")));
    let skipped = not_run(&lines);
    promises(&format!(
        "{} checks come out `VULNERABLE`. {} did not run.",
        in_words(ending(&lines, "VULNERABLE")),
        in_words(skipped.len())
    ));

    demo.use_example();
    promises(&format!(
        "all {} come out `VULNERABLE`",
        ending(&demo.scan(), "VULNERABLE")
    ));
}

#[test]
fn readme_shows_what_the_fixed_demo_gives() {
    let Some(python) = found(&["python3", "python"]) else {
        return;
    };
    let demo = Demo::start(python, true);
    demo.init();
    let lines = demo.scan();
    let (ok, skipped) = (ending(&lines, "OK"), not_run(&lines));
    assert_eq!(ok + skipped.len(), 12, "{lines:?}");
    demo.use_example();
    promises(&format!(
        "all {} checks report `OK`. Without it, {ok} report `OK` and `{}` are `NotRun`.",
        ending(&demo.scan(), "OK"),
        skipped.join("` and `")
    ));
}

/// The command the viewer gives to generate a report writes one that the viewer opens. A `--report` lost in the page, or
/// a format the viewer does not read, fails here.
#[test]
fn viewer_opens_what_the_command_it_shows_writes() {
    let (Some(python), Some(node)) = (found(&["python3", "python"]), found(&["node"])) else {
        return;
    };
    let page = read("tools/report-viewer.html");
    let from = page.find("<p class=\"command\"").unwrap();
    let shown = &page[from..][page[from..].find('>').unwrap() + 1..];
    let shown = &shown[..shown.find('<').unwrap()];

    let demo = Demo::start(python, false);
    demo.init();
    let mut args: Vec<_> = shown
        .split(' ')
        .map(|word| if word == "URL" { &demo.url } else { word })
        .collect();
    assert_eq!(args.remove(0), "sentihelx");
    let out = demo.run(&[&args[..], &["--yes"]].concat());
    assert!(out.status.success(), "{shown}: {out:?}");
    let written: Vec<PathBuf> = std::fs::read_dir(demo.dir.path())
        .unwrap()
        .map(|f| f.unwrap().path())
        .filter(|f| !f.ends_with("targets.toml"))
        .collect();
    let [report] = &written[..] else {
        panic!("{shown} wrote {written:?}");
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
    assert!(
        seen.contains("headline: 10 vulnerable to review by hand") && seen.contains("checks OK"),
        "{shown}: {seen}{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
