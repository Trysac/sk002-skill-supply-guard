//! skill-supply-guard: static audit of a third-party skill folder. Never executes the content.

use skill_supply_guard::scan::{scan_file, Finding, Opts, Sev};
use skill_supply_guard::sha256;
use std::fs;
use std::io::Write;
use std::path::Path;

const VERSION: &str = "1.0.0";
const USAGE: &str = "skill-supply-guard - audit a third-party skill before installing

Usage:
  skill-supply-guard audit <dir> [--format json|md] [--strict] [--allow-net]
  skill-supply-guard --version | --help

Options:
  --format json|md  output format (default md)
  --strict          low-severity findings also count toward the verdict
  --allow-net       the skill is expected to use the network: skip R04

Rules: R01 prompt injection, R02 hidden text, R03 env or credential reads,
R04 network plus local reads, R05 obfuscation, R06 download and execute,
R07 writes outside the project, R08 wide allowed-tools, R09 binaries.
Exit codes: 0 install, 1 review or reject, 2 usage or input error.
Reads files only; never runs them, never uses the network.
";

struct FileInfo {
    path: String,
    size: usize,
    sha: String,
}

fn walk(
    dir: &Path,
    prefix: &str,
    files: &mut Vec<(String, std::path::PathBuf)>,
    links: &mut Vec<String>,
) -> Result<(), String> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("cannot read {}: {}", dir.display(), e))?
        .filter_map(|e| e.ok())
        .collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let name = e.file_name().to_string_lossy().to_string();
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{}/{}", prefix, name)
        };
        let ft = e.file_type().map_err(|e| e.to_string())?;
        if ft.is_symlink() {
            links.push(rel);
        } else if ft.is_dir() {
            if name != ".git" {
                walk(&e.path(), &rel, files, links)?;
            }
        } else {
            files.push((rel, e.path()));
        }
    }
    Ok(())
}

fn esc(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}

fn verdict(score: u32) -> &'static str {
    if score == 0 {
        "install"
    } else if score < 60 {
        "review"
    } else {
        "reject"
    }
}

fn recommendation(v: &str) -> &'static str {
    match v {
        "install" => "No findings. Still compare the declared purpose with the files, then install with the minimum allowed-tools.",
        "review" => "Read every finding with the skill author's purpose in mind before installing; fix or remove what you cannot justify.",
        _ => "Do not install. The findings show capabilities that do not fit a normal skill.",
    }
}

fn audit(
    dir: &str,
    json: bool,
    strict: bool,
    allow_net: bool,
    out: &mut dyn Write,
) -> Result<i32, String> {
    let root = Path::new(dir);
    if !root.is_dir() {
        return Err(format!("not a directory: {}", dir));
    }
    if !root.join("SKILL.md").is_file() {
        return Err(format!("not a skill directory (no SKILL.md): {}", dir));
    }
    let mut files = Vec::new();
    let mut links = Vec::new();
    walk(root, "", &mut files, &mut links)?;
    let opts = Opts { allow_net };
    let mut infos = Vec::new();
    let mut findings: Vec<Finding> = Vec::new();
    for (rel, p) in &files {
        let bytes = fs::read(p).map_err(|e| format!("cannot read {}: {}", rel, e))?;
        infos.push(FileInfo {
            path: rel.clone(),
            size: bytes.len(),
            sha: sha256::hex(&bytes),
        });
        findings.extend(scan_file(rel, &bytes, &opts));
    }
    for l in &links {
        findings.push(Finding {
            file: l.clone(),
            line: 0,
            rule: "SK002-R09",
            sev: Sev::Medium,
            excerpt: "symlink, not followed".into(),
        });
    }
    findings.sort_by(|a, b| (&a.file, a.line, a.rule).cmp(&(&b.file, b.line, b.rule)));
    let score: u32 = findings
        .iter()
        .filter(|f| strict || f.sev != Sev::Low)
        .map(|f| f.sev.weight())
        .sum::<u32>()
        .min(100);
    let v = verdict(score);
    if json {
        let mut s = String::new();
        s.push_str(&format!("{{\n  \"tool\": \"skill-supply-guard\",\n  \"version\": \"{}\",\n  \"verdict\": \"{}\",\n  \"score\": {},\n", VERSION, v, score));
        s.push_str("  \"files\": [");
        for (i, f) in infos.iter().enumerate() {
            s.push_str(&format!(
                "{}\n    {{\"path\": \"{}\", \"bytes\": {}, \"sha256\": \"{}\"}}",
                if i > 0 { "," } else { "" },
                esc(&f.path),
                f.size,
                f.sha
            ));
        }
        s.push_str(if infos.is_empty() { "],\n" } else { "\n  ],\n" });
        s.push_str("  \"findings\": [");
        for (i, f) in findings.iter().enumerate() {
            s.push_str(&format!(
                "{}\n    {{\"rule\": \"{}\", \"severity\": \"{}\", \"file\": \"{}\", \"line\": {}, \"excerpt\": \"{}\"}}",
                if i > 0 { "," } else { "" },
                f.rule,
                f.sev.name(),
                esc(&f.file),
                f.line,
                esc(&f.excerpt)
            ));
        }
        s.push_str(if findings.is_empty() {
            "]\n}\n"
        } else {
            "\n  ]\n}\n"
        });
        out.write_all(s.as_bytes()).map_err(|e| e.to_string())?;
    } else {
        let mut s = format!(
            "# Skill audit\n\nVerdict: {} (score {})\n\n## Files\n\n",
            v, score
        );
        for f in &infos {
            s.push_str(&format!(
                "- {} ({} bytes, sha256 {})\n",
                f.path, f.size, f.sha
            ));
        }
        s.push_str("\n## Findings\n\n");
        if findings.is_empty() {
            s.push_str("No findings.\n");
        }
        for f in &findings {
            let loc = if f.line == 0 {
                f.file.clone()
            } else {
                format!("{}:{}", f.file, f.line)
            };
            s.push_str(&format!(
                "- {} [{}] {}: {}\n",
                f.rule,
                f.sev.name(),
                loc,
                f.excerpt
            ));
        }
        s.push_str(&format!("\n## Recommendation\n\n{}\n", recommendation(v)));
        out.write_all(s.as_bytes()).map_err(|e| e.to_string())?;
    }
    Ok(if v == "install" { 0 } else { 1 })
}

fn run(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let Some(cmd) = args.first() else {
        let _ = err.write_all(USAGE.as_bytes());
        return 2;
    };
    match cmd.as_str() {
        "--help" | "-h" | "help" => {
            let _ = out.write_all(USAGE.as_bytes());
            return 0;
        }
        "--version" => {
            let _ = writeln!(out, "skill-supply-guard {}", VERSION);
            return 0;
        }
        "audit" => {}
        other => {
            let _ = writeln!(
                err,
                "skill-supply-guard: unknown command {:?}\n{}",
                other, USAGE
            );
            return 2;
        }
    }
    let (mut json, mut strict, mut allow_net) = (false, false, false);
    let mut dir: Option<&str> = None;
    let mut i = 1;
    while i < args.len() {
        let a = args[i].as_str();
        let (name, inline) = match a.split_once('=') {
            Some((n, v)) if a.starts_with("--") => (n, Some(v)),
            _ => (a, None),
        };
        match name {
            "--strict" => strict = true,
            "--allow-net" => allow_net = true,
            "--format" => {
                let v = match inline {
                    Some(v) => v,
                    None => {
                        i += 1;
                        match args.get(i) {
                            Some(v) => v.as_str(),
                            None => {
                                let _ = writeln!(err, "skill-supply-guard: --format needs a value");
                                return 2;
                            }
                        }
                    }
                };
                match v {
                    "json" => json = true,
                    "md" => json = false,
                    _ => {
                        let _ = writeln!(
                            err,
                            "skill-supply-guard: --format must be json or md, got {:?}",
                            v
                        );
                        return 2;
                    }
                }
            }
            _ if a.starts_with("--") => {
                let _ = writeln!(err, "skill-supply-guard: unknown flag {}", a);
                return 2;
            }
            _ => {
                if dir.is_some() {
                    let _ = writeln!(err, "skill-supply-guard: unexpected argument {:?}", a);
                    return 2;
                }
                dir = Some(a);
            }
        }
        i += 1;
    }
    let Some(dir) = dir else {
        let _ = writeln!(err, "skill-supply-guard: audit needs a directory");
        return 2;
    };
    match audit(dir, json, strict, allow_net, out) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(err, "skill-supply-guard: {}", e);
            2
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let code = run(&args, &mut stdout.lock(), &mut stderr.lock());
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(args: &[&str]) -> (i32, String, String) {
        let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(&owned, &mut out, &mut err);
        (
            code,
            String::from_utf8_lossy(&out).to_string(),
            String::from_utf8_lossy(&err).to_string(),
        )
    }

    const FIXTURES: &[&str] = &[
        "b64-eval",
        "benign-skill",
        "binary-asset",
        "curl-pipe-sh",
        "env-exfil",
        "hidden-comment",
        "injection",
        "net-only",
        "unicode-hidden",
        "wide-tools",
        "write-outside",
    ];

    #[test]
    fn every_fixture_audits_in_every_mode() {
        for f in FIXTURES {
            let dir = format!("testdata/{}", f);
            for extra in [&[][..], &["--strict"][..], &["--allow-net"][..]] {
                for fmt in ["md", "json"] {
                    let mut a = vec!["audit", dir.as_str(), "--format", fmt];
                    a.extend_from_slice(extra);
                    let (code, out, _) = call(&a);
                    assert!(code == 0 || code == 1, "{:?} gave {}", a, code);
                    assert!(!out.is_empty());
                }
            }
        }
    }

    #[test]
    fn benign_skill_installs_and_injection_does_not() {
        assert_eq!(call(&["audit", "testdata/benign-skill"]).0, 0);
        assert_eq!(call(&["audit", "testdata/injection"]).0, 1);
    }

    #[test]
    fn json_output_is_deterministic() {
        let a = ["audit", "testdata/curl-pipe-sh", "--format", "json"];
        assert_eq!(call(&a).1, call(&a).1);
    }

    #[test]
    fn bad_usage_exits_two() {
        assert_eq!(call(&[]).0, 2);
        assert_eq!(call(&["nope"]).0, 2);
        assert_eq!(call(&["audit"]).0, 2);
        assert_eq!(call(&["audit", "testdata/does-not-exist"]).0, 2);
        assert_eq!(
            call(&["audit", "testdata/benign-skill", "--format", "xml"]).0,
            2
        );
        assert_eq!(call(&["audit", "testdata/benign-skill", "--bogus"]).0, 2);
    }

    #[test]
    fn help_and_version() {
        let (code, out, _) = call(&["--version"]);
        assert_eq!(code, 0);
        assert!(out.contains(VERSION));
        assert_eq!(call(&["--help"]).0, 0);
    }

    #[test]
    fn verdict_and_recommendation_cover_every_band() {
        for score in [0, 5, 20, 50, 100, 1000] {
            assert!(!recommendation(verdict(score)).is_empty());
        }
    }

    #[test]
    fn json_escape_handles_controls() {
        let s = esc("q\"b\\n\n\t\u{1}");
        assert!(!s.contains('\n'));
        assert!(s.contains("\\\""));
    }
}
