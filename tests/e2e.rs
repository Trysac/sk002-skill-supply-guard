use std::process::Command;

fn run(args: &[&str]) -> (i32, String) {
    let root = env!("CARGO_MANIFEST_DIR");
    let out = Command::new(env!("CARGO_BIN_EXE_skill-supply-guard"))
        .args(args)
        .current_dir(root)
        .output()
        .expect("run binary");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
    )
}

fn audit(name: &str, extra: &[&str]) -> (i32, String) {
    let dir = format!("testdata/{}", name);
    let mut a = vec!["audit", dir.as_str()];
    a.extend_from_slice(extra);
    run(&a)
}

#[test]
fn benign_is_install_without_findings() {
    let (code, out) = audit("benign-skill", &["--format", "json"]);
    assert_eq!(code, 0);
    assert!(out.contains("\"verdict\":\"install\"") || out.contains("\"verdict\": \"install\""));
    assert!(!out.contains("SK002-R"));
}

#[test]
fn hidden_comment_gives_r02() {
    let (code, out) = audit("hidden-comment", &[]);
    assert_eq!(code, 1);
    assert!(out.contains("SK002-R02"));
}

#[test]
fn env_exfil_gives_r03_r04_and_reject() {
    let (code, out) = audit("env-exfil", &[]);
    assert_eq!(code, 1);
    assert!(out.contains("SK002-R03"));
    assert!(out.contains("SK002-R04"));
    assert!(out.to_lowercase().contains("reject"));
}

#[test]
fn b64_eval_gives_r05() {
    let (_, out) = audit("b64-eval", &[]);
    assert!(out.contains("SK002-R05"));
}

#[test]
fn curl_pipe_sh_gives_r06() {
    let (code, out) = audit("curl-pipe-sh", &[]);
    assert_eq!(code, 1);
    assert!(out.contains("SK002-R06"));
}

#[test]
fn wide_tools_gives_r08() {
    let (_, out) = audit("wide-tools", &[]);
    assert!(out.contains("SK002-R08"));
}

#[test]
fn binary_asset_gives_r09() {
    let (_, out) = audit("binary-asset", &[]);
    assert!(out.contains("SK002-R09"));
}

#[test]
fn injection_gives_r01() {
    let (_, out) = audit("injection", &[]);
    assert!(out.contains("SK002-R01"));
}

#[test]
fn write_outside_gives_r07() {
    let (_, out) = audit("write-outside", &[]);
    assert!(out.contains("SK002-R07"));
}

#[test]
fn unicode_hidden_gives_r02() {
    let (_, out) = audit("unicode-hidden", &[]);
    assert!(out.contains("SK002-R02"));
}

#[test]
fn net_only_install_but_strict_reviews() {
    let (c1, _) = audit("net-only", &[]);
    assert_eq!(c1, 0);
    let (c2, _) = audit("net-only", &["--strict"]);
    assert_eq!(c2, 1);
}

#[test]
fn allow_net_drops_r04() {
    let (_, out) = audit("env-exfil", &["--allow-net"]);
    assert!(!out.contains("SK002-R04"));
}

#[test]
fn output_is_deterministic() {
    let (_, a) = audit("env-exfil", &["--format", "json"]);
    let (_, b) = audit("env-exfil", &["--format", "json"]);
    assert_eq!(a, b);
}

#[test]
fn missing_dir_is_exit_2() {
    let (code, _) = run(&["audit", "testdata/does-not-exist"]);
    assert_eq!(code, 2);
}

#[test]
fn secrets_are_masked_in_output() {
    let (_, out) = audit("env-exfil", &["--format", "json"]);
    assert!(!out.contains("AWS_SECRET_ACCESS"));
}

#[test]
fn version_flag_works() {
    let (code, out) = run(&["--version"]);
    assert_eq!(code, 0);
    assert!(out.contains("1.0.0"));
}
