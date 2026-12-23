//! These commands must work without a TTY, a keyring, or a network connection.
use std::process::Command;

fn warp() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_warp"));
    cmd.env_remove("WARPGATE_URL").env_remove("WARP_COMPLETE");
    cmd
}

#[test]
fn completion_scripts_register_the_installed_binary() {
    for shell in ["bash", "zsh", "fish", "powershell", "elvish"] {
        let out = warp().args(["completions", shell]).output().unwrap();
        assert!(out.status.success(), "{shell}");
        let script = String::from_utf8(out.stdout).unwrap();
        assert!(script.contains("WARP_COMPLETE") && script.contains("warp"));
    }
}

#[test]
fn list_does_not_write_prompts_to_stdout() {
    let out = warp()
        .args([
            "--no-save",
            "gate.example",
            "list",
            "--json",
            "--browser",
            "system",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("sign in"));
}

#[cfg(target_os = "linux")]
#[test]
fn tab_completes_only_cached_names_for_the_selected_server() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("warp");
    std::fs::create_dir(&path).unwrap();
    std::fs::write(
        path.join("config.toml"),
        r#"
        last_server = "https://gate.example"
        [servers."https://gate.example"]
        devices = ["Docker VM", "Database"]
        [servers."https://other.example"]
        devices = ["Docs"]
    "#,
    )
    .unwrap();
    for command in ["ssh", "sftp"] {
        let complete = |args: &[&str], index| {
            let out = warp()
                .env("XDG_CONFIG_HOME", dir.path())
                .env("WARP_COMPLETE", "zsh")
                .env("_CLAP_COMPLETE_INDEX", index)
                .args(["--", "warp"])
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success());
            String::from_utf8(out.stdout).unwrap()
        };
        assert_eq!(complete(&[command, "do"], "2"), "Docker VM");
        assert_eq!(complete(&["other.example", command, "do"], "3"), "Docs");
        assert_eq!(complete(&["--no-save", command, "do"], "3"), "");
    }
}
