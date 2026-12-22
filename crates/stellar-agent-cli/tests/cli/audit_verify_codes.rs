//! Audit verification exposes the verifier code in the binary envelope.

use stellar_agent_core::audit_log::{
    entry::{AuditEntry, NewToolInvocation},
    schema::PolicyDecision,
    writer::AuditWriter,
};

#[test]
fn tampered_log_exits_1_with_chain_broken_code() -> Result<(), Box<dyn std::error::Error>> {
    let dir = stellar_agent_test_support::sandbox::StateSandbox::new()?;
    let path = dir.path().join("audit.jsonl");
    {
        let mut writer = AuditWriter::open(path.clone(), None)?;
        for i in 0..3 {
            writer.write_entry(AuditEntry::new_tool_invocation(NewToolInvocation::new(
                "stellar_pay_commit",
                "stellar:testnet",
                vec!["destination".to_owned()],
                PolicyDecision::Allow,
                format!("verify-{i}"),
            )))?;
        }
    }
    let content = std::fs::read_to_string(&path)?;
    let mut rows: Vec<serde_json::Value> = content
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    rows[1]["tool"] = serde_json::Value::String("tampered".to_owned());
    let tampered = rows
        .iter()
        .map(serde_json::to_string)
        .collect::<Result<Vec<_>, _>>()?;
    std::fs::write(&path, tampered.join("\n") + "\n")?;
    let output = stellar_agent_test_support::cli_child::cli_command(
        env!("CARGO_BIN_EXE_stellar-agent"),
        dir.path(),
    )?
    .args(["audit", "verify"])
    .arg(&path)
    .env("STELLAR_AGENT_HOME", dir.path())
    .env_remove("STELLAR_AGENT_PROFILE")
    .output()?;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(
        envelope["error"]["code"], "audit.chain_broken",
        "{envelope}"
    );
    Ok(())
}

/// A bare log filename resolves against the current (owned) working directory:
/// `default.jsonl` and `./default.jsonl` verify identically, and a missing bare
/// log reports `audit.log_not_found` without creating a log or a lock file.
#[cfg(unix)]
#[test]
fn audit_verify_bare_filename_uses_current_directory() -> Result<(), Box<dyn std::error::Error>> {
    use serde_json::Value as JsonValue;

    let exe = env!("CARGO_BIN_EXE_stellar-agent");
    let dir = stellar_agent_test_support::sandbox::StateSandbox::temporary()?;
    let home = dir.path();
    std::fs::write(home.join("default.jsonl"), [])?;

    let verify = |name: &str| -> Result<std::process::Output, Box<dyn std::error::Error>> {
        Ok(
            stellar_agent_test_support::cli_child::cli_command(exe, home)?
                .current_dir(home)
                .args(["audit", "verify"])
                .arg(name)
                .output()?,
        )
    };

    let bare = verify("default.jsonl")?;
    assert_eq!(bare.status.code(), Some(0), "{bare:?}");
    let env: JsonValue = serde_json::from_slice(&bare.stdout)?;
    assert_eq!(env["ok"], true, "{env:?}");
    let entries = env["data"]["entries_verified"]
        .as_u64()
        .ok_or("entries_verified missing")?;

    let dot_slash = verify("./default.jsonl")?;
    assert_eq!(dot_slash.status.code(), Some(0), "{dot_slash:?}");
    let env: JsonValue = serde_json::from_slice(&dot_slash.stdout)?;
    assert_eq!(env["ok"], true, "{env:?}");
    assert_eq!(
        env["data"]["entries_verified"]
            .as_u64()
            .ok_or("entries_verified missing")?,
        entries,
        "{env:?}"
    );

    // A missing bare log reaches audit.log_not_found and creates nothing.
    std::fs::remove_file(home.join("default.jsonl"))?;
    let missing = verify("default.jsonl")?;
    assert_eq!(missing.status.code(), Some(1), "{missing:?}");
    let env: JsonValue = serde_json::from_slice(&missing.stdout)?;
    assert_eq!(env["error"]["code"], "audit.log_not_found", "{env:?}");
    assert!(!home.join("default.jsonl").exists());
    assert!(!home.join("default.jsonl.lock").exists());

    Ok(())
}
