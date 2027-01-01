//! Audit verification exposes the verifier code in the binary envelope.

#![allow(clippy::panic, reason = "test assertions")]

use std::path::Path;
use std::process::Command;

use stellar_agent_core::audit_log::{
    entry::{AuditEntry, NewToolInvocation},
    schema::PolicyDecision,
    writer::AuditWriter,
};

use super::output_failure_exit_code::{assert_output_failure, assert_table_refusal};

/// Writes three chained entries to a new log at `path`.
fn write_log(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let mut writer = AuditWriter::open(path.to_path_buf(), None)?;
    for i in 0..3 {
        writer.write_entry(AuditEntry::new_tool_invocation(NewToolInvocation::new(
            "stellar_pay_commit",
            "stellar:testnet",
            vec!["destination".to_owned()],
            PolicyDecision::Allow,
            format!("verify-{i}"),
        )))?;
    }
    Ok(())
}

/// Breaks the chain of the log at `path` by renaming the tool of its second
/// entry.
fn tamper(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let content = std::fs::read_to_string(path)?;
    let mut rows: Vec<serde_json::Value> = content
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    rows[1]["tool"] = serde_json::Value::String("tampered".to_owned());
    let tampered = rows
        .iter()
        .map(serde_json::to_string)
        .collect::<Result<Vec<_>, _>>()?;
    std::fs::write(path, tampered.join("\n") + "\n")?;
    Ok(())
}

/// `audit verify <path> --output <format>` with `home` as the wallet home.
fn verify(home: &Path, path: &Path, format: &str) -> Result<Command, Box<dyn std::error::Error>> {
    let mut command = stellar_agent_test_support::cli_child::cli_command(
        env!("CARGO_BIN_EXE_stellar-agent"),
        home,
    )?;
    command
        .args(["audit", "verify"])
        .arg(path)
        .args(["--output", format])
        .env("STELLAR_AGENT_HOME", home)
        .env_remove("STELLAR_AGENT_PROFILE");
    Ok(command)
}

#[test]
fn tampered_log_exits_1_with_chain_broken_code() -> Result<(), Box<dyn std::error::Error>> {
    let dir = stellar_agent_test_support::sandbox::StateSandbox::new()?;
    let path = dir.path().join("audit.jsonl");
    write_log(&path)?;
    tamper(&path)?;
    let output = verify(dir.path(), &path, "json")?.output()?;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(
        envelope["error"]["code"], "audit.chain_broken",
        "{envelope}"
    );
    Ok(())
}

/// `--output table` prints one line per field of the result, and the refusal
/// of a path without a parent and that of a broken chain as the error line.
#[test]
fn audit_verify_table_prints_fields_and_refusals() -> Result<(), Box<dyn std::error::Error>> {
    let dir = stellar_agent_test_support::sandbox::StateSandbox::new()?;
    let path = dir.path().join("audit.jsonl");
    write_log(&path)?;

    let result = verify(dir.path(), &path, "table")?.output()?;
    assert_eq!(result.status.code(), Some(0), "{result:?}");
    assert_eq!(
        String::from_utf8(result.stdout)?,
        format!(
            "anchor.reason: no --profile supplied; the tip anchor is held per profile\n\
             anchor.status: not_checked\n\
             audit_writer_degraded: false\n\
             entries_verified: 3\n\
             entry_tags_boundary: -\n\
             entry_tags_verified: false\n\
             files_walked: 1\n\
             hmac_verified: false\n\
             outbox_pending: 0\n\
             per_file.0.entries_verified: 3\n\
             per_file.0.hmac_verified: -\n\
             per_file.0.path: {}\n\
             warnings: -\n",
            path.display().to_string().replace('\\', "\\\\")
        )
    );

    tamper(&path)?;
    let mut refusals = vec![(path.as_path(), "audit.chain_broken")];
    if cfg!(unix) {
        refusals.push((Path::new("/"), "audit.path_contract"));
    }
    for (path, code) in refusals {
        assert_table_refusal(
            |format| verify(dir.path(), path, format).unwrap_or_else(|e| panic!("{e}")),
            code,
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn audit_verify_reports_parent_metadata_failures() -> Result<(), Box<dyn std::error::Error>> {
    let dir = stellar_agent_test_support::sandbox::StateSandbox::new()?;
    let parent = dir.path().join("parent");
    let path = parent.join("child/audit.jsonl");
    for (code, text) in [
        (
            "audit.log_not_found",
            "log_path must name an existing audit log file",
        ),
        (
            "audit.io_error",
            "audit.io_error: cannot read parent directory metadata:",
        ),
    ] {
        if code == "audit.io_error" {
            // A file in the path makes metadata fail even for a privileged test runner.
            std::fs::write(&parent, [])?;
        }
        let output = verify(dir.path(), &path, "json")?.output()?;
        assert_eq!(output.status.code(), Some(1));
        let env: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(env["error"]["code"], code, "{env}");
        assert!(
            env["error"]["message"]
                .as_str()
                .is_some_and(|message| message.starts_with(text)),
            "{env}"
        );
    }
    Ok(())
}

/// The JSON of a log whose name holds a format character carries its escape,
/// and a result that cannot be written exits 1 in both formats.
#[test]
fn audit_verify_escapes_its_json_and_exits_1_without_stdout()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = stellar_agent_test_support::sandbox::StateSandbox::new()?;
    let path = dir.path().join("audit\u{202e}.jsonl");
    write_log(&path)?;
    let output = verify(dir.path(), &path, "json")?.output()?;
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let stdout = String::from_utf8(output.stdout)?;
    assert!(stdout.contains(r"audit\u202e.jsonl"), "{stdout}");
    assert!(!stdout.contains('\u{202e}'), "{stdout}");

    for format in ["json", "table"] {
        assert_output_failure(&mut verify(dir.path(), &path, format)?);
    }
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

#[test]
fn verify_requires_a_path_or_explicit_profile() -> Result<(), Box<dyn std::error::Error>> {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new()?;
    let mut command = stellar_agent_test_support::cli_child::cli_command(
        env!("CARGO_BIN_EXE_stellar-agent"),
        home.path(),
    )?;
    command
        .args(["audit", "verify"])
        .env("STELLAR_AGENT_PROFILE", "missing");
    let usage = command.output()?;
    assert!(!usage.status.success());
    let json: serde_json::Value = serde_json::from_slice(&usage.stdout)?;
    assert_eq!(json["error"]["code"], "validation.usage_error");
    assert!(
        json["error"]["message"]
            .as_str()
            .is_some_and(|s| s.contains("log_path")),
        "{json}"
    );
    let path = home.path().join("audit.jsonl");
    write_log(&path)?;
    let explicit = super::tx_receipt_clear_integration::command(
        home.path(),
        &["audit", "verify", "--profile", "missing"],
    )
    .output()?;
    let refusal: serde_json::Value = serde_json::from_slice(&explicit.stdout)?;
    assert_eq!(refusal["error"]["code"], "validation.profile_not_found");
    let checked = command.arg(path).output()?;
    assert!(checked.status.success());
    Ok(())
}
