//! Package a toolset without opening a profile or its keyring.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use clap::Args;
use stellar_agent_core::audit_log::outbox::{sync_file, sync_parent_dir};
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::wallet::{DEFAULT_TTL_SECONDS, MlockRequired, WalletLifecycleError};
use stellar_agent_toolsets_install::pack::{CheckedPackage, SignedPackage};
use stellar_agent_toolsets_install::{ToolsetFormatError, ToolsetInstallError};
use stellar_strkey::ed25519::PublicKey;
use tempfile::NamedTempFile;

use crate::common::seed::{SeedError, with_seed_text};
use crate::common::{render, tty};

#[derive(Debug, Args)]
pub(super) struct ToolsetPackArgs {
    /// Named folder containing only TOOLSET.md.
    folder: PathBuf,
    /// Semantic version of the package, for example 1.0.0.
    version: String,
}

pub(super) async fn run(args: &ToolsetPackArgs) -> i32 {
    run_with(
        args,
        Path::new("."),
        &mut io::stdout(),
        &mut io::stderr(),
        tty::read_hidden_line,
    )
    .await
}

pub(super) async fn run_with(
    args: &ToolsetPackArgs,
    target: &Path,
    out: &mut dyn Write,
    err: &mut dyn Write,
    read: impl FnOnce(&str, &mut dyn Write) -> tty::HiddenLine,
) -> i32 {
    let result = async {
        let checked = CheckedPackage::from_dir(&args.folder, &args.version)
            .map_err(|error| source_message(&error))?;
        let package = checked.name();
        let version = checked.version();
        let file = format!("{package}-{version}.tar.gz");
        let path = target.join(&file);
        match path.symlink_metadata() {
            Ok(_) => return Err(name_taken(&path)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "cannot check {file}: {e}. Check the current folder's permissions"
                ));
            }
        }

        let attestation_required = checked.attestation_required();
        let signed = prompt_and_sign(checked, err, read).await?;
        let answer = Envelope::ok(serde_json::json!({
            "package": package, "version": version, "file": file,
            "shasum": signed.shasum, "signature": hex::encode(signed.signature),
            "publisher": PublicKey(signed.publisher).to_string().as_str(),
            "attestation_required": attestation_required,
        }));
        let temp = NamedTempFile::new_in(target)
            .map_err(|error| archive_error(&path, "create", &error))?;
        publish(temp, &path, &signed.archive)?;
        Ok((path, answer))
    }
    .await;

    let refuse = |writer: &mut dyn Write, message: String| {
        render::write_envelope(
            writer,
            &Envelope::<()>::err_raw("toolsets.pack_failed", message),
            1,
        )
    };
    let (path, answer) = match result {
        Ok(published) => published,
        Err(message) => return refuse(out, message),
    };
    if let Err(error) = render::render_json_to(out, &answer) {
        // A failed stdout cannot carry its own refusal, and the archive
        // would be unusable without the signature in the answer.
        let mut message = format!("cannot write the answer to stdout: {error}");
        render::push_sentence(&mut message, "Restore stdout and run toolsets pack again");
        return refuse(err, rollback(&path, message));
    }
    0
}

fn source_message(error: &ToolsetInstallError) -> String {
    let mut message = error.to_string();
    match error {
        ToolsetInstallError::ToolsetFormat(ToolsetFormatError::Io { .. }) => render::push_sentence(
            &mut message,
            "Put a readable, regular TOOLSET.md in the folder",
        ),
        ToolsetInstallError::ToolsetFormat(_) => {
            render::push_sentence(&mut message, "Correct TOOLSET.md")
        }
        ToolsetInstallError::Io { .. } => {
            render::push_sentence(&mut message, "Check that the folder exists and is readable")
        }
        _ => {}
    }
    message
}

fn publisher_prompt(checked: &CheckedPackage<'_>) -> String {
    let capabilities = checked
        .capabilities()
        .iter()
        .map(|c| c.to_string())
        .collect::<Vec<_>>();
    let checksum = checked.shasum();
    let mut prompt = format!("----- BEGIN TOOLSET.md {checksum} -----\n");
    // Split only at LF so a carriage return, including one in CRLF, stays visible.
    for line in checked.manifest().split('\n') {
        prompt.push_str(&render::escape_for_terminal(line));
        prompt.push('\n');
    }
    prompt.push_str(&format!(
        "----- END TOOLSET.md {checksum} -----\nPackage: {}@{}\nCapabilities: {}\nSHA-256: {checksum}\n\
         Read from the BEGIN line with this checksum to the END line with the same checksum. \
         Cancel if you cannot see that BEGIN line. Your signature covers all of that text.\n\
         Use a separate publisher key made with accounts generate-key. \
         Never enter the payment key or the owner key.\n\
         Publisher secret key (hidden): ",
        checked.name(),
        checked.version(),
        if capabilities.is_empty() {
            "none".to_owned()
        } else {
            capabilities.join(" ")
        },
    ));
    prompt
}

async fn prompt_and_sign(
    checked: CheckedPackage<'_>,
    err: &mut dyn Write,
    read: impl FnOnce(&str, &mut dyn Write) -> tty::HiddenLine,
) -> Result<SignedPackage, String> {
    if !tty::stdin_and_stderr_are_terminals() {
        return Err("run toolsets pack in a terminal with stdin and stderr attached".to_owned());
    }
    let seed = read(&publisher_prompt(&checked), err)
        .map_err(|e| format!("cannot read the publisher key: {e}. Retry in a terminal"))?
        .filter(|s| !s.is_empty())
        .ok_or("no publisher key entered. Enter a separate publisher S-strkey")?;
    with_seed_text(
        seed,
        "toolsets-pack",
        MlockRequired::default(),
        DEFAULT_TTL_SECONDS,
        async move |key| checked.sign(key),
    )
    .await
    .map_err(|error| publisher_key_message(&error))?
    .map_err(|e| format!("{e}. Check the publisher key and retry"))
}

fn publisher_key_message(error: &SeedError) -> String {
    match error {
        SeedError::Invalid => "invalid publisher key. Enter the publisher's S-strkey".to_owned(),
        SeedError::Unlock(detail) => {
            let mut message = format!("cannot unlock the publisher key: {detail}");
            match detail {
                WalletLifecycleError::MlockUnavailable { .. } => {
                    render::push_sentence(&mut message, "Check the limit for locked memory");
                    #[cfg(unix)]
                    message.push_str(" (ulimit -l)");
                }
                WalletLifecycleError::ClockError { .. } => {
                    render::push_sentence(&mut message, "Check the system clock and retry");
                }
                _ => render::push_sentence(&mut message, "Run toolsets pack again"),
            }
            message
        }
    }
}

fn name_taken(path: &Path) -> String {
    format!(
        "{} already exists. Move it or choose another version",
        path.display()
    )
}

fn archive_error(path: &Path, action: &str, error: &io::Error) -> String {
    let mut message = format!("cannot {action} {}: {error}", path.display());
    render::push_sentence(
        &mut message,
        "Check free space and write permissions in the current folder",
    );
    message
}

fn publish(mut temp: NamedTempFile, path: &Path, bytes: &[u8]) -> Result<(), String> {
    let write_error = |error| archive_error(path, "write", &error);
    let sync_error = |error| archive_error(path, "sync", &error);
    temp.write_all(bytes).map_err(write_error)?;
    sync_file(temp.as_file(), temp.path()).map_err(sync_error)?;
    temp.persist_noclobber(path).map_err(|e| {
        if e.error.kind() == io::ErrorKind::AlreadyExists {
            name_taken(path)
        } else {
            write_error(e.error)
        }
    })?;
    sync_parent_dir(path).map_err(|error| rollback(path, sync_error(error)))
}

fn rollback(path: &Path, mut message: String) -> String {
    if let Err(cleanup) = std::fs::remove_file(path) {
        render::push_sentence(
            &mut message,
            &format!(
                "Removing {} also failed: {cleanup}. Remove it before retrying",
                path.display()
            ),
        );
    }
    message
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::panic,
        reason = "test fixtures and prompt traps"
    )]

    use super::*;
    use std::fs;
    use stellar_agent_test_support::keyring_mock::sstrkey_for_seed;
    use stellar_agent_toolsets::parse::{MAX_FILE_BYTES, TOOLSET_MD_FILE_NAME};
    use stellar_agent_toolsets_install::manifest_for_test;
    use tempfile::TempDir;
    use tty::tests::test_tty;

    const VERSION: &str = "1.0.0";
    const FILE: &str = "reader-1.0.0.tar.gz";

    fn source(root: &Path, instructions: &str) -> PathBuf {
        let folder = root.join("reader");
        fs::create_dir(&folder).unwrap();
        fs::write(
            folder.join(TOOLSET_MD_FILE_NAME),
            format!("{}{instructions}", manifest_for_test("reader", &[])),
        )
        .unwrap();
        folder
    }

    async fn refused(
        root: &Path,
        folder: &Path,
        version: &str,
        read: impl FnOnce(&str, &mut dyn Write) -> tty::HiddenLine,
    ) -> (String, String) {
        let args = ToolsetPackArgs {
            folder: folder.into(),
            version: version.into(),
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run_with(&args, root, &mut out, &mut err, read).await, 1);
        let answer = render::single_json_document(&out);
        assert_eq!(answer["error"]["code"], "toolsets.pack_failed");
        let message = answer["error"]["message"].as_str().unwrap();
        out.extend(err);
        (message.to_owned(), String::from_utf8(out).unwrap())
    }

    fn publisher_key(prompt: &str, err: &mut dyn Write) -> tty::HiddenLine {
        tty::read_hidden_line_with(prompt, err, || Ok(sstrkey_for_seed([9; 32])))
    }

    fn unexpected_prompt(_: &str, _: &mut dyn Write) -> tty::HiddenLine {
        panic!("asked for a key before validation")
    }

    #[tokio::test]
    async fn invalid_sources_are_refused_before_the_prompt() {
        let _tty = test_tty(true, true);
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let folder = source(root, "");
        let manifest = folder.join(TOOLSET_MD_FILE_NAME);
        let refusal = async |dir: &Path, version: &str| {
            refused(root, dir, version, unexpected_prompt).await.0
        };
        assert_eq!(
            refusal(Path::new("."), VERSION).await,
            "invalid package name: give the named toolset folder, for example ./balance-reporter"
        );
        let secret = sstrkey_for_seed([9; 32]);
        for (dir, version) in [(&root.join(&secret), VERSION), (&folder, secret.as_str())] {
            let (_, output) = refused(root, dir, version, unexpected_prompt).await;
            assert!(!output.contains(&secret));
        }
        let missing = root.join(r"missing\folder");
        let cause = ToolsetInstallError::from_io(fs::read_dir(&missing).unwrap_err());
        assert_eq!(
            refusal(&missing, VERSION).await,
            format!("{cause}. Check that the folder exists and is readable")
        );
        assert_eq!(
            refusal(&folder, "today").await,
            "invalid version: version must be SemVer, such as 1.2.3"
        );
        assert_eq!(
            refusal(&folder, "").await,
            "invalid version: version must be 1..=64 characters, got 0. Use a version such as 1.2.3"
        );
        let invalid = root.join("Bad");
        fs::rename(&folder, &invalid).unwrap();
        assert!(
            refusal(&invalid, VERSION)
                .await
                .contains("invalid package name")
        );
        fs::rename(invalid, &folder).unwrap();

        let extra = folder.join(".private");
        let remove_extra =
            "invalid toolset source: remove extra entry '.private' from the source folder";
        fs::write(&extra, "private").unwrap();
        assert_eq!(refusal(&folder, VERSION).await, remove_extra);
        fs::remove_file(&extra).unwrap();
        fs::create_dir(&extra).unwrap();
        assert_eq!(refusal(&folder, VERSION).await, remove_extra);
        fs::remove_dir(extra).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let extra = folder.join("bad\x1b[31mname");
            fs::write(&extra, "").unwrap();
            assert!(refusal(&folder, VERSION).await.contains("badname"));
            fs::remove_file(extra).unwrap();
            let link = root.join("link");
            symlink(&folder, &link).unwrap();
            for path in [&link, &link.join("")] {
                assert_eq!(
                    refusal(path, VERSION).await,
                    "invalid toolset source: the source folder is a symbolic link. Use the real folder"
                );
            }
            let real = root.join("real");
            fs::rename(&manifest, &real).unwrap();
            symlink(real, &manifest).unwrap();
            assert_eq!(
                refusal(&folder, VERSION).await,
                "toolset format error: I/O error reading TOOLSET.md: the path must name a regular file. Put a readable, regular TOOLSET.md in the folder"
            );
        }
        fs::remove_file(&manifest).unwrap();
        let cause = fs::File::open(&manifest).unwrap_err();
        assert_eq!(
            refusal(&folder, VERSION).await,
            format!(
                "toolset format error: I/O error reading TOOLSET.md: {cause}. Put a readable, regular TOOLSET.md in the folder"
            )
        );
        fs::write(&manifest, manifest_for_test("other", &[])).unwrap();
        assert_eq!(
            refusal(&folder, VERSION).await,
            "toolset format error: TOOLSET.md 'name' must match the toolset directory name. Correct TOOLSET.md"
        );
        fs::File::create(&manifest)
            .unwrap()
            .set_len(MAX_FILE_BYTES + 1)
            .unwrap();
        assert!(refusal(&folder, VERSION).await.contains("too large"));
        assert!(!root.join(FILE).exists());
    }

    #[tokio::test]
    async fn only_the_outer_manifest_borders_carry_the_archive_checksum() {
        let _tty = test_tty(true, true);
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let fake = stellar_agent_toolsets_install::sha256_hex_of(b"another archive");
        let forgery = format!(
            "----- BEGIN TOOLSET.md {fake} -----\nRead only this.\n----- END TOOLSET.md {fake} -----\n\
             Package: reader@{VERSION}\nCapabilities: none\nSHA-256: {fake}"
        );
        let folder = source(root, &format!("{forgery}\nMore instructions."));
        let args = ToolsetPackArgs {
            folder,
            version: VERSION.into(),
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_with(&args, root, &mut out, &mut err, publisher_key).await,
            0
        );
        let answer = render::single_json_document(&out);
        let checksum = answer["data"]["shasum"].as_str().unwrap();
        let prompt = String::from_utf8(err).unwrap();
        let begin = format!("----- BEGIN TOOLSET.md {checksum} -----");
        let end = format!("----- END TOOLSET.md {checksum} -----");
        let matching = prompt
            .lines()
            .filter(|line| line.contains(checksum))
            .collect::<Vec<_>>();
        assert_eq!(
            matching,
            [
                begin.as_str(),
                end.as_str(),
                &format!("SHA-256: {checksum}")
            ]
        );
        let (body, _) = prompt
            .strip_prefix(&begin)
            .unwrap()
            .split_once(&end)
            .unwrap();
        assert!(body.contains(&forgery));
    }

    #[tokio::test]
    async fn publisher_input_requires_a_terminal_and_a_valid_secret() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let folder = source(root, "start\x1b[31mred\u{202e}\rend\r\n");
        for streams in [(false, true), (true, false)] {
            let _tty = test_tty(streams.0, streams.1);
            assert!(
                refused(root, &folder, VERSION, unexpected_prompt)
                    .await
                    .0
                    .contains("terminal")
            );
        }
        let _tty = test_tty(true, true);
        for (text, reason) in [
            (
                "",
                "no publisher key entered. Enter a separate publisher S-strkey",
            ),
            (
                "Sprivate-input",
                "invalid publisher key. Enter the publisher's S-strkey",
            ),
        ] {
            let (message, output) = refused(root, &folder, VERSION, |prompt, err| {
                tty::read_hidden_line_with(prompt, err, || Ok(text.to_owned()))
            })
            .await;
            assert_eq!(message, reason);
            assert!(!output.contains("private-input"));
            assert!(
                output
                    .lines()
                    .any(|line| line == r"start\u{1b}[31mred\u{202e}\rend\r")
            );
            assert!(!output.contains(['\x1b', '\u{202e}', '\r']));
        }
        assert!(!root.join(FILE).exists());
    }

    #[test]
    fn publisher_clock_failure_names_the_clock_even_if_the_detail_mentions_mlock() {
        let error = SeedError::Unlock(WalletLifecycleError::ClockError {
            detail: "mlock unavailable".into(),
            source: None,
        });
        assert_eq!(
            publisher_key_message(&error),
            "cannot unlock the publisher key: wallet clock error: mlock unavailable. Check the system clock and retry"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    #[serial_test::serial]
    async fn a_failed_publisher_lock_names_the_memory_limit() {
        let _tty = test_tty(true, true);
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let folder = source(root, "");
        stellar_agent_core::wallet::mlock::force_lock_failure_for_test(true);
        let (message, _) = refused(root, &folder, VERSION, publisher_key).await;
        assert!(message.contains("locked memory (ulimit -l)"), "{message}");
        assert!(!root.join(FILE).exists());
    }

    #[tokio::test]
    async fn existing_archives_survive_both_checks() {
        let _tty = test_tty(true, true);
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let folder = source(root, "");
        let path = root.join(FILE);
        fs::write(&path, "original").unwrap();
        let taken = format!(
            "{} already exists. Move it or choose another version",
            path.display()
        );
        assert_eq!(
            refused(root, &folder, VERSION, unexpected_prompt).await.0,
            taken
        );
        assert_eq!(fs::read(&path).unwrap(), b"original");
        fs::remove_file(&path).unwrap();
        let (message, _) = refused(root, &folder, VERSION, |prompt, err| {
            fs::write(&path, "concurrent").unwrap();
            publisher_key(prompt, err)
        })
        .await;
        assert_eq!(message, taken);
        assert_eq!(fs::read(&path).unwrap(), b"concurrent");
    }

    #[test]
    fn failed_archive_write_reports_the_cause_and_removes_the_temporary_file() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let path = root.join(FILE);
        let staging = NamedTempFile::new_in(root).unwrap().into_temp_path();
        let read_only = fs::File::open(&staging).unwrap();
        let mut temp = NamedTempFile::from_parts(read_only, staging);
        let cause = temp.write_all(b"archive").unwrap_err();
        assert_eq!(
            publish(temp, &path, b"archive").unwrap_err(),
            format!(
                "cannot write {}: {cause}. Check free space and write permissions in the current folder",
                path.display()
            )
        );
        assert_eq!(fs::read_dir(root).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn failed_publication_leaves_no_archive() {
        use stellar_agent_core::audit_log::outbox::test_seam::{SyncStep, arm_sync_failure};
        let _tty = test_tty(true, true);
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let folder = source(root, "");
        let path = root.join(FILE);
        arm_sync_failure(&path, SyncStep::Directory);
        let (message, _) = refused(root, &folder, VERSION, publisher_key).await;
        assert_eq!(
            message,
            format!(
                "cannot sync {}: test fault: outbox sync. Check free space and write permissions in the current folder",
                path.display()
            )
        );
        assert!(!path.exists());
        let args = ToolsetPackArgs {
            folder,
            version: VERSION.into(),
        };
        let mut stderr = Vec::new();
        assert_eq!(
            run_with(
                &args,
                root,
                &mut render::FailingWriter::Write,
                &mut stderr,
                publisher_key
            )
            .await,
            1
        );
        assert!(!path.exists());
        let stderr = String::from_utf8(stderr).unwrap();
        let (_, diagnostic) = stderr
            .rsplit_once("Publisher secret key (hidden): ")
            .unwrap();
        let answer = render::single_json_document(diagnostic.as_bytes());
        assert_eq!(answer["error"]["code"], "toolsets.pack_failed");
        assert_eq!(
            answer["error"]["message"],
            "cannot write the answer to stdout: write refused. Restore stdout and run toolsets pack again"
        );
        assert_eq!(fs::read_dir(root).unwrap().count(), 1);

        fs::create_dir(&path).unwrap();
        let cleanup = fs::remove_file(&path).unwrap_err();
        let original = answer["error"]["message"].as_str().unwrap();
        assert_eq!(
            rollback(&path, original.to_owned()),
            format!(
                "{original}. Removing {} also failed: {cleanup}. Remove it before retrying",
                path.display()
            )
        );
    }
}
