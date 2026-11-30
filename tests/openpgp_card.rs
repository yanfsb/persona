use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::tempdir;

fn persona() -> &'static str {
    env!("CARGO_BIN_EXE_persona")
}

fn git_binary() -> PathBuf {
    std::env::var_os("PERSONA_TEST_GIT")
        .map(PathBuf::from)
        .filter(|path| path.is_file())
        .expect("PERSONA_TEST_GIT must point at git")
}

fn write_executable(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn canonical_dir(path: &Path) -> String {
    fs::create_dir_all(path).unwrap();
    fs::canonicalize(path)
        .unwrap()
        .to_string_lossy()
        .into_owned()
}

fn policy(scope: &str, signing: &str) -> String {
    format!(
        r#"
version = 4

[profiles.main]
scopes = [{scope:?}]
name = "Synthetic Main"
email = "main@example.invalid"

[profiles.main.signing]
{signing}
"#
    )
}

fn fake_gpg(path: &Path, log: &Path, fixture: &Path, gnupg_log: &Path) -> PathBuf {
    write_executable(
        path,
        &format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> {}
printf '%s\n' "${{GNUPGHOME-}}" >> {}
case " $* " in
  *" --card-status "*)
    cat {}
    exit 0
    ;;
esac
exit 1
"#,
            log.display(),
            gnupg_log.display(),
            fixture.display()
        ),
    );
    path.to_path_buf()
}

fn persona_command(home: &Path, config: &Path, cwd: &Path) -> Command {
    let mut command = Command::new(persona());
    command
        .env_clear()
        .current_dir(cwd)
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .env("PERSONA_CONFIG_PATH", config)
        .env("PERSONA_GIT", git_binary());
    command
}

#[test]
fn status_stays_offline_and_doctor_reads_the_card() {
    let temporary = tempdir().unwrap();
    let home = temporary.path().join("home");
    let scope = temporary.path().join("scope");
    let scope_path = canonical_dir(&scope);
    let gnupg = temporary.path().join("gnupg");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&gnupg).unwrap();
    let log = temporary.path().join("gpg.log");
    let gnupg_log = temporary.path().join("gnupg-home.log");
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/openpgp-card/present-mismatch.txt");
    let gpg = fake_gpg(&temporary.path().join("gpg"), &log, &fixture, &gnupg_log);
    let config = temporary.path().join("policy.toml");
    fs::write(
        &config,
        policy(
            &scope_path,
            r#"format = "openpgp"
fingerprint = "0123456789abcdef0123456789abcdef01234567"
public_key = "/tmp/main-public.asc"
card_serials = ["12345678", "90ABCDEF"]
"#,
        ),
    )
    .unwrap();

    let status = persona_command(&home, &config, &scope)
        .env("PERSONA_GPG", &gpg)
        .env("GNUPGHOME", &gnupg)
        .args(["status", "--format", "json"])
        .output()
        .unwrap();
    let status_json = String::from_utf8(status.stdout).unwrap();
    assert!(
        !status_json.contains("openpgp.card.serial"),
        "status probed the card: {status_json}"
    );
    assert!(
        !log.exists() || fs::read_to_string(&log).unwrap().is_empty(),
        "status invoked gpg"
    );

    let doctor = persona_command(&home, &config, &scope)
        .env("PERSONA_GPG", &gpg)
        .env("GNUPGHOME", &gnupg)
        .args(["doctor", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(doctor.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&doctor.stdout).unwrap();
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["property"] == "openpgp.card.serial")
        .expect("doctor card finding");
    assert_eq!(finding["status"], "FAIL");
    let reason = finding["coverage_reason"].as_str().unwrap();
    assert!(reason.contains("persona profile `main`"));
    assert!(reason.contains("12345678"));
    assert!(reason.contains("90ABCDEF"));
    assert!(reason.contains("FFFFFFFF"));
    assert!(!reason.to_ascii_lowercase().contains("pin"));
    let invocations = fs::read_to_string(&log).unwrap();
    assert!(invocations.contains("--card-status"));
    assert!(invocations.contains("--with-colons"));
    let seen_home = fs::read_to_string(&gnupg_log).unwrap();
    assert!(seen_home.contains(&gnupg.display().to_string()));
}

#[test]
fn managed_commit_tag_and_push_fail_closed_without_the_expected_card() {
    let temporary = tempdir().unwrap();
    let home = temporary.path().join("home");
    let scope = temporary.path().join("scope");
    let scope_path = canonical_dir(&scope);
    fs::create_dir_all(&home).unwrap();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/openpgp-card");
    for (name, needle) in [
        ("absent.txt", "No card was detected"),
        ("present-mismatch.txt", "FFFFFFFF"),
        ("multiple.txt", "Multiple card serials"),
    ] {
        let log = temporary.path().join(format!("{name}.log"));
        let gpg = fake_gpg(
            &temporary.path().join(format!("gpg-{name}")),
            &log,
            &fixtures.join(name),
            &temporary.path().join(format!("{name}.gnupg")),
        );
        let config = temporary.path().join(format!("{name}.toml"));
        fs::write(
            &config,
            policy(
                &scope_path,
                r#"format = "openpgp"
fingerprint = "0123456789abcdef0123456789abcdef01234567"
signing_key = "abcdef0123456789abcdef0123456789abcdef01!"
public_key = "/tmp/main-public.asc"
card_serials = ["12345678", "90ABCDEF"]
"#,
            ),
        )
        .unwrap();
        for args in [
            vec!["commit", "-m", "blocked"],
            vec!["tag", "-a", "v1", "-m", "blocked"],
            vec!["push"],
        ] {
            let output = persona_command(&home, &config, &scope)
                .env("PERSONA_GPG", &gpg)
                .args(["run", "--", "git"])
                .args(&args)
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                !output.status.success(),
                "{name} {:?} unexpectedly succeeded: {stderr}",
                args
            );
            assert!(
                stderr.contains("persona profile `main`"),
                "{name} {:?}: {stderr}",
                args
            );
            assert!(
                stderr.contains("12345678") && stderr.contains("90ABCDEF"),
                "{name} {:?}: {stderr}",
                args
            );
            assert!(stderr.contains(needle), "{name} {:?}: {stderr}", args);
            assert!(!stderr.to_ascii_lowercase().contains("pin"));
        }
    }
}

#[test]
fn matching_card_forwards_signing_key_and_pinentry_environment() {
    let temporary = tempdir().unwrap();
    let home = temporary.path().join("home");
    let repo = temporary.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    let repo_path = canonical_dir(&repo);
    let init = Command::new(git_binary())
        .args(["init", "--quiet", "-b", "main"])
        .arg(&repo)
        .env_clear()
        .env("HOME", &home)
        .env("PATH", "/usr/bin:/bin")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );

    let env_log = temporary.path().join("git.env");
    let arg_log = temporary.path().join("git.args");
    let wrapper = temporary.path().join("git-wrapper");
    write_executable(
        &wrapper,
        &format!(
            r#"#!/bin/sh
for argument in "$@"; do
  if [ "$argument" = "commit" ]; then
    env | sort > {}
    printf '%s\n' "$@" > {}
  fi
done
exec {} "$@"
"#,
            env_log.display(),
            arg_log.display(),
            git_binary().display()
        ),
    );
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/openpgp-card/present-matching.txt");
    let gpg = fake_gpg(
        &temporary.path().join("gpg"),
        &temporary.path().join("gpg.log"),
        &fixture,
        &temporary.path().join("gnupg.log"),
    );
    let gnupg = temporary.path().join("gnupg-home");
    fs::create_dir_all(&gnupg).unwrap();
    let config = temporary.path().join("policy.toml");
    let subkey = "abcdef0123456789abcdef0123456789abcdef01";
    fs::write(
        &config,
        policy(
            &repo_path,
            &format!(
                r#"format = "openpgp"
fingerprint = "0123456789abcdef0123456789abcdef01234567"
signing_key = "{subkey}!"
public_key = "/tmp/main-public.asc"
card_serials = ["12345678", "90ABCDEF"]
"#
            ),
        ),
    )
    .unwrap();

    let output = persona_command(&home, &config, &repo)
        .env("PERSONA_GIT", &wrapper)
        .env("PERSONA_GPG", &gpg)
        .env("GNUPGHOME", &gnupg)
        .env("GPG_TTY", "/dev/pts/9")
        .env("XDG_RUNTIME_DIR", temporary.path().join("run"))
        .env("DISPLAY", ":9")
        .env("WAYLAND_DISPLAY", "wayland-9")
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/persona-bus")
        .env("GH_TOKEN", "synthetic-token-value")
        .env("SSH_AUTH_SOCK", "/tmp/ambient-agent.sock")
        .args([
            "run",
            "--",
            "git",
            "commit",
            "--allow-empty",
            "-m",
            "signed",
        ])
        .output()
        .unwrap();
    let recorded = fs::read_to_string(&env_log).unwrap_or_else(|_| {
        panic!(
            "git was not launched: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    assert!(recorded.contains(&format!("GNUPGHOME={}", gnupg.display())));
    assert!(recorded.contains("GPG_TTY=/dev/pts/9"));
    assert!(recorded.contains(&format!(
        "XDG_RUNTIME_DIR={}",
        temporary.path().join("run").display()
    )));
    // Linux pinentry needs the session display bus. pinentry-mac does not,
    // so those variables stay off the allowlist on other platforms.
    if cfg!(target_os = "linux") {
        assert!(recorded.contains("DISPLAY=:9"));
        assert!(recorded.contains("WAYLAND_DISPLAY=wayland-9"));
        assert!(recorded.contains("DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/persona-bus"));
    } else {
        assert!(!recorded.contains("DISPLAY="));
        assert!(!recorded.contains("WAYLAND_DISPLAY="));
        assert!(!recorded.contains("DBUS_SESSION_BUS_ADDRESS="));
    }
    assert!(!recorded.contains("synthetic-token-value"));
    let args = fs::read_to_string(&arg_log).unwrap();
    assert!(
        args.contains(&format!("user.signingkey={subkey}!")),
        "{args}"
    );
    assert!(!args.contains("user.signingkey=0123456789abcdef0123456789abcdef01234567"));
}

#[test]
fn ssh_signing_uses_the_persona_agent_socket() {
    let temporary = tempdir().unwrap();
    let home = temporary.path().join("home");
    let repo = temporary.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    let repo_path = canonical_dir(&repo);
    let init = Command::new(git_binary())
        .args(["init", "--quiet", "-b", "main"])
        .arg(&repo)
        .env_clear()
        .env("HOME", &home)
        .env("PATH", "/usr/bin:/bin")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let env_log = temporary.path().join("git.env");
    let wrapper = temporary.path().join("git-wrapper");
    write_executable(
        &wrapper,
        &format!(
            r#"#!/bin/sh
for argument in "$@"; do
  if [ "$argument" = "commit" ]; then
    env | sort > {}
  fi
done
exec {} "$@"
"#,
            env_log.display(),
            git_binary().display()
        ),
    );
    let config = temporary.path().join("policy.toml");
    let agent = temporary.path().join("persona-agent.sock");
    fs::write(
        &config,
        format!(
            r#"
version = 4

[profiles.main]
scopes = [{repo_path:?}]
name = "Synthetic Main"
email = "main@example.invalid"

[profiles.main.signing]
format = "ssh"
fingerprint = "SHA256:abcDEF0123+/="
public_key = "/tmp/signing.pub"

[profiles.main.ssh]
host = "github.com"
fingerprint = "SHA256:abcDEF0123+/="
public_key = "/tmp/auth.pub"
agent_socket = {agent:?}
"#
        ),
    )
    .unwrap();
    let output = persona_command(&home, &config, &repo)
        .env("PERSONA_GIT", &wrapper)
        .env("SSH_AUTH_SOCK", "/tmp/ambient-agent.sock")
        .args([
            "run",
            "--",
            "git",
            "commit",
            "--allow-empty",
            "-m",
            "ssh-signed",
        ])
        .output()
        .unwrap();
    let recorded = fs::read_to_string(&env_log).unwrap_or_else(|_| {
        panic!(
            "git was not launched: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    assert!(
        recorded.contains(&format!("SSH_AUTH_SOCK={}", agent.display())),
        "{recorded}"
    );
    assert!(!recorded.contains("SSH_AUTH_SOCK=/tmp/ambient-agent.sock"));
}
