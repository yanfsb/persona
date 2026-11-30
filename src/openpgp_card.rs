//! Local OpenPGP smartcard serial checks.
//!
//! Persona reads only the public card serial from `gpg --card-status`. It does
//! not send a PIN or PUK, and it does not print cardholder data or key material.

use crate::runner::{RunError, RunLimits, RunRequest, SubprocessRunner, argument};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub fn valid_card_serial(value: &str) -> bool {
    (4..=32).contains(&value.len()) && value.chars().all(|character| character.is_ascii_hexdigit())
}

pub fn valid_openpgp_signing_key(value: &str) -> bool {
    let bare = value.strip_suffix('!').unwrap_or(value);
    bare.len() == 40 && bare.chars().all(|character| character.is_ascii_hexdigit())
}

/// Parse serials from human-readable or `--with-colons` `gpg --card-status` output.
///
/// Only explicit serial fields are accepted. Application IDs and other hex
/// strings in the same output are ignored. Duplicate serials collapse
/// case-insensitively, preserving the first spelling.
pub fn parse_card_serials(output: &str) -> Vec<String> {
    let mut serials = Vec::new();
    for line in output.lines() {
        let Some(serial) = serial_from_line(line.trim()) else {
            continue;
        };
        if serials
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(&serial))
        {
            continue;
        }
        serials.push(serial);
    }
    serials
}

pub fn require_matching_card(
    gpg: Option<&Path>,
    profile: &str,
    expected: &[String],
) -> Result<String, String> {
    let expected_list = expected.join(", ");
    let Some(gpg) = gpg else {
        return Err(format!(
            "persona profile `{profile}` requires an inserted OpenPGP card whose serial is one of: {expected_list}. gpg is not available to run `gpg --card-status`."
        ));
    };
    let observed = read_card_serials(gpg).map_err(|error| {
        format!(
            "persona profile `{profile}` requires an inserted OpenPGP card whose serial is one of: {expected_list}. {error}"
        )
    })?;
    evaluate_card_serials(profile, expected, &observed)
}

pub fn evaluate_card_serials(
    profile: &str,
    expected: &[String],
    observed: &[String],
) -> Result<String, String> {
    let expected_list = expected.join(", ");
    match observed {
        [] => Err(format!(
            "persona profile `{profile}` requires an inserted OpenPGP card whose serial is one of: {expected_list}. No card was detected. Insert one of those YubiKeys and confirm the serial with `gpg --card-status`."
        )),
        [serial]
            if expected
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(serial)) =>
        {
            Ok(serial.clone())
        }
        [serial] => Err(format!(
            "persona profile `{profile}` requires an inserted OpenPGP card whose serial is one of: {expected_list}. The inserted card serial is {serial}. Insert one of the expected YubiKeys and retry."
        )),
        many => Err(format!(
            "persona profile `{profile}` requires an inserted OpenPGP card whose serial is one of: {expected_list}. Multiple card serials were reported ({}). Leave only the expected YubiKey inserted and retry.",
            many.join(", ")
        )),
    }
}

pub fn read_card_serials(gpg: &Path) -> Result<Vec<String>, String> {
    if gpg.is_relative() {
        return Err(
            "OpenPGP card preflight needs an absolute gpg executable (`gpg --card-status`)."
                .to_owned(),
        );
    }
    let mut args = vec![
        argument("--batch"),
        argument("--no-tty"),
        argument("--with-colons"),
        argument("--card-status"),
        argument("all"),
    ];
    let mut environment = vec![
        (
            OsString::from("PATH"),
            std::env::var_os("PATH").unwrap_or_else(|| OsString::from("/usr/bin:/bin")),
        ),
        (OsString::from("LC_ALL"), OsString::from("C")),
    ];
    if let Some(home) = std::env::var_os("HOME") {
        environment.push((OsString::from("HOME"), home));
    }
    if let Some(gnupg_home) = std::env::var_os("GNUPGHOME") {
        args.insert(0, argument("--homedir"));
        args.insert(1, gnupg_home.clone());
        environment.push((OsString::from("GNUPGHOME"), gnupg_home));
    } else if let Some(home) = std::env::var_os("HOME") {
        let gnupg_home = PathBuf::from(home).join(".gnupg");
        environment.push((
            OsString::from("GNUPGHOME"),
            gnupg_home.as_os_str().to_owned(),
        ));
    }
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
        environment.push((OsString::from("XDG_RUNTIME_DIR"), runtime));
    }

    let runner = SubprocessRunner::new(RunLimits {
        timeout: Duration::from_secs(15),
        ..RunLimits::default()
    });
    let output = runner
        .run(RunRequest {
            executable: gpg,
            args: &args,
            cwd: Path::new("/"),
            environment: &environment,
            stdin: None,
        })
        .map_err(|error| match error {
            RunError::Timeout => {
                "timed out reading the OpenPGP card with `gpg --card-status`. Confirm the YubiKey is inserted and that scdaemon can see it.".to_owned()
            }
            RunError::RelativeExecutable(_) => {
                "OpenPGP card preflight needs an absolute gpg executable (`gpg --card-status`)."
                    .to_owned()
            }
            RunError::OutputLimit { stream } => {
                format!("`gpg --card-status` {stream} exceeded the card-status output limit")
            }
            RunError::Spawn(detail)
            | RunError::Wait(detail)
            | RunError::Termination(detail)
            | RunError::StdinWrite(detail) => {
                format!("cannot run `gpg --card-status` to read the OpenPGP card: {detail}")
            }
        })?;
    if !output.status.success() {
        return Err(format!(
            "`gpg --card-status all` returned a nonzero exit status ({})",
            output.status
        ));
    }
    let mut text = String::from_utf8(output.stdout)
        .map_err(|_| "`gpg --card-status` output was not valid UTF-8".to_owned())?;
    let stderr = String::from_utf8(output.stderr)
        .map_err(|_| "`gpg --card-status` output was not valid UTF-8".to_owned())?;
    text.push('\n');
    text.push_str(&stderr);
    Ok(parse_card_serials(&text))
}

fn serial_from_line(line: &str) -> Option<String> {
    if line.is_empty() {
        return None;
    }
    let lowered = line.to_ascii_lowercase();
    if let Some(rest) = lowered.strip_prefix("serial:") {
        let token = rest.split(':').next().unwrap_or("");
        let start = "serial:".len();
        let end = start + token.len();
        let token = &line[start..end];
        return accept_serial(token);
    }
    const LABEL: &str = "serial number";
    if let Some(rest) = lowered.strip_prefix(LABEL) {
        let original = &line[LABEL.len()..];
        let rest = rest.trim_start_matches(['.', ' ', '\t']);
        let original = &original[original.len() - rest.len()..];
        let original = original.strip_prefix(':')?.trim();
        let token = original.split_whitespace().next().unwrap_or("");
        return accept_serial(token);
    }
    None
}

fn accept_serial(token: &str) -> Option<String> {
    let token = token.trim().trim_matches(':');
    if token.is_empty()
        || token.eq_ignore_ascii_case("[not set]")
        || token.eq_ignore_ascii_case("none")
        || !valid_card_serial(token)
    {
        return None;
    }
    Some(token.to_owned())
}

#[cfg(test)]
mod tests {
    use super::{evaluate_card_serials, parse_card_serials};

    fn fixture(name: &str) -> String {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/openpgp-card")
            .join(name);
        std::fs::read_to_string(path).expect("card-status fixture")
    }

    use std::path::PathBuf;

    #[test]
    fn parses_card_status_fixtures() {
        let matching = parse_card_serials(&fixture("present-matching.txt"));
        assert_eq!(matching, vec!["12345678".to_owned()]);

        let mismatch = parse_card_serials(&fixture("present-mismatch.txt"));
        assert_eq!(mismatch, vec!["FFFFFFFF".to_owned()]);

        assert!(parse_card_serials(&fixture("absent.txt")).is_empty());

        let multiple = parse_card_serials(&fixture("multiple.txt"));
        assert_eq!(multiple, vec!["12345678".to_owned(), "90ABCDEF".to_owned()]);
    }

    #[test]
    fn evaluates_matching_mismatch_absent_and_multiple_serials() {
        let expected = vec!["12345678".to_owned(), "90ABCDEF".to_owned()];
        assert_eq!(
            evaluate_card_serials("main", &expected, &["12345678".to_owned()]).unwrap(),
            "12345678"
        );
        assert_eq!(
            evaluate_card_serials("main", &expected, &["90abcdef".to_owned()]).unwrap(),
            "90abcdef"
        );

        let mismatch = evaluate_card_serials("main", &expected, &["FFFFFFFF".to_owned()])
            .expect_err("mismatch");
        assert!(mismatch.contains("persona profile `main`"));
        assert!(mismatch.contains("12345678"));
        assert!(mismatch.contains("90ABCDEF"));
        assert!(mismatch.contains("FFFFFFFF"));
        assert!(!mismatch.to_ascii_lowercase().contains("pin"));

        let absent = evaluate_card_serials("opsec", &expected, &[]).expect_err("absent");
        assert!(absent.contains("persona profile `opsec`"));
        assert!(absent.contains("No card was detected"));
        assert!(absent.contains("`gpg --card-status`"));

        let multiple = evaluate_card_serials(
            "main",
            &expected,
            &["12345678".to_owned(), "90ABCDEF".to_owned()],
        )
        .expect_err("multiple");
        assert!(multiple.contains("Multiple card serials"));
        assert!(multiple.contains("12345678"));
        assert!(multiple.contains("90ABCDEF"));
    }
}
