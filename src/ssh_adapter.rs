use crate::config::{Config, SshPolicy};
use crate::git::GitClient;
use crate::runtime::{
    gh_executable, git_executable, isolated_git_environment, resolve_config_path, ssh_executable,
    ssh_keygen_executable, status_exit_code, validate_managed_shim_directory,
    wait_child_ignoring_sigint,
};
use std::ffi::OsStr;
use std::path::PathBuf;

fn managed_policy_home(real_home: Option<&OsStr>, process_home: Option<&OsStr>) -> Option<PathBuf> {
    real_home
        .filter(|home| !home.is_empty())
        .or(process_home)
        .map(PathBuf::from)
}

pub fn select_managed_ssh_policy<'a>(
    policies: &[&'a SshPolicy],
    destination: &str,
    operation: &str,
) -> Result<&'a SshPolicy, &'static str> {
    if policies.is_empty() {
        return Err("SSH profile is not configured");
    }
    let Some((authority, _)) = crate::destination::parse_ssh_remote(destination) else {
        return Err("SSH URL syntax is unsupported");
    };
    if destination.starts_with("ssh://") {
        let Some((user, host_port)) = authority.split_once('@') else {
            return Err("SSH URL syntax is unsupported");
        };
        if authority.matches('@').count() != 1 || user.is_empty() || user.contains(':') {
            return Err("SSH URL syntax is unsupported");
        }
        let (host, port) = match host_port.rsplit_once(':') {
            Some((host, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => {
                let Ok(port) = port.parse::<u16>() else {
                    return Err("SSH URL syntax is unsupported");
                };
                if port == 0 {
                    return Err("SSH URL syntax is unsupported");
                }
                (host, port)
            }
            _ => (host_port, 22),
        };
        if !valid_managed_ssh_host(host) {
            return Err("SSH URL syntax is unsupported");
        }
        select_policy_for_selector(policies, user, host, port, destination, operation)
    } else {
        let Some((user, host)) = authority.split_once('@') else {
            return Err("SSH URL syntax is unsupported");
        };
        if authority.matches('@').count() != 1 || user.is_empty() || user.contains(':') {
            return Err("SSH URL syntax is unsupported");
        }
        if !valid_managed_ssh_host(host) {
            return Err("SSH URL syntax is unsupported");
        }
        select_policy_for_selector(policies, user, host, 22, destination, operation)
    }
}

fn select_policy_for_selector<'a>(
    policies: &[&'a SshPolicy],
    user: &str,
    host: &str,
    port: u16,
    destination: &str,
    operation: &str,
) -> Result<&'a SshPolicy, &'static str> {
    let mut matching = policies.iter().copied().filter(|policy| {
        policy.host.eq_ignore_ascii_case(host) && policy.user == user && policy.port == port
    });
    let Some(policy) = matching.next() else {
        return Err("SSH destination differs from profile policy");
    };
    if matching.next().is_some() {
        return Err("SSH destination matches multiple profile policies");
    }
    validate_managed_ssh_destination(Some(policy), destination, operation)?;
    Ok(policy)
}

fn valid_managed_ssh_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.is_ascii()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

pub fn validate_managed_ssh_policies(
    policies: &[&SshPolicy],
    destination: &str,
    operation: &str,
) -> Result<(), &'static str> {
    select_managed_ssh_policy(policies, destination, operation).map(|_| ())
}

pub fn validate_managed_ssh_destination(
    policy: Option<&SshPolicy>,
    destination: &str,
    operation: &str,
) -> Result<(), &'static str> {
    let Some(policy) = policy else {
        return Err("SSH profile is not configured");
    };
    let Some((_authority, path)) = crate::destination::parse_ssh_remote(destination) else {
        return Err("SSH URL syntax is unsupported");
    };
    let Some(ssh) = ssh_executable() else {
        return Err("OpenSSH executable is unavailable");
    };
    let Some(ssh_keygen) = ssh_keygen_executable() else {
        return Err("ssh-keygen executable is unavailable");
    };
    let command = format!("{operation} '{path}'");
    crate::ssh_transport::ManagedSshTransport::new(ssh, ssh_keygen)
        .arguments(policy, destination, &command)
        .map(|_| ())
        .map_err(|error| match error {
            crate::ssh_transport::SshTransportError::RelativeExecutable(_) => {
                "transport executable is not absolute"
            }
            crate::ssh_transport::SshTransportError::UnsupportedDestination => {
                "SSH destination syntax is unsupported"
            }
            crate::ssh_transport::SshTransportError::DestinationMismatch => {
                "SSH destination differs from profile policy"
            }
            crate::ssh_transport::SshTransportError::UnsafePolicyPath(_) => {
                "SSH policy path is unsafe"
            }
            crate::ssh_transport::SshTransportError::PublicKeyMismatch => {
                "SSH key fingerprint differs from profile policy"
            }
            crate::ssh_transport::SshTransportError::UnsupportedRemoteCommand => {
                "Git remote command is unsupported"
            }
            _ => "managed SSH preflight failed",
        })
}

pub fn ssh_destination_candidates(user: &str, host: &str, port: u16, path: &str) -> Vec<String> {
    let url_path = path.strip_prefix('/').unwrap_or(path);
    let mut candidates = vec![format!("ssh://{user}@{host}:{port}/{url_path}")];
    if port == 22 {
        candidates.push(format!("ssh://{user}@{host}/{path}"));
        candidates.push(format!("{user}@{host}:{path}"));
    }
    candidates
}

pub fn run_managed_ssh() -> Result<u8, String> {
    validate_managed_shim_directory()?;
    let mut arguments = std::env::args_os().skip(1).peekable();
    let mut requested_port = None;
    while arguments
        .peek()
        .is_some_and(|argument| argument.to_string_lossy().starts_with('-'))
    {
        match arguments
            .next()
            .and_then(|argument| argument.into_string().ok())
            .as_deref()
        {
            Some("-p") => {
                let port = arguments
                    .next()
                    .and_then(|value| value.into_string().ok())
                    .and_then(|value| value.parse::<u16>().ok())
                    .filter(|port| *port != 0)
                    .ok_or_else(|| "SSH port argument is invalid".to_owned())?;
                requested_port = Some(port);
            }
            Some("-o")
                if arguments
                    .next()
                    .and_then(|value| value.into_string().ok())
                    .as_deref()
                    == Some("SendEnv=GIT_PROTOCOL") => {}
            _ => return Err("unsupported SSH invocation option".to_owned()),
        }
    }
    let destination = arguments
        .next()
        .and_then(|value| value.into_string().ok())
        .ok_or_else(|| "SSH destination is missing".to_owned())?;
    let remote_command = arguments
        .next()
        .and_then(|value| value.into_string().ok())
        .ok_or_else(|| "SSH remote command is missing".to_owned())?;
    if arguments.next().is_some() {
        return Err("SSH invocation has unexpected trailing arguments".to_owned());
    }
    let (program, rest) = remote_command
        .split_once(" '")
        .ok_or_else(|| "SSH remote command is unsupported".to_owned())?;
    let planned_push_path = std::env::var("PERSONA_EXPECTED_SSH_PUSH_PATH").ok();
    let expected_program = if planned_push_path.is_some() {
        "git-receive-pack"
    } else {
        "git-upload-pack"
    };
    if program != expected_program || !rest.ends_with('\'') {
        return Err(
            "SSH remote command does not match the authorized managed operation".to_owned(),
        );
    }
    let path = &rest[..rest.len() - 1];
    if planned_push_path
        .as_deref()
        .is_some_and(|planned| planned != path)
    {
        return Err(
            "SSH receive-pack repository path differs from the authorized destination".to_owned(),
        );
    }
    let (user, host_with_port) = destination
        .split_once('@')
        .ok_or_else(|| "SSH destination must use an explicit user".to_owned())?;
    let (host, destination_port) = match host_with_port.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => (
            host,
            Some(
                port.parse::<u16>()
                    .ok()
                    .filter(|port| *port != 0)
                    .ok_or_else(|| "SSH destination port is invalid".to_owned())?,
            ),
        ),
        _ => (host_with_port, None),
    };
    let port = requested_port.or(destination_port).unwrap_or(22);
    if requested_port.is_some_and(|port| destination_port.is_some_and(|other| port != other)) {
        return Err("SSH port arguments do not agree".to_owned());
    }
    let ssh_url = format!(
        "ssh://{user}@{host}:{port}/{}",
        path.strip_prefix('/').unwrap_or(path)
    );

    let config_path = match std::env::var_os("PERSONA_CONFIG_PATH") {
        Some(path) => {
            let path = PathBuf::from(path);
            if !path.is_absolute() {
                return Err("PERSONA_CONFIG_PATH must be absolute for managed SSH".to_owned());
            }
            path
        }
        None => resolve_config_path(None)?,
    };
    let real_home = std::env::var_os("PERSONA_REAL_HOME");
    let process_home = std::env::var_os("HOME");
    let policy_home = managed_policy_home(real_home.as_deref(), process_home.as_deref());
    let config_contents = std::fs::read_to_string(&config_path)
        .map_err(|_| "cannot load Persona policy".to_owned())?;
    let config = Config::parse_with_home(&config_contents, policy_home.as_deref())
        .map_err(|_| "cannot load Persona policy".to_owned())?;
    let cwd =
        std::env::current_dir().map_err(|_| "cannot resolve SSH working directory".to_owned())?;
    let git = git_executable();
    if !git.is_absolute() || !git.is_file() {
        return Err("native Git executable is unavailable".to_owned());
    }
    let home =
        tempfile::tempdir().map_err(|_| "cannot create isolated SSH preflight HOME".to_owned())?;
    let client = GitClient::new(git, isolated_git_environment(home.path()));
    let root = client.checkout_root(&cwd).unwrap_or(cwd);
    let scope = crate::context::resolve_context(&root, &config.scopes())
        .map_err(|_| "cannot resolve Persona scope for SSH".to_owned())?
        .ok_or_else(|| "SSH requires a managed Persona scope".to_owned())?;
    let policy = config
        .policies()
        .iter()
        .find(|policy| policy.name == scope.name)
        .ok_or_else(|| "SSH scope has no Git policy".to_owned())?;
    let profile = config
        .profiles()
        .iter()
        .find(|profile| profile.name == policy.profile)
        .ok_or_else(|| "SSH profile is unavailable".to_owned())?;
    let fallback_selector = if expected_program == "git-receive-pack" {
        "push"
    } else {
        "fetch"
    };
    let operation_selector = std::env::var("PERSONA_GIT_OPERATION_SELECTOR")
        .unwrap_or_else(|_| fallback_selector.to_owned());
    if !profile.git.commands.permits(&operation_selector) {
        return Err(format!(
            "SSH transport operation `{operation_selector}` is denied by the selected Persona profile"
        ));
    }
    let allowed_destinations = if expected_program == "git-receive-pack" {
        policy
            .git
            .push
            .as_ref()
            .ok_or_else(|| "SSH push requires an explicit allowed destination policy".to_owned())?
            .destinations
            .clone()
    } else if !profile.git.remotes.is_empty() {
        profile
            .git
            .remotes
            .iter()
            .flat_map(|remote| remote.fetch_destinations.iter().cloned())
            .collect::<Vec<_>>()
    } else {
        policy
            .git
            .push
            .as_ref()
            .map(|push| push.destinations.clone())
            .unwrap_or_default()
    };
    let ssh_policies = profile.ssh_policies();
    if ssh_policies.is_empty() {
        return Err("SSH profile has no transport policy".to_owned());
    }
    let candidates = ssh_destination_candidates(user, host, port, path);
    if !candidates.iter().any(|candidate| {
        crate::destination::destination_is_permitted(
            candidate,
            &allowed_destinations,
            &profile.git.deny_destinations,
        )
    }) {
        return Err("SSH destination is not explicitly allowed".to_owned());
    }
    let ssh_policy = select_managed_ssh_policy(&ssh_policies, &ssh_url, expected_program)
        .map_err(|reason| format!("managed SSH policy rejected the request: {reason}"))?;
    let _ = gh_executable();
    let ssh = ssh_executable().ok_or_else(|| "OpenSSH executable is unavailable".to_owned())?;
    let ssh_keygen =
        ssh_keygen_executable().ok_or_else(|| "ssh-keygen executable is unavailable".to_owned())?;
    let mut command = crate::ssh_transport::ManagedSshTransport::new(ssh, ssh_keygen)
        .command(ssh_policy, &ssh_url, &remote_command)
        .map_err(|_| "managed SSH transport rejected the request".to_owned())?;
    let status = wait_child_ignoring_sigint(&mut command)
        .map_err(|_| "cannot spawn managed SSH transport".to_owned())?;
    Ok(status_exit_code(status))
}

#[cfg(test)]
mod tests {
    use super::managed_policy_home;
    use crate::config::Config;
    use std::ffi::OsStr;
    use std::path::PathBuf;

    #[test]
    fn managed_policy_home_falls_back_to_process_home_without_real_home() {
        let isolated_home = OsStr::new("/tmp/persona-isolated-home");
        assert_eq!(
            managed_policy_home(None, Some(isolated_home)),
            Some(PathBuf::from("/tmp/persona-isolated-home"))
        );
    }

    #[test]
    fn ssh_default_paths_resolve_against_real_home_when_git_home_is_isolated() {
        let real_home = OsStr::new("/Users/synthetic");
        let isolated_home = OsStr::new("/tmp/persona-isolated-home");
        let home = managed_policy_home(Some(real_home), Some(isolated_home));
        assert_eq!(home, Some(PathBuf::from("/Users/synthetic")));

        let source = r#"
version = 4

[profiles.work]
scopes = ["/tmp/persona-work"]
name = "Synthetic"
email = "synthetic@example.invalid"

[profiles.work.ssh]
host = "github.com"
fingerprint = "SHA256:abcDEF0123+/="
identity_file = "~/.ssh/id_ed25519"
"#;
        let config = Config::parse_with_home(source, home.as_deref()).unwrap();
        let profile = config.profiles().first().unwrap();
        let ssh = profile.ssh.as_ref().unwrap();
        assert_eq!(
            ssh.identity_file,
            Some(PathBuf::from("/Users/synthetic/.ssh/id_ed25519"))
        );
        assert_eq!(
            ssh.public_key,
            PathBuf::from("/Users/synthetic/.ssh/id_ed25519.pub")
        );
        assert_eq!(
            ssh.known_hosts_file,
            PathBuf::from("/Users/synthetic/.ssh/known_hosts")
        );
    }
}
