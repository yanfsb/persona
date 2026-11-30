pub mod asset_upload;
pub mod audit;
pub mod authorization;
pub mod command_policy;
pub mod config;
pub mod context;
pub mod credential;
pub mod destination;
pub mod gh_adapter;
pub mod gh_runner;
pub mod git;
pub mod git_adapter;
pub mod git_command;
pub mod git_https;
pub mod gpg;
pub mod hooks;
#[cfg(unix)]
pub mod installer;
pub mod openpgp_card;
pub mod paths;
pub mod pre_push;
pub mod push;
pub mod push_handoff;
pub mod report;
pub mod runner;
pub mod runtime;
pub mod ssh_adapter;
pub mod ssh_signature;
pub mod ssh_transport;
pub mod storage;

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    pub name: String,
    pub root: PathBuf,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ResolveError {
    RelativePath(PathBuf),
    DuplicateRoot(PathBuf),
}

pub fn resolve(directory: &Path, scopes: &[Scope]) -> Result<Option<Scope>, ResolveError> {
    validate_inputs(directory, scopes)?;

    let mut selected_scope = None;
    let mut greatest_depth = 0;

    for scope in scopes {
        if !directory.starts_with(&scope.root) {
            continue;
        }

        let depth = scope.root.components().count();

        if depth > greatest_depth {
            selected_scope = Some(scope);
            greatest_depth = depth;
        }
    }

    match selected_scope {
        Some(scope) => Ok(Some(scope.clone())),
        None => Ok(None),
    }
}

fn validate_inputs(directory: &Path, scopes: &[Scope]) -> Result<(), ResolveError> {
    if directory.is_relative() {
        return Err(ResolveError::RelativePath(directory.to_path_buf()));
    }

    let mut seen_roots = std::collections::HashSet::new();

    for scope in scopes {
        if scope.root.is_relative() {
            return Err(ResolveError::RelativePath(scope.root.clone()));
        }

        if !seen_roots.insert(scope.root.clone()) {
            return Err(ResolveError::DuplicateRoot(scope.root.clone()));
        }
    }

    Ok(())
}
