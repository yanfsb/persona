# CLI reference

The CLI is implemented in Rust with Clap. `persona --help` and subcommand help are the executable syntax authority; this guide summarizes purpose and important side effects.

## Commands

| Command | Purpose and side effects |
|---|---|
| `persona`, `status`, `check`, `doctor` | Offline diagnostics by default; text or versioned JSON as supported (`--strict` turns offline `UNKNOWN`/`WARN` indicators into non-zero exit codes). Compact text status shows the resolved profile, first `git`/`gh` PATH executables (without running wrappers), and repository hook state. An arbitrary wrapper is not claimed as a verified Persona shim. `doctor` additionally reads the local OpenPGP card serial when the active profile sets `signing.card_serials`; `status` does not. Push/tag checks consume explicit inputs and apply bounded policy. `check --online-verified` is an explicit GitHub query for outgoing commit verification. |
| `setup` | Create Persona's private configuration (`--no-input` supported; committer defaults to author when omitted); does not activate a profile or install integrations. |
| `profile`, `scope` | Inspect/manage private policy, including `--extends` inheritance and `profile commands` for `git`/`gh`/`run` allowlists and denylists; mutations validate and support `-n` / `--dry-run` / `--preview`. `profile update` preserves omitted fields (including `extends`, `~/`, and forge shorthands) and `--clear-https-credentials` removes opt-in external HTTPS helpers; `profile show` reports `extends`, bound scopes, `ssh_hosts`, and `https_credential_hosts`. `scope show` reads offline config, and `profile list|show`, `scope list|show`, `config show`, and `auth verify` support `--json`. |
| `baseline update` | Update pinned `baselines` in the active profile to match current remote-tracking refs in Git (`-n` / `--dry-run` / `--preview` supported). |
| `config path|validate|show|edit|rollback` | Print the active config path, validate v4 syntax/invariants offline, inspect authored or `--resolved` configuration, safely edit in `$VISUAL`/`$EDITOR` with pre-save validation, or restore a Persona backup. |
| `run` | Start a program directly (without an implicit shell), enforcing `[profiles.run]` command rules and adding temporary managed PATH adapters. Not a sandbox or network restriction. |
| `install preview|apply|refresh|remove|rollback` | Preview and manage Persona-owned adapter symlinks in an existing user bin directory (plus registered worktree hooks on `refresh --apply`); explicit actions only. |
| `hooks install|refresh|remove` | Manage or refresh the Persona pre-push hook in one explicitly selected worktree. |
| `auth enroll|verify|unbind` | Explicit account-binding lifecycle. `enroll` contacts GitHub and requires user/online confirmation; for an existing binding it refreshes only the credential fingerprint when the selected account has the same stable ID, preserving repository/command rules. A different account is refused without writing. `verify` compares local selection without an API call (`--json` supported). |
| `credential-helper get|store|erase` | Bounded Git credential-helper protocol for managed calls. Do not configure globally. |
| `shell zsh init|marker` | Optional Zsh prompt convenience, not an authorization mechanism. |
| `completions`, `shell completions` | Print shell tab-completion scripts for `bash`, `zsh`, or `fish`. |

## Examples

```sh
persona --help
persona doctor --format json
persona profile list
persona scope show example
persona install preview --bin-dir "$HOME/bin"
persona run -- git status
persona run -- gh release upload vX.Y.Z-rc.N target/release-artifacts/persona-vX.Y.Z-rc.N.tar.gz target/release-artifacts/SHA256SUMS --repo OWNER/REPO
persona check --operation push --remote origin --destination https://example.invalid/org/repo.git < pre-push-tuples
```

The upload example requires an existing release and matching locally audited, remotely published signed annotated tag; see the [bounded upload contract](managed-commands.md#release-asset-upload).

The last command expects native Git pre-push tuples on standard input; without `--online-verified` it is an offline audit, not proof of remote reachability or credential validity. Adding `--online-verified` explicitly contacts GitHub to inspect outgoing commit verification; it still does not publish anything.

## Output and exit status

Human-readable text is not a stable machine schema; terminal colors respect `NO_COLOR`, `TERM=dumb`, `CLICOLOR=0`, `--no-color`, and TTY detection, while `--quiet` (`-q`) suppresses non-essential confirmations. Diagnostic JSON is versioned and findings have property-specific status. Diagnostic status exit codes are 0 when all checked core local invariants pass (even if offline network/ambient indicators remain `UNKNOWN`), 1 for FAIL, 2 for operational/usage error, 3 for UNKNOWN (when core scope/worktree checks are unknown or `--strict` is passed), and 4 for WARN (when core warnings or `--strict` warnings occur). Push authorization decisions use their own contract and allow only when every required property has exactly one PASS finding; consult current command help and the operation decision output before integrating scripts.

`--verbose` works in text mode and alongside `--format json` (`--json`); `PERSONA_CONFIG_PATH` is honored across both top-level Persona commands and managed shims. Missing/malformed policy and invalid invocation are errors, not passing checks. See the [security model](security-model.md).
