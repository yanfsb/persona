# Troubleshooting

## `status` reports unmanaged or unknown

Status is local evidence, not an authorization request. Confirm that the current physical directory is within a configured scope and that its profile exists. Use `persona doctor` for full offline findings. `UNKNOWN` can mean required evidence is unavailable locally; it is not success.

## A managed command is refused

Persona deliberately refuses unsupported flags, ambiguous targets, unlisted destinations, missing account bindings and incomplete evidence. Read the refusal and consult [managed commands](managed-commands.md). Do not work around a refusal by assuming the native binary is protected; direct native invocations bypass adapters.

## Config is invalid or unsafe

The parser rejects unknown fields and unsupported versions with line/column diagnostics. Run `persona config validate` to verify syntax and policy invariants, or `persona config show --resolved` to inspect effective settings after `extends` inheritance and defaults. Scope paths must be absolute (or start with `~/`) and profile references must exist. Persona refuses unsafe default configuration paths rather than silently changing ownership or permissions.

## Installation or hook conflict

Use the relevant `--preview` command first. Persona refuses unowned files, externally changed symlinks, custom hook paths, or state it cannot safely compose. Review the private backup/manifest; remove or restore only Persona-owned unchanged paths. Do not manually delete paths that a manifest says are modified.

## OpenPGP card and YubiKey

`persona status` does not read a card. `persona doctor`, and managed `git commit`, tag creation, `git push`, and sequenced commits (`cherry-pick`/`rebase`), read it only when that profile sets `signing.card_serials`.

The serial Persona expects is the `Serial number` line from `gpg --card-status` (also `serial:` in `gpg --with-colons --card-status`). Persona enumerates cards using `gpg --card-status all`; it rejects multiple reported serials and any unsuccessful GnuPG exit. Put each card you intend to use for that persona in `card_serials`. A backup YubiKey is a second serial on the same profile, not a second profile. If the command says no card was detected, or the inserted serial is not in the list, insert the expected YubiKey and run `gpg --card-status` again. Persona does not run `gpg-connect-agent learn --force` or restart scdaemon for you.

`signing.fingerprint` stays the primary key fingerprint that signature audits compare. `signing.signing_key` is what Git passes as `user.signingkey`; include the trailing `!` when the signing subkey must be selected exactly.

SSH authentication through the OpenPGP auth subkey uses gpg-agent, not a software identity file:

```
# ~/.gnupg/gpg-agent.conf
enable-ssh-support
```

Restart the agent with `gpgconf --kill gpg-agent`, then export the auth subkey and confirm the agent lists it:

```
gpg --export-ssh-key AUTH_SUBKEY_FINGERPRINT
ssh-add -L
```

`gpg-agent` records allowed SSH keygrips in `$GNUPGHOME/sshcontrol` (usually `~/.gnupg/sshcontrol`). If `ssh-add -L` does not show the auth subkey, the keygrip from `gpg --with-keygrip --list-keys` may be missing from that file. Point the persona's `agent_socket` at the agent SSH socket (`S.gpg-agent.ssh` under the GnuPG runtime directory) so managed SSH-format signing does not use another persona's ambient `SSH_AUTH_SOCK`.

Touch policy is configured on the card, for example `ykman openpgp keys set-touch sig on` and `ykman openpgp keys set-touch aut on`. Persona never stores or asks you to paste a PIN or PUK.

On Linux, pcscd and GnuPG's internal CCID driver can both claim the YubiKey. If `gpg --card-status` cannot see a card that `ykman` can see, add `disable-ccid` to `~/.gnupg/scdaemon.conf` so scdaemon uses PC/SC, then restart the agent. Leave `disable-ccid` unset when scdaemon's own CCID driver is the one that works and pcscd is not running.

On macOS, graphical prompts come from `pinentry-mac`. Set `pinentry-program` in `gpg-agent.conf` to that binary (Homebrew's path is typical). `pinentry-mac` does not use `DISPLAY`. Persona still forwards `GNUPGHOME`, `GPG_TTY`, and `XDG_RUNTIME_DIR` so a newly started agent can find its socket and a TTY fallback. After changing agent configuration, run `gpgconf --kill gpg-agent` and insert the card before the next managed commit.

## GitHub credential binding after a push is blocked

Managed `git push` checks the selected `gh` credential before starting native Git transport. A message that the selected credential does not match the enrolled account means the transport and pre-push hook were not reached; reinstalling the hook will not fix this block. The message names the effective profile and distinguishes this check from hook handoff failures.

First run `persona auth verify --profile PROFILE` to check the local selector without contacting GitHub. If the token was renewed but the account stayed the same, explicitly refresh the binding:

```sh
persona auth enroll --profile PROFILE --host HOST --user GH_USER --confirm-online
```

This contacts GitHub. Persona writes only the credential fingerprint/selector after confirming that the returned stable account ID matches the existing binding. It preserves repository and command rules. A different account is refused without changing the config; do not edit the binding to make a push pass. If enrollment reports an unavailable native credential store or environment token override, fix that selector/store issue first.

If the hook itself reports that no authenticated primary handoff exists, invoke the push through the Persona-managed `git` found on PATH. `persona status` shows the first `git`/`gh` PATH executables and the hook state; an arbitrary wrapper is labeled unverified, not executed. The hook remains a second barrier, not the pre-transport authorization point.

## Authentication or transport uncertainty

Offline diagnostics do not test credentials or connectivity. `check --online-verified` is an explicit GitHub query. Enrollment/renewal is explicitly online; `auth verify` is local selection/binding comparison. Never paste tokens or private key material into an issue. Report only redacted command, OS/architecture, Persona version, and safe diagnostic output.

For reproducible bugs, follow [Contributing](../CONTRIBUTING.md). For suspected security vulnerabilities, use [private reporting](../SECURITY.md), not a public issue.
