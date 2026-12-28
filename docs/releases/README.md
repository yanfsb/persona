# Release notes

- [Persona v0.3.0-rc.4](v0.3.0-rc.4.md) — same-account GitHub credential renewal without losing profile policy, actionable push diagnostics, and PATH coverage in status.
- [Persona v0.3.0-rc.3](v0.3.0-rc.3.md) — allow the bounded non-redirecting Git globals needed by Gitsigns.
- [Persona v0.3.0-rc.2](v0.3.0-rc.2.md) — resolve SSH policy defaults against the real home while managed Git isolates network `HOME`.
- [Persona v0.3.0-rc.1](v0.3.0-rc.1.md) — OpenPGP card serial preflight, exact signing subkeys, and per-profile signing-agent selection.
- [Persona v0.2.0](v0.2.0.md) — first stable release: concise configuration schema v4 (`[profiles.<name>]`, `extends`, inline scopes, `~/`, forge shorthands, smart defaults, `persona config path|validate|show|edit`), bare `--force-with-lease` lease resolution, opt-in `allow_force_push`, and `gh repo create`/`clone` guardrails.
- [Persona v0.2.0-rc.6](v0.2.0-rc.6.md) — multi-host SSH transport policies, opt-in non-GitHub HTTPS credential helpers, and host-scoped GitHub push-binding checks.
- [Persona v0.2.0-rc.5](v0.2.0-rc.5.md) — fix HTTPS `git-credential-persona` macOS Keychain access under isolated network `HOME` (`PERSONA_REAL_HOME`).
- [Persona v0.2.0-rc.4](v0.2.0-rc.4.md) — fix `git pull` failing with `unknown option 'no-prune-tags'`.
- [Persona v0.2.0-rc.3](v0.2.0-rc.3.md) — hotfix for `--git-dir` / `--work-tree` scope resolution and unmanaged-directory passthrough (unblocking Neovim `blink.cmp`, `lazy.nvim`, and IDEs).
- [Persona v0.2.0-rc.2](v0.2.0-rc.2.md) — `clig.dev` CLI ergonomics, universal `git`/`gh` `--version` and `--help` compatibility, healthy-repo exit `0`, human-readable errors, partial `profile update`, `--json` / `NO_COLOR` / `-q` / `-n` support, `completions`, and `SIGINT`-safe child waiting.
- [Persona v0.2.0-rc.1](v0.2.0-rc.1.md) — configurable allowlist/denylist command policies, cross-profile identity guardrails, wildcard destination/repository rules, `baseline update`, and `hooks refresh`.

- [Persona v0.1.1-rc.3](v0.1.1-rc.3.md) — audited existing-release asset upload, deterministic transport fixtures, and post-RC2 signing regression coverage.

- [Persona v0.1.1-rc.2](v0.1.1-rc.2.md) — multi-remote fetch, configurable managed Git operation policy, and GUI-compatible Git workflow fixes.
- [Persona v0.1.1-rc.1](v0.1.1-rc.1.md) — patch release candidate with Git credential-protocol compatibility and managed `gh` path isolation fixes.
- [Persona v0.1.0-rc.1](v0.1.0-rc.1.md) — historical first private release candidate record.

Release notes describe what was recorded for that version; they are not current support or CI status. See [release procedure](../releasing.md) and the [current evidence matrix](../implementation-matrix.md) for future candidates.
