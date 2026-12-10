# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-09

### Added

- Engine and profile split: `agentfiles` (bash 3.2+) and `lib/agentfiles.py` (Python 3.9+ stdlib),
  with your data in a separate profile directory created by `agentfiles init`.
- Commands: `init`, `validate`, `install`, `secrets`, `setup`, `status [--check]`, `pull`, `adopt`,
  `capture`, `uninstall`, `token set`, `version`; `--dry-run` on everything that writes.
- Secrets backends: `file` (default), `bws` (Bitwarden Secrets Manager, checksum-pinned install) and `env`.
- Merge strategies: `json-section`, `toml-block`, `dotenv-keys`, `file`, with format-aware escaping.
- Skills hub for Codex, Pi, OpenCode, Antigravity and Hermes, per-skill links for Claude Code, and
  git skill sources with `pinned`, `auto` and `manual` update modes.
- Autosync via launchd (macOS), systemd user timers or cron (Linux).
- Manifest-based `uninstall` that restores backups.
- Profile pre-commit hook that blocks key files, token-shaped strings and live secret values.
- Unit and end-to-end test suites; CI on macOS and Ubuntu with shellcheck and gitleaks.
