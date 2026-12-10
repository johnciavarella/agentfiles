# agentfiles

Dotfiles for AI coding agents. Keep one set of **skills**, **MCP servers**, **model providers** and
**API keys** in sync across Claude Code, Claude Desktop, Codex, OpenCode, OpenChamber, Pi,
Antigravity and Hermes, on macOS and Linux.

- **One skills folder, every agent.** Skills are linked into a shared hub (`~/.agents/skills`) that
  Codex, Pi, OpenCode, Antigravity and Hermes read, plus per-skill links for Claude Code.
- **Configs from templates, keys from a secrets backend.** Per-agent MCP and provider entries are
  rendered from your templates and merged key-by-key into each agent's own config file. Your other
  settings and hand-added servers are left alone. Files holding keys are written with mode `0600`.
- **Several machines, one source of truth.** Your profile is a git repo. An optional background job
  fast-forwards it on every machine (pull-only, never commits for you).
- **Safe to try.** `--dry-run` everywhere, backups of anything it replaces, refuses to touch
  symlinks it doesn't own, and `uninstall` puts things back.

## How it works

agentfiles is split in two:

| | What it is | Where it lives |
|---|---|---|
| **Engine** | This repository: the `agentfiles` script and `lib/agentfiles.py` | anywhere, e.g. `~/agentfiles` |
| **Profile** | Your data: `profile.json`, templates, skills, overlays | a separate (private) directory or repo |
| **Secrets** | API keys and tokens | a `0600` file outside any repo, or Bitwarden Secrets Manager |

The engine never contains your data, and it refuses to use a profile located inside its own checkout,
so a fork of the engine can't accidentally publish your setup.

## Requirements

- macOS or Linux (WSL counts as Linux)
- bash 3.2 or newer (the macOS default works), Python 3.9+, git
- Optional: [`bws`](https://bitwarden.com/help/secrets-manager-cli/) for the Bitwarden backend
  (`agentfiles install` can fetch a checksum-pinned copy), PyYAML or ruamel.yaml for the Hermes overlay

## Quick start

```sh
git clone https://github.com/johnciavarella/agentfiles.git ~/agentfiles
ln -s ~/agentfiles/agentfiles ~/.local/bin/agentfiles   # optional: put it on PATH

agentfiles init --profile ~/agent-profile    # copies examples/profile, points this machine at it
$EDITOR ~/agent-profile/profile.json          # your endpoints, outputs, agents
$EDITOR ~/.config/agentfiles/secrets.json     # {"GATEWAY_API_KEY": "..."}  (mode 600)

agentfiles validate
agentfiles install --dry-run                 # see exactly what would change
agentfiles install
agentfiles secrets                            # quit Claude apps first, or pass --force
agentfiles status
```

To sync more machines, commit the profile, push it to a **private** remote, set
`"autosync": {"enabled": true}` in `profile.json`, and on each other machine run
`git clone <your-private-profile> ~/agent-profile && agentfiles init --profile ~/agent-profile && agentfiles setup`.

## Commands

| Command | Does |
|---|---|
| `init --profile DIR` | Create a profile from the example (or reuse an existing one) and record it in `~/.config/agentfiles/config` |
| `validate` | Check `profile.json`, templates, placeholders and paths |
| `install` | Link static files and skills, seed settings, merge overlays, fetch skill sources, install the autosync job if enabled |
| `secrets` | Fetch secrets and merge rendered configs into each agent (`0600`) |
| `setup` | `install`, then `secrets` |
| `status [--check]` | Read-only health report (`--check` exits 1 on any warning) |
| `pull [--log]` | Fast-forward the profile repo and auto-updating skill sources, then re-run `install` (what the autosync job runs) |
| `adopt` | Move skills you created inside an agent's folder into the profile |
| `capture` | Export OpenChamber preferences and OpenCode-only files (`cli.json`, `tui.json`, `agents/`, `commands/`) into the profile |
| `uninstall [--purge-secrets] [--purge-sources]` | Remove links and the autosync job and restore backups; optionally remove rendered secrets and cloned sources |
| `token set [--file]` | Store the Bitwarden access token in the Keychain (macOS), the Secret Service (Linux, `secret-tool`), or a `0600` file |

Global options: `--dry-run`, `--force` (replace symlinks agentfiles doesn't own; skip the running-app
check), `--quiet`, `--no-autosync`, `--with-dotfiles`.

## The profile

```
agent-profile/
  profile.json          the manifest (below)
  templates/            per-agent config fragments with {{...}} placeholders
  static/               files linked into agents as-is (no secrets)
  overlays/             keys merged into apps' own files (Hermes YAML, OpenChamber JSON)
  seed/                 copied once if an app has no settings yet, then left alone
  skills/<name>/SKILL.md
  dotfiles/             optional; linked only when links.dotfiles.enabled is true
```

`examples/profile/profile.json` is a complete, commented-by-example starting point. The sections:

| Key | Purpose |
|---|---|
| `secrets` | `backend` (`file`, `bws` or `env`), backend options, and the `items` you use (`{"NAME": {"required": true}}`) |
| `endpoints` | Named services: `name`, `llm_base_url`, `mcp_url`, `api`, the `secret` holding their key, and which `harnesses` use them |
| `outputs` | What `secrets` writes: a `template` or `content`, a `target`, and a `merge` strategy (below) |
| `optional_servers` | MCP server names to drop when their `command` isn't installed on this machine |
| `links` | `files` (one link each), `dirs` (link every entry of a folder), `dotfiles` (opt-in) |
| `seed` | Files copied once if missing (app-owned settings that apps rewrite) |
| `overlays` | Paths of the Hermes and OpenChamber overlays |
| `skills` | `profile_dir`, extra `sources` (local paths or git repos), and whether to link Claude Code and OpenCode |
| `harnesses` | Per agent: `auto` (only if installed here), `on` or `off` |
| `autosync` | `enabled`, `interval_minutes`, `scheduler` (`auto`, `launchd`, `systemd`, `cron`, `none`), `remote`, `branch`, `update_sources` |

### Merge strategies

| `merge` | Result |
|---|---|
| `json-section` | Entries under one key (e.g. `mcpServers`) are added or replaced; everything else in the file is kept. Entries agentfiles added earlier but no longer produces are removed. |
| `toml-block` | Fragments are combined into a marked `# >>> agentfiles managed` block (Codex `config.toml`). Tables you define yourself outside the block win. |
| `dotenv-keys` | Named `KEY=value` lines are set (quoted as needed); other lines are kept. |
| `file` | The whole file is written (`validate: "json"` checks it first). |

Unchanged files are never rewritten, so repeated runs are quiet.

### Placeholders

| Placeholder | Value |
|---|---|
| `{{SECRET:NAME}}` | A secret declared in `secrets.items` |
| `{{ENDPOINT:id.key}}` | The secret of endpoint `id` |
| `{{ENDPOINT:id.field}}` | Any string field of endpoint `id` (`llm_base_url`, `mcp_url`, `name`, ...) |
| `{{VAR:name}}` | A value from `vars` |
| `{{HOME}}`, `{{HOST}}` | Home directory; short host name (or `host_name` from the machine config) |
| `{{DIR:agent}}`, `{{XDG_CONFIG}}`, `{{XDG_DATA}}`, `{{XDG_STATE}}` | Per-OS agent directories and XDG base dirs (paths only) |

Substitution is a single pass (a secret that contains `{{...}}` is never expanded) and values are
escaped for the target format: JSON templates are parsed before substitution, and TOML placeholders
must sit inside double-quoted strings.

## Secrets backends

| Backend | Configure | Notes |
|---|---|---|
| `file` (default) | `~/.config/agentfiles/secrets.json` | JSON object or `KEY=value` lines. Must be mode `0600`, owned by you, and outside any git work tree. |
| `bws` | `secrets.bws.project_id` (optional), `agentfiles token set` | Token lookup: `BWS_ACCESS_TOKEN`, then Keychain (macOS) or `secret-tool` (Linux), then `~/.config/agentfiles/bws-token`. The token is passed to `bws` in its environment, never on a command line. |
| `env` | `AGENTFILES_SECRET_<NAME>` variables | Intended for CI and tests. |

Per-machine overrides live in `~/.config/agentfiles/config` (plain `KEY=value`, never executed):
`profile`, `secrets_backend`, `secrets_file`, `bws_project_id`, `bws_server_url`,
`bws_token_source` (`auto`, `env`, `keychain`, `secret-tool`, `file`), `bws_token_service`,
`autosync` (`0`/`1`), `scheduler`, `host_name`, `label`.

## What it touches

Everything agentfiles creates or changes, and how to undo it:

| What | Where | Undo |
|---|---|---|
| Links you list in `links` | the `dst` paths in your profile | `uninstall` (restores the `*.agentfiles-bak.<time>` backups) |
| Skill links | `~/.agents/skills/<name>`, `~/.claude/skills/<name>`, `$XDG_CONFIG_HOME/opencode/skills` (→ hub) | `uninstall` |
| Rendered configs and keys | the `target` paths in `outputs` (e.g. `~/.claude.json`, `~/.codex/config.toml`) | `uninstall --purge-secrets` |
| Seeded settings | the `dst` paths in `seed` (copied once) | yours to keep or delete |
| Overlay keys | `~/.hermes/config.yaml`, `~/.config/openchamber/*.json` | edit by hand |
| Machine config, secrets file, token file | `$XDG_CONFIG_HOME/agentfiles/` | delete the folder |
| State, manifest, backups, logs (Linux) | `$XDG_STATE_HOME/agentfiles/` | delete the folder |
| Cloned skill sources | `$XDG_DATA_HOME/agentfiles/sources/` | `uninstall --purge-sources` |
| Autosync job | macOS: `~/Library/LaunchAgents/<label>.plist` (log `~/Library/Logs/agentfiles.log`); Linux: `agentfiles-pull.{service,timer}` in `~/.config/systemd/user`, or a crontab line tagged `# agentfiles-pull` | `uninstall` |
| `bws` binary (bws backend only) | `~/.local/bin/bws` | delete it |

## Agents

| Agent | Managed by the example profile | macOS | Linux |
|---|---|---|---|
| Claude Code | MCP servers in `~/.claude.json`, skills, settings seed | `~/.claude` | same |
| Claude Desktop | MCP servers | `~/Library/Application Support/Claude` | `~/.config/Claude` (best effort: unofficial builds) |
| Codex | MCP server and providers in a managed block of `config.toml`; skills via the hub | `$CODEX_HOME` or `~/.codex` | same |
| OpenCode | `opencode.json` link, key files, `agents/`/`commands/`, skills link | `$XDG_CONFIG_HOME/opencode` | same |
| OpenChamber | preference overlays (**experimental**: the key lists are reverse-engineered) | `~/.config/openchamber` | same (best effort) |
| Pi | MCP servers, providers, `auth.json`, settings seed | `~/.pi/agent` | same |
| Antigravity | MCP servers, `skills.json` pointing at the hub | `~/.gemini/config` | same (best effort) |
| Hermes | `config.yaml` overlay (skills hub, providers, MCP), keys in `.env` | `~/.hermes` | same |

Agents' config formats change. The templates in `examples/profile` show one working shape per agent;
adjust them to your versions. With `harnesses` set to `auto`, nothing is written for agents that
aren't installed.

Set `OPENCODE_DISABLE_CLAUDE_CODE_SKILLS=1` in your shell (see `examples/profile/dotfiles/env.sh`)
so OpenCode reads skills only through the hub and doesn't load Claude Code's copies twice.

## Skills

- Profile skills (`skills/` in the profile) come first; then each entry of `skills.sources` in order.
  On a name clash the earlier source wins and `install` says which one was shadowed.
- A git source looks like
  `{"name": "team", "git": "https://github.com/org/skills.git", "ref": "v1.2.0", "path": "skills", "update": "pinned"}`.
  `pinned` moves only when you change `ref`; `auto` follows the branch on every `pull`; `manual` never moves.
  Pin third-party sources to tags: skills can make agents run code.
- `adopt` moves skills you created inside an agent's own folder into the profile. Put an empty
  `.no-sync` file in a skill folder to keep it on one machine.

## Autosync

When `autosync.enabled` is true, `install` sets up a job that runs `agentfiles pull --log` every
`interval_minutes`: a LaunchAgent on macOS, a systemd user timer on Linux, or a crontab line where
systemd isn't available. On Linux, user timers stop at logout unless you run
`loginctl enable-linger $USER`.

`pull` only fast-forwards a clean profile on the configured branch, never commits or rebases, and
never runs `secrets` on its own (it notifies you when templates changed). It never updates the
engine itself; update the engine with `git pull` when you choose to. Create
`~/.config/agentfiles/sync-paused` to pause it.

## Safety

- Every replaced file or link is kept as `<path>.agentfiles-bak.<time>` and recorded for `uninstall`.
- Symlinks that point somewhere agentfiles doesn't manage are reported and left alone unless you pass `--force`.
- Secret-bearing files are written atomically with mode `0600`; a symlinked target is replaced by a
  real file, so keys are never written through a link into a repository.
- Targets must resolve inside your home or XDG directories; profile paths can't escape the profile.
- The Python library runs with `python3 -I`, so the current directory and `PYTHON*` variables can't
  inject code into the process that handles secrets.
- `agentfiles init` installs a pre-commit hook in the profile repo that blocks key files, token-shaped
  strings and your actual secret values.
- If `HOME` isn't your login home (tests, containers), agentfiles runs in **sandbox mode** and never
  calls launchd, systemd, cron, the Keychain, `secret-tool` or desktop notifications.

See [SECURITY.md](SECURITY.md) for the threat model and how to report a vulnerability.

## Development

```sh
python3 -m unittest discover -s tests/unit -v       # library tests
tests/e2e/run.sh                                     # end-to-end, in throwaway HOME/XDG dirs
AGENTFILES_TEST_BASH=/bin/bash tests/e2e/run.sh      # the same under macOS bash 3.2
```

CI runs both on macOS and Ubuntu, plus shellcheck and gitleaks. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
