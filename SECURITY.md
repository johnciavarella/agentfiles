# Security

## Reporting a vulnerability

Please report security issues privately through GitHub's
[private vulnerability reporting](../../security/advisories/new) for this repository rather than in
a public issue. Include steps to reproduce and the agentfiles version (`agentfiles version`).

## What agentfiles protects, and what it relies on

agentfiles reads secrets from a backend and writes them into AI agents' config files. Its job is to
keep those secrets out of repositories, process listings and other users' reach.

| Concern | Mitigation |
|---|---|
| Secrets committed to a repo | Secrets never live in the profile; the profile pre-commit hook blocks key files, token-shaped strings and the actual values present on the machine. The file backend refuses a secrets file inside a git work tree. |
| Secrets readable by other users | Rendered files are written atomically with mode `0600`; the secrets file and token file must be `0600` and owned by you. |
| Secrets in process listings | The Bitwarden token is passed to `bws` through its environment and stored via stdin (`security -i`, `secret-tool store`), never as a command-line argument. |
| Writing through symlinks | A symlinked secret target is replaced by a real file instead of written through. |
| Path traversal from a profile | Output and link targets must resolve inside your home or XDG directories; profile-relative paths can't escape the profile. |
| Code injection into the Python process | The library runs as `python3 -I -B` (no current directory or `PYTHON*` variables on the import path). |
| Malicious git URLs in skill sources | Only `https://`, `ssh://`, `git@host:path`, `file://` and absolute paths are accepted; `ext::` transports are disabled for every fetch. |
| Tampered `bws` download | The default `bws` release is pinned by SHA-256 for every supported platform. |

## Trust boundaries

- **Your profile repository is trusted like a shell rc file.** `install` (including the one run by
  autosync after a pull) applies overlays, links files and, if you enabled them, dotfiles. Anyone who
  can push to your profile remote can change what your agents run. Keep the remote private and
  protect it like your dotfiles.
- **Skill sources are code.** Skills can instruct agents to run commands. Pin third-party sources to
  a tag or commit (`"update": "pinned"`) and review changes before moving the ref.
- **The engine never updates itself.** Autosync pulls only the profile and auto-updating skill
  sources. Update the engine with `git pull` after reviewing what changed.
- **`secrets` never runs unattended.** Autosync notifies you when templates change; you decide when
  to render secrets again.

## Supported versions

Security fixes go into the latest release only.
