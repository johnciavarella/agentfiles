# Your agentfiles profile

This folder holds everything personal: your endpoints, which secrets go where, your skills,
and any config files you want linked into your agents. The agentfiles engine reads it, and
it never ends up in a public repository.

Keep it in a **private** git repo if you want to sync several machines:

```sh
git add -A && git commit -m "Initial profile"
git remote add origin <your-private-repo-url> && git push -u origin main
```

## Layout

| Path | What it is |
|---|---|
| `profile.json` | The manifest: endpoints, outputs, links, seeds, overlays, skill sources, autosync |
| `templates/` | Per-agent config fragments with `{{...}}` placeholders, filled in by `agentfiles secrets` |
| `static/` | Files linked into agents as-is (no secrets) |
| `overlays/` | Keys merged into apps' own config files (Hermes, OpenChamber) |
| `seed/` | Copied once if the app has no settings file yet, then left alone |
| `skills/` | Your skills, one folder per skill with a `SKILL.md` |
| `dotfiles/` | Optional dotfiles, linked only when `links.dotfiles.enabled` is true |
| `secrets.example.json` | Shape of the secrets file; the real one lives in `~/.config/agentfiles/secrets.json` |

Never put secret values in this folder. The pre-commit hook installed by `agentfiles init`
blocks key files and common token formats.

## First steps

1. Edit `endpoints` in `profile.json` (and the matching hosts in `static/opencode/opencode.json`
   and `overlays/hermes/config.overlay.yaml`).
2. Delete outputs, links and overlays for agents you don't use (or set them to `"off"` under
   `harnesses`).
3. Put your keys in `~/.config/agentfiles/secrets.json` (mode 600).
4. Run `agentfiles validate`, then `agentfiles install --dry-run`.
