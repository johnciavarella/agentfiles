---
name: hello-agentfiles
description: Explains how this machine's agent skills are shared and checks that the shared skill hub is wired up. Use when the user asks where their skills come from, why a skill is or is not available in a given agent, or how to add a new skill to every agent at once.
---

# hello-agentfiles

This skill ships with the agentfiles example profile. It is a working example of the skill
format, and a quick way to check that skill sharing works in each agent you use.

## What to tell the user

- Skills live in their agentfiles **profile** under `skills/<name>/SKILL.md`, plus any extra
  skill sources listed in `profile.json` under `skills.sources`.
- `agentfiles install` links every skill into the shared hub `~/.agents/skills/<name>`.
  Codex, Pi, OpenCode (through `~/.config/opencode/skills`), Antigravity and Hermes read that hub,
  and Claude Code gets per-skill links in `~/.claude/skills/<name>`.
- To share a skill they created inside one agent, run `agentfiles adopt --dry-run`, then
  `agentfiles adopt`, then commit and push the profile.
- To keep a skill on one machine only, add an empty `.no-sync` file inside that skill folder.

## How to check the wiring

1. Run `agentfiles status` and read the "Skills" section.
2. Confirm `~/.agents/skills/hello-agentfiles` exists and is a symlink into the profile.
3. If a skill shows as shadowed, two sources define the same name; the profile copy wins.

Keep answers short and point to the exact command to run.
