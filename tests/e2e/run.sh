#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# End-to-end tests for agentfiles. Everything runs inside throwaway HOME/XDG directories with
# logging stand-ins ("shims") for launchctl, systemctl, crontab, security, secret-tool,
# osascript, notify-send, curl and bws placed first on PATH, so no test can reach a real
# user service.
#
#   tests/e2e/run.sh                          # run with `bash` from PATH
#   AGENTFILES_TEST_BASH=/bin/bash tests/e2e/run.sh
#   KEEP=1 tests/e2e/run.sh                   # keep the sandboxes for inspection
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
AF="$ROOT/agentfiles"
TEST_BASH="${AGENTFILES_TEST_BASH:-bash}"
ORIG_PATH="$PATH"
TMPROOT="$(mktemp -d "${TMPDIR:-/tmp}/agentfiles-e2e.XXXXXX")"
TMPROOT="$(cd "$TMPROOT" && pwd -P)"
[ "${KEEP:-0}" = 1 ] || trap 'rm -rf "$TMPROOT"' EXIT
PASS=0
FAIL=0
CUR=""
PYTHON="$(command -v python3)"

# ------------------------------------------------------------------ assertions
pass() { PASS=$((PASS + 1)); }
fail() { FAIL=$((FAIL + 1)); printf '    FAIL [%s]: %s\n' "$CUR" "$*"; }
ok_if() { local msg="$1"; shift; if "$@"; then pass; else fail "$msg"; fi; }
contains() { case "$1" in *"$2"*) return 0 ;; esac; return 1; }
assert_contains() { if contains "$1" "$2"; then pass; else fail "$3 (missing: $2)"; fi; }
assert_not_contains() { if contains "$1" "$2"; then fail "$3 (unexpected: $2)"; else pass; fi; }
assert_eq() { if [ "$1" = "$2" ]; then pass; else fail "$3 (got '$1', want '$2')"; fi; }
assert_link() { if [ -L "$1" ] && [ "$(readlink "$1")" = "$2" ]; then pass; else fail "$1 should link to $2"; fi; }
assert_mode() {
  local m
  m="$("$PYTHON" -I -B -c 'import os,stat,sys; print("%o" % stat.S_IMODE(os.stat(sys.argv[1]).st_mode))' "$1" 2>/dev/null)"
  assert_eq "$m" "$2" "mode of $1"
}
py_check() { "$PYTHON" -I -B - "$@"; }

# ------------------------------------------------------------------ sandbox
make_shims() {
  local d="$SBX/shims" name
  mkdir -p "$d"
  for name in launchctl systemctl crontab security secret-tool osascript notify-send curl loginctl; do
    cat > "$d/$name" <<'SH'
#!/bin/sh
printf '%s %s\n' "$(basename "$0")" "$*" >> "$AGENTFILES_SHIM_LOG"
exit 1
SH
    chmod 755 "$d/$name"
  done
  cat > "$d/pgrep" <<'SH'
#!/bin/sh
exit 1
SH
  cat > "$d/bws" <<'SH'
#!/bin/sh
# Fake Bitwarden CLI: requires the token in the environment, never in argv.
printf 'bws %s\n' "$*" >> "$AGENTFILES_SHIM_LOG"
[ -n "${BWS_ACCESS_TOKEN:-}" ] || { echo "missing BWS_ACCESS_TOKEN" >&2; exit 1; }
printf '%s\n' "$BWS_ACCESS_TOKEN" > "$AGENTFILES_SHIM_LOG.token"
cat "$AGENTFILES_BWS_FIXTURE"
SH
  chmod 755 "$d/pgrep" "$d/bws"
}

new_sandbox() {
  SBX="$(mktemp -d "$TMPROOT/sbx.XXXXXX")"
  export HOME="$SBX/home" XDG_CONFIG_HOME="$SBX/xdgc" XDG_STATE_HOME="$SBX/xdgs" XDG_DATA_HOME="$SBX/xdgd"
  unset AGENTFILES_PROFILE AGENTFILES_CONFIG_DIR AGENTFILES_SANDBOX AGENTFILES_SECRETS_BACKEND CODEX_HOME \
        BWS_ACCESS_TOKEN BWS_PROJECT_ID BWS_SERVER_URL AGENTFILES_AUTOSYNC AGENTFILES_WITH_DOTFILES
  export GIT_CONFIG_NOSYSTEM=1 GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid \
         GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid
  export AGENTFILES_SHIM_LOG="$SBX/shim.log"
  mkdir -p "$HOME"
  : > "$AGENTFILES_SHIM_LOG"
  make_shims
  export PATH="$SBX/shims:$ORIG_PATH"
}

af() { "$TEST_BASH" "$AF" "$@"; }

# Profile with neutral hosts, no example-host warnings, and the given harness dirs present.
setup_profile() {
  af init --profile "$SBX/profile" >/dev/null 2>&1 || fail "init failed"
  py_check "$SBX/profile/profile.json" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p))
d["endpoints"]["gateway"]["llm_base_url"] = "https://llm.test.invalid/v1"
d["endpoints"]["gateway"]["mcp_url"] = "https://mcp.test.invalid/mcp"
json.dump(d, open(p, "w"), indent=2)
PY
}

write_secrets() {  # json
  printf '%s' "$1" > "$XDG_CONFIG_HOME/agentfiles/secrets.json"
  chmod 600 "$XDG_CONFIG_HOME/agentfiles/secrets.json"
}

snapshot() {  # prints a digest of every file/link under the sandbox dirs (content, mode, link target)
  py_check "$SBX" <<'PY'
import hashlib, os, stat, sys
root = sys.argv[1]
h = hashlib.sha256()
for base in ("home", "xdgc", "xdgs", "xdgd", "profile"):
    top = os.path.join(root, base)
    for dirpath, dirnames, filenames in os.walk(top):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for name in sorted(filenames + [d for d in os.listdir(dirpath) if os.path.islink(os.path.join(dirpath, d))]):
            p = os.path.join(dirpath, name)
            st = os.lstat(p)
            h.update(p.encode())
            h.update(str(stat.S_IMODE(st.st_mode)).encode())
            h.update(str(st.st_mtime_ns).encode())
            if os.path.islink(p):
                h.update(os.readlink(p).encode())
            elif os.path.isfile(p):
                h.update(open(p, "rb").read())
print(h.hexdigest())
PY
}

no_service_calls() {
  local bad
  bad="$(grep -E '^(launchctl|systemctl|crontab|security|secret-tool|osascript|notify-send|curl|loginctl) ' "$AGENTFILES_SHIM_LOG" || true)"
  if [ -z "$bad" ]; then pass; else fail "sandbox escaped to user services: $bad"; fi
}

run_test() {
  CUR="$1"
  EXPECT_SERVICE_CALLS=0
  printf '  %s\n' "$1"
  new_sandbox
  "$1"
  [ "$EXPECT_SERVICE_CALLS" = 1 ] || no_service_calls
}

# ------------------------------------------------------------------ tests
t_init_and_validate() {
  local out
  out="$(af init --profile "$SBX/profile" 2>&1)"
  ok_if "profile.json copied" test -f "$SBX/profile/profile.json"
  ok_if "profile is a git repo" test -d "$SBX/profile/.git"
  ok_if "pre-commit hook installed" test -x "$SBX/profile/.git/hooks/pre-commit"
  assert_mode "$XDG_CONFIG_HOME/agentfiles/secrets.json" 600
  assert_contains "$(cat "$XDG_CONFIG_HOME/agentfiles/config")" "profile=$SBX/profile" "config points at profile"
  out="$(af validate 2>&1)"; ok_if "validate passes" test $? -eq 0
  assert_contains "$out" "example host" "validate warns about example hosts"
  out="$(af init --profile "$SBX/other" 2>&1)"
  assert_contains "$out" "already points at profile" "init refuses to switch profiles without --force"
  out="$(af init --profile "$ROOT/examples/profile2" 2>&1)"
  assert_contains "$out" "outside the agentfiles checkout" "init refuses a profile inside the engine"
}

t_dry_run_changes_nothing() {
  setup_profile
  mkdir -p "$HOME/.claude" "$HOME/.codex" "$XDG_CONFIG_HOME/opencode"
  printf '{"mine":1}\n' > "$XDG_CONFIG_HOME/opencode/opencode.json"
  write_secrets '{"GATEWAY_API_KEY":"k"}'
  local before after out
  before="$(snapshot)"
  out="$(af install --dry-run 2>&1)"
  assert_contains "$out" "WOULD: back up" "dry-run reports the backup"
  out="$(af secrets --dry-run 2>&1)"
  assert_contains "$out" "WOULD: write ~/.claude.json" "dry-run reports secret writes"
  after="$(snapshot)"
  assert_eq "$after" "$before" "dry runs must not change any file"
}

t_install_links_and_skills() {
  setup_profile
  mkdir -p "$HOME/.claude/skills" "$HOME/.codex" "$XDG_CONFIG_HOME/opencode" "$HOME/.agents/skills"
  printf '{"mine":1}\n' > "$XDG_CONFIG_HOME/opencode/opencode.json"
  printf '# mine\n' > "$HOME/.zshrc"
  ln -s /somewhere/else "$HOME/.agents/skills/foreign"
  ln -s /somewhere/hello "$HOME/.claude/skills/hello-agentfiles"
  local out
  out="$(af install 2>&1)"
  assert_link "$XDG_CONFIG_HOME/opencode/opencode.json" "$SBX/profile/static/opencode/opencode.json"
  ok_if "original opencode.json backed up" sh -c "ls '$XDG_CONFIG_HOME/opencode/'opencode.json.agentfiles-bak.* >/dev/null"
  assert_link "$HOME/.agents/skills/hello-agentfiles" "$SBX/profile/skills/hello-agentfiles"
  assert_link "$XDG_CONFIG_HOME/opencode/skills" "$HOME/.agents/skills"
  assert_link "$HOME/.agents/skills/foreign" "/somewhere/else"
  assert_link "$HOME/.claude/skills/hello-agentfiles" "/somewhere/hello"
  assert_contains "$out" "that agentfiles does not own - left alone" "foreign symlink is reported, not replaced"
  assert_eq "$(cat "$HOME/.zshrc")" "# mine" "dotfiles are opt-in: ~/.zshrc untouched"
  ok_if "seeded Claude settings" test -f "$HOME/.claude/settings.json"
  out="$(af install --force 2>&1)"
  assert_link "$HOME/.claude/skills/hello-agentfiles" "$SBX/profile/skills/hello-agentfiles"
}

t_secrets_render() {
  setup_profile
  mkdir -p "$HOME/.claude" "$HOME/.codex" "$HOME/.hermes" "$HOME/.pi/agent" "$XDG_CONFIG_HOME/opencode" \
           "$HOME/.gemini" "$HOME/Library/Application Support/Claude" "$XDG_CONFIG_HOME/Claude"
  printf '{"mcpServers":{"mine":{"command":"mine"}},"other":1}\n' > "$HOME/.claude.json"
  printf 'model = "o4"\n\n[profiles.fast]\nmodel = "mini"\n' > "$HOME/.codex/config.toml"
  printf 'UNRELATED=keep\nexport MCP_GATEWAY_API_KEY=old\nMCP_GATEWAY_API_KEY=dup\n' > "$HOME/.hermes/.env"
  write_secrets '{"GATEWAY_API_KEY":"a\"b\\c-é","LOCAL_LLM_API_KEY":"two words","PI_AUTH_JSON":{"t":"x\ny"}}'
  local out
  out="$(af secrets 2>&1)"; ok_if "secrets succeeds" test $? -eq 0
  if py_check "$HOME" "$XDG_CONFIG_HOME" <<'PY'; then pass; else fail "rendered content"; fi
import json, sys
home, xc = sys.argv[1], sys.argv[2]
key = 'a"b\\c-é'
c = json.load(open(f"{home}/.claude.json"))
assert c["other"] == 1 and "mine" in c["mcpServers"], c
assert c["mcpServers"]["gateway"]["headers"]["Authorization"] == "Bearer " + key
assert "example-local-mcp" not in c["mcpServers"]
m = json.load(open(f"{home}/.pi/agent/models.json"))["providers"]
assert set(m) == {"gateway", "local"} and m["local"]["apiKey"] == "two words"
assert open(f"{xc}/opencode/gateway.key").read() == key + "\n"
assert json.load(open(f"{home}/.pi/agent/auth.json")) == {"t": "x\ny"}
env = open(f"{home}/.hermes/.env").read()
assert env.count("MCP_GATEWAY_API_KEY=") == 1 and "UNRELATED=keep" in env, env
try:
    import tomllib
except ModuleNotFoundError:
    tomllib = None
if tomllib:
    t = tomllib.loads(open(f"{home}/.codex/config.toml").read())
    assert t["model"] == "o4" and t["profiles"]["fast"]["model"] == "mini"
    assert t["mcp_servers"]["gateway"]["http_headers"]["Authorization"] == "Bearer " + key
    assert t["model_providers"]["local"]["http_headers"]["Authorization"] == "Bearer two words"
PY
  assert_mode "$HOME/.claude.json" 600
  assert_mode "$HOME/.codex/config.toml" 600
  assert_mode "$HOME/.hermes/.env" 600
  assert_mode "$XDG_CONFIG_HOME/opencode/gateway.key" 600
  assert_eq "$(grep -c 'agentfiles managed >>>' "$HOME/.codex/config.toml")" 1 "exactly one managed Codex block"
  case "$(uname -s)" in
    Darwin) ok_if "Claude Desktop config (macOS path)" test -f "$HOME/Library/Application Support/Claude/claude_desktop_config.json" ;;
    Linux)  ok_if "Claude Desktop config (Linux path)" test -f "$XDG_CONFIG_HOME/Claude/claude_desktop_config.json" ;;
  esac
  mkdir -p "$HOME/.local/bin"
  printf '#!/bin/sh\n' > "$HOME/.local/bin/example-local-mcp"; chmod 755 "$HOME/.local/bin/example-local-mcp"
  af secrets >/dev/null 2>&1
  assert_contains "$(cat "$HOME/.claude.json")" "example-local-mcp" "optional server appears once installed"
}

t_idempotent() {
  setup_profile
  mkdir -p "$HOME/.claude" "$HOME/.codex" "$HOME/.pi/agent" "$XDG_CONFIG_HOME/opencode"
  write_secrets '{"GATEWAY_API_KEY":"k","LOCAL_LLM_API_KEY":"l"}'
  af install >/dev/null 2>&1
  af secrets >/dev/null 2>&1
  local before after out
  before="$(snapshot)"
  out="$(af install 2>&1; af secrets 2>&1)"
  after="$(snapshot)"
  assert_eq "$after" "$before" "second install+secrets changes nothing"
  if printf '%s\n' "$out" | grep -qE '^(LINK|BAK|SEED|WROTE|PRUNE):'; then fail "second run reported changes"; else pass; fi
  out="$(af status --check 2>&1)"; ok_if "status --check passes after setup" test $? -eq 0
}

t_bws_backend() {
  setup_profile
  mkdir -p "$HOME/.claude"
  py_check "$SBX/profile/profile.json" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p))
d["secrets"]["backend"] = "bws"
json.dump(d, open(p, "w"), indent=2)
PY
  export AGENTFILES_BWS_FIXTURE="$SBX/bws.json"
  printf '[{"key":"GATEWAY_API_KEY","value":"from-bws"},{"key":"GATEWAY_API_KEY","value":"other"},{"key":"UNUSED","value":"x"}]' \
    > "$AGENTFILES_BWS_FIXTURE"
  local out
  out="$(af secrets 2>&1)"
  assert_contains "$out" "no Bitwarden access token found" "missing token is a clear error"
  export BWS_ACCESS_TOKEN="0.test-token"
  out="$(af secrets 2>&1)"; ok_if "secrets via bws succeeds" test $? -eq 0
  assert_contains "$out" "more than once" "duplicate bws keys warn"
  assert_contains "$(cat "$HOME/.claude.json")" "Bearer from-bws" "first bws value is used"
  assert_eq "$(cat "$AGENTFILES_SHIM_LOG.token")" "0.test-token" "token reached bws via the environment"
  assert_not_contains "$(cat "$AGENTFILES_SHIM_LOG")" "0.test-token" "token never appears in argv"
  unset BWS_ACCESS_TOKEN
  ( umask 077; printf '0.file-token\n' > "$XDG_CONFIG_HOME/agentfiles/bws-token" )
  af secrets >/dev/null 2>&1
  assert_eq "$(cat "$AGENTFILES_SHIM_LOG.token")" "0.file-token" "sandbox falls back to the 0600 token file"
}

make_skill_repo() {  # bare repo with tag v1 (skill one) and main (adds skill two + a hello-agentfiles clash)
  local work="$SBX/skills-work"
  git init -q "$work"
  git -C "$work" symbolic-ref HEAD refs/heads/main
  mkdir -p "$work/skills/one"
  printf -- '---\nname: one\ndescription: test skill one\n---\n' > "$work/skills/one/SKILL.md"
  git -C "$work" add -A && git -C "$work" commit -qm one
  git -C "$work" tag v1
  mkdir -p "$work/skills/two" "$work/skills/hello-agentfiles"
  printf -- '---\nname: two\ndescription: two\n---\n' > "$work/skills/two/SKILL.md"
  printf -- '---\nname: hello-agentfiles\ndescription: clash\n---\n' > "$work/skills/hello-agentfiles/SKILL.md"
  git -C "$work" add -A && git -C "$work" commit -qm two
  git clone -q --bare "$work" "$SBX/skills.git"
}

set_sources() {  # json list
  py_check "$SBX/profile/profile.json" "$1" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p))
d["skills"]["sources"] = json.loads(sys.argv[2])
json.dump(d, open(p, "w"), indent=2)
PY
}

t_git_skill_sources() {
  setup_profile
  make_skill_repo
  local url="file://$SBX/skills.git" out
  set_sources "[{\"name\":\"pinned\",\"git\":\"$url\",\"ref\":\"v1\",\"path\":\"skills\"},{\"name\":\"tracking\",\"git\":\"$url\",\"ref\":\"main\",\"path\":\"skills\",\"update\":\"auto\"}]"
  out="$(af install 2>&1)"
  assert_link "$HOME/.agents/skills/one" "$XDG_DATA_HOME/agentfiles/sources/pinned/skills/one"
  assert_link "$HOME/.agents/skills/two" "$XDG_DATA_HOME/agentfiles/sources/tracking/skills/two"
  assert_link "$HOME/.agents/skills/hello-agentfiles" "$SBX/profile/skills/hello-agentfiles"
  assert_contains "$out" "shadowed" "name clash is reported"
  ok_if "sources.lock records SHAs" grep -q "^pinned" "$XDG_STATE_HOME/agentfiles/sources.lock"
  # A new upstream commit: auto source advances on pull, pinned one does not.
  local work="$SBX/skills-work"
  mkdir -p "$work/skills/three"
  printf -- '---\nname: three\ndescription: three\n---\n' > "$work/skills/three/SKILL.md"
  git -C "$work" add -A && git -C "$work" commit -qm three && git -C "$work" push -q "$SBX/skills.git" main
  af pull >/dev/null 2>&1
  ok_if "auto source advanced" test -d "$XDG_DATA_HOME/agentfiles/sources/tracking/skills/three"
  ok_if "pinned source did not move" test ! -d "$XDG_DATA_HOME/agentfiles/sources/pinned/skills/two"
  assert_link "$HOME/.agents/skills/three" "$XDG_DATA_HOME/agentfiles/sources/tracking/skills/three"
  # Removing a source prunes its links and retires the clone.
  set_sources "[{\"name\":\"pinned\",\"git\":\"$url\",\"ref\":\"v1\",\"path\":\"skills\"}]"
  af install >/dev/null 2>&1
  ok_if "links from removed source pruned" test ! -e "$HOME/.agents/skills/two"
  ok_if "removed source clone retired" test ! -d "$XDG_DATA_HOME/agentfiles/sources/tracking"
  # Unsafe URLs are rejected before git runs.
  set_sources '[{"name":"evil","git":"ext::sh -c touch% /tmp/agentfiles-pwned","ref":"main"}]'
  out="$(af install 2>&1)"
  assert_contains "$out" "not allowed" "ext:: URL rejected"
}

t_pull_profile() {
  setup_profile
  git -C "$SBX/profile" add -A && git -C "$SBX/profile" commit -qm init
  git clone -q --bare "$SBX/profile" "$SBX/profile-remote.git"
  git -C "$SBX/profile" remote add origin "$SBX/profile-remote.git"
  git -C "$SBX/profile" fetch -q origin
  af install >/dev/null 2>&1
  # Another machine adds a skill and pushes.
  git clone -q "$SBX/profile-remote.git" "$SBX/other"
  mkdir -p "$SBX/other/skills/from-other"
  printf -- '---\nname: from-other\ndescription: x\n---\n' > "$SBX/other/skills/from-other/SKILL.md"
  git -C "$SBX/other" add -A && git -C "$SBX/other" commit -qm add && git -C "$SBX/other" push -q origin main
  local out
  out="$(af pull 2>&1)"
  assert_contains "$out" "profile pulled" "pull fast-forwards"
  assert_link "$HOME/.agents/skills/from-other" "$SBX/profile/skills/from-other"
  printf 'x' >> "$SBX/profile/README.md"
  out="$(af pull 2>&1)"
  assert_contains "$out" "uncommitted changes - not pulling" "dirty profile is not pulled"
  git -C "$SBX/profile" checkout -q -- README.md
  git -C "$SBX/profile" checkout -q -b feature
  out="$(af pull 2>&1)"
  assert_contains "$out" "not main" "non-main branch is not pulled"
  git -C "$SBX/profile" checkout -q main
  mkdir -p "$XDG_CONFIG_HOME/agentfiles" && touch "$XDG_CONFIG_HOME/agentfiles/sync-paused"
  out="$(af pull 2>&1)"
  assert_contains "$out" "paused" "sync-paused pauses pulls"
  rm -f "$XDG_CONFIG_HOME/agentfiles/sync-paused"
  af pull --log >/dev/null 2>&1
  ok_if "pull --log writes the log" sh -c "ls '$HOME/Library/Logs/agentfiles.log' '$XDG_STATE_HOME/agentfiles/pull.log' 2>/dev/null | grep -q ."
}

t_uninstall() {
  setup_profile
  mkdir -p "$HOME/.claude" "$HOME/.codex" "$XDG_CONFIG_HOME/opencode"
  printf '{"mine":1}\n' > "$XDG_CONFIG_HOME/opencode/opencode.json"
  printf '{"mcpServers":{"mine":{}}}\n' > "$HOME/.claude.json"
  printf 'model = "o4"\n' > "$HOME/.codex/config.toml"
  write_secrets '{"GATEWAY_API_KEY":"k"}'
  af install >/dev/null 2>&1 && af secrets >/dev/null 2>&1
  local out
  out="$(af uninstall --dry-run --purge-secrets 2>&1)"
  assert_contains "$out" "WOULD: restore" "dry-run lists restores"
  ok_if "dry-run uninstall kept links" test -L "$HOME/.agents/skills/hello-agentfiles"
  af uninstall --purge-secrets >/dev/null 2>&1
  ok_if "skill link removed" test ! -e "$HOME/.agents/skills/hello-agentfiles"
  ok_if "opencode skills link removed" test ! -L "$XDG_CONFIG_HOME/opencode/skills"
  assert_eq "$(cat "$XDG_CONFIG_HOME/opencode/opencode.json")" '{"mine":1}' "original opencode.json restored"
  assert_eq "$(cat "$HOME/.codex/config.toml")" 'model = "o4"' "Codex block removed"
  assert_not_contains "$(cat "$HOME/.claude.json")" "gateway" "managed MCP entry removed"
  assert_contains "$(cat "$HOME/.claude.json")" "mine" "user MCP entry kept"
  ok_if "key file removed" test ! -e "$XDG_CONFIG_HOME/opencode/gateway.key"
  ok_if "profile kept" test -f "$SBX/profile/profile.json"
  ok_if "no links into the profile remain" sh -c "! find '$HOME' '$XDG_CONFIG_HOME' -type l -exec readlink {} \; | grep -q '$SBX/profile'"
}

t_secrets_file_safety() {
  setup_profile
  mkdir -p "$HOME/.claude"
  write_secrets '{"GATEWAY_API_KEY":"k"}'
  chmod 644 "$XDG_CONFIG_HOME/agentfiles/secrets.json"
  local out
  out="$(af secrets 2>&1)"
  assert_contains "$out" "chmod 600" "world-readable secrets file refused"
  chmod 600 "$XDG_CONFIG_HOME/agentfiles/secrets.json"
  write_secrets '{}'
  out="$(af secrets 2>&1)"
  assert_contains "$out" "required secret(s) missing" "missing required secret is an error"
}

t_profile_hook_blocks_secrets() {
  setup_profile
  local out
  printf 'sk-%s\n' "abcdefghijklmnopqrstuvwxyz012345" > "$SBX/profile/notes.txt"
  git -C "$SBX/profile" add notes.txt
  out="$(git -C "$SBX/profile" commit -qm leak 2>&1)"
  ok_if "commit with a token is blocked" test -z "$(git -C "$SBX/profile" rev-parse -q --verify HEAD 2>/dev/null)"
  assert_contains "$out" "BLOCKED" "hook explains the block"
  git -C "$SBX/profile" reset -q notes.txt && rm "$SBX/profile/notes.txt"
  printf 'x\n' > "$SBX/profile/gateway.key"
  git -C "$SBX/profile" add -f gateway.key
  out="$(git -C "$SBX/profile" commit -qm key 2>&1)"
  assert_contains "$out" "BLOCKED file" "key files are blocked"
  git -C "$SBX/profile" reset -q gateway.key && rm "$SBX/profile/gateway.key"
  write_secrets '{"GATEWAY_API_KEY":"plain words but secret value 42"}'
  printf 'oops: plain words but secret value 42\n' > "$SBX/profile/notes.md"
  git -C "$SBX/profile" add notes.md
  out="$(git -C "$SBX/profile" commit -qm live 2>&1)"
  assert_contains "$out" "actual secret values" "a live secret value is blocked even without a known token shape"
  git -C "$SBX/profile" reset -q notes.md && rm "$SBX/profile/notes.md"
  out="$(git -C "$SBX/profile" add -A && git -C "$SBX/profile" commit -qm clean 2>&1)"
  ok_if "a clean profile commits" test -n "$(git -C "$SBX/profile" rev-parse -q --verify HEAD 2>/dev/null)"
}

fake_services() {  # working stand-ins that keep their state inside the sandbox
  local d="$SBX/shims"
  cat > "$d/launchctl" <<'SH'
#!/bin/sh
printf 'launchctl %s\n' "$*" >> "$AGENTFILES_SHIM_LOG"
m="$AGENTFILES_SHIM_LOG.launchd"
case "$1" in
  print) [ -f "$m" ] ;;
  bootstrap) touch "$m" ;;
  bootout) rm -f "$m" ;;
esac
SH
  cat > "$d/systemctl" <<'SH'
#!/bin/sh
printf 'systemctl %s\n' "$*" >> "$AGENTFILES_SHIM_LOG"
m="$AGENTFILES_SHIM_LOG.systemd"
case "$*" in
  *show-environment*|*daemon-reload*) exit 0 ;;
  *is-enabled*|*is-active*) [ -f "$m" ] ;;
  *"enable --now"*) touch "$m" ;;
  *"disable --now"*) rm -f "$m" ;;
esac
SH
  cat > "$d/crontab" <<'SH'
#!/bin/sh
printf 'crontab %s\n' "$*" >> "$AGENTFILES_SHIM_LOG"
f="$AGENTFILES_SHIM_LOG.crontab"
case "$1" in
  -l) [ -f "$f" ] && cat "$f" ;;
  -) cat > "$f" ;;
esac
SH
  cat > "$d/security" <<'SH'
#!/bin/sh
printf 'security %s\n' "$*" >> "$AGENTFILES_SHIM_LOG"
[ "$1" = "-i" ] && cat > "$AGENTFILES_SHIM_LOG.security-stdin"
exit 0
SH
  printf '#!/bin/sh\necho yes\n' > "$d/loginctl"
  chmod 755 "$d/launchctl" "$d/systemctl" "$d/crontab" "$d/security" "$d/loginctl"
}

t_scheduler_and_token() {
  EXPECT_SERVICE_CALLS=1
  setup_profile
  git -C "$SBX/profile" add -A && git -C "$SBX/profile" commit -qm init
  git clone -q --bare "$SBX/profile" "$SBX/remote.git" && git -C "$SBX/profile" remote add origin "$SBX/remote.git"
  py_check "$SBX/profile/profile.json" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p))
d["autosync"]["enabled"] = True
json.dump(d, open(p, "w"), indent=2)
PY
  git -C "$SBX/profile" commit -qam "enable autosync" && git -C "$SBX/profile" push -q origin main
  git -C "$SBX/profile" fetch -q origin
  fake_services
  export AGENTFILES_SANDBOX=0
  local out label=io.github.johnciavarella.agentfiles.pull
  out="$(af install 2>&1)"
  case "$(uname -s)" in
    Darwin)
      ok_if "LaunchAgent plist written" test -f "$HOME/Library/LaunchAgents/$label.plist"
      ok_if "plist lints" sh -c "plutil -lint '$HOME/Library/LaunchAgents/$label.plist' >/dev/null"
      assert_contains "$(cat "$AGENTFILES_SHIM_LOG")" "launchctl bootstrap" "LaunchAgent bootstrapped" ;;
    Linux)
      ok_if "systemd timer written" test -f "$XDG_CONFIG_HOME/systemd/user/agentfiles-pull.timer"
      assert_contains "$(cat "$AGENTFILES_SHIM_LOG")" "enable --now agentfiles-pull.timer" "timer enabled" ;;
  esac
  out="$(af install 2>&1)"
  if printf '%s\n' "$out" | grep -q '^WROTE: .*\(LaunchAgent\|timer\)'; then fail "scheduler rewritten on second install"; else pass; fi
  out="$(af status --check 2>&1)"; ok_if "status --check with autosync installed" test $? -eq 0
  printf '%s\n' "$out" | grep -E '^WARN' | sed 's/^/      /'
  # cron fallback (also what minimal Linux systems without systemd --user get)
  printf 'scheduler=cron\n' >> "$XDG_CONFIG_HOME/agentfiles/config"
  printf '0 1 * * * echo keep-me\n' > "$AGENTFILES_SHIM_LOG.crontab"
  af install >/dev/null 2>&1
  assert_contains "$(cat "$AGENTFILES_SHIM_LOG.crontab")" "# agentfiles-pull" "cron entry added"
  assert_contains "$(cat "$AGENTFILES_SHIM_LOG.crontab")" "keep-me" "other cron entries kept"
  af uninstall >/dev/null 2>&1
  assert_not_contains "$(cat "$AGENTFILES_SHIM_LOG.crontab")" "agentfiles-pull" "uninstall removes the cron entry"
  assert_contains "$(cat "$AGENTFILES_SHIM_LOG.crontab")" "keep-me" "uninstall keeps other cron entries"
  # token set: never in argv
  if [ "$(uname -s)" = Darwin ]; then
    printf '0.abc-token\n' | af token set >/dev/null 2>&1
    assert_contains "$(cat "$AGENTFILES_SHIM_LOG.security-stdin")" "0.abc-token" "token handed to security on stdin"
    assert_not_contains "$(cat "$AGENTFILES_SHIM_LOG")" "0.abc-token" "token not in argv"
  fi
  printf '0.file-token\n' | af token set --file >/dev/null 2>&1
  assert_mode "$XDG_CONFIG_HOME/agentfiles/bws-token" 600
  unset AGENTFILES_SANDBOX
}

# ------------------------------------------------------------------ main
# shellcheck disable=SC2016  # $BASH_VERSION must expand in the bash under test
printf 'agentfiles e2e (bash: %s, python: %s)\n' "$("$TEST_BASH" -c 'echo $BASH_VERSION')" "$("$PYTHON" -V 2>&1)"
for t in t_init_and_validate t_dry_run_changes_nothing t_install_links_and_skills t_secrets_render t_idempotent \
         t_bws_backend t_git_skill_sources t_pull_profile t_uninstall t_secrets_file_safety t_profile_hook_blocks_secrets \
         t_scheduler_and_token; do
  run_test "$t"
done
printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
