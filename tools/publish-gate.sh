#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Publish gate: refuse to publish a repository that leaks personal data or secrets.
#
#   tools/publish-gate.sh                 full check of everything reachable from any ref
#   tools/publish-gate.sh --initial       ...and require exactly one commit (first publication)
#   tools/publish-gate.sh --staged        quick check of staged changes only (pre-commit)
#   tools/publish-gate.sh --remote-url U  ...and require U to be listed in allowed-remotes
#
# Private inputs live OUTSIDE the repository (never commit them; that would publish them):
#   ${AGENTFILES_PUBLISH_DIR:-~/.config/agentfiles-publish}/denylist.txt   fixed strings, one per line
#   ${AGENTFILES_PUBLISH_DIR:-~/.config/agentfiles-publish}/denylist.re    extended regexes, one per line
#   ${AGENTFILES_PUBLISH_DIR:-~/.config/agentfiles-publish}/allowed-remotes  push URLs that are OK
# Matching is case-insensitive; hits are reported as "term #N", never echoing the term.
#
# Environment: AGENTFILES_GATE_EMAIL_RE (default: GitHub noreply addresses),
#              AGENTFILES_GATE_SKIP_GITLEAKS=1 (only if gitleaks runs in CI instead; loud warning).
set -uo pipefail

MODE=full
INITIAL=0
REMOTE_URL=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --initial) INITIAL=1 ;;
    --staged) MODE=staged ;;
    --remote-url) REMOTE_URL="${2:-}"; shift ;;
    -h|--help) sed -n '2,18p' "$0"; exit 0 ;;
    *) echo "publish-gate: unknown argument $1" >&2; exit 2 ;;
  esac
  shift
done

cd "$(git rev-parse --show-toplevel)" || exit 2
DIR="${AGENTFILES_PUBLISH_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/agentfiles-publish}"
EMAIL_RE="${AGENTFILES_GATE_EMAIL_RE:-^[0-9]+\+[A-Za-z0-9-]+@users\.noreply\.github\.com$}"
fail=0
bad() { echo "GATE FAIL: $*"; fail=1; }
good() { echo "GATE ok:   $*"; }

if [ ! -f "$DIR/denylist.txt" ] && [ ! -f "$DIR/denylist.re" ]; then
  if [ "$MODE" = staged ]; then exit 0; fi
  bad "no private denylist in $DIR (denylist.txt / denylist.re); refusing to vouch for this repo"
fi

# Denylist + blocked-path scan in Python (stdlib) so hits can be reported by term number.
python3 -I -B - "$MODE" "$DIR" <<'PY' || fail=1
import os, re, subprocess, sys

mode, d = sys.argv[1], sys.argv[2]

def load(name):
    p = os.path.join(d, name)
    if not os.path.isfile(p):
        return []
    if os.stat(p).st_mode & 0o077:
        print(f"GATE FAIL: {p} must not be readable by others (chmod 600)")
        sys.exit(1)
    return [l.rstrip("\n") for l in open(p, encoding="utf-8") if l.strip() and not l.lstrip().startswith("#")]

fixed = [t.lower() for t in load("denylist.txt")]
regexes = [re.compile(r, re.I) for r in load("denylist.re")]

def hits(text):
    low = text.lower()
    out = [f"#{i + 1}" for i, t in enumerate(fixed) if t in low]
    out += [f"re#{i + 1}" for i, r in enumerate(regexes) if r.search(text)]
    return out

def git(*args, binary=False):
    return subprocess.run(["git", *args], capture_output=True, check=True, text=not binary).stdout

BLOCKED = re.compile(r"(^|/)(\.env(\..*)?|.*\.(key|pem|p12|pfx|kdbx)|secrets\.json|bws-token|auth\.json|service\.json|"
                     r"id_(rsa|ecdsa|ed25519)(\..*)?|\.netrc|.*\.agentfiles-bak\..*|\.DS_Store)$")
problems = 0

def report(where, found):
    global problems
    problems += 1
    print(f"GATE FAIL: denylisted term(s) {', '.join(found)} in {where}")

if mode == "staged":
    paths = [p for p in git("diff", "--cached", "--name-only", "--diff-filter=ACMR").splitlines() if p]
    for p in paths:
        if BLOCKED.search(p):
            print(f"GATE FAIL: blocked file staged: {p}")
            problems += 1
        f = hits(p)
        if f:
            report(f"path {p}", f)
    diff = git("diff", "--cached", "-U0", "--no-color", "--diff-filter=ACMR")
    cur = "?"
    for line in diff.splitlines():
        if line.startswith("+++ b/"):
            cur = line[6:]
        elif line.startswith("+") and not line.startswith("+++"):
            f = hits(line[1:])
            if f:
                report(f"staged {cur}", f)
    sys.exit(1 if problems else 0)

# full: commit metadata, every path ever, every blob reachable from any ref, and untracked files.
meta = git("log", "--all", "--format=%H%x00%an%x00%ae%x00%cn%x00%ce%x00%B%x00%x01")
for rec in meta.split("\x01"):
    rec = rec.strip("\n")
    if not rec:
        continue
    sha = rec.split("\x00", 1)[0]
    f = hits(rec)
    if f:
        report(f"commit {sha[:12]} metadata", f)
for tag in git("for-each-ref", "--format=%(refname)%00%(contents)", "refs/tags").split("\n"):
    f = hits(tag)
    if f:
        report(f"tag {tag.split(chr(0))[0]}", f)
objs = git("rev-list", "--objects", "--all").splitlines()
seen = set()
for line in objs:
    sha, _, path = line.partition(" ")
    if path:
        if BLOCKED.search(path):
            print(f"GATE FAIL: blocked file in history: {path}")
            problems += 1
        f = hits(path)
        if f:
            report(f"path {path}", f)
    if sha in seen:
        continue
    seen.add(sha)
    if git("cat-file", "-t", sha).strip() != "blob":
        continue
    data = git("cat-file", "blob", sha, binary=True).decode("utf-8", "replace")
    for n, text in enumerate(data.splitlines(), 1):
        f = hits(text)
        if f:
            report(f"{path or sha[:12]}:{n}", f)
for path in git("ls-files", "--others", "--exclude-standard").splitlines():
    try:
        text = open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        continue
    f = hits(text) + hits(path)
    if f:
        report(f"untracked {path}", f)
print("GATE ok:   denylist and blocked-path scan" if not problems else "")
sys.exit(1 if problems else 0)
PY

[ "$MODE" = staged ] && exit "$fail"

# Identities: every author/committer must be an allowed (noreply) address.
while IFS= read -r email; do
  [ -n "$email" ] || continue
  if ! grep -Eq "$EMAIL_RE" <<< "$email"; then bad "commit identity '$email' does not match $EMAIL_RE"; fi
done < <(git log --all --format='%ae%n%ce' | sort -u)

if [ "$INITIAL" = 1 ]; then
  count="$(git rev-list --count HEAD)"
  if [ "$count" = 1 ]; then good "exactly one commit"; else bad "expected exactly 1 commit for the first publication, found $count"; fi
fi

# Tracked symlinks can leak absolute paths; huge files are almost always mistakes.
links="$(git ls-files -s | awk '$1 == "120000" { print $4 }')"
if [ -z "$links" ]; then good "no tracked symlinks"; else bad "tracked symlinks: $(printf '%s' "$links" | tr '\n' ' ')"; fi
big="$(git ls-files -z | xargs -0 -n 200 wc -c 2>/dev/null | awk '$2 != "total" && $1 > 1048576 { print $2 }')"
if [ -z "$big" ]; then good "no tracked file over 1 MiB"; else bad "large files: $big"; fi

if [ -n "$REMOTE_URL" ]; then
  if [ -f "$DIR/allowed-remotes" ] && grep -Fxq "$REMOTE_URL" "$DIR/allowed-remotes"; then
    good "push target is allowed"
  else
    bad "push target $REMOTE_URL is not listed in $DIR/allowed-remotes"
  fi
fi

if command -v gitleaks >/dev/null 2>&1; then
  if gitleaks git --redact --no-banner --log-level warn . >/dev/null 2>&1 \
     || gitleaks detect --redact --no-banner --log-level warn --source . >/dev/null 2>&1; then
    good "gitleaks (history)"
  else
    bad "gitleaks found something - run: gitleaks git --redact -v ."
  fi
  if gitleaks dir --redact --no-banner --log-level warn . >/dev/null 2>&1 \
     || gitleaks detect --no-git --redact --no-banner --log-level warn --source . >/dev/null 2>&1; then
    good "gitleaks (working tree)"
  else
    bad "gitleaks found something in the working tree - run: gitleaks dir --redact -v ."
  fi
elif [ "${AGENTFILES_GATE_SKIP_GITLEAKS:-0}" = 1 ]; then
  echo "GATE WARN: gitleaks not installed - skipped by request; make sure CI runs it before publishing"
else
  bad "gitleaks not installed (install it, or set AGENTFILES_GATE_SKIP_GITLEAKS=1 if CI runs it)"
fi

if [ "$fail" -ne 0 ]; then
  echo "publish-gate: NOT safe to publish."
  exit 1
fi
echo "publish-gate: passed."
