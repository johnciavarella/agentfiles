# Contributing

Thanks for helping. A few ground rules keep agentfiles portable and safe.

## Before you open a pull request

```sh
python3 -m unittest discover -s tests/unit -v
tests/e2e/run.sh
AGENTFILES_TEST_BASH=/bin/bash tests/e2e/run.sh   # on macOS: bash 3.2
shellcheck agentfiles hooks/pre-commit tools/publish-gate.sh tests/e2e/run.sh .githooks/*
```

CI runs all of these on macOS and Ubuntu.

## Rules of the road

- **bash 3.2 compatible.** No associative arrays, `mapfile`, `${var,,}`, `[[ -v ]]` or `local -n`.
  Expand possibly-empty arrays as `${arr[@]+"${arr[@]}"}`.
- **Portable between macOS and Linux.** No `sed -i`, `readlink -f`, `realpath`, `date -d`, `grep -P`,
  `stat -f/-c` or `find -printf`; do anything awkward in `lib/agentfiles.py` instead.
- **Python 3.9 standard library only** in `lib/agentfiles.py`.
- **Never call user services in tests.** Tests run in throwaway `HOME`/XDG directories (sandbox mode)
  with stand-ins for `launchctl`, `systemctl`, `crontab`, `security`, `secret-tool` and notifications.
- **No personal data.** Examples use `example.com`, `localhost` and neutral names. The `pre-commit`
  hook in `.githooks/` blocks common secrets; enable it with `git config core.hooksPath .githooks`.
- New merge strategies, agents or backends need unit tests and an end-to-end test.
