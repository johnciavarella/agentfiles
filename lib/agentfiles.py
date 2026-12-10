#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""agentfiles engine library.

Stdlib only; supports Python 3.9+. The `agentfiles` bash entry point runs this file as
``python3 -I lib/agentfiles.py <command> ...`` so that neither the current directory nor
PYTHON* environment variables can inject code into a process that handles secrets.

Commands are internal plumbing for the bash script; run ``agentfiles --help`` instead.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import plistlib
import pwd
import re
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

API_VERSION = "1"
TOOL = "agentfiles"
SCHEMA = 1

MARK_BEGIN = "# >>> agentfiles managed >>> rendered by `agentfiles secrets`; edits inside this block are overwritten"
MARK_BEGIN_PREFIX = "# >>> agentfiles managed"
MARK_END = "# <<< agentfiles managed <<<"
MARK_END_PREFIX = "# <<< agentfiles managed"

HARNESSES = ("claude-code", "claude-desktop", "antigravity", "pi", "opencode", "openchamber", "codex", "hermes")
MERGES = ("json-section", "toml-block", "dotenv-keys", "file")
SCHEDULERS = ("auto", "launchd", "systemd", "cron", "none")
UPDATE_MODES = ("auto", "pinned", "manual")
BACKENDS = ("file", "bws", "env")
TOKEN_SOURCES = ("auto", "env", "keychain", "secret-tool", "file")
CONFIG_KEYS = (
    "profile", "secrets_backend", "secrets_file", "bws_project_id", "bws_server_url",
    "bws_token_source", "bws_token_service", "autosync", "scheduler", "host_name", "label",
)
TOP_LEVEL_KEYS = (
    "schema", "secrets", "vars", "endpoints", "outputs", "optional_servers", "links", "seed",
    "overlays", "skills", "harnesses", "autosync", "capture",
)

RE_SECRET_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
RE_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
RE_SOURCE_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
RE_GIT_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")
RE_SHA = re.compile(r"^[0-9a-f]{40}$")
RE_REMOTE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$")
RE_LABEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$")
RE_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
RE_GIT_SCP = re.compile(r"^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:[A-Za-z0-9._~/][^\s]*$")
PLACEHOLDER = re.compile(r"\{\{([A-Z_]+)(?::([A-Za-z0-9_.-]+))?\}\}")
LOOSE_PLACEHOLDER = re.compile(r"\{\{[^{}\n]*\}\}")
DOTENV_SAFE = re.compile(r"^[A-Za-z0-9._~+/=:@,%^-]*$")

# OpenChamber keys that are machine-local or secret and must never be synced, and the
# allowlist of portable per-instance settings. (Reverse-engineered: experimental.)
OPENCHAMBER_FORBIDDEN_KEYS = frozenset({
    "desktopWindowState", "desktopLocalPort", "desktopInstallId", "desktopHosts",
    "desktopDefaultHostId", "desktopInitialHostChoiceCompleted", "desktopSplashColors",
    "desktopSshInstances", "desktopUiPassword", "hasDesktopUiPassword",
    "desktopLanAccessActive", "desktopLanAccessBlockedReason", "desktopLanAccessEnabled",
    "managedLocalTunnelConfigPath", "managedRemoteTunnelHostname",
    "managedRemoteTunnelPresetTokens", "managedRemoteTunnelPresets",
    "managedRemoteTunnelSelectedPresetId", "managedRemoteTunnelToken",
    "hasManagedRemoteTunnelToken", "securityScopedBookmarks", "homeDirectory",
    "lastDirectory", "projects", "pinnedDirectories", "activeProjectId",
    "opencodeBinary", "githubClientId", "githubScopes", "gitlabClientId",
    "outboundProxySupported", "outboundProxyUrl", "openInAppId",
    "defaultGitIdentityId", "autoDeleteLastRunAt", "agentMemoryViewedAt",
})
OPENCHAMBER_EPHEMERAL_PREF_KEYS = frozenset({
    "recentModels", "recentAgents", "recentEfforts", "lastSelectedModel", "lastUsedEfforts",
})
OPENCHAMBER_PORTABLE_INSTANCE_KEYS = frozenset({
    "permissionDefaultMode", "permissionAutoAccept", "useGlobalOpenCodeService", "skillCatalogs",
    "agentActionsToolEnabled", "agentControlToolEnabled", "agentImageModel", "agentImageToolEnabled",
    "agentKnowledgeToolEnabled", "agentMemoryDreamingEnabled", "agentMemoryDreamingModel",
    "agentMemoryDreamingVariant", "agentMemoryToolEnabled", "agentNotifyToolEnabled",
    "agentRenderToolEnabled", "agentScheduleToolEnabled", "agentSecretToolEnabled",
    "agentTerminalToolEnabled", "agentUsageToolEnabled", "agentWebToolEnabled",
    "agentWorkflowAutoApprove", "agentWorkflowAutoApproveLeads", "agentWorkflowToolEnabled",
    "autoDeleteEnabled", "autoDeleteAfterDays", "sessionRetentionAction",
    "sessionRetentionIncludeInWork", "sessionRetentionOnlyArchived",
    "mergedWorktreeCleanupEnabled", "worktreeArchiveOnDoneEnabled",
    "messageSearchEnabled", "browserProvider",
    "desktopKeepAwakeEnabled", "desktopKeepServerRunning", "desktopMacMenuBarEnabled",
    "desktopMinimizeToTrayEnabled", "desktopUpdateChannel", "serverUpdateChannel",
    "sttProvider", "sttModel", "sttLocalModel", "sttEndpointPath", "sttServerUrl", "sttKeyProvider",
    "terminalShell", "terminalLoginShells",
})


# --------------------------------------------------------------------------- output helpers
class AFError(Exception):
    """A user-facing error: printed as `ERROR: ...` and exits 1."""


class Reporter:
    def __init__(self) -> None:
        self.warnings = 0
        self.errors = 0

    def line(self, tag: str, msg: str, err: bool = False) -> None:
        stream = sys.stderr if err else sys.stdout
        print(f"{tag} {msg}", file=stream)
        stream.flush()

    def ok(self, msg: str) -> None:
        self.line("OK:   ", msg)

    def wrote(self, msg: str) -> None:
        self.line("WROTE:", msg)

    def would(self, msg: str) -> None:
        self.line("WOULD:", msg)

    def skip(self, msg: str) -> None:
        self.line("SKIP: ", msg)

    def note(self, msg: str) -> None:
        self.line("NOTE: ", msg)

    def warn(self, msg: str) -> None:
        self.warnings += 1
        self.line("WARN: ", msg)

    def error(self, msg: str) -> None:
        self.errors += 1
        self.line("ERROR:", msg, err=True)


R = Reporter()


# --------------------------------------------------------------------------- small utilities
def platform_name() -> str:
    if sys.platform == "darwin":
        return "darwin"
    if sys.platform.startswith("linux"):
        return "linux"
    return sys.platform


def is_within(child: str, parent: str) -> bool:
    child = os.path.normpath(child)
    parent = os.path.normpath(parent)
    return child == parent or child.startswith(parent.rstrip(os.sep) + os.sep)


def file_mode(path: Path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def check_private_file(path: Path, what: str) -> None:
    """Refuse files that other users could read or that someone else owns."""
    st = os.stat(path)
    if st.st_uid != os.getuid():
        raise AFError(f"{what} {path} is not owned by you; refusing to read it")
    if stat.S_IMODE(st.st_mode) & 0o077:
        raise AFError(f"{what} {path} has mode {stat.S_IMODE(st.st_mode):o}; run: chmod 600 '{path}'")


def inside_git_worktree(path: Path) -> Optional[Path]:
    cur = path.resolve().parent
    while True:
        if (cur / ".git").exists():
            return cur
        if cur.parent == cur:
            return None
        cur = cur.parent


def atomic_write(path: Path, data: str, mode: int = 0o600) -> None:
    """Write atomically. A symlink at `path` is replaced by a real file (never written through)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        R.note(f"{path} was a symlink to {os.readlink(path)}; replacing it with a real file")
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def load_json_file(path: Path, what: str) -> Any:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise AFError(f"cannot read {what} {path}: {exc}") from exc
    if not text.strip():
        return {}
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise AFError(f"{what} {path} is not valid JSON (line {exc.lineno}, column {exc.colno}): {exc.msg}") from exc


def dump_json(data: Any) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def which(name: str, extra_dirs: Optional[List[Path]] = None) -> Optional[str]:
    found = shutil.which(name)
    if found:
        return found
    for d in extra_dirs or []:
        cand = d / name
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return None


def toml_escape(value: str) -> str:
    out = []
    for ch in value:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif code < 0x20 or code == 0x7F:
            out.append(f"\\u{code:04X}")
        else:
            out.append(ch)
    return "".join(out)


def dotenv_quote(value: str) -> str:
    if DOTENV_SAFE.match(value):
        return value
    if "'" not in value:
        return "'" + value + "'"
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def load_toml_parser() -> Optional[Callable[[str], Any]]:
    try:
        import tomllib  # type: ignore[import-not-found]
        return tomllib.loads
    except ModuleNotFoundError:
        pass
    try:
        import tomli  # type: ignore[import-not-found]
        return tomli.loads
    except ModuleNotFoundError:
        return None


# --------------------------------------------------------------------------- context
def read_config(path: Path) -> Dict[str, str]:
    """Parse the per-machine `config` file: whitelisted KEY=value lines, never executed."""
    out: Dict[str, str] = {}
    if not path.is_file():
        return out
    for n, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            print(f"WARN:  {path}:{n}: ignoring line without '='", file=sys.stderr)
            continue
        key, val = line.split("=", 1)
        key, val = key.strip(), val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        if key not in CONFIG_KEYS:
            print(f"WARN:  {path}:{n}: unknown key '{key}' ignored", file=sys.stderr)
            continue
        out[key] = val
    return out


def _xdg(env: Dict[str, str], var: str, default: Path) -> Path:
    val = env.get(var, "")
    return Path(val) if val and os.path.isabs(val) else default


class Ctx:
    def __init__(self, environ: Optional[Dict[str, str]] = None) -> None:
        env = dict(os.environ if environ is None else environ)
        self.env = env
        pw = pwd.getpwuid(os.getuid())
        self.user = pw.pw_name
        self.real_home = Path(pw.pw_dir)
        home = env.get("HOME") or pw.pw_dir
        if not os.path.isabs(home):
            raise AFError("HOME must be an absolute path")
        self.home = Path(home)
        self.os = platform_name()
        self.xdg_config = _xdg(env, "XDG_CONFIG_HOME", self.home / ".config")
        self.xdg_state = _xdg(env, "XDG_STATE_HOME", self.home / ".local" / "state")
        self.xdg_data = _xdg(env, "XDG_DATA_HOME", self.home / ".local" / "share")
        cfg = env.get("AGENTFILES_CONFIG_DIR", "")
        self.cfg_dir = Path(cfg) if cfg and os.path.isabs(cfg) else self.xdg_config / TOOL
        self.state_dir = self.xdg_state / TOOL
        self.data_dir = self.xdg_data / TOOL
        self.engine_dir = Path(__file__).resolve().parent.parent
        sandbox = env.get("AGENTFILES_SANDBOX", "")
        if sandbox == "1":
            self.sandbox = True
        elif sandbox == "0":
            self.sandbox = False
        else:
            self.sandbox = os.path.realpath(self.home) != os.path.realpath(self.real_home)
        self.config = read_config(self.cfg_dir / "config")
        prof = env.get("AGENTFILES_PROFILE") or self.config.get("profile", "")
        self.profile_dir: Optional[Path] = Path(self.expand_user(prof)) if prof else None
        if self.profile_dir is not None and not self.profile_dir.is_absolute():
            raise AFError(f"profile path must be absolute (or start with ~/): {prof}")

    def expand_user(self, value: str) -> str:
        if value == "~":
            return str(self.home)
        if value.startswith("~/"):
            return str(self.home / value[2:])
        return value

    def disp(self, path: Any) -> str:
        p = str(path)
        h = str(self.home)
        if p == h:
            return "~"
        if p.startswith(h.rstrip("/") + "/"):
            return "~/" + p[len(h.rstrip("/")) + 1:]
        return p

    def host_name(self) -> str:
        if self.config.get("host_name"):
            return self.config["host_name"]
        if self.os == "darwin" and shutil.which("scutil"):
            try:
                out = subprocess.run(["scutil", "--get", "LocalHostName"], capture_output=True, text=True,
                                     timeout=5)
                if out.returncode == 0 and out.stdout.strip():
                    return out.stdout.strip()
            except (OSError, subprocess.SubprocessError):
                pass
        return socket.gethostname().split(".")[0]


# --------------------------------------------------------------------------- harnesses
def harness_dir(ctx: Ctx, name: str) -> Path:
    h = ctx.home
    if name == "claude-code":
        return h / ".claude"
    if name == "claude-desktop":
        if ctx.os == "darwin":
            return h / "Library" / "Application Support" / "Claude"
        return ctx.xdg_config / "Claude"
    if name == "antigravity":
        return h / ".gemini" / "config"
    if name == "pi":
        return h / ".pi" / "agent"
    if name == "opencode":
        return ctx.xdg_config / "opencode"
    if name == "openchamber":
        return h / ".config" / "openchamber"
    if name == "codex":
        codex_home = ctx.env.get("CODEX_HOME", "")
        return Path(codex_home) if codex_home and os.path.isabs(codex_home) else h / ".codex"
    if name == "hermes":
        return h / ".hermes"
    raise AFError(f"unknown harness '{name}'")


def harness_present(ctx: Ctx, name: str) -> bool:
    if name == "claude-code":
        return (ctx.home / ".claude").is_dir() or (ctx.home / ".claude.json").exists()
    if name == "antigravity":
        return (ctx.home / ".gemini").is_dir()
    if name == "pi":
        return (ctx.home / ".pi").is_dir()
    return harness_dir(ctx, name).is_dir()


# --------------------------------------------------------------------------- profile
class Profile:
    def __init__(self, ctx: Ctx, directory: Path, data: Dict[str, Any]) -> None:
        self.ctx = ctx
        self.dir = directory
        self.data = data
        sec = data.get("secrets") or {}
        self.secrets: Dict[str, Any] = sec if isinstance(sec, dict) else {}
        items = self.secrets.get("items") or {}
        self.items: Dict[str, Dict[str, Any]] = items if isinstance(items, dict) else {}
        self.vars: Dict[str, Any] = data.get("vars") or {}
        self.endpoints: Dict[str, Dict[str, Any]] = data.get("endpoints") or {}
        self.outputs: List[Dict[str, Any]] = data.get("outputs") or []
        self.optional_servers: List[str] = data.get("optional_servers") or []
        self.links: Dict[str, Any] = data.get("links") or {}
        self.seed: List[Dict[str, Any]] = data.get("seed") or []
        self.overlays: Dict[str, str] = data.get("overlays") or {}
        sk = data.get("skills") or {}
        self.skills: Dict[str, Any] = sk if isinstance(sk, dict) else {}
        self.harnesses: Dict[str, str] = data.get("harnesses") or {}
        au = data.get("autosync") or {}
        self.autosync: Dict[str, Any] = au if isinstance(au, dict) else {}
        cap = data.get("capture") or {}
        self.capture: Dict[str, Any] = cap if isinstance(cap, dict) else {}

    # -- harness gating
    def harness_mode(self, name: str) -> str:
        mode = self.harnesses.get(name, "auto") if isinstance(self.harnesses, dict) else "auto"
        return mode if mode in ("auto", "on", "off") else "auto"

    def harness_enabled(self, name: str) -> bool:
        mode = self.harness_mode(name)
        if mode == "on":
            return True
        if mode == "off":
            return False
        return harness_present(self.ctx, name)

    # -- paths
    def rel(self, relpath: Any, what: str) -> Path:
        if not isinstance(relpath, str) or not relpath:
            raise AFError(f"{what}: expected a relative path inside the profile")
        if os.path.isabs(relpath) or relpath.startswith("~"):
            raise AFError(f"{what}: '{relpath}' must be relative to the profile directory")
        full = Path(os.path.normpath(self.dir / relpath))
        if not is_within(str(full), str(self.dir)):
            raise AFError(f"{what}: '{relpath}' escapes the profile directory")
        return full

    def allowed_roots(self) -> List[str]:
        roots = {str(self.ctx.home), str(self.ctx.xdg_config), str(self.ctx.xdg_data), str(self.ctx.xdg_state)}
        for h in HARNESSES:
            roots.add(str(harness_dir(self.ctx, h)))
        return sorted(roots)

    def target(self, raw: Any, what: str) -> Path:
        if not isinstance(raw, str) or not raw:
            raise AFError(f"{what}: expected a target path")
        rendered = Renderer(self.ctx, self, None).render_path(raw, what)
        full = os.path.normpath(rendered)
        if not os.path.isabs(full):
            raise AFError(f"{what}: '{raw}' must resolve to an absolute path (use ~/ or {{{{DIR:...}}}})")
        if not any(is_within(full, r) for r in self.allowed_roots()):
            raise AFError(f"{what}: '{raw}' resolves outside your home/XDG directories ({full})")
        if "\t" in full or "\n" in full:
            raise AFError(f"{what}: paths must not contain tabs or newlines")
        return Path(full)

    def overlay_path(self, key: str, default: str) -> Path:
        raw = self.overlays.get(key, default) if isinstance(self.overlays, dict) else default
        return self.rel(raw, f"overlays.{key}")

    def skills_profile_dir(self) -> Path:
        return self.rel(self.skills.get("profile_dir", "skills"), "skills.profile_dir")

    # -- secrets
    def backend(self) -> str:
        return (self.ctx.env.get("AGENTFILES_SECRETS_BACKEND") or self.ctx.config.get("secrets_backend")
                or self.secrets.get("backend") or "file")

    def secrets_file(self) -> Path:
        raw = (self.ctx.env.get("AGENTFILES_SECRETS_FILE") or self.ctx.config.get("secrets_file")
               or (self.secrets.get("file") or {}).get("path") or str(self.ctx.cfg_dir / "secrets.json"))
        rendered = Renderer(self.ctx, self, None).render_path(self.ctx.expand_user(raw), "secrets.file.path")
        if not os.path.isabs(rendered):
            raise AFError(f"secrets file path must be absolute: {raw}")
        return Path(rendered)

    def bws_opt(self, key: str, cfg_key: str, env_key: str, default: str = "") -> str:
        bws = self.secrets.get("bws") or {}
        return self.ctx.env.get(env_key) or self.ctx.config.get(cfg_key) or str(bws.get(key) or default)

    def required_secrets(self) -> Set[str]:
        return {n for n, spec in self.items.items() if isinstance(spec, dict) and spec.get("required")}

    def endpoint_secret(self, ep_id: str) -> Optional[str]:
        ep = self.endpoints.get(ep_id)
        if isinstance(ep, dict) and isinstance(ep.get("secret"), str):
            return ep["secret"]
        return None

    # -- autosync
    def autosync_enabled(self) -> bool:
        env = self.ctx.env.get("AGENTFILES_AUTOSYNC")
        if env in ("0", "1"):
            return env == "1"
        cfg = self.ctx.config.get("autosync")
        if cfg in ("0", "1", "true", "false"):
            return cfg in ("1", "true")
        return bool(self.autosync.get("enabled", True))

    def scheduler(self) -> str:
        return self.ctx.config.get("scheduler") or str(self.autosync.get("scheduler", "auto"))

    def interval_minutes(self) -> int:
        try:
            return int(self.autosync.get("interval_minutes", 15))
        except (TypeError, ValueError):
            return 15

    def label(self) -> str:
        return self.ctx.config.get("label") or str(self.autosync.get("label") or "io.github.johnciavarella.agentfiles.pull")


def load_profile(ctx: Ctx, strict: bool = True) -> Tuple[Profile, List[str], List[str]]:
    if ctx.profile_dir is None:
        raise AFError(
            f"no profile configured. Run `agentfiles init --profile DIR`, or add `profile=DIR` to "
            f"{ctx.disp(ctx.cfg_dir / 'config')}, or set AGENTFILES_PROFILE")
    pdir = ctx.profile_dir
    pfile = pdir / "profile.json"
    if not pfile.is_file():
        raise AFError(f"{ctx.disp(pfile)} not found (is `profile=` pointing at your profile directory?)")
    if is_within(os.path.realpath(pdir), os.path.realpath(ctx.engine_dir)):
        raise AFError("the profile must live outside the agentfiles checkout (so your data never ends up in a "
                      "fork of the engine). Copy it with `agentfiles init --profile DIR`")
    data = load_json_file(pfile, "profile")
    if not isinstance(data, dict):
        raise AFError(f"{ctx.disp(pfile)}: top-level value must be a JSON object")
    prof = Profile(ctx, pdir, data)
    errors, warnings = validate_profile(prof)
    if strict and errors:
        for e in errors:
            R.error(e)
        raise AFError(f"profile has {len(errors)} error(s); run `agentfiles validate` for details")
    return prof, errors, warnings


# --------------------------------------------------------------------------- rendering
class MissingSecret(Exception):
    pass


class Renderer:
    """Single-pass placeholder substitution. Values are never re-scanned for placeholders."""

    PATH_KINDS = ("HOME", "DIR", "XDG_CONFIG", "XDG_DATA", "XDG_STATE")

    def __init__(self, ctx: Ctx, prof: Optional[Profile], secrets: Optional[Dict[str, str]]) -> None:
        self.ctx = ctx
        self.prof = prof
        self.secrets = secrets

    def _secret(self, name: str, where: str) -> str:
        if self.prof is not None and name not in self.prof.items:
            raise AFError(f"{where}: secret '{name}' is not declared in secrets.items")
        if self.secrets is None:
            raise AFError(f"{where}: secrets are not available here")
        val = self.secrets.get(name)
        if val is None or val == "":
            raise MissingSecret(name)
        return val

    def resolve(self, kind: str, arg: Optional[str], where: str, allowed: Optional[Tuple[str, ...]] = None) -> str:
        if allowed is not None and kind not in allowed:
            raise AFError(f"{where}: placeholder {{{{{kind}}}}} is not allowed here")
        if kind == "HOME" and arg is None:
            return str(self.ctx.home)
        if kind == "HOST" and arg is None:
            return self.ctx.host_name()
        if kind == "XDG_CONFIG" and arg is None:
            return str(self.ctx.xdg_config)
        if kind == "XDG_DATA" and arg is None:
            return str(self.ctx.xdg_data)
        if kind == "XDG_STATE" and arg is None:
            return str(self.ctx.xdg_state)
        if kind == "DIR" and arg:
            if arg not in HARNESSES:
                raise AFError(f"{where}: unknown harness in {{{{DIR:{arg}}}}}")
            return str(harness_dir(self.ctx, arg))
        if kind == "SECRET" and arg:
            return self._secret(arg, where)
        if kind == "VAR" and arg:
            if self.prof is None or not isinstance(self.prof.vars, dict) or arg not in self.prof.vars:
                raise AFError(f"{where}: {{{{VAR:{arg}}}}} is not defined in vars")
            return str(self.prof.vars[arg])
        if kind == "ENDPOINT" and arg:
            if "." not in arg:
                raise AFError(f"{where}: use {{{{ENDPOINT:<id>.<field>}}}}, got {{{{ENDPOINT:{arg}}}}}")
            ep_id, field = arg.split(".", 1)
            ep = (self.prof.endpoints if self.prof else {}).get(ep_id)
            if not isinstance(ep, dict):
                raise AFError(f"{where}: unknown endpoint '{ep_id}'")
            if field == "key":
                sec = ep.get("secret")
                if not isinstance(sec, str):
                    raise AFError(f"{where}: endpoint '{ep_id}' has no `secret`")
                return self._secret(sec, where)
            val = ep.get(field)
            if not isinstance(val, (str, int, float)) or isinstance(val, bool):
                raise AFError(f"{where}: endpoint '{ep_id}' has no string field '{field}'")
            return str(val)
        shown = kind + (f":{arg}" if arg else "")
        raise AFError(f"{where}: unknown placeholder {{{{{shown}}}}}")

    @staticmethod
    def check_syntax(text: str, where: str) -> None:
        for m in LOOSE_PLACEHOLDER.finditer(text):
            if not PLACEHOLDER.fullmatch(m.group(0)):
                raise AFError(f"{where}: malformed placeholder {m.group(0)!r} "
                              "(expected e.g. {{HOME}}, {{SECRET:NAME}}, {{ENDPOINT:id.field}})")

    def render_str(self, text: str, where: str, escape: Callable[[str], str] = lambda s: s,
                   allowed: Optional[Tuple[str, ...]] = None) -> str:
        self.check_syntax(text, where)
        return PLACEHOLDER.sub(lambda m: escape(self.resolve(m.group(1), m.group(2), where, allowed)), text)

    def render_path(self, raw: str, where: str) -> str:
        return self.render_str(self.ctx.expand_user(raw), where, allowed=self.PATH_KINDS)

    def render_json(self, obj: Any, where: str) -> Any:
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                if LOOSE_PLACEHOLDER.search(k):
                    raise AFError(f"{where}: placeholders are not allowed in JSON keys ({k!r})")
                out[k] = self.render_json(v, where)
            return out
        if isinstance(obj, list):
            return [self.render_json(v, where) for v in obj]
        if isinstance(obj, str):
            return self.render_str(obj, where)
        return obj

    def render_toml(self, text: str, where: str) -> str:
        lint_toml_placeholders(text, where)
        return self.render_str(text, where, escape=toml_escape)


def lint_toml_placeholders(text: str, where: str) -> None:
    """Placeholders in TOML must sit inside "basic strings" so values can be escaped."""
    for lineno, line in enumerate(text.splitlines(), 1):
        for m in LOOSE_PLACEHOLDER.finditer(line):
            before = line[:m.start()]
            if before.lstrip().startswith("#"):
                raise AFError(f"{where}:{lineno}: placeholders are not allowed in TOML comments")
            quotes = len(re.findall(r'(?<!\\)"', before))
            if quotes % 2 != 1:
                raise AFError(f"{where}:{lineno}: placeholder {m.group(0)} must be inside a \"double-quoted\" "
                              "TOML string")
    if MARK_BEGIN_PREFIX in text or MARK_END_PREFIX in text:
        raise AFError(f"{where}: TOML fragments must not contain the managed-block markers (the engine adds them)")


def secret_refs(prof: Profile, text: str) -> Set[str]:
    refs: Set[str] = set()
    for m in PLACEHOLDER.finditer(text):
        kind, arg = m.group(1), m.group(2)
        if kind == "SECRET" and arg:
            refs.add(arg)
        elif kind == "ENDPOINT" and arg and arg.endswith(".key"):
            sec = prof.endpoint_secret(arg.split(".", 1)[0])
            if sec:
                refs.add(sec)
    return refs


def output_texts(prof: Profile, out: Dict[str, Any]) -> List[str]:
    texts: List[str] = []
    if isinstance(out.get("template"), str):
        try:
            texts.append(prof.rel(out["template"], "template").read_text(encoding="utf-8"))
        except OSError:
            pass
    if isinstance(out.get("content"), str):
        texts.append(out["content"])
    if isinstance(out.get("vars"), dict):
        texts.extend(str(v) for v in out["vars"].values())
    return texts


def output_id(out: Dict[str, Any]) -> str:
    """Stable id for one output definition (changes when the definition changes)."""
    return hashlib.sha256(json.dumps(out, sort_keys=True).encode("utf-8")).hexdigest()[:16]


# --------------------------------------------------------------------------- validation
def validate_profile(prof: Profile) -> Tuple[List[str], List[str]]:
    ctx = prof.ctx
    errors: List[str] = []
    warnings: List[str] = []
    data = prof.data

    def err(msg: str) -> None:
        errors.append(msg)

    def guard(fn: Callable[[], Any]) -> Any:
        try:
            return fn()
        except AFError as exc:
            err(str(exc))
            return None

    if data.get("schema") != SCHEMA:
        err(f"schema must be {SCHEMA} (found {data.get('schema')!r})")
    for key in data:
        if key not in TOP_LEVEL_KEYS and not key.startswith("$") and not key.startswith("_"):
            warnings.append(f"unknown top-level key '{key}' ignored")

    # secrets
    if not isinstance(data.get("secrets", {}), dict):
        err("secrets must be an object")
    backend = prof.backend()
    if backend not in BACKENDS:
        err(f"secrets backend must be one of {', '.join(BACKENDS)} (got '{backend}')")
    if not isinstance(prof.items, dict):
        err("secrets.items must be an object")
    else:
        for name, spec in prof.items.items():
            if not RE_SECRET_NAME.match(name):
                err(f"secrets.items: invalid secret name '{name}'")
            if not isinstance(spec, dict):
                err(f"secrets.items.{name} must be an object (e.g. {{\"required\": true}})")
    tsrc = prof.bws_opt("token_source", "bws_token_source", "AGENTFILES_BWS_TOKEN_SOURCE", "auto")
    if tsrc not in TOKEN_SOURCES:
        err(f"bws token source must be one of {', '.join(TOKEN_SOURCES)} (got '{tsrc}')")

    if not isinstance(prof.vars, dict):
        err("vars must be an object")
    else:
        for k, v in prof.vars.items():
            if not isinstance(v, (str, int, float)) or isinstance(v, bool):
                err(f"vars.{k} must be a string or number")

    # endpoints
    if not isinstance(prof.endpoints, dict):
        err("endpoints must be an object")
        prof.endpoints = {}
    for ep_id, ep in prof.endpoints.items():
        if not RE_ID.match(ep_id):
            err(f"endpoints: invalid id '{ep_id}' (lowercase letters, digits, - and _)")
        if not isinstance(ep, dict):
            err(f"endpoints.{ep_id} must be an object")
            continue
        sec = ep.get("secret")
        if sec is not None and (not isinstance(sec, str) or sec not in prof.items):
            err(f"endpoints.{ep_id}.secret '{sec}' must name a secret declared in secrets.items")
        hs = ep.get("harnesses", list(HARNESSES))
        if not isinstance(hs, list) or any(h not in HARNESSES for h in hs):
            err(f"endpoints.{ep_id}.harnesses must be a list of: {', '.join(HARNESSES)}")
        for field in ("llm_base_url", "mcp_url"):
            url = ep.get(field)
            if isinstance(url, str) and re.match(r"^[a-z]+://([^/]*\.)?example\.com([:/]|$)", url):
                warnings.append(f"endpoints.{ep_id}.{field} still points at the example host ({url}); "
                                "edit it before running `agentfiles secrets`")

    # outputs
    if not isinstance(prof.outputs, list):
        err("outputs must be a list")
        prof.outputs = []
    renderer = Renderer(ctx, prof, None)
    for i, out in enumerate(prof.outputs):
        where = f"outputs[{i}]"
        if not isinstance(out, dict):
            err(f"{where} must be an object")
            continue
        merge = out.get("merge")
        if merge not in MERGES:
            err(f"{where}.merge must be one of {', '.join(MERGES)}")
            continue
        harness = out.get("harness")
        if harness not in HARNESSES:
            err(f"{where}.harness must be one of {', '.join(HARNESSES)}")
        ep = out.get("endpoint")
        if ep is not None and ep not in prof.endpoints:
            err(f"{where}.endpoint '{ep}' is not defined in endpoints")
        guard(lambda: prof.target(out.get("target"), f"{where}.target"))
        tpl_text: Optional[str] = None
        if "template" in out:
            tpl_path = guard(lambda: prof.rel(out.get("template"), f"{where}.template"))
            if tpl_path is not None:
                if not tpl_path.is_file():
                    err(f"{where}.template {out['template']} not found in the profile")
                else:
                    tpl_text = tpl_path.read_text(encoding="utf-8")
        if merge == "json-section":
            if tpl_text is None and "template" not in out:
                err(f"{where}: json-section needs `template`")
            if not isinstance(out.get("section"), str) or not out.get("section"):
                err(f"{where}: json-section needs `section` (e.g. \"mcpServers\")")
            if tpl_text is not None:
                try:
                    doc = json.loads(tpl_text)
                except json.JSONDecodeError as exc:
                    err(f"{where}.template is not valid JSON (line {exc.lineno}): {exc.msg}")
                    doc = None
                if isinstance(doc, dict) and isinstance(out.get("section"), str):
                    if not isinstance(doc.get(out["section"]), dict):
                        err(f"{where}.template must contain an object under \"{out['section']}\"")
                    guard(lambda: _dry_render_json(renderer, doc, f"{where}.template"))
        elif merge == "toml-block":
            if tpl_text is None and "template" not in out:
                err(f"{where}: toml-block needs `template`")
            if tpl_text is not None:
                guard(lambda: lint_toml_placeholders(tpl_text, f"{where}.template"))
                guard(lambda: _dry_render_text(renderer, tpl_text, f"{where}.template"))
        elif merge == "dotenv-keys":
            vs = out.get("vars")
            if not isinstance(vs, dict) or not vs:
                err(f"{where}: dotenv-keys needs a non-empty `vars` object")
            else:
                for k, v in vs.items():
                    if not RE_ENV_NAME.match(k):
                        err(f"{where}.vars: invalid variable name '{k}'")
                    if not isinstance(v, str):
                        err(f"{where}.vars.{k} must be a string")
                    else:
                        guard(lambda v=v, k=k: _dry_render_text(renderer, v, f"{where}.vars.{k}"))
        elif merge == "file":
            if not isinstance(out.get("content"), str) and tpl_text is None:
                err(f"{where}: file needs `content` (or `template`)")
            if isinstance(out.get("content"), str):
                guard(lambda: _dry_render_text(renderer, out["content"], f"{where}.content"))
            if tpl_text is not None:
                guard(lambda: _dry_render_text(renderer, tpl_text, f"{where}.template"))
            if out.get("validate") not in (None, "json"):
                err(f"{where}.validate must be \"json\" if set")
    if not isinstance(prof.optional_servers, list) or any(not isinstance(s, str) for s in prof.optional_servers):
        err("optional_servers must be a list of server names")

    # links / seeds
    links = prof.links if isinstance(prof.links, dict) else {}
    for kind in ("files", "dirs"):
        entries = links.get(kind, [])
        if not isinstance(entries, list):
            err(f"links.{kind} must be a list")
            continue
        for i, e in enumerate(entries):
            where = f"links.{kind}[{i}]"
            if not isinstance(e, dict):
                err(f"{where} must be an object with src and dst")
                continue
            if e.get("harness") is not None and e.get("harness") not in HARNESSES:
                err(f"{where}.harness must be one of {', '.join(HARNESSES)}")
            src = guard(lambda: prof.rel(e.get("src"), f"{where}.src"))
            guard(lambda: prof.target(e.get("dst"), f"{where}.dst"))
            if src is not None and not src.exists() and not e.get("optional"):
                warnings.append(f"{where}.src {e.get('src')} does not exist in the profile")
    dots = links.get("dotfiles", {})
    if dots and not isinstance(dots, dict):
        err("links.dotfiles must be an object")
    elif isinstance(dots, dict):
        for i, e in enumerate(dots.get("items", []) or []):
            where = f"links.dotfiles.items[{i}]"
            if not isinstance(e, dict):
                err(f"{where} must be an object with src and dst")
                continue
            guard(lambda: prof.rel(e.get("src"), f"{where}.src"))
            guard(lambda: prof.target(e.get("dst"), f"{where}.dst"))
    if not isinstance(prof.seed, list):
        err("seed must be a list")
    else:
        for i, e in enumerate(prof.seed):
            where = f"seed[{i}]"
            if not isinstance(e, dict):
                err(f"{where} must be an object with src and dst")
                continue
            if e.get("harness") is not None and e.get("harness") not in HARNESSES:
                err(f"{where}.harness must be one of {', '.join(HARNESSES)}")
            src = guard(lambda: prof.rel(e.get("src"), f"{where}.src"))
            guard(lambda: prof.target(e.get("dst"), f"{where}.dst"))
            if src is not None and not src.is_file():
                err(f"{where}.src {e.get('src')} not found in the profile")

    # overlays
    if not isinstance(prof.overlays, dict):
        err("overlays must be an object")
    else:
        for key in prof.overlays:
            if key not in ("hermes", "openchamber_preferences", "openchamber_settings"):
                warnings.append(f"overlays.{key} is not a known overlay and is ignored")
        for key, kind in (("openchamber_preferences", "preferences"), ("openchamber_settings", "settings")):
            if key in prof.overlays:
                p = guard(lambda key=key: prof.rel(prof.overlays[key], f"overlays.{key}"))
                if p is not None and p.is_file():
                    try:
                        problems = lint_openchamber_overlay(load_json_file(p, "overlay"), kind)
                    except AFError as exc:
                        problems = [str(exc)]
                    errors.extend(f"overlays.{key}: {msg}" for msg in problems)

    # skills
    guard(prof.skills_profile_dir)
    seen: Set[str] = set()
    sources = prof.skills.get("sources", [])
    if not isinstance(sources, list):
        err("skills.sources must be a list")
        sources = []
    for i, s in enumerate(sources):
        where = f"skills.sources[{i}]"
        try:
            spec = parse_source(ctx, prof, s, i)
        except AFError as exc:
            err(f"{where}: {exc}")
            continue
        if spec["name"] in seen or spec["name"] == "profile":
            err(f"{where}: duplicate source name '{spec['name']}'")
        seen.add(spec["name"])

    # harnesses / autosync
    if not isinstance(prof.harnesses, dict):
        err("harnesses must be an object")
    else:
        for h, mode in prof.harnesses.items():
            if h not in HARNESSES:
                err(f"harnesses: unknown harness '{h}' (known: {', '.join(HARNESSES)})")
            if mode not in ("auto", "on", "off"):
                err(f"harnesses.{h} must be auto, on or off")
    if prof.scheduler() not in SCHEDULERS:
        err(f"autosync.scheduler must be one of {', '.join(SCHEDULERS)}")
    iv = prof.autosync.get("interval_minutes", 15)
    if not isinstance(iv, int) or isinstance(iv, bool) or not 5 <= iv <= 1440:
        err("autosync.interval_minutes must be an integer between 5 and 1440")
    for key, default in (("remote", "origin"), ("branch", "main")):
        val = prof.autosync.get(key, default)
        if not isinstance(val, str) or not RE_REMOTE.match(val) or ".." in val:
            err(f"autosync.{key} '{val}' is not a valid git {key} name")
    if not RE_LABEL.match(prof.label()):
        err(f"autosync label '{prof.label()}' is invalid (letters, digits, '.', '-', '_')")
    return errors, warnings


def _dry_render_text(renderer: Renderer, text: str, where: str) -> None:
    Renderer.check_syntax(text, where)
    for m in PLACEHOLDER.finditer(text):
        try:
            renderer.resolve(m.group(1), m.group(2), where)
        except MissingSecret:
            pass
        except AFError as exc:
            if "secrets are not available" not in str(exc):
                raise


def _dry_render_json(renderer: Renderer, doc: Any, where: str) -> None:
    if isinstance(doc, dict):
        for k, v in doc.items():
            if LOOSE_PLACEHOLDER.search(k):
                raise AFError(f"{where}: placeholders are not allowed in JSON keys ({k!r})")
            _dry_render_json(renderer, v, where)
    elif isinstance(doc, list):
        for v in doc:
            _dry_render_json(renderer, v, where)
    elif isinstance(doc, str):
        _dry_render_text(renderer, doc, where)


def parse_source(ctx: Ctx, prof: Profile, s: Any, index: int) -> Dict[str, Any]:
    """Normalize a skills.sources entry. Returns dict(kind, name, root, enabled[, git fields])."""
    if isinstance(s, str):
        s = {"path": s}
    if not isinstance(s, dict):
        raise AFError("must be a path string or an object")
    enabled = s.get("enabled", True)
    if not isinstance(enabled, bool):
        raise AFError("enabled must be true or false")
    if "git" in s:
        name = s.get("name")
        if not isinstance(name, str) or not RE_SOURCE_NAME.match(name):
            raise AFError("git sources need a `name` (lowercase letters, digits, '.', '-', '_')")
        url = s.get("git")
        if not isinstance(url, str) or not valid_git_url(url):
            raise AFError(f"git URL {url!r} not allowed (use https://, ssh://, git@host:path, file:// or "
                          "an absolute path)")
        ref = s.get("ref", "main")
        if not isinstance(ref, str) or not (RE_SHA.match(ref) or valid_git_ref(ref)):
            raise AFError(f"invalid git ref {ref!r}")
        sub = s.get("path", "")
        if not isinstance(sub, str) or os.path.isabs(sub) or ".." in Path(sub).parts or "\t" in sub:
            raise AFError(f"path {sub!r} must be a relative subdirectory without '..'")
        update = s.get("update", "pinned")
        if update not in UPDATE_MODES:
            raise AFError(f"update must be one of {', '.join(UPDATE_MODES)}")
        dest = ctx.data_dir / "sources" / name
        root = dest / sub if sub else dest
        return {"kind": "git", "name": name, "url": url, "ref": ref, "path": sub, "update": update,
                "dest": dest, "root": root, "enabled": enabled}
    raw = s.get("path")
    if not isinstance(raw, str) or not raw:
        raise AFError("needs `path` (local directory) or `git` (repository URL)")
    expanded = ctx.expand_user(raw)
    if not os.path.isabs(expanded):
        expanded = str(prof.dir / expanded)
    expanded = os.path.normpath(expanded)
    if "\t" in expanded or "\n" in expanded:
        raise AFError("paths must not contain tabs or newlines")
    name = s.get("name") or f"local{index}"
    if not RE_SOURCE_NAME.match(name):
        raise AFError(f"invalid name {name!r}")
    return {"kind": "local", "name": name, "root": Path(expanded), "enabled": enabled}


def valid_git_url(url: str) -> bool:
    if any(c.isspace() for c in url) or url.startswith("-") or "::" in url:
        return False
    if url.startswith(("https://", "ssh://", "file://")):
        return True
    if url.startswith("/"):
        return True
    return bool(RE_GIT_SCP.match(url))


def valid_git_ref(ref: str) -> bool:
    if not RE_GIT_REF.match(ref):
        return False
    if ".." in ref or "@{" in ref or ref.endswith((".lock", "/", ".")) or "//" in ref:
        return False
    return True


# --------------------------------------------------------------------------- plan (TSV for bash)
def _tsv(*fields: Any) -> str:
    cells = []
    for f in fields:
        s = "" if f is None else str(f)
        if "\t" in s or "\n" in s or "\r" in s:
            raise AFError(f"value contains a tab or newline and cannot be used: {s!r}")
        cells.append(s if s != "" else "-")
    return "\t".join(cells)


def cmd_plan(ctx: Ctx, args: argparse.Namespace) -> int:
    prof, _, _ = load_profile(ctx)
    lines: List[str] = []
    add = lines.append
    sched = prof.scheduler()
    if sched == "auto":
        sched = "launchd" if ctx.os == "darwin" else ("systemd-or-cron" if ctx.os == "linux" else "none")
    log = (ctx.home / "Library" / "Logs" / f"{TOOL}.log") if ctx.os == "darwin" else (ctx.state_dir / "pull.log")
    for key, val in (
        ("api", API_VERSION), ("os", ctx.os), ("sandbox", "1" if ctx.sandbox else "0"),
        ("profile", prof.dir), ("cfg_dir", ctx.cfg_dir), ("state_dir", ctx.state_dir),
        ("data_dir", ctx.data_dir), ("hub", ctx.home / ".agents" / "skills"),
        ("autosync", "1" if prof.autosync_enabled() else "0"), ("scheduler", sched),
        ("interval", prof.interval_minutes()), ("label", prof.label()), ("log", log),
        ("remote", prof.autosync.get("remote", "origin")), ("branch", prof.autosync.get("branch", "main")),
        ("update_sources", "1" if prof.autosync.get("update_sources", True) else "0"),
        ("backend", prof.backend()), ("capture_opencode", prof.rel(prof.capture.get("opencode_dir", "static/opencode"),
                                                                    "capture.opencode_dir")),
        ("token_service", prof.bws_opt("token_service", "bws_token_service", "AGENTFILES_BWS_TOKEN_SERVICE",
                                       f"{TOOL}-bws")),
        ("user", ctx.user), ("engine", ctx.engine_dir),
    ):
        add(_tsv("opt", key, val))
    claude_skills = ""
    if prof.skills.get("claude", True) and prof.harness_enabled("claude-code"):
        claude_skills = str(ctx.home / ".claude" / "skills")
    add(_tsv("opt", "claude_skills", claude_skills))
    oc_link = ""
    if prof.skills.get("opencode_link", True) and prof.harness_enabled("opencode"):
        oc_link = str(harness_dir(ctx, "opencode") / "skills")
    add(_tsv("opt", "opencode_skills", oc_link))
    for h in HARNESSES:
        add(_tsv("harness", h, "1" if prof.harness_enabled(h) else "0", harness_dir(ctx, h)))
    links = prof.links if isinstance(prof.links, dict) else {}
    for e in links.get("files", []) or []:
        if e.get("harness") and not prof.harness_enabled(e["harness"]):
            continue
        add(_tsv("link", prof.rel(e["src"], "links.files.src"), prof.target(e["dst"], "links.files.dst"),
                 "1" if e.get("optional") else "0"))
    for e in links.get("dirs", []) or []:
        if e.get("harness") and not prof.harness_enabled(e["harness"]):
            continue
        add(_tsv("linkdir", prof.rel(e["src"], "links.dirs.src"), prof.target(e["dst"], "links.dirs.dst")))
    dots = links.get("dotfiles") or {}
    if dots.get("enabled") or ctx.env.get("AGENTFILES_WITH_DOTFILES") == "1":
        for e in dots.get("items", []) or []:
            add(_tsv("dotfile", prof.rel(e["src"], "dotfiles.src"), prof.target(e["dst"], "dotfiles.dst")))
    for e in prof.seed:
        if e.get("harness") and not prof.harness_enabled(e["harness"]):
            continue
        add(_tsv("seed", prof.rel(e["src"], "seed.src"), prof.target(e["dst"], "seed.dst")))
    add(_tsv("skillsrc", "profile", prof.skills_profile_dir()))
    for i, s in enumerate(prof.skills.get("sources", []) or []):
        spec = parse_source(ctx, prof, s, i)
        if not spec["enabled"]:
            continue
        if spec["kind"] == "git":
            add(_tsv("source", spec["name"], spec["url"], spec["ref"], spec["path"], spec["dest"], spec["update"]))
        add(_tsv("skillsrc", spec["name"], spec["root"]))
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def cmd_validate(ctx: Ctx, args: argparse.Namespace) -> int:
    prof, errors, warnings = load_profile(ctx, strict=False)
    for w in warnings:
        R.warn(w)
    for e in errors:
        R.error(e)
    if errors:
        print(f"{len(errors)} error(s), {len(warnings)} warning(s) in {ctx.disp(prof.dir / 'profile.json')}")
        return 1
    enabled = [h for h in HARNESSES if prof.harness_enabled(h)]
    R.ok(f"{ctx.disp(prof.dir / 'profile.json')} is valid ({len(prof.outputs)} output(s); "
         f"harnesses enabled here: {', '.join(enabled) or 'none'})")
    return 0


# --------------------------------------------------------------------------- secrets backends
def fetch_secrets(ctx: Ctx, prof: Profile, names: Set[str]) -> Dict[str, str]:
    backend = prof.backend()
    if backend == "file":
        values = _fetch_file(ctx, prof)
    elif backend == "env":
        values = {n: ctx.env[f"AGENTFILES_SECRET_{n}"] for n in names if ctx.env.get(f"AGENTFILES_SECRET_{n}")}
    elif backend == "bws":
        values = _fetch_bws(ctx, prof, names)
    else:
        raise AFError(f"unknown secrets backend '{backend}'")
    return {n: v for n, v in values.items() if n in names and isinstance(v, str) and v != ""}


def _normalize_secret_value(val: Any) -> Optional[str]:
    if val is None:
        return None
    if isinstance(val, str):
        return val
    return json.dumps(val, ensure_ascii=False)


def parse_dotenv(text: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        key, val = line.split("=", 1)
        key, val = key.strip(), val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] == "'":
            val = val[1:-1]
        elif len(val) >= 2 and val[0] == val[-1] and val[0] == '"':
            val = val[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        out[key] = val
    return out


def _fetch_file(ctx: Ctx, prof: Profile) -> Dict[str, str]:
    path = prof.secrets_file()
    if not path.is_file():
        raise AFError(f"secrets file {ctx.disp(path)} not found. Create it (chmod 600) with your values, e.g. "
                      f"{{\"GATEWAY_API_KEY\": \"...\"}}; see the profile's secrets.example.json")
    check_private_file(path, "secrets file")
    repo = inside_git_worktree(path)
    if repo is not None:
        raise AFError(f"secrets file {ctx.disp(path)} is inside a git work tree ({ctx.disp(repo)}); "
                      "keep it outside any repository")
    text = path.read_text(encoding="utf-8")
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            doc = json.loads(text)
        except json.JSONDecodeError as exc:
            raise AFError(f"secrets file {ctx.disp(path)} is not valid JSON (line {exc.lineno}): {exc.msg}") from exc
        if not isinstance(doc, dict):
            raise AFError(f"secrets file {ctx.disp(path)} must contain a JSON object")
        values = {}
        for k, v in doc.items():
            norm = _normalize_secret_value(v)
            if norm is not None:
                values[k] = norm
        return values
    return parse_dotenv(text)


def bws_search_dirs(ctx: Ctx) -> List[Path]:
    return [ctx.home / ".local" / "bin", ctx.home / ".cargo" / "bin", Path("/opt/homebrew/bin"),
            Path("/usr/local/bin"), ctx.home / "bin", Path("/home/linuxbrew/.linuxbrew/bin")]


def bws_token(ctx: Ctx, prof: Profile) -> str:
    if ctx.env.get("BWS_ACCESS_TOKEN"):
        return ctx.env["BWS_ACCESS_TOKEN"]
    source = prof.bws_opt("token_source", "bws_token_source", "AGENTFILES_BWS_TOKEN_SOURCE", "auto")
    service = prof.bws_opt("token_service", "bws_token_service", "AGENTFILES_BWS_TOKEN_SERVICE",
                           f"{TOOL}-bws")
    order: List[str]
    if source == "auto":
        order = []
        if not ctx.sandbox and ctx.os == "darwin":
            order.append("keychain")
        if not ctx.sandbox and ctx.os == "linux":
            order.append("secret-tool")
        order.append("file")
    else:
        order = [source]
    tried = []
    for src in order:
        tried.append(src)
        if src == "env":
            continue
        if src == "keychain" and shutil.which("security"):
            res = subprocess.run(["security", "find-generic-password", "-a", ctx.user, "-s", service, "-w"],
                                 capture_output=True, text=True)
            if res.returncode == 0 and res.stdout.strip():
                return res.stdout.strip()
        elif src == "secret-tool" and shutil.which("secret-tool"):
            res = subprocess.run(["secret-tool", "lookup", "service", service, "account", ctx.user],
                                 capture_output=True, text=True)
            if res.returncode == 0 and res.stdout.strip():
                return res.stdout.strip()
        elif src == "file":
            tok = ctx.cfg_dir / "bws-token"
            if tok.is_file():
                check_private_file(tok, "token file")
                val = tok.read_text(encoding="utf-8").strip()
                if val:
                    return val
    raise AFError(f"no Bitwarden access token found (tried: env BWS_ACCESS_TOKEN, {', '.join(tried)}). "
                  f"Store it with: agentfiles token set")


def _fetch_bws(ctx: Ctx, prof: Profile, names: Set[str]) -> Dict[str, str]:
    bws = which("bws", bws_search_dirs(ctx))
    if not bws:
        raise AFError("Bitwarden Secrets Manager CLI `bws` not found. Run `agentfiles install` (installs a "
                      "checksum-pinned bws to ~/.local/bin) or install it yourself")
    env = dict(ctx.env)
    env["BWS_ACCESS_TOKEN"] = bws_token(ctx, prof)
    server = prof.bws_opt("server_url", "bws_server_url", "BWS_SERVER_URL")
    if server:
        env["BWS_SERVER_URL"] = server
    project = prof.bws_opt("project_id", "bws_project_id", "BWS_PROJECT_ID")
    cmd = [bws, "secret", "list"] + ([project] if project else []) + ["-o", "json"]
    R.note(f"fetching secrets from Bitwarden Secrets Manager{' (project ' + project + ')' if project else ''}")
    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if res.returncode != 0:
        msg = (res.stderr or res.stdout).strip().splitlines()
        raise AFError(f"bws failed (exit {res.returncode}): {msg[-1] if msg else 'no output'}")
    try:
        items = json.loads(res.stdout)
    except json.JSONDecodeError as exc:
        raise AFError("bws did not return valid JSON (check the token and server URL)") from exc
    if not isinstance(items, list):
        raise AFError("unexpected bws output (expected a JSON list)")
    values: Dict[str, str] = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        key, val = item.get("key"), item.get("value")
        if not isinstance(key, str) or key not in names or not isinstance(val, str):
            continue
        if key in values and values[key] != val:
            R.warn(f"secret '{key}' exists more than once in Bitwarden with different values; using the first "
                   "(set bws_project_id to scope to one project)")
            continue
        values.setdefault(key, val)
    return values


# --------------------------------------------------------------------------- state
def state_path(ctx: Ctx) -> Path:
    return ctx.state_dir / "outputs.json"


def load_state(ctx: Ctx) -> Dict[str, Any]:
    p = state_path(ctx)
    if p.is_file():
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(doc, dict) and isinstance(doc.get("targets"), dict):
                doc.setdefault("skipped", {})
                return doc
        except (OSError, json.JSONDecodeError):
            pass
    return {"version": 1, "targets": {}, "skipped": {}}


def save_state(ctx: Ctx, st: Dict[str, Any]) -> None:
    atomic_write(state_path(ctx), dump_json(st), 0o600)


# --------------------------------------------------------------------------- merges
def _read_json_object(path: Path, what: str) -> Dict[str, Any]:
    if not path.exists():
        return {}
    doc = load_json_file(path, what)
    if not isinstance(doc, dict):
        raise AFError(f"{path}: top-level JSON is not an object; refusing to modify it")
    return doc


def _write_if_changed(ctx: Ctx, path: Path, new: str, dry: bool, what: str) -> bool:
    old = path.read_text(encoding="utf-8") if path.is_file() and not path.is_symlink() else None
    if old == new:
        if path.is_file() and file_mode(path) != 0o600:
            if dry:
                R.would(f"chmod 600 {ctx.disp(path)}")
            else:
                os.chmod(path, 0o600)
                R.wrote(f"{ctx.disp(path)} (mode fixed to 600)")
            return True
        R.ok(f"{ctx.disp(path)} unchanged ({what})")
        return False
    if dry:
        R.would(f"write {ctx.disp(path)} ({what})")
        return True
    atomic_write(path, new, 0o600)
    R.wrote(f"{ctx.disp(path)} (0600; {what})")
    return True


def filter_optional_servers(prof: Profile, servers: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(servers)
    for name in prof.optional_servers:
        entry = out.get(name)
        if not isinstance(entry, dict):
            continue
        cmd = entry.get("command")
        if not isinstance(cmd, str) or not cmd:
            continue
        present = Path(cmd).is_file() if os.path.isabs(cmd) else shutil.which(cmd) is not None
        if not present:
            out.pop(name)
            R.skip(f"optional server '{name}' ({cmd} not installed here)")
    return out


def merge_json_section(ctx: Ctx, target: Path, section: str, desired: Dict[str, Any],
                       previously_managed: List[str], dry: bool, what: str) -> List[str]:
    """Key-level merge under target[section]; keeps every other key and the user's own entries.

    Entries this tool wrote before (``previously_managed``) that are no longer desired are removed.
    A file whose content is semantically unchanged is never rewritten (formatting is preserved).
    """
    existed = target.exists() and not target.is_symlink()
    doc = _read_json_object(target, what)
    before = dump_json(doc)
    cur = doc.get(section)
    if not isinstance(cur, dict):
        if cur is not None:
            raise AFError(f"{target}: \"{section}\" is not an object; refusing to modify it")
        cur = {}
    for stale in previously_managed:
        if stale not in desired and stale in cur:
            cur.pop(stale)
            (R.would if dry else R.note)(f"remove '{stale}' from {ctx.disp(target)} {section} "
                                          "(no longer produced by the profile)")
    cur.update(desired)
    doc[section] = cur
    after = dump_json(doc)
    if existed and before == after:
        if file_mode(target) != 0o600:
            if dry:
                R.would(f"chmod 600 {ctx.disp(target)}")
            else:
                os.chmod(target, 0o600)
                R.wrote(f"{ctx.disp(target)} (mode fixed to 600)")
        else:
            R.ok(f"{ctx.disp(target)} unchanged ({what})")
        return sorted(desired)
    if dry:
        R.would(f"write {ctx.disp(target)} ({what})")
    else:
        atomic_write(target, after, 0o600)
        R.wrote(f"{ctx.disp(target)} (0600; {what})")
    return sorted(desired)


def strip_managed_block(text: str) -> str:
    pattern = re.compile(r"\n*^" + re.escape(MARK_BEGIN_PREFIX) + r".*?^" + re.escape(MARK_END_PREFIX)
                         + r"[^\n]*\n?", re.S | re.M)
    return pattern.sub("\n", text)


def toml_tables(fragment: str) -> List[str]:
    return [m.group(1).strip() for m in re.finditer(r"^\s*\[\s*([^\[\]]+?)\s*\]\s*$", fragment, re.M)]


def merge_toml_block(ctx: Ctx, target: Path, fragments: List[Tuple[str, str]], dry: bool) -> bool:
    text = target.read_text(encoding="utf-8") if target.is_file() else ""
    stripped = strip_managed_block(text)
    kept: List[str] = []
    for label, frag in fragments:
        conflicts = [t for t in toml_tables(frag)
                     if re.search(r"^\s*\[\s*" + re.escape(t) + r"\s*[\].]", stripped, re.M)]
        if conflicts:
            R.warn(f"{ctx.disp(target)} already defines [{conflicts[0]}] outside the managed block; "
                   f"skipped {label} (remove your copy to let agentfiles manage it)")
            continue
        kept.append(frag.strip("\n"))
    if kept:
        block = MARK_BEGIN + "\n" + "\n\n".join(kept) + "\n" + MARK_END + "\n"
        new = (stripped.rstrip("\n") + "\n\n" + block) if stripped.strip() else block
    else:
        new = stripped.rstrip("\n") + "\n" if stripped.strip() else ""
    parse = load_toml_parser()
    if parse is not None:
        try:
            parse(new)
        except Exception as exc:  # noqa: BLE001 - any parser error means "do not write"
            raise AFError(f"rendered {ctx.disp(target)} would be invalid TOML ({exc}); not written") from exc
    if not kept and not text:
        return False
    return _write_if_changed(ctx, target, new, dry, "managed block")


def merge_dotenv_keys(ctx: Ctx, target: Path, values: Dict[str, str], previously_managed: List[str],
                      dry: bool) -> List[str]:
    original = target.read_text(encoding="utf-8") if target.is_file() else ""
    lines: List[Optional[str]] = list(original.splitlines(keepends=True))
    for stale in previously_managed:
        if stale in values:
            continue
        rx = re.compile(r"^\s*(export\s+)?" + re.escape(stale) + r"\s*=")
        for i, line in enumerate(lines):
            if line is not None and rx.match(line):
                lines[i] = None
    appended: List[str] = []
    for name, val in values.items():
        if any(c in val for c in "\r\n\x00"):
            raise AFError(f"value for {name} contains a newline or NUL and cannot be written to a .env file")
        rx = re.compile(r"^\s*(export\s+)?" + re.escape(name) + r"\s*=")
        idx = [i for i, line in enumerate(lines) if line is not None and rx.match(line)]
        if idx:
            first = lines[idx[0]] or ""
            prefix = "export " if first.lstrip().startswith("export ") else ""
            for i in idx[1:]:
                lines[i] = None
            lines[idx[0]] = f"{prefix}{name}={dotenv_quote(val)}\n"
        else:
            appended.append(f"{name}={dotenv_quote(val)}\n")
    kept = [line for line in lines if line is not None]
    if kept and appended and not kept[-1].endswith("\n"):
        kept[-1] += "\n"
    new = "".join(kept + appended)
    what = ("keys " + ", ".join(sorted(values))) if values else "removed managed keys"
    if not target.exists() and not new:
        return sorted(values)
    if new == original and target.is_file() and file_mode(target) == 0o600:
        R.ok(f"{ctx.disp(target)} unchanged ({what})")
        return sorted(values)
    _write_if_changed(ctx, target, new, dry, what)
    return sorted(values)


# --------------------------------------------------------------------------- secrets command
def enabled_outputs(prof: Profile) -> List[Tuple[Dict[str, Any], str]]:
    """Outputs that apply on this machine, with a reason string for those that do not ('' = applies)."""
    result = []
    for out in prof.outputs:
        h = out.get("harness")
        if h and not prof.harness_enabled(h):
            result.append((out, f"{h} not detected here (set harnesses.{h} to \"on\" to force)"))
            continue
        ep = out.get("endpoint")
        if ep:
            hs = prof.endpoints.get(ep, {}).get("harnesses", list(HARNESSES))
            if h not in hs:
                result.append((out, f"endpoint '{ep}' is not enabled for {h}"))
                continue
        result.append((out, ""))
    return result


def cmd_secrets(ctx: Ctx, args: argparse.Namespace) -> int:
    prof, _, _ = load_profile(ctx)
    dry = bool(args.dry_run)
    st = load_state(ctx)
    targets_state: Dict[str, Any] = st["targets"]
    skipped_state: Dict[str, str] = {}
    plan = enabled_outputs(prof)
    applicable = [o for o, why in plan if not why]
    for out, why in plan:
        if why:
            R.skip(f"{out.get('harness')}: {ctx.disp(prof.target(out['target'], 'target'))} ({why})")
    needed: Set[str] = set(prof.required_secrets())
    for out in applicable:
        for t in output_texts(prof, out):
            needed |= secret_refs(prof, t)
    values = fetch_secrets(ctx, prof, needed) if needed else {}
    missing_required = sorted(n for n in prof.required_secrets() if n not in values)
    if missing_required:
        raise AFError(f"required secret(s) missing from the {prof.backend()} backend: {', '.join(missing_required)}")
    renderer = Renderer(ctx, prof, values)
    # Render everything first, grouped by target, so several outputs that share one file
    # (e.g. two providers in Pi's models.json) are merged in a single, idempotent write.
    json_agg: Dict[Tuple[str, str], Dict[str, Any]] = {}
    toml_agg: Dict[str, List[Tuple[str, str]]] = {}
    env_agg: Dict[str, Dict[str, str]] = {}
    files: List[Tuple[Path, str, str]] = []
    for out in applicable:
        oid = output_id(out)
        target = prof.target(out["target"], "target")
        tkey = str(target)
        merge = out["merge"]
        label = f"{out.get('harness')} {out.get('template') or merge}"
        if merge == "json-section":
            json_agg.setdefault((tkey, out["section"]), {})
        elif merge == "toml-block":
            toml_agg.setdefault(tkey, [])
        elif merge == "dotenv-keys":
            env_agg.setdefault(tkey, {})
        refs: Set[str] = set()
        for t in output_texts(prof, out):
            refs |= secret_refs(prof, t)
        absent = sorted(r for r in refs if r not in values)
        if absent:
            R.skip(f"{label} -> {ctx.disp(target)} (secret {', '.join(absent)} not set)")
            skipped_state[oid] = f"secret {', '.join(absent)} not set"
            continue
        try:
            if merge == "json-section":
                tpl = json.loads(prof.rel(out["template"], "template").read_text(encoding="utf-8"))
                rendered = renderer.render_json(tpl, out["template"])
                desired = filter_optional_servers(prof, rendered.get(out["section"]) or {})
                agg = json_agg[(tkey, out["section"])]
                for k in desired:
                    if k in agg:
                        R.warn(f"'{k}' is produced by more than one output for {ctx.disp(target)}; the last wins")
                agg.update(desired)
            elif merge == "toml-block":
                text = prof.rel(out["template"], "template").read_text(encoding="utf-8")
                toml_agg[tkey].append((label, renderer.render_toml(text, out["template"])))
            elif merge == "dotenv-keys":
                env_agg[tkey].update({k: renderer.render_str(v, f"vars.{k}") for k, v in out["vars"].items()})
            elif merge == "file":
                if isinstance(out.get("content"), str):
                    content = renderer.render_str(out["content"], "content")
                else:
                    content = renderer.render_str(prof.rel(out["template"], "template").read_text(encoding="utf-8"),
                                                  out["template"])
                if out.get("validate") == "json":
                    try:
                        json.loads(content)
                    except json.JSONDecodeError as exc:
                        raise AFError(f"{label}: rendered content is not valid JSON ({exc.msg})") from exc
                files.append((target, content, label))
        except MissingSecret as exc:
            R.skip(f"{label} -> {ctx.disp(target)} (secret {exc} not set)")
            skipped_state[oid] = f"secret {exc} not set"
    for (tkey, section), desired in json_agg.items():
        prev = targets_state.get(tkey, {}).get("sections", {}).get(section, [])
        if not desired and not prev:
            continue
        keys = merge_json_section(ctx, Path(tkey), section, desired, prev, dry,
                                  f"{section}: {', '.join(desired) or '(none)'}")
        ts = targets_state.setdefault(tkey, {"kind": "json-section", "sections": {}})
        ts["kind"] = "json-section"
        ts.setdefault("sections", {})[section] = keys
    for tkey, frags in toml_agg.items():
        merge_toml_block(ctx, Path(tkey), frags, dry)
        if frags:
            targets_state[tkey] = {"kind": "toml-block"}
        else:
            targets_state.pop(tkey, None)
    for tkey, vals in env_agg.items():
        prev = targets_state.get(tkey, {}).get("keys", [])
        if not vals and not prev:
            continue
        keys = merge_dotenv_keys(ctx, Path(tkey), vals, prev, dry)
        targets_state[tkey] = {"kind": "dotenv-keys", "keys": keys}
    for target, content, label in files:
        _write_if_changed(ctx, target, content, dry, label)
        targets_state[str(target)] = {"kind": "file"}
    if not dry:
        st["skipped"] = skipped_state
        if st != load_state(ctx) or not state_path(ctx).exists():
            save_state(ctx, st)
    return 0


def cmd_uninstall_outputs(ctx: Ctx, args: argparse.Namespace) -> int:
    """Remove everything `secrets` wrote, using the state file (never needs the secrets)."""
    dry = bool(args.dry_run)
    st = load_state(ctx)
    for tkey, info in sorted(st["targets"].items()):
        target = Path(tkey)
        kind = info.get("kind")
        if not target.exists():
            continue
        if kind == "file":
            if dry:
                R.would(f"delete {ctx.disp(target)}")
            else:
                target.unlink()
                R.wrote(f"deleted {ctx.disp(target)}")
        elif kind == "json-section":
            doc = _read_json_object(target, "config")
            changed = False
            for section, keys in (info.get("sections") or {}).items():
                sec = doc.get(section)
                if isinstance(sec, dict):
                    for k in keys:
                        if k in sec:
                            sec.pop(k)
                            changed = True
            if changed:
                if dry:
                    R.would(f"remove managed entries from {ctx.disp(target)}")
                else:
                    atomic_write(target, dump_json(doc), 0o600)
                    R.wrote(f"removed managed entries from {ctx.disp(target)}")
        elif kind == "toml-block":
            text = target.read_text(encoding="utf-8")
            new = strip_managed_block(text)
            new = new.rstrip("\n") + "\n" if new.strip() else ""
            if new != text:
                if dry:
                    R.would(f"remove managed block from {ctx.disp(target)}")
                else:
                    atomic_write(target, new, 0o600)
                    R.wrote(f"removed managed block from {ctx.disp(target)}")
        elif kind == "dotenv-keys":
            if dry:
                R.would(f"remove keys {', '.join(info.get('keys', []))} from {ctx.disp(target)}")
            else:
                merge_dotenv_keys(ctx, target, {}, info.get("keys", []), False)
    if not dry and state_path(ctx).exists():
        state_path(ctx).unlink()
    return 0


def cmd_status_outputs(ctx: Ctx, args: argparse.Namespace) -> int:
    prof, _, _ = load_profile(ctx)
    st = load_state(ctx)
    warn_before = R.warnings
    seen: Set[str] = set()
    env_keys: Dict[str, List[str]] = {}
    for out, why in enabled_outputs(prof):
        if not why and out.get("merge") == "dotenv-keys" and output_id(out) not in st.get("skipped", {}):
            env_keys.setdefault(str(prof.target(out["target"], "target")), []).extend(out.get("vars", {}))
    for out, why in enabled_outputs(prof):
        target = prof.target(out["target"], "target")
        label = f"{out.get('harness')}: {ctx.disp(target)}"
        if why:
            continue
        oid = output_id(out)
        if oid in st.get("skipped", {}):
            R.skip(f"{label} ({st['skipped'][oid]} at last `agentfiles secrets`)")
            continue
        if str(target) in seen:
            continue
        seen.add(str(target))
        if not target.exists():
            R.warn(f"{label} missing - run: agentfiles secrets")
            continue
        mode = file_mode(target)
        detail = ""
        merge = out["merge"]
        if merge == "file" and str(target) not in st["targets"]:
            R.warn(f"{label} exists but was not written by agentfiles - run: agentfiles secrets")
            continue
        if merge == "toml-block":
            if MARK_BEGIN_PREFIX not in target.read_text(encoding="utf-8"):
                R.warn(f"{label} has no managed block - run: agentfiles secrets")
                continue
            detail = "managed block"
        elif merge == "json-section":
            keys = st["targets"].get(str(target), {}).get("sections", {}).get(out.get("section"), [])
            try:
                doc = _read_json_object(target, "config")
            except AFError as exc:
                R.warn(str(exc))
                continue
            section = doc.get(out.get("section")) or {}
            missing = [k for k in keys if k not in section]
            if missing or not keys:
                R.warn(f"{label} is missing managed {out.get('section')} entries - run: agentfiles secrets")
                continue
            detail = f"{out.get('section')}: {', '.join(keys)}"
        elif merge == "dotenv-keys":
            text = target.read_text(encoding="utf-8")
            want = env_keys.get(str(target)) or list(out.get("vars", {}))
            missing = [k for k in want if not re.search(r"^\s*(export\s+)?" + re.escape(k) + r"=.+", text, re.M)]
            if missing:
                R.warn(f"{label} is missing {', '.join(missing)} - run: agentfiles secrets")
                continue
            detail = "keys " + ", ".join(want)
        if mode != 0o600:
            R.warn(f"{label} has mode {mode:o} (expected 600) - run: agentfiles secrets")
        else:
            R.ok(f"{label}{' (' + detail + ')' if detail else ''}")
    # backend readiness
    backend = prof.backend()
    if backend == "file":
        p = prof.secrets_file()
        if not p.is_file():
            R.warn(f"secrets file {ctx.disp(p)} not found")
        elif file_mode(p) & 0o077:
            R.warn(f"secrets file {ctx.disp(p)} has mode {file_mode(p):o} (expected 600)")
        else:
            R.ok(f"secrets backend: file ({ctx.disp(p)})")
    elif backend == "bws":
        b = which("bws", bws_search_dirs(ctx))
        R.ok(f"secrets backend: bws ({ctx.disp(b)})") if b else R.warn("secrets backend bws: `bws` not installed - "
                                                                       "run: agentfiles install")
    else:
        R.ok(f"secrets backend: {backend}")
    return 1 if R.warnings > warn_before else 0


# --------------------------------------------------------------------------- OpenChamber (experimental)
def lint_openchamber_overlay(data: Any, kind: str) -> List[str]:
    if not isinstance(data, dict):
        return ["top-level value must be a JSON object"]
    problems = []
    bad = sorted(k for k in data if k in OPENCHAMBER_FORBIDDEN_KEYS)
    if bad:
        problems.append(f"machine-local/secret key(s) not allowed: {', '.join(bad)}")
    if kind == "settings":
        extra = sorted(k for k in data if k not in OPENCHAMBER_PORTABLE_INSTANCE_KEYS)
        if extra:
            problems.append(f"non-allowlisted key(s): {', '.join(extra)}")
    return problems


def _oc_normalize_pref_entry(entry: Any) -> Any:
    if not isinstance(entry, dict):
        return None
    surfaces = entry.get("surfaces")
    if isinstance(surfaces, dict) and surfaces:
        norm = {}
        for s_name in sorted(surfaces):
            sv = surfaces[s_name]
            if isinstance(sv, dict) and "value" in sv:
                norm[s_name] = sv["value"]
        if norm:
            out: Dict[str, Any] = {"$surfaces": norm}
            if "value" in entry:
                out["$value"] = entry["value"]
            return out
    if "value" in entry:
        return entry["value"]
    return None


def _oc_merge_pref_entry(existing: Any, desired: Any, now_ms: int) -> Tuple[Any, bool]:
    if isinstance(desired, dict) and "$surfaces" in desired:
        cur = existing if isinstance(existing, dict) else {}
        out: Dict[str, Any] = {}
        changed = False
        if "$value" in desired:
            if "value" in cur and cur["value"] == desired["$value"]:
                out["value"] = cur["value"]
                out["updatedAt"] = cur.get("updatedAt", now_ms)
            else:
                out["value"] = desired["$value"]
                out["updatedAt"] = now_ms
                changed = True
        else:
            out["updatedAt"] = cur.get("updatedAt", now_ms)
        cur_surf = cur.get("surfaces") if isinstance(cur.get("surfaces"), dict) else {}
        new_surf = dict(cur_surf)
        for s_name, s_val in desired["$surfaces"].items():
            prev = cur_surf.get(s_name)
            if isinstance(prev, dict) and "value" in prev and prev["value"] == s_val:
                new_surf[s_name] = prev
            else:
                new_surf[s_name] = {"value": s_val, "updatedAt": now_ms}
                changed = True
        if new_surf:
            out["surfaces"] = new_surf
        if not changed and out == cur:
            return cur, False
        return out, True
    if isinstance(existing, dict) and "value" in existing and existing["value"] == desired \
            and not existing.get("surfaces"):
        return existing, False
    return {"updatedAt": now_ms, "value": desired}, True


def _oc_pref_matches(existing: Any, desired: Any) -> bool:
    if not isinstance(existing, dict):
        return False
    if isinstance(desired, dict) and "$surfaces" in desired:
        if "$value" in desired and existing.get("value") != desired["$value"]:
            return False
        cur_surf = existing.get("surfaces") if isinstance(existing.get("surfaces"), dict) else {}
        for s_name, s_val in desired["$surfaces"].items():
            prev = cur_surf.get(s_name)
            if not (isinstance(prev, dict) and "value" in prev and prev["value"] == s_val):
                return False
        return True
    return "value" in existing and existing["value"] == desired and not existing.get("surfaces")


def cmd_openchamber(ctx: Ctx, args: argparse.Namespace) -> int:
    prof, _, _ = load_profile(ctx)
    mode = args.action
    dry = bool(getattr(args, "dry_run", False))
    if not prof.harness_enabled("openchamber"):
        if mode != "status":
            R.skip("OpenChamber not detected here")
        return 0
    oc_dir = harness_dir(ctx, "openchamber")
    prefs_target = oc_dir / "preferences.json"
    settings_target = oc_dir / "settings.json"
    prefs_overlay = prof.overlay_path("openchamber_preferences", "overlays/openchamber/preferences.overlay.json")
    settings_overlay = prof.overlay_path("openchamber_settings", "overlays/openchamber/settings.overlay.json")
    warn_before = R.warnings

    if mode == "merge":
        if prefs_overlay.is_file():
            overlay = load_json_file(prefs_overlay, "overlay")
            problems = lint_openchamber_overlay(overlay, "preferences")
            if problems:
                raise AFError(f"{ctx.disp(prefs_overlay)}: {'; '.join(problems)}")
            doc = _read_json_object(prefs_target, "OpenChamber preferences") if prefs_target.exists() else \
                {"version": 1, "fields": {}}
            if not isinstance(doc.get("fields"), dict):
                doc["fields"] = {}
            doc.setdefault("version", 1)
            now_ms = int(time.time() * 1000)
            changed = []
            for k, desired in overlay.items():
                entry, ch = _oc_merge_pref_entry(doc["fields"].get(k), desired, now_ms)
                if ch:
                    doc["fields"][k] = entry
                    changed.append(k)
            if changed or not prefs_target.exists():
                if dry:
                    R.would(f"merge {ctx.disp(prefs_target)} ({', '.join(sorted(changed)) or 'initialize'})")
                else:
                    atomic_write(prefs_target, json.dumps(doc, indent=2, sort_keys=True) + "\n", 0o600)
                    R.wrote(f"{ctx.disp(prefs_target)} ({', '.join(sorted(changed)) or 'initialized'})")
            else:
                R.ok(f"{ctx.disp(prefs_target)} overlay already applied")
        if settings_overlay.is_file():
            s_overlay = load_json_file(settings_overlay, "overlay")
            problems = lint_openchamber_overlay(s_overlay, "settings")
            if problems:
                raise AFError(f"{ctx.disp(settings_overlay)}: {'; '.join(problems)}")
            if s_overlay:
                s_doc = _read_json_object(settings_target, "OpenChamber settings")
                changed = [k for k, v in s_overlay.items() if s_doc.get(k) != v]
                for k in changed:
                    s_doc[k] = s_overlay[k]
                if changed:
                    if dry:
                        R.would(f"merge {ctx.disp(settings_target)} ({', '.join(sorted(changed))})")
                    else:
                        atomic_write(settings_target, json.dumps(s_doc, indent=2, sort_keys=True) + "\n", 0o600)
                        R.wrote(f"{ctx.disp(settings_target)} ({', '.join(sorted(changed))})")
                else:
                    R.ok(f"{ctx.disp(settings_target)} overlay already applied")
        return 0

    if mode == "capture":
        if prefs_target.is_file():
            doc = load_json_file(prefs_target, "OpenChamber preferences")
            fields = doc.get("fields", {}) if isinstance(doc, dict) and isinstance(doc.get("fields"), dict) else {}
            extracted = {}
            for k in sorted(fields):
                if k in OPENCHAMBER_EPHEMERAL_PREF_KEYS or k in OPENCHAMBER_FORBIDDEN_KEYS:
                    continue
                val = _oc_normalize_pref_entry(fields[k])
                if val is not None:
                    extracted[k] = val
            existing = load_json_file(prefs_overlay, "overlay") if prefs_overlay.is_file() else {}
            if extracted != existing:
                if dry:
                    R.would(f"capture {ctx.disp(prefs_target)} -> {ctx.disp(prefs_overlay)}")
                else:
                    atomic_write(prefs_overlay, json.dumps(extracted, indent=2, sort_keys=True) + "\n", 0o644)
                    R.wrote(f"{ctx.disp(prefs_overlay)} (captured)")
            else:
                R.ok(f"{ctx.disp(prefs_overlay)} already matches local OpenChamber preferences")
        else:
            R.skip(f"{ctx.disp(prefs_target)} not found")
        if settings_target.is_file():
            s_doc = _read_json_object(settings_target, "OpenChamber settings")
            extracted_s = {k: s_doc[k] for k in sorted(s_doc)
                           if k in OPENCHAMBER_PORTABLE_INSTANCE_KEYS and k not in OPENCHAMBER_FORBIDDEN_KEYS}
            existing_s = load_json_file(settings_overlay, "overlay") if settings_overlay.is_file() else {}
            if extracted_s != existing_s:
                if dry:
                    R.would(f"capture {ctx.disp(settings_target)} -> {ctx.disp(settings_overlay)}")
                else:
                    atomic_write(settings_overlay, json.dumps(extracted_s, indent=2, sort_keys=True) + "\n", 0o644)
                    R.wrote(f"{ctx.disp(settings_overlay)} (captured)")
            else:
                R.ok(f"{ctx.disp(settings_overlay)} already matches local portable settings")
        return 0

    # status
    if prefs_overlay.is_file():
        overlay = load_json_file(prefs_overlay, "overlay")
        if not prefs_target.is_file():
            R.warn(f"{ctx.disp(prefs_target)} missing - run: agentfiles install")
        else:
            doc = load_json_file(prefs_target, "OpenChamber preferences")
            fields = doc.get("fields", {}) if isinstance(doc, dict) and isinstance(doc.get("fields"), dict) else {}
            differing = sorted(k for k, v in overlay.items() if not _oc_pref_matches(fields.get(k), v))
            if differing:
                R.warn(f"{ctx.disp(prefs_target)} differs from overlay ({', '.join(differing)}) - run "
                       "`agentfiles install` (apply) or `agentfiles capture` (export)")
            else:
                R.ok(f"{ctx.disp(prefs_target)} matches overlay ({len(overlay)} keys)")
    if settings_overlay.is_file():
        s_overlay = load_json_file(settings_overlay, "overlay")
        if s_overlay and settings_target.is_file():
            s_doc = _read_json_object(settings_target, "OpenChamber settings")
            differing = sorted(k for k, v in s_overlay.items() if s_doc.get(k) != v)
            if differing:
                R.warn(f"{ctx.disp(settings_target)} differs from overlay ({', '.join(differing)})")
            else:
                R.ok(f"{ctx.disp(settings_target)} matches overlay ({len(s_overlay)} keys)")
    return 1 if R.warnings > warn_before else 0


# --------------------------------------------------------------------------- Hermes overlay
def _yaml_available() -> bool:
    try:
        import ruamel.yaml  # type: ignore[import-not-found] # noqa: F401
        return True
    except ImportError:
        pass
    try:
        import yaml  # type: ignore[import-not-found] # noqa: F401
        return True
    except ImportError:
        return False


def find_yaml_python(ctx: Ctx) -> Optional[str]:
    cands: List[str] = []
    hbin = shutil.which("hermes") or (str(ctx.home / ".local/bin/hermes")
                                      if (ctx.home / ".local/bin/hermes").is_file() else None)
    if hbin:
        try:
            first = Path(hbin).read_text(encoding="utf-8", errors="replace").splitlines()[0]
            if first.startswith("#!"):
                interp = first[2:].strip().split()
                if interp and interp[0] == "/usr/bin/env" and len(interp) > 1:
                    found = shutil.which(interp[1])
                    if found:
                        cands.append(found)
                elif interp:
                    cands.append(interp[0])
        except (OSError, IndexError):
            pass
    for rel in (".hermes/hermes-agent/venv/bin/python", ".hermes/venv/bin/python", ".hermes/.venv/bin/python",
                ".local/share/hermes/venv/bin/python", ".local/share/uv/tools/hermes-agent/bin/python"):
        cands.append(str(ctx.home / rel))
    cands += ["/opt/homebrew/bin/python3", "/usr/local/bin/python3", "/home/linuxbrew/.linuxbrew/bin/python3",
              "/usr/bin/python3"]
    found = shutil.which("python3")
    if found:
        cands.append(found)
    for c in cands:
        if not (os.path.isfile(c) and os.access(c, os.X_OK)):
            continue
        # -B: no bytecode caches; cwd="/": nothing in the caller's directory can shadow imports.
        res = subprocess.run([c, "-B", "-c", "import importlib.util as u,sys;"
                              "sys.exit(0 if (u.find_spec('ruamel') or u.find_spec('yaml')) else 1)"],
                             capture_output=True, cwd="/")
        if res.returncode == 0:
            return c
    return None


def _yaml_load_dump() -> Tuple[Callable[[Path], Any], Callable[[Any, Any], None], bool]:
    try:
        from ruamel.yaml import YAML  # type: ignore[import-not-found]
        ryaml = YAML()
        ryaml.preserve_quotes = True

        def load(p: Path) -> Any:
            with p.open("r", encoding="utf-8") as fh:
                return ryaml.load(fh) or {}

        def dump(doc: Any, fh: Any) -> None:
            ryaml.dump(doc, fh)
        return load, dump, True
    except ImportError:
        import yaml  # type: ignore[import-not-found]

        def load2(p: Path) -> Any:
            return yaml.safe_load(p.read_text(encoding="utf-8")) or {}

        def dump2(doc: Any, fh: Any) -> None:
            yaml.safe_dump(doc, fh, sort_keys=False, default_flow_style=False)
        return load2, dump2, False


def _deep_merge(dst: Any, src: Any) -> bool:
    changed = False
    for k, v in src.items():
        if isinstance(v, dict) and isinstance(dst.get(k), dict):
            if _deep_merge(dst[k], v):
                changed = True
        elif dst.get(k) != v:
            dst[k] = v
            changed = True
    return changed


def _deep_subset(sub: Any, sup: Any) -> bool:
    if isinstance(sub, dict):
        return isinstance(sup, dict) and all(k in sup and _deep_subset(v, sup[k]) for k, v in sub.items())
    return sub == sup


def cmd_hermes(ctx: Ctx, args: argparse.Namespace) -> int:
    prof, _, _ = load_profile(ctx)
    if not prof.harness_enabled("hermes"):
        return 0
    overlay = prof.overlay_path("hermes", "overlays/hermes/config.overlay.yaml")
    target = harness_dir(ctx, "hermes") / "config.yaml"
    if not overlay.is_file():
        return 0
    if not target.is_file():
        if args.action == "merge":
            R.skip(f"{ctx.disp(target)} not created yet (run `hermes` once, then `agentfiles install`)")
        else:
            R.warn(f"{ctx.disp(target)} missing (run `hermes` once, then `agentfiles install`)")
            return 1
        return 0
    if not _yaml_available():
        if args.no_reexec:
            R.warn("no Python with PyYAML or ruamel.yaml found; skipped the Hermes overlay")
            return 1 if args.action == "status" else 0
        py = find_yaml_python(ctx)
        if not py:
            R.warn("no Python with PyYAML or ruamel.yaml found; skipped the Hermes overlay "
                   "(pip install pyyaml, or install Hermes)")
            return 1 if args.action == "status" else 0
        cmd = [py, "-B", str(Path(__file__).resolve()), "hermes", args.action, "--no-reexec"]
        if getattr(args, "dry_run", False):
            cmd.append("--dry-run")
        return subprocess.run(cmd, env=ctx.env).returncode
    load, dump, preserves_comments = _yaml_load_dump()
    ov = load(overlay)
    cur = load(target)
    if not isinstance(ov, dict) or not isinstance(cur, dict):
        raise AFError("Hermes config or overlay is not a YAML mapping")
    if args.action == "status":
        if _deep_subset(json.loads(json.dumps(ov, default=str)), json.loads(json.dumps(cur, default=str))):
            R.ok(f"{ctx.disp(target)} has the profile overlay")
            return 0
        R.warn(f"{ctx.disp(target)} is missing overlay keys - run: agentfiles install")
        return 1
    if not _deep_merge(cur, ov):
        R.ok(f"{ctx.disp(target)} overlay already applied")
        return 0
    if args.dry_run:
        R.would(f"merge {ctx.disp(overlay)} into {ctx.disp(target)}")
        return 0
    if not preserves_comments:
        bak = target.with_name(f"config.yaml.{TOOL}-bak.{time.strftime('%Y%m%d%H%M%S')}")
        if not list(target.parent.glob(f"config.yaml.{TOOL}-bak.*")):
            shutil.copy2(target, bak)
            R.note(f"PyYAML drops comments; kept a one-time backup at {ctx.disp(bak)}")
    fd, tmp = tempfile.mkstemp(dir=str(target.parent), prefix=".config.yaml.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            dump(cur, fh)
        os.chmod(tmp, file_mode(target))
        os.replace(tmp, target)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    R.wrote(f"{ctx.disp(target)} (merged {ctx.disp(overlay)})")
    return 0


# --------------------------------------------------------------------------- scheduler files
DEFAULT_SCHED_PATH = ("{home}/.local/bin:/opt/homebrew/bin:/usr/local/bin:/home/linuxbrew/.linuxbrew/bin:"
                      "/usr/bin:/bin:/usr/sbin:/sbin")


def _sched_env(ctx: Ctx) -> Dict[str, str]:
    env = {"PATH": DEFAULT_SCHED_PATH.format(home=ctx.home)}
    for key in ("XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "AGENTFILES_CONFIG_DIR", "AGENTFILES_PROFILE",
                "CODEX_HOME"):
        if ctx.env.get(key):
            env[key] = ctx.env[key]
    return env


def _systemd_quote(arg: str) -> str:
    return '"' + arg.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$") + '"'


def _systemd_env_assign(key: str, val: str) -> str:
    return '"' + (key + "=" + val).replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%") + '"'


def render_schedule(ctx: Ctx, kind: str, label: str, interval: int, program: str, bash: str, log: str) -> str:
    env = _sched_env(ctx)
    if kind == "launchd":
        doc = {
            "Label": label,
            "ProgramArguments": [bash, program, "pull", "--log"],
            "StartInterval": interval * 60,
            "RunAtLoad": True,
            "EnvironmentVariables": env,
            "StandardOutPath": log,
            "StandardErrorPath": log,
            "ProcessType": "Background",
        }
        return plistlib.dumps(doc, sort_keys=True).decode("utf-8")
    if kind == "systemd-service":
        lines = ["[Unit]", f"Description={TOOL}: pull profile and skill-source updates", "",
                 "[Service]", "Type=oneshot",
                 "ExecStart=" + " ".join(_systemd_quote(a) for a in (bash, program, "pull", "--log"))]
        lines += ["Environment=" + _systemd_env_assign(k, v) for k, v in env.items()]
        return "\n".join(lines) + "\n"
    if kind == "systemd-timer":
        return "\n".join([
            "[Unit]", f"Description={TOOL}: periodic profile pull", "",
            "[Timer]", "OnBootSec=2min", f"OnUnitActiveSec={interval}min", "RandomizedDelaySec=60",
            f"Unit={TOOL}-pull.service", "",
            "[Install]", "WantedBy=timers.target", ""])
    if kind == "cron":
        if interval < 60:
            when = f"*/{interval} * * * *"
        elif interval % 60 == 0 and interval // 60 < 24:
            when = f"0 */{interval // 60} * * *"
        else:
            when = "0 * * * *"
        env_args = " ".join(shlex.quote(f"{k}={v}") for k, v in env.items())
        cmd = f"/usr/bin/env {env_args} {shlex.quote(bash)} {shlex.quote(program)} pull --log >/dev/null 2>&1"
        return f"{when} {cmd.replace('%', chr(92) + '%')} # {TOOL}-pull\n"
    raise AFError(f"unknown schedule kind '{kind}'")


def cmd_sched_render(ctx: Ctx, args: argparse.Namespace) -> int:
    sys.stdout.write(render_schedule(ctx, args.kind, args.label, args.interval, args.program, args.bash, args.log))
    return 0


# --------------------------------------------------------------------------- init
def cmd_init(ctx: Ctx, args: argparse.Namespace) -> int:
    dest = Path(ctx.expand_user(args.profile))
    if not dest.is_absolute():
        dest = Path.cwd() / dest
    dest = Path(os.path.normpath(dest))
    if is_within(os.path.realpath(dest), os.path.realpath(ctx.engine_dir)):
        raise AFError("put the profile outside the agentfiles checkout, e.g. ~/agent-profile")
    example = ctx.engine_dir / "examples" / "profile"
    cfg_file = ctx.cfg_dir / "config"
    current = ctx.config.get("profile")
    if current and os.path.normpath(ctx.expand_user(current)) != str(dest) and not args.force:
        raise AFError(f"{ctx.disp(cfg_file)} already points at profile {current}; pass --force to switch")
    if dest.exists() and (dest / "profile.json").is_file():
        R.ok(f"using existing profile {ctx.disp(dest)}")
    elif dest.exists() and any(dest.iterdir()):
        raise AFError(f"{ctx.disp(dest)} exists and is not empty (and has no profile.json)")
    else:
        if args.dry_run:
            R.would(f"copy example profile to {ctx.disp(dest)}")
        else:
            shutil.copytree(example, dest, dirs_exist_ok=True)
            R.wrote(f"{ctx.disp(dest)} (copied from examples/profile)")
    if args.dry_run:
        R.would(f"set profile={ctx.disp(dest)} in {ctx.disp(cfg_file)}")
        return 0
    ctx.cfg_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(ctx.cfg_dir, 0o700)
    lines = cfg_file.read_text(encoding="utf-8").splitlines() if cfg_file.is_file() else [
        f"# {TOOL} per-machine settings (never synced). See the README for all keys."]
    lines = [ln for ln in lines if not re.match(r"^\s*profile\s*=", ln)]
    lines.append(f"profile={ctx.disp(dest)}")
    atomic_write(cfg_file, "\n".join(lines) + "\n", 0o600)
    R.wrote(f"{ctx.disp(cfg_file)} (profile={ctx.disp(dest)})")
    secrets = ctx.cfg_dir / "secrets.json"
    if not secrets.exists():
        atomic_write(secrets, "{}\n", 0o600)
        R.wrote(f"{ctx.disp(secrets)} (empty, 0600; put your values here - never in the profile)")
    if not (dest / ".git").exists() and shutil.which("git"):
        subprocess.run(["git", "init", "-q", str(dest)], check=False)
        subprocess.run(["git", "-C", str(dest), "symbolic-ref", "HEAD", "refs/heads/main"], check=False)
        R.wrote(f"{ctx.disp(dest)}/.git (new private repo; push it to a PRIVATE remote to sync machines)")
    hook = dest / ".git" / "hooks" / "pre-commit"
    if (dest / ".git").is_dir() and not hook.exists():
        hook.parent.mkdir(parents=True, exist_ok=True)
        engine_hook = ctx.engine_dir / "hooks" / "pre-commit"
        hook.write_text("#!/bin/sh\n# Installed by agentfiles init: block secrets and machine-local files.\n"
                        f"hook={shlex.quote(str(engine_hook))}\n"
                        "if [ -x \"$hook\" ]; then exec \"$hook\" \"$@\"; fi\n"
                        "echo \"agentfiles pre-commit hook not found at $hook (engine moved?) - commit not checked\" >&2\n",
                        encoding="utf-8")
        os.chmod(hook, 0o755)
        R.wrote(f"{ctx.disp(hook)} (secret scan)")
    return 0


# --------------------------------------------------------------------------- small commands
def cmd_mode(ctx: Ctx, args: argparse.Namespace) -> int:
    for p in args.paths:
        try:
            print(f"{file_mode(Path(p)):o}")
        except OSError:
            print("-")
    return 0


def cmd_sha256(ctx: Ctx, args: argparse.Namespace) -> int:
    h = hashlib.sha256()
    with open(args.path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    print(h.hexdigest())
    return 0


def cmd_unzip_one(ctx: Ctx, args: argparse.Namespace) -> int:
    """Extract the single member named `name` (by basename) from a zip into dest, mode 0755."""
    with zipfile.ZipFile(args.zip) as zf:
        members = [m for m in zf.infolist() if not m.is_dir() and os.path.basename(m.filename) == args.name]
        if not members:
            raise AFError(f"{args.name} not found in {args.zip}")
        data = zf.read(members[0])
    dest = Path(args.dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(dest.parent), prefix=f".{dest.name}.", suffix=".tmp")
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.chmod(tmp, 0o755)
    os.replace(tmp, dest)
    return 0


def cmd_lint_overlay(ctx: Ctx, args: argparse.Namespace) -> int:
    raw = sys.stdin.read()
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        print(f"invalid JSON ({exc.msg})")
        return 1
    problems = lint_openchamber_overlay(data, args.kind)
    for p in problems:
        print(p)
    return 1 if problems else 0


def cmd_secret_targets(ctx: Ctx, args: argparse.Namespace) -> int:
    """Print managed secret target paths (for the pre-commit hook's live-value check)."""
    st = load_state(ctx)
    for tkey in sorted(st["targets"]):
        print(tkey)
    return 0


def cmd_scan_live(ctx: Ctx, args: argparse.Namespace) -> int:
    """Exit 1 if stdin contains a live secret value; never prints values. Exit 0 when clean."""
    data = sys.stdin.read()
    raw: Set[str] = set()
    try:
        prof, _, _ = load_profile(ctx, strict=False)
        if prof.backend() == "file" and prof.secrets_file().is_file():
            raw |= set(_fetch_file(ctx, prof).values())
    except (AFError, OSError):
        pass
    for tkey, info in load_state(ctx)["targets"].items():
        p = Path(tkey)
        if info.get("kind") == "file" and p.is_file() and p.stat().st_size <= 65536:
            try:
                raw.add(p.read_text(encoding="utf-8", errors="replace").strip())
            except OSError:
                pass
    candidates: Set[str] = set()
    for v in raw:
        if "\n" not in v.strip() and len(v.strip()) >= 8:
            candidates.add(v.strip())
        candidates |= set(re.findall(r"[A-Za-z0-9._~+/=:-]{20,}", v))
    return 1 if any(c in data for c in candidates) else 0


def cmd_info(ctx: Ctx, args: argparse.Namespace) -> int:
    print(_tsv("api", API_VERSION))
    print(_tsv("os", ctx.os))
    print(_tsv("sandbox", "1" if ctx.sandbox else "0"))
    print(_tsv("cfg_dir", ctx.cfg_dir))
    print(_tsv("state_dir", ctx.state_dir))
    print(_tsv("data_dir", ctx.data_dir))
    print(_tsv("profile", ctx.profile_dir or ""))
    print(_tsv("user", ctx.user))
    return 0


# --------------------------------------------------------------------------- main
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="agentfiles.py", description="agentfiles engine plumbing")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("api")
    sub.add_parser("info")
    sub.add_parser("plan")
    sub.add_parser("validate")
    s = sub.add_parser("secrets")
    s.add_argument("--dry-run", action="store_true")
    s = sub.add_parser("uninstall-outputs")
    s.add_argument("--dry-run", action="store_true")
    sub.add_parser("status-outputs")
    sub.add_parser("secret-targets")
    sub.add_parser("scan-live")
    s = sub.add_parser("openchamber")
    s.add_argument("action", choices=("merge", "capture", "status"))
    s.add_argument("--dry-run", action="store_true")
    s = sub.add_parser("hermes")
    s.add_argument("action", choices=("merge", "status"))
    s.add_argument("--dry-run", action="store_true")
    s.add_argument("--no-reexec", action="store_true")
    s = sub.add_parser("sched-render")
    s.add_argument("kind", choices=("launchd", "systemd-service", "systemd-timer", "cron"))
    s.add_argument("--label", required=True)
    s.add_argument("--interval", type=int, required=True)
    s.add_argument("--program", required=True)
    s.add_argument("--bash", required=True)
    s.add_argument("--log", required=True)
    s = sub.add_parser("init")
    s.add_argument("--profile", required=True)
    s.add_argument("--force", action="store_true")
    s.add_argument("--dry-run", action="store_true")
    s = sub.add_parser("mode")
    s.add_argument("paths", nargs="+")
    s = sub.add_parser("sha256")
    s.add_argument("path")
    s = sub.add_parser("unzip-one")
    s.add_argument("zip")
    s.add_argument("name")
    s.add_argument("dest")
    s = sub.add_parser("lint-overlay")
    s.add_argument("--kind", choices=("preferences", "settings"), required=True)
    return p


COMMANDS: Dict[str, Callable[[Ctx, argparse.Namespace], int]] = {
    "plan": cmd_plan, "validate": cmd_validate, "secrets": cmd_secrets,
    "uninstall-outputs": cmd_uninstall_outputs, "status-outputs": cmd_status_outputs,
    "secret-targets": cmd_secret_targets, "openchamber": cmd_openchamber, "hermes": cmd_hermes,
    "sched-render": cmd_sched_render, "init": cmd_init, "mode": cmd_mode, "sha256": cmd_sha256,
    "unzip-one": cmd_unzip_one, "lint-overlay": cmd_lint_overlay, "info": cmd_info, "scan-live": cmd_scan_live,
}


def main(argv: Optional[List[str]] = None) -> int:
    if sys.version_info < (3, 9):
        print("ERROR: agentfiles needs Python 3.9 or newer", file=sys.stderr)
        return 1
    args = build_parser().parse_args(argv)
    if args.cmd == "api":
        print(API_VERSION)
        return 0
    try:
        ctx = Ctx()
        return COMMANDS[args.cmd](ctx, args)
    except AFError as exc:
        R.error(str(exc))
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
