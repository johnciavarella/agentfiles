# SPDX-License-Identifier: MIT
"""Unit tests for lib/agentfiles.py. Run: python3 -m unittest discover -s tests/unit -v"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import plistlib
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("agentfiles_lib", ROOT / "lib" / "agentfiles.py")
af = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(af)  # type: ignore[union-attr]

TOML = af.load_toml_parser()


def quiet(fn, *args, **kwargs):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
        result = fn(*args, **kwargs)
    return result, buf.getvalue()


class Sandbox(unittest.TestCase):
    """Each test gets a throwaway HOME and XDG dirs; nothing touches the real home."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="agentfiles-unit-"))
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.env = {
            "HOME": str(self.home),
            "XDG_CONFIG_HOME": str(self.tmp / "xdgc"),
            "XDG_STATE_HOME": str(self.tmp / "xdgs"),
            "XDG_DATA_HOME": str(self.tmp / "xdgd"),
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        }
        self.ctx = af.Ctx(self.env)
        af.R.warnings = 0
        af.R.errors = 0

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def make_profile(self, mutate=None) -> af.Profile:
        pdir = self.tmp / "profile"
        if not pdir.exists():
            shutil.copytree(ROOT / "examples" / "profile", pdir)
        data = json.loads((pdir / "profile.json").read_text())
        if mutate:
            mutate(data)
        (pdir / "profile.json").write_text(json.dumps(data))
        env = dict(self.env, AGENTFILES_PROFILE=str(pdir))
        self.ctx = af.Ctx(env)
        prof, _, _ = af.load_profile(self.ctx, strict=False)
        return prof


class TestEscaping(unittest.TestCase):
    def test_toml_escape(self):
        self.assertEqual(af.toml_escape('a"b\\c'), 'a\\"b\\\\c')
        self.assertEqual(af.toml_escape("x\ny\x00"), "x\\u000Ay\\u0000")
        self.assertEqual(af.toml_escape("é"), "é")

    @unittest.skipIf(TOML is None, "needs tomllib (Python 3.11+) or tomli")
    def test_toml_escape_round_trip(self):
        for val in ['a"b\\c', "multi\nline", "tab\tx", "uni-é-☃", "{{HOME}}"]:
            doc = TOML(f'k = "{af.toml_escape(val)}"')
            self.assertEqual(doc["k"], val)

    def test_dotenv_quote(self):
        self.assertEqual(af.dotenv_quote("abc-123_./:@"), "abc-123_./:@")
        self.assertEqual(af.dotenv_quote("has space"), "'has space'")
        self.assertEqual(af.dotenv_quote("it's \"q\""), '"it\'s \\"q\\""')

    def test_parse_dotenv(self):
        parsed = af.parse_dotenv("A=1\nexport B='two words'\nC=\"x\\\"y\"\n# c\n\nD\n")
        self.assertEqual(parsed, {"A": "1", "B": "two words", "C": 'x"y'})


class TestRenderer(Sandbox):
    def setUp(self) -> None:
        super().setUp()
        self.prof = self.make_profile()
        self.r = af.Renderer(self.ctx, self.prof, {"GATEWAY_API_KEY": "k{{HOME}}", "LOCAL_LLM_API_KEY": "l"})

    def test_single_pass_never_reexpands_values(self):
        self.assertEqual(self.r.render_str("Bearer {{ENDPOINT:gateway.key}}", "t"), "Bearer k{{HOME}}")

    def test_endpoint_fields_and_home(self):
        self.assertEqual(self.r.render_str("{{ENDPOINT:local.llm_base_url}}", "t"), "http://localhost:8000/v1")
        self.assertEqual(self.r.render_str("{{HOME}}/x", "t"), f"{self.home}/x")

    def test_malformed_and_unknown_placeholders(self):
        with self.assertRaises(af.AFError):
            self.r.render_str("{{ HOME }}", "t")
        with self.assertRaises(af.AFError):
            self.r.render_str("{{NOPE}}", "t")
        with self.assertRaises(af.AFError):
            self.r.render_str("{{SECRET:UNDECLARED}}", "t")
        with self.assertRaises(af.AFError):
            self.r.render_str("{{ENDPOINT:missing.key}}", "t")

    def test_missing_secret_is_distinct(self):
        r = af.Renderer(self.ctx, self.prof, {})
        with self.assertRaises(af.MissingSecret):
            r.render_str("{{SECRET:PI_AUTH_JSON}}", "t")

    def test_json_keys_cannot_hold_placeholders(self):
        with self.assertRaises(af.AFError):
            self.r.render_json({"{{HOME}}": 1}, "t")

    def test_paths_only_allow_path_placeholders(self):
        self.assertTrue(self.r.render_path("{{DIR:codex}}/config.toml", "t").endswith(".codex/config.toml"))
        with self.assertRaises(af.AFError):
            self.r.render_path("~/{{SECRET:GATEWAY_API_KEY}}", "t")

    def test_toml_lint(self):
        af.lint_toml_placeholders('a = "{{HOME}}"\nb = { "x" = "y {{HOME}}" }\n', "t")
        for bad in ("a = {{HOME}}\n", "# {{HOME}}\n", "a = '{{HOME}}'\n", "# >>> agentfiles managed\n"):
            with self.assertRaises(af.AFError, msg=bad):
                af.lint_toml_placeholders(bad, "t")


class TestMerges(Sandbox):
    def test_json_section_preserves_and_cleans(self):
        target = self.home / ".claude.json"
        target.write_text(json.dumps({"mcpServers": {"mine": {"x": 1}, "old": {}}, "other": 1}))
        keys, _ = quiet(af.merge_json_section, self.ctx, target, "mcpServers", {"gw": {"u": 1}}, ["old"], False, "t")
        doc = json.loads(target.read_text())
        self.assertEqual(keys, ["gw"])
        self.assertEqual(doc, {"mcpServers": {"mine": {"x": 1}, "gw": {"u": 1}}, "other": 1})
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
        mtime = target.stat().st_mtime_ns
        _, out = quiet(af.merge_json_section, self.ctx, target, "mcpServers", {"gw": {"u": 1}}, ["gw"], False, "t")
        self.assertIn("unchanged", out)
        self.assertEqual(target.stat().st_mtime_ns, mtime)

    def test_json_section_refuses_bad_files(self):
        target = self.home / "bad.json"
        target.write_text("[1, 2]")
        with self.assertRaises(af.AFError):
            quiet(af.merge_json_section, self.ctx, target, "s", {}, [], False, "t")
        target.write_text("{not json")
        with self.assertRaises(af.AFError):
            quiet(af.merge_json_section, self.ctx, target, "s", {}, [], False, "t")

    def test_json_section_dry_run_writes_nothing(self):
        target = self.home / "x.json"
        quiet(af.merge_json_section, self.ctx, target, "s", {"a": 1}, [], True, "t")
        self.assertFalse(target.exists())

    def test_toml_block(self):
        target = self.home / "config.toml"
        target.write_text('model = "o4"\n\n[profiles.fast]\nmodel = "mini"\n')
        frag = '[model_providers.gw]\nname = "Gw"\n'
        quiet(af.merge_toml_block, self.ctx, target, [("gw", frag)], False)
        text = target.read_text()
        self.assertEqual(text.count(af.MARK_BEGIN_PREFIX), 1)
        if TOML:
            doc = TOML(text)
            self.assertEqual(doc["model"], "o4")
            self.assertEqual(doc["model_providers"]["gw"]["name"], "Gw")
        _, out = quiet(af.merge_toml_block, self.ctx, target, [("gw", frag)], False)
        self.assertIn("unchanged", out)
        quiet(af.merge_toml_block, self.ctx, target, [], False)
        self.assertEqual(target.read_text(), 'model = "o4"\n\n[profiles.fast]\nmodel = "mini"\n')

    def test_toml_block_skips_user_defined_tables(self):
        target = self.home / "config.toml"
        target.write_text('[model_providers.gw]\nname = "mine"\n')
        _, out = quiet(af.merge_toml_block, self.ctx, target, [("gw", '[model_providers.gw]\nname = "x"\n')], False)
        self.assertIn("outside the managed block", out)
        self.assertNotIn(af.MARK_BEGIN_PREFIX, target.read_text())

    @unittest.skipIf(TOML is None, "needs tomllib (Python 3.11+) or tomli")
    def test_toml_block_refuses_invalid_result(self):
        target = self.home / "config.toml"
        with self.assertRaises(af.AFError):
            quiet(af.merge_toml_block, self.ctx, target, [("bad", "[broken\n")], False)
        self.assertFalse(target.exists())

    def test_dotenv_keys(self):
        target = self.home / ".env"
        target.write_text("KEEP=1\nexport A=old\nA=dup\nSTALE=x")
        quiet(af.merge_dotenv_keys, self.ctx, target, {"A": "new val", "B": "b"}, ["STALE"], False)
        self.assertEqual(target.read_text(), "KEEP=1\nexport A='new val'\nB=b\n")
        with self.assertRaises(af.AFError):
            quiet(af.merge_dotenv_keys, self.ctx, target, {"A": "line1\nline2"}, [], False)

    def test_optional_servers(self):
        prof = self.make_profile()
        servers = {"example-local-mcp": {"command": "/nonexistent/bin/x"}, "gw": {"url": "u"}}
        kept, _ = quiet(af.filter_optional_servers, prof, servers)
        self.assertEqual(list(kept), ["gw"])
        tool = self.tmp / "tool"
        tool.write_text("#!/bin/sh\n")
        tool.chmod(0o755)
        servers["example-local-mcp"]["command"] = str(tool)
        kept, _ = quiet(af.filter_optional_servers, prof, servers)
        self.assertIn("example-local-mcp", kept)


class TestFileBackend(Sandbox):
    def write_secrets(self, text: str, mode: int = 0o600) -> Path:
        cfg = self.tmp / "xdgc" / "agentfiles"
        cfg.mkdir(parents=True, exist_ok=True)
        p = cfg / "secrets.json"
        p.write_text(text)
        p.chmod(mode)
        return p

    def test_reads_json_and_normalizes(self):
        prof = self.make_profile()
        self.write_secrets(json.dumps({"GATEWAY_API_KEY": "k", "PI_AUTH_JSON": {"a": 1}, "LOCAL_LLM_API_KEY": ""}))
        vals = af.fetch_secrets(self.ctx, prof, {"GATEWAY_API_KEY", "PI_AUTH_JSON", "LOCAL_LLM_API_KEY"})
        self.assertEqual(vals, {"GATEWAY_API_KEY": "k", "PI_AUTH_JSON": '{"a": 1}'})

    def test_reads_dotenv(self):
        prof = self.make_profile()
        self.write_secrets("GATEWAY_API_KEY='k k'\n")
        self.assertEqual(af.fetch_secrets(self.ctx, prof, {"GATEWAY_API_KEY"}), {"GATEWAY_API_KEY": "k k"})

    def test_refuses_readable_by_others(self):
        prof = self.make_profile()
        self.write_secrets("{}", 0o644)
        with self.assertRaises(af.AFError):
            af.fetch_secrets(self.ctx, prof, {"GATEWAY_API_KEY"})

    def test_refuses_file_inside_git_worktree(self):
        if not shutil.which("git"):
            self.skipTest("git not installed")
        repo = self.tmp / "repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        secret = repo / "secrets.json"
        secret.write_text("{}")
        secret.chmod(0o600)

        def mutate(d):
            d["secrets"]["file"]["path"] = str(secret)
        prof = self.make_profile(mutate)
        with self.assertRaises(af.AFError):
            af.fetch_secrets(self.ctx, prof, {"GATEWAY_API_KEY"})

    def test_env_backend(self):
        prof = self.make_profile(lambda d: d["secrets"].update(backend="env"))
        self.ctx.env["AGENTFILES_SECRET_GATEWAY_API_KEY"] = "from-env"
        self.assertEqual(af.fetch_secrets(self.ctx, prof, {"GATEWAY_API_KEY"}), {"GATEWAY_API_KEY": "from-env"})


class TestValidation(Sandbox):
    def errors(self, mutate):
        prof = self.make_profile(mutate)
        errs, _ = af.validate_profile(prof)
        return errs

    def test_example_profile_is_valid(self):
        prof = self.make_profile()
        errs, warns = af.validate_profile(prof)
        self.assertEqual(errs, [])
        self.assertTrue(any("example host" in w for w in warns))

    def test_rejects_targets_outside_home(self):
        errs = self.errors(lambda d: d["outputs"][0].update(target="/etc/passwd"))
        self.assertTrue(any("outside your home" in e for e in errs), errs)

    def test_rejects_sources_escaping_profile(self):
        errs = self.errors(lambda d: d["outputs"][0].update(template="../../etc/hosts"))
        self.assertTrue(any("escapes the profile" in e for e in errs), errs)

    def test_rejects_undeclared_secret_and_bad_harness(self):
        def mutate(d):
            d["outputs"][-1]["content"] = "{{SECRET:NOT_DECLARED}}"
            d["outputs"][0]["harness"] = "not-a-harness"
        errs = self.errors(mutate)
        self.assertTrue(any("NOT_DECLARED" in e for e in errs), errs)
        self.assertTrue(any("harness must be one of" in e for e in errs), errs)

    def test_rejects_unsafe_git_sources(self):
        for url in ("ext::sh -c touch% /tmp/pwned", "-oProxyCommand=x", "https://x y", "http//nope"):
            errs = self.errors(lambda d, url=url: d["skills"]["sources"].__setitem__(
                1, {"name": "x", "git": url, "ref": "main"}))
            self.assertTrue(any("not allowed" in e for e in errs), (url, errs))
        errs = self.errors(lambda d: d["skills"]["sources"].__setitem__(
            1, {"name": "x", "git": "https://example.com/r.git", "ref": "-bad"}))
        self.assertTrue(any("invalid git ref" in e for e in errs), errs)

    def test_profile_inside_engine_is_refused(self):
        env = dict(self.env, AGENTFILES_PROFILE=str(ROOT / "examples" / "profile"))
        with self.assertRaises(af.AFError):
            af.load_profile(af.Ctx(env))

    def test_git_url_rules(self):
        for ok in ("https://github.com/o/r.git", "ssh://git@host/r", "git@github.com:o/r.git", "file:///tmp/r",
                   "/srv/r.git"):
            self.assertTrue(af.valid_git_url(ok), ok)
        for bad in ("ext::x", "-u", "fd::17", "git@host:-x", "https://a b"):
            self.assertFalse(af.valid_git_url(bad), bad)

    def test_openchamber_lint(self):
        self.assertTrue(af.lint_openchamber_overlay({"projects": []}, "preferences"))
        self.assertTrue(af.lint_openchamber_overlay({"unknownKey": 1}, "settings"))
        self.assertEqual(af.lint_openchamber_overlay({"messageSearchEnabled": True}, "settings"), [])


class TestStatus(Sandbox):
    def test_file_output_not_written_by_us_is_not_ok(self):
        self.make_profile(lambda d: d["harnesses"].update({h: "off" for h in d["harnesses"] if h != "pi"}))
        (self.home / ".pi" / "agent").mkdir(parents=True)
        auth = self.home / ".pi" / "agent" / "auth.json"
        auth.write_text("{}")
        auth.chmod(0o600)
        rc, out = quiet(af.cmd_status_outputs, self.ctx, None)
        self.assertEqual(rc, 1)
        self.assertIn("auth.json exists but was not written by agentfiles", out)


class TestSchedule(Sandbox):
    def render(self, kind, program="/opt/a b/agentfiles%x$y"):
        return af.render_schedule(self.ctx, kind, "io.example.agentfiles.pull", 15, program, "/bin/bash",
                                  str(self.home / "log"))

    def test_launchd_plist(self):
        doc = plistlib.loads(self.render("launchd").encode())
        self.assertEqual(doc["ProgramArguments"], ["/bin/bash", "/opt/a b/agentfiles%x$y", "pull", "--log"])
        self.assertEqual(doc["StartInterval"], 900)
        self.assertIn("XDG_CONFIG_HOME", doc["EnvironmentVariables"])

    def test_systemd_quoting(self):
        svc = self.render("systemd-service")
        self.assertIn('ExecStart="/bin/bash" "/opt/a b/agentfiles%%x$$y" "pull" "--log"', svc)
        timer = self.render("systemd-timer")
        self.assertIn("OnUnitActiveSec=15min", timer)
        self.assertIn("WantedBy=timers.target", timer)

    def test_cron_line(self):
        line = self.render("cron")
        self.assertTrue(line.startswith("*/15 * * * * /usr/bin/env "))
        self.assertIn("agentfiles\\%x", line)
        self.assertTrue(line.rstrip().endswith("# agentfiles-pull"))


if __name__ == "__main__":
    unittest.main()
