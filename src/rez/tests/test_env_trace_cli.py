# SPDX-License-Identifier: Apache-2.0
# Copyright Contributors to the Rez Project


"""
test `rez context --trace-env` command line handling
"""
from rez.tests.util import TempdirMixin, TestBase
from rez.resolved_context import ResolvedContext
from rez.bind import hello_world
import argparse
import contextlib
import io
import json
import os.path
import os


class TestEnvTraceCli(TestBase, TempdirMixin):
    @classmethod
    def setUpClass(cls):
        TempdirMixin.setUpClass()

        packages_path = os.path.join(cls.root, "packages")
        os.makedirs(packages_path)
        hello_world.bind(packages_path)

        cls.settings = dict(
            packages_path=[packages_path],
            package_filter=None,
            implicit_packages=[],
            warn_untimestamped=False,
            resolve_caching=False)

        cls.rxt = os.path.join(cls.root, "test.rxt")

    @classmethod
    def tearDownClass(cls):
        TempdirMixin.tearDownClass()

    def setUp(self):
        TestBase.setUp(self)
        if not os.path.exists(self.rxt):
            ResolvedContext(["hello_world"]).save(self.rxt)

    def _run(self, *args):
        """Run `rez context`, return (exit code, stdout)."""
        from rez.cli.context import setup_parser, command

        parser = argparse.ArgumentParser()
        setup_parser(parser)
        out = io.StringIO()
        code = 0
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            try:
                command(parser.parse_args(list(args) + [self.rxt]), parser)
            except SystemExit as e:
                code = e.code or 0
        return code, out.getvalue()

    def test_default_is_text(self):
        code, out = self._run("--trace-env", "--no-env")
        self.assertEqual(code, 0)
        self.assertIn("OH_HAI_WORLD", out)
        self.assertFalse(out.lstrip().startswith(("{", "<")))

    def test_format_json(self):
        code, out = self._run("--trace-env", "--no-env", "--format", "json")
        self.assertEqual(code, 0)
        json.loads(out)

    def test_format_html(self):
        code, out = self._run("--trace-env", "--no-env", "-f", "html")
        self.assertEqual(code, 0)
        self.assertIn("<html", out.lower())

    def test_trace_format_output_file(self):
        path = os.path.join(self.root, "report.html")
        code, out = self._run("--trace-env", "--no-env", "--trace-format", "html", "-o", path)
        self.assertEqual(code, 0)
        self.assertEqual(out, "")
        with open(path, encoding="utf-8") as f:
            self.assertIn("<html", f.read().lower())

    def test_html_without_trace_env_is_invalid(self):
        code, out = self._run("--interpret", "-f", "html")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")

    def test_trace_rejects_non_trace_formats(self):
        from rez.system import system
        path = os.path.join(self.root, "never.txt")
        for fmt in ("table", "dict", "cmd", system.shell):
            code, out = self._run("--trace-env", "--no-env", "-f", fmt, "-o", path)
            self.assertEqual(code, 2, fmt)
            self.assertEqual(out, "")
            self.assertFalse(os.path.exists(path))

    def test_trace_format_alias_still_works_with_format_absent(self):
        code, out = self._run("--trace-env", "--no-env", "--trace-format", "json")
        self.assertEqual(code, 0)
        json.loads(out)

    def test_interpret_default_is_system_shell(self):
        from rez.system import system
        code, out = self._run("--interpret", "--no-env")
        code2, out2 = self._run("--interpret", "--no-env", "-f", system.shell)
        self.assertEqual((code, code2), (0, 0))
        self.assertEqual(out, out2)
        self.assertIn("OH_HAI_WORLD", out)

    def test_interpret_json_unchanged(self):
        code, out = self._run("--interpret", "-f", "json", "--no-env")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["OH_HAI_WORLD"], "hello")
