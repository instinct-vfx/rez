# SPDX-License-Identifier: Apache-2.0
# Copyright Contributors to the Rez Project


"""
test env trace report building and the rez-context --trace-env CLI
"""
import argparse
import contextlib
import copy
import io
import json
import os
import tempfile
import unittest
from unittest import mock

from rez.tests.util import TestBase
from rez.utils.env_trace import (
    EnvTrace, EnvTraceObserver, example_trace, state_dict)
from rez.utils.env_trace_report import (
    build_report, format_text, format_json, REDACTED)


def _secret_trace():
    ob = EnvTraceObserver(parent_environment="empty")
    foo = {"name": "foo", "variant": "foo-1.0", "variant_index": 0, "uri": "x"}
    ob.set_origin("package_commands", "commands", foo)
    ob.record_env("setenv", "API_TOKEN", "abc123", "abc123", ":",
                  state_dict("missing"), state_dict("local", "abc123"))
    ob.record_env("appendenv", "API_TOKEN", "def456", "def456", ":",
                  state_dict("local", "abc123"),
                  state_dict("local", "abc123:def456"))
    ob.record_marker("command", "export PASSWORD=hunter2")
    ob.record_env("setenv", "PLAIN", "hello", "hello", ":",
                  state_dict("missing"), state_dict("local", "hello"))
    return ob.trace


class TestRedactionDerived(TestBase):
    def _build(self, **kw):
        ob = EnvTraceObserver(parent_environment="empty")
        foo = {"name": "foo", "variant": "foo-1.0", "variant_index": 0, "uri": "x"}
        ob.set_origin("package_commands", "commands", foo)
        L = state_dict
        ob.record_env("setenv", "MY_SECRET", "s3cr3tvalue", "s3cr3tvalue", ":",
                      L("missing"), L("local", "s3cr3tvalue"))
        ob.record_env("setenv", "URL", "http://${MY_SECRET}@host", "http://s3cr3tvalue@host",
                      ":", L("missing"), L("local", "http://s3cr3tvalue@host"))
        ob.record_env("appendenv", "URL", "/x", "/x", ":",
                      L("local", "http://s3cr3tvalue@host"),
                      L("local", "http://s3cr3tvalue@host:/x"))
        ob.record_env("setenv", "OTHER", "plain s3cr3tvalue here", "plain s3cr3tvalue here",
                      ":", L("missing"), L("local", "plain s3cr3tvalue here"))
        ob.record_env("setenv", "URL", "clean", "clean", ":",
                      L("local", "x"), L("local", "clean"))
        ob.record_marker("command", "run --auth s3cr3tvalue")
        return build_report(ob.trace, **kw)

    def _dump(self, report):
        return json.dumps(report) + format_text(report)

    def test_derived_values_redacted(self):
        report = self._build()
        self.assertNotIn("s3cr3tvalue", self._dump(report))
        url = [e for e in report["events"] if e["variable"] == "URL"]
        self.assertEqual(url[0]["after"]["value"], REDACTED)
        self.assertEqual(url[0]["operand"]["expanded"], REDACTED)
        self.assertEqual(url[1]["after"]["value"], REDACTED)
        # overwritten with clean input clears derivation
        self.assertEqual(url[2]["after"]["value"], "clean")
        self.assertEqual(url[2]["before"]["value"], REDACTED)

    def test_filtered_view_still_redacted(self):
        for kw in ({"variables": ["URL"]}, {"variables": ["OTHER"]},
                   {"package": "foo"}):
            report = self._build(**kw)
            self.assertNotIn("s3cr3tvalue", self._dump(report))
        report = self._build(variables=["OTHER"])
        self.assertIn("redacted", report["events"][0]["after"]["value"])
        self.assertEqual(report["variables"][0]["final"]["value"],
                         "plain <redacted> here")

    def test_final_value_redacted(self):
        report = self._build(variables=["MY_SECRET"])
        self.assertEqual(report["variables"][0]["final"]["value"], REDACTED)

    def test_marker_operand_redacted(self):
        report = self._build()
        marker = [e for e in report["events"] if e["kind"] == "marker"][0]
        self.assertNotIn("s3cr3tvalue", marker["operand"]["formatted"])

    def test_inherited_parent_secret(self):
        ob = EnvTraceObserver(parent_environment="current")
        L = state_dict
        ob.record_env("setenv", "API_TOKEN", "x", "x", ":",
                      L("inherited", "tok-parent-1"), L("local", "x"))
        ob.record_env("setenv", "NOTE", "has tok-parent-1", "has tok-parent-1", ":",
                      L("missing"), L("local", "has tok-parent-1"))
        report = build_report(ob.trace, variables=["NOTE"])
        self.assertNotIn("tok-parent-1", json.dumps(report))


class TestParentLabels(TestBase):
    def test_labels(self):
        for label, text in (("empty", "empty"), ("custom", "custom"),
                            ("current", "current environment")):
            ob = EnvTraceObserver(parent_environment=label)
            report = build_report(ob.trace)
            self.assertIn(text, " ".join(report["meta"]["notes"]))
        self.assertNotIn("current environment", " ".join(
            build_report(EnvTraceObserver(parent_environment="custom").trace)
            ["meta"]["notes"]))


class TestEnvTraceReport(TestBase):
    def test_default_hides_setup_and_keeps_seq(self):
        report = build_report(example_trace())
        seqs = [e["seq"] for e in report["events"]]
        self.assertEqual(seqs, [1, 2, 3, 4, 5, 6, 7])
        self.assertEqual(report["schema"], "rez-env-trace-report/1")
        self.assertEqual(report["summary"]["total_events"], 8)
        self.assertEqual(report["summary"]["omitted_events"], 1)
        self.assertEqual(report["omitted"][0]["after_seq"], None)
        self.assertEqual(report["omitted"][0]["count"], 1)

        report = build_report(example_trace(), show_setup=True)
        self.assertEqual(report["summary"]["omitted_events"], 0)
        self.assertEqual(report["omitted"], [])

    def test_variable_filter(self):
        report = build_report(example_trace(), variables=["MYPATH"])
        self.assertEqual([e["seq"] for e in report["events"]], [1, 4])
        # gaps: [0], [2,3], [5,6,7]
        gaps = [(g["after_seq"], g["count"]) for g in report["omitted"]]
        self.assertEqual(gaps, [(None, 1), (1, 2), (4, 3)])
        self.assertEqual(report["summary"]["opaque_events"], 1)
        self.assertEqual(report["variables"][0]["name"], "MYPATH")
        self.assertEqual(report["variables"][0]["event_count"], 2)
        self.assertEqual(
            report["variables"][0]["final"]["value"],
            "/synthetic/foo/1.0/bin:/synthetic/bar/2.0/lib")

    def test_variable_includes_rez_setup(self):
        report = build_report(example_trace(), variables=["REZ_USED_VERSION"])
        self.assertEqual([e["seq"] for e in report["events"]], [0])
        report = build_report(example_trace(), variables=["PATH"])
        self.assertEqual([e["origin"] for e in report["events"]], ["rez_path"])

    def test_package_filter_and_markers(self):
        for pkg in ("bar", "bar-2.0"):
            report = build_report(example_trace(), package=pkg)
            self.assertEqual([e["seq"] for e in report["events"]], [4, 5, 6])
        report = build_report(example_trace(), package="foo")
        kinds = [e["kind"] for e in report["events"]]
        self.assertIn("marker", kinds)
        self.assertEqual(report["summary"]["opaque_events"], 1)
        text = format_text(report)
        self.assertIn("[opaque] command: echo hello", text)
        self.assertIn("events omitted", text)

    def test_redaction_parity(self):
        report = build_report(_secret_trace())
        self.assertGreaterEqual(report["meta"]["redaction"]["count"], 8)
        for fmt in (format_text(report, detail=True), format_json(report)):
            for leak in ("abc123", "def456", "hunter2"):
                self.assertNotIn(leak, fmt)
            self.assertIn(REDACTED, fmt)
            self.assertIn("hello", fmt)
        ev = report["events"][1]
        self.assertTrue(ev["redacted"])
        self.assertEqual(ev["before"]["value"], REDACTED)
        self.assertEqual(ev["after"]["value"], REDACTED)
        self.assertEqual(report["variables"][0]["final"]["value"], REDACTED)
        self.assertFalse(report["events"][3]["redacted"])

    def test_extra_redact_pattern(self):
        report = build_report(_secret_trace(), redact_patterns=["plain"])
        self.assertNotIn("hello", format_json(report))

    def test_input_trace_not_mutated(self):
        trace = _secret_trace()
        before = copy.deepcopy(trace.to_dict())
        build_report(trace)
        self.assertEqual(trace.to_dict(), before)

    def test_json_round_trip_and_notes(self):
        report = build_report(example_trace(), context_file="a.rxt")
        self.assertEqual(json.loads(format_json(report)), report)
        notes = " ".join(report["meta"]["notes"])
        self.assertIn("re-interpretation", notes)
        self.assertIn("current environment", notes)
        empty = build_report(EnvTrace([], parent_environment="empty"))
        self.assertEqual(empty["meta"]["parent_environment"], "empty")
        self.assertIn("empty", " ".join(empty["meta"]["notes"]))

    def test_detail_text(self):
        report = build_report(example_trace(), variables=["MYPATH"])
        text = format_text(report, detail=True)
        self.assertIn("prepend became set, parent value discarded", text)
        self.assertIn("/synthetic/foo/1.0/bin\n", text)
        report = build_report(example_trace(), variables=["MODE"])
        text = format_text(report, detail=True)
        self.assertIn("overwrites earlier value", text)
        self.assertIn("unset", text)


class TestTraceEnvCli(TestBase):
    def _run(self, argv, trace=None):
        from rez.cli import context
        parser = argparse.ArgumentParser()
        parser.add_argument("-v", "--verbose", action="count", default=0)
        context.setup_parser(parser)
        opts = parser.parse_args(argv)
        rc = mock.MagicMock()
        rc.get_environ_trace.return_value = trace or example_trace()
        out = io.StringIO()
        with mock.patch("rez.resolved_context.ResolvedContext.load", return_value=rc):
            with contextlib.redirect_stdout(out):
                context.command(opts, parser)
        return out.getvalue(), rc

    def test_text_default_and_no_env(self):
        out, rc = self._run(["--trace-env", "--no-env", "a.rxt"])
        self.assertIn("MYPATH", out)
        rc.get_environ_trace.assert_called_once_with(parent_environ={})

        out, rc = self._run(["--trace-env", "a.rxt"])
        rc.get_environ_trace.assert_called_once_with(parent_environ=None)

    def test_json_and_var(self):
        for flag in ("--trace-format", "--format"):
            out, _ = self._run(["--trace-env", flag, "json",
                                "--var", "MODE", "a.rxt"])
            data = json.loads(out)
            self.assertEqual(data["meta"]["filters"]["variables"], ["MODE"])
            self.assertEqual({e["variable"] for e in data["events"]}, {"MODE"})

    def test_output_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "out.json")
            out, _ = self._run(["--trace-env", "--trace-format", "json",
                                "-o", path, "a.rxt"])
            self.assertEqual(out, "")
            with open(path, encoding="utf-8") as f:
                self.assertEqual(json.load(f)["schema"], "rez-env-trace-report/1")

    def test_redact_option(self):
        out, _ = self._run(["--trace-env", "--trace-format", "json",
                            "--redact", "MODE", "a.rxt"])
        self.assertNotIn("debug", out)

    def test_html(self):
        try:
            import rez.utils.env_trace_html  # noqa: F401
        except ImportError:
            self.skipTest("env_trace_html not available")
        out, _ = self._run(["--trace-env", "--trace-format", "html", "a.rxt"])
        self.assertIn("<html", out.lower())

    def test_interpret_format_default_unchanged(self):
        from rez.cli import context
        parser = argparse.ArgumentParser()
        context.setup_parser(parser)
        opts = parser.parse_args(["-i", "-f", "json"])
        self.assertEqual(opts.format, "json")
        self.assertFalse(opts.trace_env)

    def test_html_text_format_requires_trace_env(self):
        with self.assertRaises(SystemExit):
            self._run(["-i", "-f", "html", "a.rxt"])

    def test_end_to_end(self):
        from rez.resolved_context import ResolvedContext
        if not hasattr(ResolvedContext, "get_environ_trace"):
            self.skipTest("get_environ_trace not implemented yet")
        from rez.exceptions import RezSystemError
        rc = ResolvedContext([])
        try:
            trace = rc.get_environ_trace(parent_environ={})
        except RezSystemError:
            self.skipTest("no shell available")
        report = build_report(trace)
        self.assertEqual(report["meta"]["parent_environment"], "empty")


if __name__ == '__main__':
    unittest.main()
