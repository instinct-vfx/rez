# SPDX-License-Identifier: Apache-2.0
# Copyright Contributors to the Rez Project

"""
Test the self-contained HTML renderer of environment trace reports.
"""
import re
import unittest

from rez.utils.env_trace_html import render_html


def _st(state, value=None):
    return {"state": state, "value": value}


def _event(seq, variable="VAR", **kw):
    ev = {
        "seq": seq, "kind": "env", "origin": "package_commands",
        "phase": "commands",
        "package": {"name": "foo", "variant": "foo-1.0", "variant_index": 0,
                    "uri": "/synthetic/foo/package.py"},
        "requested_op": "setenv", "operand": {"formatted": "x", "expanded": "x"},
        "variable": variable, "effective_op": "set", "reason": None,
        "separator": ":", "before": _st("missing"), "after": _st("local", "x"),
        "redacted": False,
    }
    ev.update(kw)
    return ev


def _report(events=None, omitted=None, variables=None, **meta):
    events = events or []
    m = {"title": "T", "source_label": "re-interpretation", "context_file": None,
         "parent_environment": "empty",
         "filters": {"variables": [], "package": None},
         "redaction": {"patterns": [], "count": 0}, "notes": []}
    m.update(meta)
    return {
        "schema": "rez-env-trace-report/1", "meta": m,
        "summary": {"total_events": len(events), "shown_events": len(events),
                    "omitted_events": 0, "opaque_events": 0,
                    "variables_changed": 0, "phases": ["commands"]},
        "events": events, "omitted": omitted or [], "variables": variables or [],
    }


class TestEnvTraceHtml(unittest.TestCase):
    def test_escaping(self):
        nasty = '<script>alert(1)</script> &amp; "q" \'s\' \u00e9\u4e2d'
        rep = _report(
            [_event(0, variable="<b>V</b>",
                    operand={"formatted": nasty, "expanded": nasty},
                    after=_st("local", nasty))],
            title="<img src=x onerror=1>", notes=["<i>note</i>"])
        out = render_html(rep)
        self.assertNotIn("<script>alert", out)
        self.assertNotIn("<img", out)
        self.assertNotIn("<b>V</b>", out)
        self.assertNotIn("<i>note", out)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt; &amp;amp; "
                      "&quot;q&quot; &#x27;s&#x27; \u00e9\u4e2d", out)
        self.assertEqual(out.count("<script>"), 1)  # only our own script
        self.assertIn('<meta charset="utf-8">', out)

    def test_no_external_references(self):
        out = render_html(_report([_event(0)]))
        self.assertNotRegex(out, r"https?://")
        self.assertNotRegex(out, r"(?i)\ssrc\s*=")
        self.assertNotRegex(out, r'(?i)\shref\s*=\s*(?!"#)')
        self.assertNotRegex(out, r"(?i)@import|url\(")
        self.assertIn("default-src 'none'", out)

    def test_separators(self):
        cases = [(":", "/a:/b::/c"), (";", "C:\\x\\y;D:\\z;;"),
                 ("|", "one|two||three")]
        for sep, value in cases:
            ev = _event(0, separator=sep, after=_st("local", value),
                        before=_st("missing"))
            out = render_html(_report([ev]))
            entries = value.split(sep)
            for entry in entries:
                if entry:
                    self.assertIn("<li><code>%s</code></li>" % (
                        entry.replace("&", "&amp;")), out)
            empties = sum(1 for e in entries if e == "")
            self.assertGreaterEqual(out.count("(empty entry)"), empties)

    def test_windows_path_not_split_on_colon(self):
        value = "C:\\Program Files\\x;D:\\y"
        ev = _event(0, separator=";", after=_st("local", value))
        out = render_html(_report([ev]))
        self.assertIn("<li><code>C:\\Program Files\\x</code></li>", out)
        self.assertIn("<li><code>D:\\y</code></li>", out)

    def test_badges(self):
        evs = [
            _event(0, reason="overwrites_local",
                   before=_st("local", "a"), after=_st("local", "b")),
            _event(1, requested_op="prependenv", effective_op="set",
                   reason="parent_discarded", before=_st("inherited", "p")),
            _event(2, requested_op="unsetenv", effective_op="unset",
                   operand=None, reason="unset_local",
                   before=_st("local", "b"), after=_st("missing")),
            _event(3, requested_op="resetenv", effective_op="reset",
                   before=_st("local", "b")),
            _event(4),
        ]
        out = render_html(_report(evs))
        for text in ("OVERWRITE", "PARENT DISCARDED", "UNSET", "RESET",
                     "BECAME SET"):
            self.assertIn(">%s<" % text, out)

    def test_omitted_and_opaque_and_order(self):
        marker = {
            "seq": 5, "kind": "marker", "origin": "package_commands",
            "phase": "commands", "package": None, "requested_op": "command",
            "operand": {"formatted": "echo <hi>", "expanded": "echo <hi>"},
            "variable": None, "effective_op": None, "reason": None,
            "separator": None, "before": None, "after": None,
            "redacted": False,
        }
        rep = _report(
            [_event(2), marker, _event(9)],
            omitted=[{"after_seq": None, "count": 2, "reason": "variable filter"},
                     {"after_seq": 2, "count": 3, "reason": "package filter"}])
        out = render_html(rep)
        self.assertIn("2 events omitted (variable filter)", out)
        self.assertIn("3 events omitted (package filter)", out)
        self.assertIn("OPAQUE COMMAND", out)
        self.assertIn("echo &lt;hi&gt;", out)
        self.assertIn("NOT applied", out)
        pos = [out.index(s) for s in (
            "2 events omitted", 'id="e2"', "3 events omitted", 'id="e5"',
            'id="e9"')]
        self.assertEqual(pos, sorted(pos))

    def test_readable_without_js(self):
        ev = _event(0, reason="overwrites_local",
                    before=_st("local", "/old"), after=_st("local", "/new"),
                    operand={"formatted": "{root}/n", "expanded": "/new"})
        out = render_html(_report(
            [ev], variables=[{"name": "VAR", "separator": ":", "event_count": 1,
                              "final": _st("local", "/new:/n2")}]))
        static = re.sub(r"<script>.*?</script>", "", out, flags=re.S)
        for text in ("/old", "/new", "{root}/n", "foo-1.0", "VAR", "/n2",
                     "overwrites local", "package code", "<details>",
                     "<summary>"):
            self.assertIn(text, static)
        self.assertIn('class="no-js"', out)
        self.assertIn(".no-js .tools{display:none}", out)

    def test_no_hidden_data_embedding(self):
        secret = "SENTINEL-NOT-IN-REPORT"
        ev = _event(0, operand={"formatted": "<redacted>", "expanded": "<redacted>"},
                    after=_st("local", "<redacted>"), redacted=True)
        out = render_html(_report([ev], redaction={"patterns": ["*KEY*"],
                                                   "count": 1}))
        self.assertNotIn(secret, out)
        self.assertIn("&lt;redacted&gt;", out)
        self.assertNotIn("application/json", out)
        self.assertNotRegex(out, r"data-(?!filterable|search)")
        self.assertNotIn("<!--", out)
        self.assertNotIn("hidden", out.replace("hidden-by-filter", ""))

    def test_actions_by_variable(self):
        evs = [
            _event(0, variable="PATH", requested_op="prependenv",
                   effective_op="set", reason="first_reference_set",
                   operand={"formatted": "{root}/bin", "expanded": "/a/bin"}),
            _event(1, variable="Alpha"),
            _event(2, variable="PATH", requested_op="appendenv",
                   effective_op="append", phase="post_commands",
                   operand={"formatted": "/b", "expanded": "/b"}),
            {"seq": 3, "kind": "marker", "origin": "package_commands",
             "phase": "commands", "package": None, "requested_op": "command",
             "operand": {"formatted": "echo hi", "expanded": "echo hi"},
             "variable": None, "effective_op": None, "reason": None,
             "separator": None, "before": None, "after": None,
             "redacted": False},
            _event(4, variable="PATH", requested_op="unsetenv",
                   effective_op="unset", operand=None, after=_st("missing")),
            _event(5, variable="<b>X</b>"),
        ]
        out = render_html(_report(evs, variables=[
            {"name": "PATH", "separator": ":", "event_count": 3,
             "final": _st("missing")}]))
        static = re.sub(r"<script>.*?</script>", "", out, flags=re.S)
        section = static.split('id="by-variable"')[1].split("<h2>Timeline")[0]
        self.assertIn("ENDS UNSET", section)
        self.assertIn("prependenv", section)
        self.assertIn("(unset)", section)
        self.assertIn("{root}/bin", section)
        self.assertNotIn("echo hi", section)  # markers stay on the timeline
        self.assertNotIn("<b>X</b>", section)
        # every variable event appears exactly once, in sequence order
        links = re.findall(r'<td><a href="#e(\d+)">', section)
        self.assertEqual(sorted(links), ["0", "1", "2", "4", "5"])
        path_block = section.split('id="var-')[2 + 0]  # PATH is 2nd (Alpha, PATH, <b>)
        self.assertEqual(re.findall(r'href="#e(\d+)"', path_block)[:3],
                         ["0", "2", "4"])
        for seq in links:
            self.assertIn('id="e%s"' % seq, static)
        # variable summary links into the grouped section
        self.assertRegex(static, r'<td><a href="#var-\d+"><code>PATH</code>')
        self.assertIn('id="grp-A"', section)
        self.assertIn('id="grp-P"', section)
        self.assertIn('id="grp-other"', section)

    def test_empty_reports(self):
        for rep in ({}, _report(), None):
            out = render_html(rep)
            self.assertIn("<html", out)
            self.assertIn("No events to show", out)
            self.assertIn("not a capture of a live shell", out)

    def test_deterministic(self):
        rep = _report([_event(0), _event(1)])
        self.assertEqual(render_html(rep), render_html(rep))

    def test_long_values(self):
        long_posix = ":".join("/very/long/dir%d" % i for i in range(300))
        long_win = ";".join("C:\\Users\\x\\dir%d" % i for i in range(300))
        evs = [_event(0, after=_st("local", long_posix)),
               _event(1, separator=";", after=_st("local", long_win)),
               _event(2, after=_st("local", "z" * 5000))]
        out = render_html(_report(evs))
        self.assertIn("<li><code>/very/long/dir299</code></li>", out)
        self.assertIn("<li><code>C:\\Users\\x\\dir299</code></li>", out)
        self.assertIn("z" * 5000, out)
        self.assertIn("overflow-wrap:anywhere", out)

    def test_header(self):
        rep = _report(
            [_event(0)], source_label="Interpreted context", notes=["N1"],
            parent_environment="current",
            filters={"variables": ["PATH"], "package": "foo"},
            redaction={"patterns": ["*TOKEN*"], "count": 4})
        out = render_html(rep)
        for text in ("Interpreted context", "N1", "current", "PATH", "foo",
                     "*TOKEN*", "<dd>4</dd>", "shown", "omitted", "opaque"):
            self.assertIn(text, out)

    def test_integration_example_trace(self):
        try:
            from rez.utils.env_trace_report import build_report
        except ImportError:
            self.skipTest("env_trace_report not available")
        from rez.utils.env_trace import example_trace
        out = render_html(build_report(example_trace()))
        self.assertIn("MYPATH", out)
        self.assertIn("OVERWRITE", out)
        self.assertNotRegex(out, r"https?://")


if __name__ == '__main__':
    unittest.main()
