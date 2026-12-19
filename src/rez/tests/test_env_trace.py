# SPDX-License-Identifier: Apache-2.0
# Copyright Contributors to the Rez Project


"""
Test environment variable tracing (observer hooks and
ResolvedContext.get_environ_trace).
"""
from rez.tests.util import TestBase, TempdirMixin
from rez.resolved_context import ResolvedContext
from rez.rex import RexExecutor
from rez.utils.env_trace import EnvTraceObserver, EnvTrace, example_trace
import unittest
import os


def _run(code_fn, parent_environ=None, parent_variables=None, seps=None):
    ex = RexExecutor(parent_environ=parent_environ or {},
                     parent_variables=parent_variables, shebang=False)
    if seps:
        ex.manager._env_sep_map = seps
    obs = EnvTraceObserver()
    ex.manager.observer = obs
    code_fn(ex)
    return obs.trace.events, ex


class TestRexObserver(unittest.TestCase):
    def test_disabled_by_default(self):
        ex = RexExecutor(parent_environ={}, shebang=False)
        self.assertIsNone(ex.manager.observer)
        ex.setenv("A", "1")
        ex.env.A.append("2")

    def test_first_pend_becomes_set_and_discards_parent(self):
        def fn(ex):
            ex.env.A.prepend("x")
            ex.env.A.append("y")
            ex.env.NEW.append("n")

        events, ex = _run(fn, parent_environ={"A": "parent"})
        e0, e1, e2 = events
        self.assertEqual((e0.requested_op, e0.effective_op, e0.reason),
                         ("prependenv", "set", "parent_discarded"))
        self.assertEqual(e0.before, {"state": "inherited", "value": "parent"})
        self.assertEqual(e0.after, {"state": "local", "value": "x"})
        self.assertEqual((e1.effective_op, e1.reason), ("append", None))
        self.assertEqual(e1.after["value"], os.pathsep.join(["x", "y"]))
        self.assertEqual((e2.effective_op, e2.reason, e2.before["state"]),
                         ("set", "first_reference_set", "missing"))
        self.assertEqual([e.seq for e in events], [0, 1, 2])

    def test_set_reset_unset_states(self):
        def fn(ex):
            ex.setenv("A", "1")          # overwrites inherited
            ex.setenv("A", "")           # overwrites local
            ex.setenv("A", "2")          # overwrites empty
            ex.resetenv("A", "3")
            ex.unsetenv("A")
            ex.unsetenv("A")             # parent value still visible
            ex.unsetenv("Q")             # missing
            ex.unsetenv("P")             # inherited only

        events, _ = _run(fn, parent_environ={"A": "p", "P": "q"})
        got = [(e.effective_op, e.reason, e.before["state"], e.after["state"])
               for e in events]
        self.assertEqual(got, [
            ("set", "overwrites_inherited", "inherited", "local"),
            ("set", "overwrites_local", "local", "empty"),
            ("set", "overwrites_local", "empty", "local"),
            ("reset", "overwrites_local", "local", "local"),
            ("unset", "unset_local", "local", "missing"),
            ("unset", "unset_inherited", "inherited", "missing"),  # parent A remains visible
            ("unset", "unset_missing", "missing", "missing"),
            ("unset", "unset_inherited", "inherited", "missing"),
        ])

    def test_parent_variables_inherit(self):
        def fn(ex):
            ex.env.A.append("x")

        events, _ = _run(fn, parent_environ={"A": "p"}, parent_variables=["A"])
        (e,) = events
        self.assertEqual((e.effective_op, e.reason), ("append", "parent_inherited"))
        self.assertEqual(e.before["state"], "inherited")
        self.assertEqual(e.after["value"], os.pathsep.join(["p", "x"]))

    def test_expanded_operand_and_separator(self):
        def fn(ex):
            ex.setenv("BASE", "/b")
            ex.env.X.append("{env.BASE}/lib")
            ex.env.X.append("$BASE/bin")

        events, _ = _run(fn, seps={"X": ";"})
        self.assertEqual(events[2].separator, ";")
        self.assertEqual(events[2].operand["formatted"], "${BASE}/bin")
        self.assertEqual(events[2].operand["expanded"], "/b/bin")
        self.assertEqual(events[2].after["value"], "/b/lib;/b/bin")

    def test_markers_are_opaque(self):
        def fn(ex):
            ex.command("echo $FOO")
            ex.source("/some/file.sh")

        events, _ = _run(fn)
        self.assertEqual([(e.kind, e.requested_op, e.variable) for e in events],
                         [("marker", "command", None), ("marker", "source", None)])
        self.assertIsNone(events[0].after)

    def test_existing_output_unchanged_by_observer(self):
        def fn(ex):
            ex.env.A.prepend("x")
            ex.env.A.append("y")
            ex.setenv("B", "1")
            ex.unsetenv("B")

        _, ex_obs = _run(fn, parent_environ={"A": "p"})
        ex_plain = RexExecutor(parent_environ={"A": "p"}, shebang=False)
        fn(ex_plain)
        self.assertEqual(ex_obs.get_output(), ex_plain.get_output())
        self.assertEqual(ex_obs.manager.environ, ex_plain.manager.environ)


class TestContextTrace(TestBase, TempdirMixin):
    @classmethod
    def setUpClass(cls):
        TempdirMixin.setUpClass()
        cls.packages_path = os.path.join(cls.root, "packages")

        def write(name, version, body, variants=None):
            d = os.path.join(cls.packages_path, name, version)
            os.makedirs(d)
            text = "name = %r\nversion = %r\n" % (name, version)
            if variants:
                text += "variants = %r\n" % (variants,)
            text += body
            with open(os.path.join(d, "package.py"), "w") as f:
                f.write(text)

        write("dep", "1", "")
        write("foo", "1.0", (
            "def pre_commands():\n"
            "    env.MYPATH.prepend('{root}/pre')\n"
            "def commands():\n"
            "    env.MYPATH.append('{root}/bin')\n"
            "    env.MODE = 'debug'\n"
            "    env.MODE = 'release'\n"
            "    command('echo hi')\n"
            "def post_commands():\n"
            "    env.MYPATH.append('post')\n"
            "    env.GONE = '1'\n"
            "    unsetenv('GONE')\n"
            "    env.SEMI.append('a')\n"
        ), variants=[["dep-1"]])
        write("bar", "2.0", (
            "def commands():\n"
            "    env.MYPATH.prepend('{root}/bar')\n"
            "    env.EMPTY = ''\n"
        ))
        write("thisa", "1.0", (
            "def pre_commands():\n"
            "    env.THIS_PRE.append(this.name + '-pre-' + this.root)\n"
            "def commands():\n"
            "    env.THIS_CMD.append(this.name + '-' + str(this.version) + '@' + this.root)\n"
            "def post_commands():\n"
            "    env.THIS_POST.append(this.name + '-post')\n"
        ))
        write("thisb", "2.0", (
            "def pre_commands():\n"
            "    env.THIS_PRE.append(this.name + '-pre')\n"
            "def commands():\n"
            "    env.THIS_CMD.append(this.name + '-' + str(this.version))\n"
            "def post_commands():\n"
            "    env.THIS_POST.append(this.name + '-post-' + this.root)\n"
        ))

        cls.settings = dict(
            packages_path=[cls.packages_path],
            package_filter=None,
            implicit_packages=[],
            warn_untimestamped=False,
            resolve_caching=False)

    @classmethod
    def tearDownClass(cls):
        TempdirMixin.tearDownClass()

    def _context(self):
        return ResolvedContext(["foo", "bar"], package_paths=[self.packages_path])

    def test_phase_and_origin_attribution(self):
        trace = self._context().get_environ_trace(parent_environ={})
        self.assertIsInstance(trace, EnvTrace)
        events = trace.events
        self.assertEqual([e.seq for e in events], list(range(len(events))))

        phases = []
        for e in events:
            if not phases or phases[-1] != e.phase:
                phases.append(e.phase)
        self.assertEqual(phases[:3], ["system setup", "package variables", "pre_commands"])
        self.assertEqual(phases[3:6], ["commands", "post_commands", "post system setup"])

        self.assertEqual(events[0].origin, "rez_setup")
        meta = [e for e in events if e.origin == "package_metadata"]
        self.assertTrue(meta)
        self.assertTrue(all(e.package and e.package["uri"] for e in meta))
        self.assertTrue(all(e.variable.startswith("REZ_") for e in meta))

        # package code
        mypath = [e for e in events if e.variable == "MYPATH"
                  and e.origin == "package_commands"]
        self.assertEqual([e.phase for e in mypath],
                         ["pre_commands", "commands", "commands", "post_commands"])
        self.assertEqual([e.package["name"] for e in mypath],
                         ["foo", "foo", "bar", "foo"])
        self.assertEqual(mypath[0].package["variant"], "foo-1.0[0]")
        self.assertEqual(mypath[0].package["variant_index"], 0)
        self.assertEqual(mypath[0].reason, "first_reference_set")

        # rez path addition is distinct from package code
        self.assertEqual(events[-1].phase, "post system setup")
        self.assertNotEqual(events[-1].origin, "package_commands")

        markers = [e for e in events if e.kind == "marker"]
        self.assertEqual([m.operand["formatted"] for m in markers], ["echo hi"])

    def test_repeat_writes_and_unset(self):
        events = self._context().get_environ_trace(parent_environ={}).events
        mode = [e for e in events if e.variable == "MODE"]
        self.assertEqual([e.reason for e in mode], [None, "overwrites_local"])
        gone = [e for e in events if e.variable == "GONE"]
        self.assertEqual([e.effective_op for e in gone], ["set", "unset"])
        empty = [e for e in events if e.variable == "EMPTY"]
        self.assertEqual(empty[0].after["state"], "empty")

    def test_parity_with_get_environ(self):
        context = self._context()
        for parent in ({}, {"MYPATH": "parent", "OTHER": "x"}):
            env = context.get_environ(parent_environ=parent)
            trace = context.get_environ_trace(parent_environ=parent)
            final = {}
            for e in trace.events:
                if e.kind != "env":
                    continue
                if e.after["state"] == "missing":
                    final.pop(e.variable, None)
                else:
                    final[e.variable] = e.after["value"]
            self.assertEqual(final, env)

    def test_parent_discarded_by_context(self):
        events = self._context().get_environ_trace(
            parent_environ={"MYPATH": "parent"}).events
        first = [e for e in events if e.variable == "MYPATH"][0]
        self.assertEqual(first.reason, "parent_discarded")
        self.assertEqual(first.before, {"state": "inherited", "value": "parent"})
        # no unrelated parent variables leak into the trace
        self.assertFalse([e for e in events if e.variable == "OTHER"])

    def test_this_binding_across_phases(self):
        context = ResolvedContext(["thisa", "thisb"],
                                  package_paths=[self.packages_path])
        env = context.get_environ(parent_environ={})
        sep = os.pathsep
        self.assertEqual(env["THIS_CMD"].split(sep)[0].split("@")[0], "thisa-1.0")
        self.assertIn("thisa-1.0@", env["THIS_CMD"])
        self.assertIn("thisb-2.0", env["THIS_CMD"])
        self.assertIn("thisa-pre-", env["THIS_PRE"])
        self.assertIn("thisb-pre", env["THIS_PRE"])
        self.assertIn("thisa-post", env["THIS_POST"])
        self.assertIn("thisb-post-", env["THIS_POST"])

        trace = context.get_environ_trace(parent_environ={})
        final = {}
        for e in trace.events:
            if e.kind != "env":
                continue
            if e.after["state"] == "missing":
                final.pop(e.variable, None)
            else:
                final[e.variable] = e.after["value"]
        self.assertEqual(final, env)

        # shell generation works and is unaffected by tracing
        from rez.shells import get_shell_types
        shells = get_shell_types()
        if shells:
            shell = "bash" if "bash" in shells else shells[0]
            code = context.get_shell_code(shell=shell)
            self.assertIn("THIS_CMD", code)
            self.assertIn("thisa-1.0@", code)
            context.get_environ_trace(parent_environ={})
            self.assertEqual(code, context.get_shell_code(shell=shell))

    def test_example_trace_shape(self):
        trace = example_trace()
        self.assertEqual(len(trace), len(trace.to_dict()["events"]))


if __name__ == '__main__':
    unittest.main()
