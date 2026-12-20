# SPDX-License-Identifier: Apache-2.0
# Copyright Contributors to the Rez Project

"""
Environment variable tracing: which package changed which variable, and when.

This module holds the *event contract* shared by the observer (hooks in
:mod:`rez.rex` / :mod:`rez.resolved_context`), the reporting layer
(:mod:`rez.utils.env_trace_report`) and the HTML renderer
(:mod:`rez.utils.env_trace_html`).

A trace is a passive re-interpretation of a resolved context (the same
interpretation as ``ResolvedContext.get_environ``). It is not a capture of any
live shell.

Event dict schema (``EnvTraceEvent.to_dict``)
---------------------------------------------

Every event has::

    seq           int   global, 0-based, stable order of execution
    kind          str   "env" (variable change) or "marker" (opaque source()/command())
    origin        str   one of ORIGINS
    phase         str   one of PHASES
    package       dict|None  {"name", "variant", "variant_index", "uri"} when the
                         event comes from a package (metadata or commands)
    requested_op  str   what was asked: setenv, unsetenv, resetenv, prependenv,
                         appendenv (env) or source, command (marker)
    operand       dict|None  {"formatted", "expanded"}; None for unsetenv
    variable      str|None   expanded variable name (None for markers)
    effective_op  str|None   what really happened: set, unset, reset, prepend, append
    reason        str|None   one of REASONS, explaining a notable effect
    separator     str|None   Rex separator of the variable (env events)
    before, after dict|None  {"state": STATES member, "value": str|None}

``before`` describes the variable as seen by the interpretation just before the
event; ``after`` is the value in the resulting environ (``get_environ``
semantics). Only the traced variable is ever reported, never the whole parent
environment.

Report schema (``rez-env-trace-report/1``)
------------------------------------------

Built by ``env_trace_report.build_report`` from an ``EnvTrace`` and consumed by
all output formats (text, json, html). It is already filtered and redacted;
renderers must not look at anything else::

    schema    "rez-env-trace-report/1"
    meta      {title, source_label, context_file|None, parent_environment
               ("empty"|"current"|"custom"), filters: {variables, package}, redaction:
               {patterns: [...], count: int}, notes: [str]}
    summary   {total_events, shown_events, omitted_events, opaque_events,
               variables_changed, phases: [str]}
    events    [event dict as above, plus "redacted": bool; operand/before/after
               values are redacted strings; seq is the original seq]
    omitted   [{"after_seq": int|None, "count": int, "reason": str}] gaps in
               ``events`` (None means before the first shown event)
    variables [{"name", "separator", "event_count", "final": {state, value}}]
"""

ORIGINS = (
    "rez_setup",         # REZ_USED* and rez-1 compatibility variables
    "package_metadata",  # REZ_<PKG>_VERSION/ROOT/... set by rez for each package
    "package_commands",  # code in a package's pre_commands/commands/post_commands
    "ephemeral",         # REZ_EPH_*_REQUEST
    "suite_paths",       # suite bin dirs appended to PATH
    "system_paths",      # system paths appended to PATH
    "rez_path",          # rez's own bin path added to PATH
    "unknown",
)

PHASES = (
    "system setup",
    "package variables",
    "pre_commands",
    "commands",
    "post_commands",
    "ephemeral variables",
    "post system setup",
)

STATES = ("missing", "empty", "inherited", "local")

REASONS = (
    "first_reference_set",     # first prepend/append on an untouched variable acts as set
    "parent_discarded",        # ...and an existing parent value was discarded by it
    "parent_inherited",        # parent value was exposed (parent_variables) before the change
    "parent_variable_missing",  # variable is a parent variable but absent from the parent; treated as empty
    "overwrites_local",        # set/reset replaced a value set earlier in this trace
    "overwrites_inherited",    # set/reset replaced a parent value (parent discarded)
    "unset_local",             # unset removed a value set earlier in this trace
    "unset_inherited",         # unset of a parent-only value (nothing in the output)
    "unset_missing",           # unset of a variable that did not exist
)

_EFFECTIVE = {
    "setenv": "set", "unsetenv": "unset", "resetenv": "reset",
    "prependenv": "prepend", "appendenv": "append",
}


def state_dict(state, value=None):
    return {"state": state, "value": value}


class EnvTraceEvent(object):
    __slots__ = ("seq", "kind", "origin", "phase", "package", "requested_op",
                 "operand", "variable", "effective_op", "reason", "separator",
                 "before", "after")

    def __init__(self, **kwargs):
        for name in self.__slots__:
            setattr(self, name, kwargs.get(name))

    def to_dict(self):
        return {name: getattr(self, name) for name in self.__slots__}

    @classmethod
    def from_dict(cls, data):
        return cls(**data)

    def __repr__(self):
        return "EnvTraceEvent(%s)" % ", ".join(
            "%s=%r" % (n, getattr(self, n))
            for n in ("seq", "origin", "phase", "variable", "requested_op"))


class EnvTrace(object):
    """Ordered result of tracing one context interpretation."""

    def __init__(self, events=None, parent_environment="current"):
        self.events = events if events is not None else []
        # "empty" for an empty parent environ, "current" for the default (os.environ),
        # "custom" for any other explicit parent environ
        self.parent_environment = parent_environment

    def to_dict(self):
        return {
            "parent_environment": self.parent_environment,
            "events": [e.to_dict() for e in self.events],
        }

    def for_variable(self, name):
        return [e for e in self.events if e.variable == name]

    def __iter__(self):
        return iter(self.events)

    def __len__(self):
        return len(self.events)


class EnvTraceObserver(object):
    """Collects events for one Rex execution.

    ``ActionManager`` calls ``begin`` / ``end`` around each variable change and
    ``record_marker`` for ``source()`` / ``command()``; the context
    interpretation sets the attribution with ``set_origin``. The effective
    operation and reasons are derived from what Rex actually did (the action
    it appended and the resulting environ), not from a second implementation of
    its algorithm.
    """

    def __init__(self, parent_environment="current"):
        self.trace = EnvTrace(parent_environment=parent_environment)
        self._origin = "unknown"
        self._phase = None
        self._package = None
        self._before = None

    def set_origin(self, origin, phase, package=None):
        """Attribute subsequent events. `package` is a dict or a resolved
        package variant (its identity is extracted here, only when tracing)."""
        if package is not None and not isinstance(package, dict):
            package = {"name": package.name,
                       "variant": package.qualified_name,
                       "variant_index": getattr(package, "index", None),
                       "uri": package.uri}
        self._origin = origin
        self._phase = phase
        self._package = package

    @staticmethod
    def _state(manager, key):
        environ = manager.environ
        if key in environ:
            value = environ[key]
            return state_dict("empty" if value == "" else "local", value)
        if key in manager.parent_environ:
            return state_dict("inherited", manager.parent_environ[key])
        return state_dict("missing")

    def begin(self, manager, key):
        """Snapshot `key` just before Rex changes it."""
        self._before = self._state(manager, key)

    def end(self, action, manager, key, formatted=None, expanded=None):
        """Record the change Rex just made to `key` (`action` is its Rex
        action class, eg `Prependenv`)."""
        requested = action.__name__.lower()
        before = self._before
        was = before["state"]
        effective = _EFFECTIVE[requested]
        reason = None

        if requested in ("prependenv", "appendenv"):
            if type(manager.actions[-1]).__name__ == "Setenv":
                # first reference: Rex turned it into a set
                effective = "set"
                reason = ("parent_discarded" if was == "inherited"
                          else "first_reference_set")
            elif was == "inherited":
                reason = "parent_inherited"
            elif was == "missing":
                reason = "parent_variable_missing"
        elif effective in ("set", "reset"):
            reason = {"local": "overwrites_local", "empty": "overwrites_local",
                      "inherited": "overwrites_inherited"}.get(was)
        else:
            reason = {"local": "unset_local", "empty": "unset_local",
                      "inherited": "unset_inherited",
                      "missing": "unset_missing"}[was]

        # the output environ never holds parent values
        after = (self._state(manager, key) if key in manager.environ
                 else state_dict("missing"))
        self.record_env(requested, key, formatted, expanded,
                        manager._env_sep(key), before, after,
                        effective_op=effective, reason=reason)

    def _next(self, **kwargs):
        event = EnvTraceEvent(seq=len(self.trace.events), origin=self._origin,
                              phase=self._phase,
                              package=dict(self._package) if self._package else None,
                              **kwargs)
        self.trace.events.append(event)
        return event

    def record_env(self, requested_op, variable, formatted, expanded, separator,
                   before, after, effective_op=None, reason=None):
        operand = None
        if formatted is not None:
            operand = {"formatted": str(formatted), "expanded": str(expanded)}
        return self._next(
            kind="env", requested_op=requested_op, variable=variable,
            operand=operand, separator=separator, before=before, after=after,
            effective_op=effective_op or _EFFECTIVE[requested_op], reason=reason)

    def record_marker(self, requested_op, value):
        return self._next(
            kind="marker", requested_op=requested_op,
            operand={"formatted": str(value), "expanded": str(value)})


def example_trace():
    """Small synthetic trace shared by docs and tests (no real data).

    Two variants (``foo-1.0``, ``bar-2.0``) across three phases:
    ``foo`` prepends to MYPATH in pre_commands (first reference: becomes set and
    discards the parent), ``bar`` appends in commands, ``foo`` overwrites
    MODE and later ``bar`` unsets it in post_commands. Also a PATH addition by
    rez at the end and an opaque ``command()``.
    """
    def pkg(name, ver, idx):
        return {"name": name, "variant": "%s-%s" % (name, ver),
                "variant_index": idx, "uri": "/synthetic/%s/%s/package.py" % (name, ver)}

    foo, bar = pkg("foo", "1.0", 0), pkg("bar", "2.0", None)
    ob = EnvTraceObserver(parent_environment="current")
    sep = ":"

    ob.set_origin("rez_setup", "system setup")
    ob.record_env("setenv", "REZ_USED_VERSION", "3.0.0", "3.0.0", sep,
                  state_dict("missing"), state_dict("local", "3.0.0"))

    ob.set_origin("package_commands", "pre_commands", foo)
    ob.record_env("prependenv", "MYPATH", "{root}/bin", "/synthetic/foo/1.0/bin", sep,
                  state_dict("inherited", "/usr/parent"),
                  state_dict("local", "/synthetic/foo/1.0/bin"),
                  effective_op="set", reason="parent_discarded")

    ob.set_origin("package_commands", "commands", foo)
    ob.record_env("setenv", "MODE", "debug", "debug", sep,
                  state_dict("missing"), state_dict("local", "debug"))
    ob.record_marker("command", "echo hello")

    ob.set_origin("package_commands", "commands", bar)
    ob.record_env("appendenv", "MYPATH", "{root}/lib", "/synthetic/bar/2.0/lib", sep,
                  state_dict("local", "/synthetic/foo/1.0/bin"),
                  state_dict("local", "/synthetic/foo/1.0/bin:/synthetic/bar/2.0/lib"))
    ob.record_env("setenv", "MODE", "release", "release", sep,
                  state_dict("local", "debug"), state_dict("local", "release"),
                  reason="overwrites_local")

    ob.set_origin("package_commands", "post_commands", bar)
    ob.record_env("unsetenv", "MODE", None, None, sep,
                  state_dict("local", "release"), state_dict("missing"),
                  reason="unset_local")

    ob.set_origin("rez_path", "post system setup")
    ob.record_env("appendenv", "PATH", "/synthetic/rez/bin", "/synthetic/rez/bin", sep,
                  state_dict("inherited", "/usr/bin"),
                  state_dict("local", "/synthetic/rez/bin"),
                  effective_op="set", reason="parent_discarded")
    return ob.trace
