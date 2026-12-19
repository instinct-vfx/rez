# SPDX-License-Identifier: Apache-2.0
# Copyright Contributors to the Rez Project

"""
Filtered, redacted report built from an :class:`rez.utils.env_trace.EnvTrace`.

``build_report`` produces the single dict (schema ``rez-env-trace-report/1``,
see :mod:`rez.utils.env_trace`) that text, JSON and HTML output are all
rendered from. Redaction happens while building, so no formatter can leak a
sensitive value. Everything here is pure: no I/O.
"""
import copy
import fnmatch
import json
import re

SCHEMA = "rez-env-trace-report/1"
REDACTED = "<redacted>"

DEFAULT_REDACT_PATTERNS = (
    "*TOKEN*", "*SECRET*", "*PASSWORD*", "*PASSWD*", "*KEY*", "*CREDENTIAL*",
    "*AUTH*",
)

# origins that are rez bookkeeping, hidden from the default overview
SETUP_ORIGINS = ("rez_setup", "package_metadata")

_MARKER_SECRET_RE = re.compile(r"(?i)(token|secret|password|passwd|credential|apikey|api_key)=?")

# References to other variables inside a formatted operand: $NAME, ${NAME},
# %NAME%, env.NAME. Heuristic, see "Limits" in `build_report`.
_REF_RE = re.compile(
    r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?|%([A-Za-z_][A-Za-z0-9_]*)%|\benv\.([A-Za-z_][A-Za-z0-9_]*)")

# Known secret values shorter than this are not searched for inside other values
# (they would redact unrelated text).
_MIN_SECRET_LEN = 4

REASON_TEXT = {
    "first_reference_set": "first reference: %(op)s acts as set",
    "parent_discarded": "%(requested)s became set, parent value discarded",
    "parent_inherited": "parent value was inherited before this change",
    "parent_variable_missing": "parent variable absent from the parent environment; treated as empty",
    "overwrites_local": "overwrites earlier value",
    "overwrites_inherited": "overwrites parent value (parent discarded)",
    "unset_local": "unset (removed value set earlier)",
    "unset_inherited": "unset (parent value only, nothing in output)",
    "unset_missing": "unset (variable did not exist)",
}


def _pattern_matcher(patterns):
    regexes = []
    for pat in patterns:
        if not any(c in pat for c in "*?["):
            pat = "*%s*" % pat
        regexes.append(re.compile(fnmatch.translate(pat), re.IGNORECASE))

    def match(name):
        return any(r.match(name) for r in regexes)
    return match


def _package_matches(event, package):
    pkg = event.get("package")
    if not pkg:
        return False
    return package in (pkg.get("name"), pkg.get("variant"))


def _refs(text):
    names = set()
    for m in _REF_RE.finditer(text or ""):
        names.add(next(g for g in m.groups() if g))
    return names


def _redact_events(events, is_sensitive):
    """Redact all events in place, in execution order, before any filtering.

    Besides variables sensitive by name, redaction follows derived values:

    - a variable set/prepended/appended from an operand that references a
      sensitive (or already derived) variable becomes *derived*; all its
      before/after/final values are redacted until it is set again from clean
      input or unset, and the expanded operand of that event is redacted;
    - values seen for sensitive variables (including inherited parent values)
      are also searched for, as substrings, in every other value and in opaque
      command()/source() operands.

    Returns the number of redacted values per event.
    """
    secrets = set()
    for ev in events:
        if ev["kind"] == "env" and is_sensitive(ev["variable"] or ""):
            for src in (ev.get("operand") or {}).get("expanded"), \
                    (ev.get("before") or {}).get("value"), \
                    (ev.get("after") or {}).get("value"):
                if src and len(src) >= _MIN_SECRET_LEN:
                    secrets.add(src)
    # longest first so overlapping secrets redact fully
    secrets = sorted(secrets, key=len, reverse=True)

    def scrub(text):
        if not text:
            return text, 0
        n = 0
        for s in secrets:
            if s in text:
                text = text.replace(s, REDACTED)
                n += 1
        return text, n

    derived = set()
    counts = []
    for ev in events:
        count = 0
        operand = ev.get("operand")

        if ev["kind"] == "marker":
            text = operand.get("formatted") or ""
            text, n = scrub(text)
            if _MARKER_SECRET_RE.search(text):
                text, n = REDACTED, n + 1
            if n:
                operand["formatted"] = operand["expanded"] = text
                ev["redacted"] = True
            counts.append(n)
            continue

        name = ev["variable"] or ""
        sensitive = is_sensitive(name)
        op = ev["requested_op"]
        before_derived = name in derived
        tainted_operand = False
        if operand is not None and not sensitive:
            refs = _refs(operand.get("formatted"))
            tainted_operand = any(is_sensitive(r) or r in derived for r in refs)

        if sensitive:
            after_derived = True
        elif op == "unsetenv":
            after_derived = False
        elif op in ("setenv", "resetenv"):
            after_derived = tainted_operand
        else:
            after_derived = before_derived or tainted_operand
        if after_derived and not sensitive:
            derived.add(name)
        else:
            derived.discard(name)

        def hide(container, key, whole):
            nonlocal count
            if not container or container.get(key) is None:
                return
            value = container[key]
            if whole:
                container[key] = REDACTED
                count += 1
            else:
                new, n = scrub(value)
                if n:
                    container[key] = new
                    count += 1

        for key in ("formatted", "expanded"):
            # the formatted operand only holds references, never expanded values
            hide(operand, key, sensitive or (tainted_operand and key == "expanded"))
        hide(ev.get("before"), "value", sensitive or before_derived)
        hide(ev.get("after"), "value", sensitive or after_derived)
        if count:
            ev["redacted"] = True
        counts.append(count)
    return counts


def build_report(trace, variables=None, package=None, redact_patterns=None,
                 show_setup=False, context_file=None, title=None):
    """Build the filtered and redacted report dict from a trace.

    Redaction is computed over the whole trace *before* filtering, so a filtered
    view of a derived variable cannot expose a sensitive value.

    Limits: redaction is heuristic. It matches variable *names* against
    patterns, follows references (``$X``, ``${X}``, ``%X%``, ``env.X``) in
    operands, and searches for known secret values (4+ characters) inside other
    values. It cannot detect secrets that are transformed, split, or computed
    by package code, secrets in variables with innocuous names, or secrets
    inside command()/source() operands that are not recognisable. Treat reports
    as potentially sensitive.

    Args:
        trace (EnvTrace): Trace to report on.
        variables (list of str): Only report these variables (exact names).
            Every rez contribution to them is included.
        package (str): Only report events of this package name or variant
            qualified name.
        redact_patterns (list of str): Extra variable name patterns (glob or
            case-insensitive substring) whose values are redacted, in addition
            to the defaults.
        show_setup (bool): Show routine rez setup/package metadata events in
            the overview.
        context_file (str): Context file the trace was made from, if any.
        title (str): Report title.

    Returns:
        dict: See :mod:`rez.utils.env_trace`.
    """
    variables = list(variables) if variables else []
    patterns = list(DEFAULT_REDACT_PATTERNS) + list(redact_patterns or [])
    is_sensitive = _pattern_matcher(patterns)
    wanted = set(variables)

    all_events = [copy.deepcopy(e.to_dict()) for e in trace.events]
    total = len(all_events)
    for ev in all_events:
        ev["redacted"] = False
    event_counts = _redact_events(all_events, is_sensitive)
    counts_by_seq = {ev["seq"]: n for ev, n in zip(all_events, event_counts)}

    kept = []
    gaps = []  # (index, reason)
    for ev in all_events:
        reason = None
        if wanted:
            if ev["kind"] == "marker" or ev["variable"] not in wanted:
                reason = "variable filter"
        elif ev["origin"] in SETUP_ORIGINS and not show_setup:
            reason = "rez setup events hidden"
        if reason is None and package and not _package_matches(ev, package):
            reason = "package filter"
        if reason is None:
            kept.append(ev)
        gaps.append(reason)

    omitted = []
    run = None
    last_kept_seq = None
    for ev, reason in zip(all_events, gaps):
        if reason is None:
            if run:
                omitted.append(run)
                run = None
            last_kept_seq = ev["seq"]
        else:
            if run is None:
                run = {"after_seq": last_kept_seq, "count": 0, "reasons": []}
            run["count"] += 1
            if reason not in run["reasons"]:
                run["reasons"].append(reason)
    if run:
        omitted.append(run)
    for gap in omitted:
        gap["reason"] = ", ".join(gap.pop("reasons"))

    redaction_count = sum(counts_by_seq[ev["seq"]] for ev in kept)

    # variables: final value comes from the whole (already redacted) trace
    last_by_var = {}
    for ev in all_events:
        if ev["kind"] == "env" and ev["variable"]:
            last_by_var[ev["variable"]] = ev
    var_infos = {}
    order = []
    for ev in kept:
        name = ev["variable"]
        if ev["kind"] != "env" or not name:
            continue
        if name not in var_infos:
            last = last_by_var[name]
            final = dict(last["after"]) if last.get("after") else {"state": "missing", "value": None}
            if REDACTED in (final.get("value") or ""):
                redaction_count += 1
            var_infos[name] = {"name": name, "separator": ev.get("separator"),
                               "event_count": 0, "final": final}
            order.append(name)
        var_infos[name]["event_count"] += 1

    phases = []
    for ev in kept:
        if ev["phase"] not in phases:
            phases.append(ev["phase"])

    parent = trace.parent_environment
    notes = [
        "This is a re-interpretation of a saved or current resolved context "
        "(same interpretation as ResolvedContext.get_environ), not a capture "
        "of the original shell.",
        ("The parent environment is empty (--no-env)." if parent == "empty"
         else "A custom parent environment was supplied." if parent == "custom"
         else "The parent environment is the current environment."),
    ]
    if wanted:
        notes.append("Showing only variable(s): %s." % ", ".join(variables))
    elif not show_setup:
        notes.append("Routine rez setup events are hidden (use --show-setup).")

    return {
        "schema": SCHEMA,
        "meta": {
            "title": title or "Environment variable trace",
            "source_label": context_file or "current context",
            "context_file": context_file,
            "parent_environment": parent,
            "filters": {"variables": variables, "package": package},
            "redaction": {"patterns": patterns, "count": redaction_count},
            "notes": notes,
        },
        "summary": {
            "total_events": total,
            "shown_events": len(kept),
            "omitted_events": total - len(kept),
            "opaque_events": sum(1 for e in all_events if e["kind"] == "marker"),
            "variables_changed": len(order),
            "phases": phases,
        },
        "events": kept,
        "omitted": omitted,
        "variables": [var_infos[n] for n in order],
    }


def _value_lines(state, separator, indent):
    if not state:
        return [indent + "(unknown)"]
    st, value = state.get("state"), state.get("value")
    if value is None:
        return [indent + "<%s>" % st]
    if separator and value != REDACTED and separator in value:
        parts = value.split(separator)
    else:
        parts = [value]
    lines = [indent + "<%s>" % st]
    lines.extend("%s  %s" % (indent, p) for p in parts)
    return lines


def _reason_text(event):
    reason = event.get("reason")
    if not reason:
        return None
    template = REASON_TEXT.get(reason, reason)
    return template % {"op": event.get("effective_op"),
                       "requested": (event.get("requested_op") or "").replace("env", "")}


def _op_label(event):
    req = event.get("requested_op") or ""
    eff = event.get("effective_op")
    short = req[:-3] if req.endswith("env") else req
    if eff and eff != short:
        return "%s->%s" % (short, eff)
    return short or eff or "?"


def format_text(report, detail=False):
    """Render the report as plain text (compact timeline, or detail mode)."""
    meta, summary = report["meta"], report["summary"]
    lines = [meta["title"], "Source: %s" % meta["source_label"]]
    lines.extend("Note: %s" % n for n in meta["notes"])
    lines.append("%d of %d events shown, %d opaque, %d variables, %d value(s) redacted"
                 % (summary["shown_events"], summary["total_events"],
                    summary["opaque_events"], summary["variables_changed"],
                    meta["redaction"]["count"]))
    lines.append("")

    gaps = {g["after_seq"]: g for g in report["omitted"]}

    def gap_line(gap):
        return "... %d events omitted (%s) ..." % (gap["count"], gap["reason"])

    if None in gaps:
        lines.append(gap_line(gaps[None]))
    for ev in report["events"]:
        if ev["kind"] == "marker":
            lines.append("#%-4d %-18s %-14s [opaque] %s: %s" % (
                ev["seq"], ev["phase"], _pkg_label(ev), ev["requested_op"],
                (ev.get("operand") or {}).get("formatted")))
        else:
            operand = ev.get("operand")
            text = ""
            if operand:
                text = operand["expanded"]
                if operand["formatted"] != operand["expanded"]:
                    text += "  (%s)" % operand["formatted"]
            lines.append("#%-4d %-18s %-14s %-16s %s %s" % (
                ev["seq"], ev["phase"], _pkg_label(ev), _op_label(ev),
                ev["variable"], text))
            if detail:
                sep = ev.get("separator")
                lines.append("      before:")
                lines.extend(_value_lines(ev.get("before"), sep, "        "))
                lines.append("      after:")
                lines.extend(_value_lines(ev.get("after"), sep, "        "))
                why = _reason_text(ev)
                if why:
                    lines.append("      reason: %s" % why)
            else:
                why = _reason_text(ev)
                if why:
                    lines[-1] += "  [%s]" % why
        if ev["seq"] in gaps:
            lines.append(gap_line(gaps[ev["seq"]]))

    if report["variables"]:
        lines.append("")
        lines.append("Final values:")
        for var in report["variables"]:
            lines.append("  %s (%d events)" % (var["name"], var["event_count"]))
            lines.extend(_value_lines(var["final"], var.get("separator"), "    "))
    return "\n".join(lines) + "\n"


def _pkg_label(event):
    pkg = event.get("package")
    return (pkg.get("variant") or pkg.get("name")) if pkg else "-"


def format_json(report):
    """Serialize the report to JSON."""
    return json.dumps(report, sort_keys=False, indent=2, ensure_ascii=False)
