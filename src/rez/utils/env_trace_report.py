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

REASON_TEXT = {
    "first_reference_set": "first reference: %(op)s acts as set",
    "parent_discarded": "%(requested)s became set, parent value discarded",
    "parent_inherited": "parent value was inherited before this change",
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


def _redact_event(event, is_sensitive):
    """Redact in place; returns the number of redacted values."""
    count = 0
    if event.get("kind") == "marker":
        operand = event.get("operand")
        if operand and _MARKER_SECRET_RE.search(operand.get("formatted") or ""):
            for key in ("formatted", "expanded"):
                if operand.get(key) is not None:
                    operand[key] = REDACTED
                    count += 1
            event["redacted"] = True
        return count

    if not is_sensitive(event.get("variable") or ""):
        return count

    operand = event.get("operand")
    if operand:
        for key in ("formatted", "expanded"):
            if operand.get(key) is not None:
                operand[key] = REDACTED
                count += 1
    for side in ("before", "after"):
        state = event.get(side)
        if state and state.get("value") is not None:
            state["value"] = REDACTED
            count += 1
    if count:
        event["redacted"] = True
    return count


def build_report(trace, variables=None, package=None, redact_patterns=None,
                 show_setup=False, context_file=None, title=None):
    """Build the filtered and redacted report dict from a trace.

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

    redaction_count = 0
    for ev in kept:
        ev["redacted"] = False
        redaction_count += _redact_event(ev, is_sensitive)

    # variables: final value comes from the whole trace, not the filtered one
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
            if is_sensitive(name) and final.get("value") is not None:
                final["value"] = REDACTED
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
