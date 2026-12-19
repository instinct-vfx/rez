# SPDX-License-Identifier: Apache-2.0
# Copyright Contributors to the Rez Project

"""
Self-contained HTML rendering of an environment trace report.

Consumes only the sanitized ``rez-env-trace-report/1`` dict (see
:mod:`rez.utils.env_trace`). Nothing else is read and nothing is embedded that
is not visibly rendered. The output has no external references; all dynamic
content is HTML-escaped. The document is fully readable without JavaScript
(native ``<details>``); the script only adds search and expand/collapse.
"""

from html import escape as _escape


_CSS = """
:root{--bg:#fff;--fg:#1b1f24;--muted:#57606a;--card:#f6f8fa;--line:#d0d7de;
--accent:#0550ae;--warn:#8a4600;--warnbg:#fff1d6;--bad:#a40e26;--badbg:#ffe0e5;
--ok:#116329;--okbg:#dcf5e3;--neutral:#24292f;--neutralbg:#e6eaef}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;
--muted:#9da7b3;--card:#161b22;--line:#30363d;--accent:#79c0ff;--warn:#ffc46b;
--warnbg:#3d2b0a;--bad:#ff9bab;--badbg:#4a1521;--ok:#7ee787;--okbg:#10331a;
--neutral:#e6edf3;--neutralbg:#2a313a}}
*{box-sizing:border-box}
body{margin:0 auto;max-width:1200px;padding:1rem 1.25rem 3rem;background:var(--bg);
color:var(--fg);font:15px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
h1{font-size:1.5rem;margin:.2rem 0}
h2{font-size:1.2rem;margin:1.6rem 0 .5rem;border-bottom:1px solid var(--line)}
code,.val{font-family:ui-monospace,SFMono-Regular,Consolas,"Liberation Mono",monospace;
font-size:.9em;overflow-wrap:anywhere;word-break:break-word;white-space:pre-wrap}
.banner{border:2px solid var(--warn);background:var(--warnbg);color:var(--warn);
padding:.5rem .8rem;border-radius:6px;font-weight:600;margin:.6rem 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:6px;
padding:.6rem .9rem;margin:.5rem 0}
dl.meta{display:grid;grid-template-columns:max-content 1fr;gap:.15rem 1rem;margin:0}
dl.meta dt{color:var(--muted)}dl.meta dd{margin:0;overflow-wrap:anywhere}
.counts span{display:inline-block;margin:.1rem .8rem .1rem 0}
.badge{display:inline-block;padding:0 .45rem;border:1px solid currentColor;
border-radius:4px;font-size:.72rem;font-weight:700;letter-spacing:.03em;
vertical-align:middle;margin-right:.25rem;white-space:nowrap}
.b-warn{color:var(--warn);background:var(--warnbg)}
.b-bad{color:var(--bad);background:var(--badbg)}
.b-ok{color:var(--ok);background:var(--okbg)}
.b-neutral{color:var(--neutral);background:var(--neutralbg)}
.b-bad::before{content:"\\2716 "}.b-warn::before{content:"\\26A0 "}
.b-ok::before{content:"\\271A "}
.tools{display:flex;gap:.6rem;align-items:center;margin:.6rem 0;flex-wrap:wrap}
.no-js .tools{display:none}
input[type=search]{padding:.3rem .5rem;min-width:18rem;background:var(--bg);
color:var(--fg);border:1px solid var(--line);border-radius:4px}
button{padding:.3rem .7rem;background:var(--card);color:var(--fg);
border:1px solid var(--line);border-radius:4px;cursor:pointer}
ol.timeline{list-style:none;margin:0;padding:0}
li.ev,li.gap,li.opaque{border:1px solid var(--line);border-left-width:5px;
border-radius:6px;margin:.4rem 0;padding:.3rem .6rem;background:var(--bg)}
li.ev.is-bad{border-left-color:var(--bad)}li.ev.is-warn{border-left-color:var(--warn)}
li.ev.is-ok{border-left-color:var(--ok)}
li.gap{border-style:dashed;color:var(--muted);font-style:italic}
li.opaque{border-style:dotted;background:var(--card)}
summary{cursor:pointer;display:flex;flex-wrap:wrap;gap:.2rem .7rem;
align-items:baseline}
.seq{font-weight:700;color:var(--muted);min-width:3.5rem}
.var{font-weight:700}.pkg{color:var(--accent)}
.ops{color:var(--muted)}
.reason{display:block;margin:.2rem 0;color:var(--muted)}
.cmp{display:grid;grid-template-columns:repeat(auto-fit,minmax(18rem,1fr));
gap:.6rem;margin:.4rem 0}
.cmp h4{margin:0 0 .2rem;font-size:.85rem;color:var(--muted)}
ul.entries{margin:.2rem 0;padding-left:1.4rem}
ul.entries li{margin:0;overflow-wrap:anywhere;word-break:break-word}
.empty{font-style:italic;color:var(--muted)}
table{border-collapse:collapse;width:100%}
th,td{border:1px solid var(--line);padding:.3rem .5rem;text-align:left;
vertical-align:top;overflow-wrap:anywhere}
.hidden-by-filter{display:none!important}
.letters a{margin:0 .35rem 0 .1rem}
details.vgroup{margin:.5rem 0}details.vgroup>summary{cursor:pointer;font-size:1.05rem;
padding:.2rem 0}
details.vvar{border:1px solid var(--line);border-radius:6px;margin:.3rem 0;
padding:.2rem .6rem;background:var(--bg)}
table.acts{margin:.4rem 0;font-size:.92em}
@media print{body{max-width:none;color:#000;background:#fff}.tools{display:none}
li.ev,li.gap,li.opaque,tr{break-inside:avoid}
details>*:not(summary){display:block}}
"""

_JS = """
(function(){
var root=document.documentElement;root.className=root.className.replace('no-js','').trim();
var q=document.getElementById('filter');
var rows=[].slice.call(document.querySelectorAll('[data-filterable]'));
function apply(){var t=q.value.toLowerCase().trim();
rows.forEach(function(r){var n=r.querySelectorAll('.var,.pkg');var s='';
for(var i=0;i<n.length;i++){s+=n[i].textContent.toLowerCase()+' ';}
r.classList.toggle('hidden-by-filter',t!==''&&s.indexOf(t)<0);});}
q.addEventListener('input',apply);
function all(o){[].forEach.call(document.querySelectorAll('li.ev details'),
function(d){d.open=o;});}
document.getElementById('expand').addEventListener('click',function(){all(true);});
document.getElementById('collapse').addEventListener('click',function(){all(false);});
window.addEventListener('beforeprint',function(){all(true);});
var vq=document.getElementById('vfilter');
var vvars=[].slice.call(document.querySelectorAll('details.vvar'));
var vgroups=[].slice.call(document.querySelectorAll('details.vgroup'));
vq.addEventListener('input',function(){var t=vq.value.toLowerCase().trim();
vvars.forEach(function(v){var hit=t===''||v.getAttribute('data-search').indexOf(t)>=0;
v.classList.toggle('hidden-by-filter',!hit);if(t!==''&&hit){v.open=true;}});
vgroups.forEach(function(g){var any=g.querySelector('details.vvar:not(.hidden-by-filter)');
g.classList.toggle('hidden-by-filter',!any);});});
function vall(o){vvars.forEach(function(d){d.open=o;});}
document.getElementById('vexpand').addEventListener('click',function(){vall(true);});
document.getElementById('vcollapse').addEventListener('click',function(){vall(false);});
window.addEventListener('hashchange',function(){var h=document.getElementById(location.hash.slice(1));
while(h){if(h.tagName==='DETAILS'){h.open=true;}h=h.parentElement;}});
})();
"""

_CSP = ("default-src 'none'; style-src 'unsafe-inline'; "
        "script-src 'unsafe-inline'; img-src 'none'; connect-src 'none'; "
        "base-uri 'none'; form-action 'none'")

_ORIGIN_LABELS = {
    "rez_setup": "rez (setup)",
    "package_metadata": "rez (package metadata)",
    "package_commands": "package code",
    "ephemeral": "rez (ephemeral)",
    "suite_paths": "rez (suite paths)",
    "system_paths": "rez (system paths)",
    "rez_path": "rez (rez path)",
    "unknown": "unknown",
}


def _e(value):
    return _escape("" if value is None else str(value), quote=True)


def _badge(text, cls):
    return '<span class="badge b-%s">%s</span>' % (cls, _e(text))


def _event_badges(ev):
    """Return ([(text, cls)], severity) conveying effect as text, not only colour."""
    badges = []
    reason = ev.get("reason")
    eff = ev.get("effective_op")
    before = (ev.get("before") or {}).get("state")
    after = (ev.get("after") or {}).get("state")

    if reason in ("overwrites_local", "overwrites_inherited"):
        badges.append(("OVERWRITE", "warn"))
    if reason in ("parent_discarded", "overwrites_inherited"):
        badges.append(("PARENT DISCARDED", "bad"))
    if reason == "first_reference_set":
        badges.append(("FIRST REFERENCE (ACTS AS SET)", "neutral"))
    if reason == "parent_inherited":
        badges.append(("PARENT INHERITED", "neutral"))
    if reason == "parent_variable_missing":
        badges.append(("PARENT VARIABLE MISSING (TREATED AS EMPTY)", "neutral"))
    if eff == "unset":
        badges.append(("UNSET", "bad"))
    elif eff == "reset":
        badges.append(("RESET", "warn"))
    if reason == "unset_inherited":
        badges.append(("PARENT-ONLY VALUE", "neutral"))
    if reason == "unset_missing":
        badges.append(("NOTHING TO UNSET", "neutral"))
    if (before == "missing" and after not in (None, "missing")
            and eff != "unset"):
        badges.append(("BECAME SET", "ok"))
    if eff in ("set", "prepend", "append") and not badges:
        badges.append((eff.upper(), "neutral"))
    return badges


def _severity(badges):
    classes = [c for _, c in badges]
    for sev in ("bad", "warn", "ok"):
        if sev in classes:
            return sev
    return ""


def _value_html(value, separator):
    if value is None:
        return '<span class="empty">(no value)</span>'
    if value == "":
        return '<span class="empty">(empty string)</span>'
    if separator and separator in value:
        parts = []
        for entry in value.split(separator):
            if entry == "":
                parts.append('<li><span class="empty">(empty entry)</span></li>')
            else:
                parts.append('<li><code>%s</code></li>' % _e(entry))
        return ('<ul class="entries" title="entries split on separator">%s</ul>'
                % "".join(parts))
    return '<code class="val">%s</code>' % _e(value)


def _state_block(title, st, separator):
    st = st or {}
    state = st.get("state")
    value = st.get("value")
    label = _e(state) if state else "unknown"
    if state in ("missing", None) and value is None:
        body = '<span class="empty">(variable not set)</span>'
    else:
        body = _value_html(value, separator)
    return ('<div><h4>%s <span class="badge b-neutral">%s</span></h4>%s</div>'
            % (_e(title), label.upper(), body))


def _package_label(pkg):
    if not pkg:
        return ""
    return pkg.get("variant") or pkg.get("name") or ""


def _render_event(ev):
    seq = ev.get("seq")
    if ev.get("kind") == "marker":
        op = ev.get("requested_op")
        operand = ev.get("operand") or {}
        pkg = _package_label(ev.get("package"))
        return (
            '<li class="opaque" id="e%s" data-filterable>'
            '<span class="seq">#%s</span> %s '
            '<span class="phase">%s</span> %s '
            '<span class="ops">%s(...) is opaque: rez cannot know what it '
            'changes; it is NOT applied as a variable effect.</span> '
            '<code>%s</code></li>' % (
                _e(seq), _e(seq), _badge("OPAQUE %s" % str(op).upper(), "neutral"),
                _e(ev.get("phase")),
                ('<span class="pkg">%s</span>' % _e(pkg)) if pkg else "",
                _e(op), _e(operand.get("formatted"))))

    sep = ev.get("separator")
    operand = ev.get("operand")
    badges = _event_badges(ev)
    sev = _severity(badges)
    pkg = ev.get("package")
    pkg_label = _package_label(pkg)
    origin = ev.get("origin")
    req, eff = ev.get("requested_op"), ev.get("effective_op")
    ops = _e(req)
    if eff and eff != req:
        ops += " &rarr; effective: <strong>%s</strong>" % _e(eff)
    else:
        ops += " (effective: %s)" % _e(eff)

    parts = [
        '<li class="ev%s" id="e%s" data-filterable>' % (
            (" is-" + sev) if sev else "", _e(seq)),
        '<details><summary>',
        '<span class="seq">#%s</span>' % _e(seq),
        '<span class="phase badge b-neutral">%s</span>' % _e(ev.get("phase")),
        ''.join(_badge(t, c) for t, c in badges),
        '<span class="pkg">%s</span>' % _e(pkg_label) if pkg_label else
        '<span class="pkg"></span>',
        '<span class="origin">[%s]</span>' % _e(
            _ORIGIN_LABELS.get(origin, origin)),
        '<span class="var">%s</span>' % _e(ev.get("variable")),
        '<span class="ops">%s</span>' % ops,
        '</summary>',
    ]
    if ev.get("reason"):
        parts.append('<span class="reason">Reason: %s</span>'
                     % _e(str(ev["reason"]).replace("_", " ")))
    if ev.get("redacted"):
        parts.append('<span class="reason">%s values redacted</span>'
                     % _badge("REDACTED", "warn"))
    if operand is not None:
        parts.append(
            '<div class="card"><div>Operand (formatted): <code>%s</code></div>'
            '<div>Operand (expanded): <code>%s</code></div></div>' % (
                _e(operand.get("formatted")), _e(operand.get("expanded"))))
    if pkg and pkg.get("uri"):
        parts.append('<div class="reason">Package: %s</div>' % _e(pkg["uri"]))
    parts.append('<div class="reason">Separator: <code>%s</code></div>'
                 % (_e(repr(sep)) if sep is not None else "n/a"))
    parts.append('<div class="cmp">%s%s</div>' % (
        _state_block("Before", ev.get("before"), sep),
        _state_block("After", ev.get("after"), sep)))
    parts.append('</details></li>')
    return "".join(parts)


def _render_gap(gap):
    return ('<li class="gap">%s events omitted (%s)</li>'
            % (_e(gap.get("count")), _e(gap.get("reason"))))


def _timeline(report):
    items = []
    for i, ev in enumerate(report.get("events") or []):
        items.append(((ev.get("seq") if isinstance(ev.get("seq"), int) else i,
                       1), _render_event(ev)))
    for gap in report.get("omitted") or []:
        after = gap.get("after_seq")
        key = (-1, 0) if after is None else (after, 2)
        items.append((key, _render_gap(gap)))
    items.sort(key=lambda x: x[0])
    return [html for _, html in items]


def _render_header(report):
    meta = report.get("meta") or {}
    summary = report.get("summary") or {}
    filters = meta.get("filters") or {}
    red = meta.get("redaction") or {}
    patterns = red.get("patterns") or []
    fvars = filters.get("variables") or []
    fpkg = filters.get("package")
    if isinstance(fpkg, (list, tuple)):
        fpkg = ", ".join(str(p) for p in fpkg)
    parent = meta.get("parent_environment")
    parent_txt = {
        "empty": "empty (no parent environment)",
        "current": "current (parent values may be inherited)",
        "custom": "custom (explicitly supplied parent environment)",
    }.get(parent, parent or "unknown")

    rows = [
        ("Source", meta.get("source_label") or "(not given)"),
        ("Context file", meta.get("context_file") or "(none)"),
        ("Parent environment", parent_txt),
        ("Variable filter", ", ".join(map(str, fvars)) if fvars else "(none)"),
        ("Package filter", fpkg or "(none)"),
        ("Redaction patterns", ", ".join(map(str, patterns)) or "(none)"),
        ("Redacted values", red.get("count", 0)),
    ]
    dl = "".join("<dt>%s</dt><dd>%s</dd>" % (_e(k), _e(v)) for k, v in rows)
    notes = "".join("<li>%s</li>" % _e(n) for n in meta.get("notes") or [])
    counts = (
        '<div class="counts">'
        '<span><strong>%s</strong> shown</span>'
        '<span><strong>%s</strong> omitted</span>'
        '<span><strong>%s</strong> opaque</span>'
        '<span><strong>%s</strong> total</span>'
        '<span><strong>%s</strong> variables changed</span></div>' % (
            _e(summary.get("shown_events", 0)),
            _e(summary.get("omitted_events", 0)),
            _e(summary.get("opaque_events", 0)),
            _e(summary.get("total_events", 0)),
            _e(summary.get("variables_changed", 0))))
    phases = summary.get("phases") or []
    phase_txt = ("<div>Phases: %s</div>" % _e(", ".join(map(str, phases)))
                 if phases else "")
    return (
        '<h1>%s</h1>'
        '<div class="banner">Re-interpretation of a resolved context, not a '
        'capture of a live shell. Values reflect what rez would compute, '
        'not what any running process has.</div>'
        '<div class="card"><dl class="meta">%s</dl>%s</div>'
        '<div class="card">%s%s</div>' % (
            _e(meta.get("title") or "Environment trace"), dl,
            ('<ul>%s</ul>' % notes) if notes else "", counts, phase_txt))


def _var_groups(report):
    """Visible env events grouped by variable, alphabetical, in sequence order."""
    by_var = {}
    for ev in report.get("events") or []:
        if ev.get("kind") == "marker" or not ev.get("variable"):
            continue
        by_var.setdefault(ev["variable"], []).append(ev)
    for evs in by_var.values():
        evs.sort(key=lambda e: e.get("seq") if isinstance(e.get("seq"), int) else 0)
    names = sorted(by_var, key=lambda n: (n.lower(), n))
    return names, by_var


def _letter(name):
    c = name[:1].upper()
    return c if c.isalpha() and c.isascii() else "#"


def _var_ids(names):
    return dict((n, "var-%d" % i) for i, n in enumerate(names))


def _action_value(ev):
    eff = ev.get("effective_op")
    operand = ev.get("operand")
    if eff == "unset" or operand is None:
        return '<span class="empty">(unset)</span>'
    exp, fmt = operand.get("expanded"), operand.get("formatted")
    if exp == "":
        out = '<span class="empty">(empty string)</span>'
    else:
        out = '<code>%s</code>' % _e(exp)
    if fmt is not None and fmt != exp:
        out += ' <span class="ops">from <code>%s</code></span>' % _e(fmt)
    return out


def _render_actions(report, ids, names, by_var):
    if not names:
        return '<p class="empty">No variable actions to show.</p>'
    finals = dict((v.get("name"), v.get("final") or {})
                  for v in report.get("variables") or [])
    groups = {}
    for n in names:
        groups.setdefault(_letter(n), []).append(n)
    letters = sorted(groups, key=lambda c: (c == "#", c))
    index = " ".join('<a href="#grp-%s">%s</a>(%d)' % (
        "other" if c == "#" else c, _e(c), len(groups[c])) for c in letters)
    out = ['<p class="letters">Jump to: %s</p>' % index]
    for c in letters:
        out.append('<details class="vgroup" id="grp-%s" open><summary>'
                   '<strong>%s</strong> &mdash; %d variable(s)</summary>' % (
                       "other" if c == "#" else _e(c), _e(c), len(groups[c])))
        for n in groups[c]:
            evs = by_var[n]
            seen = {}
            for ev in evs:
                eff = ev.get("effective_op") or ev.get("requested_op")
                seen[eff] = seen.get(eff, 0) + 1
            counts = ", ".join("%s&times;%d" % (_e(k), v) for k, v in seen.items())
            final = finals.get(n) or {}
            ends = ""
            if final.get("state") == "missing":
                ends = _badge("ENDS UNSET", "bad")
            elif final.get("state") == "empty":
                ends = _badge("ENDS EMPTY", "neutral")
            pkgs = " ".join(sorted(set(
                _package_label(e.get("package")) for e in evs
                if e.get("package"))))
            out.append(
                '<details class="vvar" id="%s" data-search="%s">'
                '<summary><span class="var">%s</span> %s '
                '<span class="ops">%d action(s): %s</span></summary>'
                '<table class="acts"><thead><tr><th>Seq</th><th>Phase</th>'
                '<th>Package / origin</th><th>Operation</th>'
                '<th>Value written</th></tr></thead><tbody>' % (
                    ids[n], _e((n + " " + pkgs).lower()), _e(n), ends,
                    len(evs), counts))
            for ev in evs:
                req, eff = ev.get("requested_op"), ev.get("effective_op")
                op = _e(req)
                if eff and eff != req:
                    op += " &rarr; <strong>%s</strong>" % _e(eff)
                badges = "".join(_badge(t, c) for t, c in _event_badges(ev)
                                 if t in ("UNSET", "RESET", "OVERWRITE",
                                          "PARENT DISCARDED"))
                pkg = _package_label(ev.get("package"))
                origin = _ORIGIN_LABELS.get(ev.get("origin"), ev.get("origin"))
                out.append(
                    '<tr><td><a href="#e%s">#%s</a></td><td>%s</td>'
                    '<td>%s<span class="ops">[%s]</span></td>'
                    '<td>%s %s</td><td>%s</td></tr>' % (
                        _e(ev.get("seq")), _e(ev.get("seq")),
                        _e(ev.get("phase")),
                        ('<span class="pkg">%s</span> ' % _e(pkg)) if pkg else "",
                        _e(origin), op, badges, _action_value(ev)))
            out.append('</tbody></table></details>')
        out.append('</details>')
    return "".join(out)


def _render_variables(report, ids=None):
    variables = report.get("variables") or []
    if not variables:
        return '<p class="empty">No variables.</p>'
    ids = ids or {}
    rows = []
    for v in variables:
        sep = v.get("separator")
        final = v.get("final") or {}
        name = v.get("name")
        label = ('<a href="#%s"><code>%s</code></a>' % (ids[name], _e(name))
                 if name in ids else '<code>%s</code>' % _e(name))
        rows.append(
            '<tr><td>%s</td><td><code>%s</code></td><td>%s</td>'
            '<td>%s %s</td></tr>' % (
                label,
                _e(repr(sep)) if sep is not None else "n/a",
                _e(v.get("event_count")),
                _badge((final.get("state") or "unknown").upper(), "neutral"),
                _value_html(final.get("value"), sep)
                if final.get("state") not in ("missing", None)
                else '<span class="empty">(variable not set)</span>'))
    return ('<table><thead><tr><th>Variable</th><th>Separator</th>'
            '<th>Events</th><th>Final value</th></tr></thead><tbody>%s'
            '</tbody></table>' % "".join(rows))


def render_html(report):
    """Render a sanitized ``rez-env-trace-report/1`` dict to one HTML string."""
    report = report or {}
    meta = report.get("meta") or {}
    title = meta.get("title") or "Environment trace"
    timeline = _timeline(report)
    names, by_var = _var_groups(report)
    ids = _var_ids(names)
    if timeline:
        tl = '<ol class="timeline">%s</ol>' % "".join(timeline)
    else:
        tl = '<p class="empty">No events to show.</p>'

    return (
        '<!DOCTYPE html>\n<html lang="en" class="no-js"><head>'
        '<meta charset="utf-8">'
        '<meta http-equiv="Content-Security-Policy" content="%s">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta name="color-scheme" content="light dark">'
        '<title>%s</title><style>%s</style></head><body>\n'
        '%s\n'
        '<h2>Variables</h2>%s\n'
        '<h2 id="by-variable">Actions by variable</h2>'
        '<p class="ops">Every visible write per variable, in sequence order. '
        'Sequence numbers link to the full timeline event. Opaque '
        'command()/source() markers appear on the timeline only.</p>'
        '<div class="tools"><input type="search" id="vfilter" '
        'placeholder="Filter variables by name or package" '
        'aria-label="Filter variables by name or package">'
        '<button type="button" id="vexpand">Expand all variables</button>'
        '<button type="button" id="vcollapse">Collapse all variables</button>'
        '</div>\n%s\n'
        '<h2>Timeline</h2>'
        '<div class="tools"><input type="search" id="filter" '
        'placeholder="Filter by package or variable" '
        'aria-label="Filter by package or variable">'
        '<button type="button" id="expand">Expand all</button>'
        '<button type="button" id="collapse">Collapse all</button></div>\n'
        '%s\n<script>%s</script></body></html>\n' % (
            _CSP, _e(title), _CSS, _render_header(report),
            _render_variables(report, ids),
            _render_actions(report, ids, names, by_var), tl, _JS))
