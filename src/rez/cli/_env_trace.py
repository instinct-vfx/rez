# SPDX-License-Identifier: Apache-2.0
# Copyright Contributors to the Rez Project


"""
`rez context --trace-env` argument registration and dispatch.

Reporting modules are imported lazily, only when a trace is actually run.
"""
import sys

TRACE_FORMATS = ("text", "json", "html")


def add_trace_arguments(parser):
    parser.add_argument(
        "--trace-env", dest="trace_env", action="store_true",
        help="trace which package changed which environment variable, and "
        "when. This re-interprets the context; it is not a capture of the "
        "original shell. Values of sensitive variables are redacted.")
    parser.add_argument(
        "--var", dest="trace_vars", action="append", metavar="NAME",
        help="with --trace-env, only trace this variable (repeatable)")
    parser.add_argument(
        "--package", dest="trace_package", metavar="PKG",
        help="with --trace-env, only show events of this package (name or "
        "variant, eg 'foo' or 'foo-1.0')")
    parser.add_argument(
        "--trace-format", dest="trace_format", choices=TRACE_FORMATS,
        help="with --trace-env, the report format (default: text). "
        "--format text|json|html is also accepted")
    parser.add_argument(
        "-o", "--output", dest="trace_output", metavar="FILE",
        help="with --trace-env, write the report to FILE instead of stdout")
    parser.add_argument(
        "--redact", dest="trace_redact", action="append", metavar="PATTERN",
        help="with --trace-env, also redact the values of variables whose "
        "name matches PATTERN (glob or substring, case-insensitive; "
        "repeatable)")
    parser.add_argument(
        "--show-setup", dest="show_setup", action="store_true",
        help="with --trace-env, also show routine rez setup events")


def check_format(opts, parser):
    """Resolve the omitted --format, and reject formats invalid for the mode.

    Omitted means text for a trace, the system shell for normal output. An
    explicit --format (even the system shell name) must be valid for the mode.
    """
    if opts.trace_env:
        if opts.format is not None and opts.format not in TRACE_FORMATS:
            parser.error(
                "argument -f/--format: with --trace-env, invalid choice: %r "
                "(choose from %s)" % (opts.format, ", ".join(TRACE_FORMATS)))
    elif opts.format is None:
        from rez.system import system
        opts.format = system.shell
    elif opts.format in ("text", "html"):
        parser.error("argument -f/--format: invalid choice: %r" % opts.format)


def run_trace(opts, rc, rxt_file, parent_env):
    from rez.utils.env_trace_report import build_report, format_text, format_json

    fmt = opts.trace_format or opts.format or "text"

    trace = rc.get_environ_trace(parent_environ=parent_env)
    context_file = None if rxt_file == '-' else rxt_file
    report = build_report(
        trace,
        variables=opts.trace_vars,
        package=opts.trace_package,
        redact_patterns=opts.trace_redact,
        show_setup=opts.show_setup,
        context_file=context_file)

    if fmt == "json":
        out = format_json(report)
    elif fmt == "html":
        from rez.utils.env_trace_html import render_html
        out = render_html(report)
    else:
        out = format_text(report, detail=bool(opts.trace_vars))

    if opts.trace_output:
        with open(opts.trace_output, "w", encoding="utf-8", newline="") as f:
            f.write(out)
    else:
        try:
            print(out)
        except UnicodeEncodeError:
            enc = getattr(sys.stdout, "encoding", None) or "utf-8"
            print(out.encode(enc, "backslashreplace").decode(enc))
