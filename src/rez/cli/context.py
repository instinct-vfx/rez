# SPDX-License-Identifier: Apache-2.0
# Copyright Contributors to the Rez Project


'''
Print information about the current rez context, or a given context file.
'''
# Disable the following:
# - context tracking
# - package caching
#
# Use of rez-context is't really 'using' the context, so much as inspecting it.
# Since features such as context tracking are related to context use only, we
# disable them in this tool.
#
import os
import json
import sys

os.environ.update({
    "REZ_CONTEXT_TRACKING_HOST": '',
    "REZ_WRITE_PACKAGE_CACHE": "False"
})

from rez.rex import OutputStyle  # noqa

TRACE_FORMATS = ("text", "json", "html")


def setup_parser(parser, completions=False):
    from rez.shells import get_shell_types

    formats = get_shell_types() + ['dict', 'table']
    if json is not None:
        formats.append('json')
    # text/html are only meaningful together with --trace-env
    formats.extend(f for f in TRACE_FORMATS if f not in formats)

    output_styles = [e.name for e in OutputStyle]

    parser.add_argument(
        "--req", "--print-request", dest="print_request",
        action="store_true",
        help="print only the request list (not including implicits)")
    parser.add_argument(
        "--res", "--print-resolve", dest="print_resolve",
        action="store_true",
        help="print only the resolve list. Use with --su to print package URIs")
    parser.add_argument(
        "--so", "--source-order", dest="source_order", action="store_true",
        help="print resolved packages in order they are sorted, rather than "
        "alphabetical order")
    parser.add_argument(
        "--su", "--show-uris", dest="show_uris", action="store_true",
        help="list resolved package's URIs, rather than the default 'root' "
        "filepath")
    parser.add_argument(
        "-t", "--tools", action="store_true",
        help="print a list of the executables available in the context")
    parser.add_argument(
        "--which", type=str, metavar="CMD",
        help="locate a program within the context")
    parser.add_argument(
        "-g", "--graph", action="store_true",
        help="display the resolve graph as an image")
    parser.add_argument(
        "-d", "--dependency-graph", action="store_true",
        help="display the (simpler) dependency graph. Works in combination "
        "with other graph options")
    parser.add_argument(
        "--pg", "--print-graph", dest="print_graph", action="store_true",
        help="print the resolve graph as a string")
    parser.add_argument(
        "--wg", "--write-graph", dest="write_graph", type=str,
        metavar='FILE', help="write the resolve graph to FILE")
    parser.add_argument(
        "--pp", "--prune-package", dest="prune_pkg", metavar="PKG",
        type=str, help="prune the graph down to PKG")
    parser.add_argument(
        "-i", "--interpret", action="store_true",
        help="interpret the context and print the resulting code")
    parser.add_argument(
        "-f", "--format", type=str, choices=formats, default=None,
        help="print interpreted output in the given format. Ignored if "
        "--interpret is not present (default: the system shell). If one of "
        "table, dict or json, the environ dict is printed. With "
        "--trace-env, one of text, json or html (default: text).")
    parser.add_argument(
        "-s", "--style", type=str, default="file", choices=output_styles,
        help="Set code output style. Ignored if --interpret is not present "
        "(default: %(default)s)")
    parser.add_argument(
        "--no-env", dest="no_env", action="store_true",
        help="interpret the context in an empty environment")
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
        help="with --trace-env, the report format (default: text)")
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
    diff_action = parser.add_argument(
        "--diff", type=str, metavar="RXT",
        help="diff the current context against the given context")
    parser.add_argument(
        "--fetch", action="store_true",
        help="diff the current context against a re-resolved copy of the "
        "current context")
    RXT_action = parser.add_argument(
        "RXT", type=str, nargs='?',
        help="rez context file (current context if not supplied). Use '-' to "
        "read the context from stdin")

    if completions:
        from rez.cli._complete_util import FilesCompleter
        rxt_completer = FilesCompleter(dirs=False, file_patterns=["*.rxt"])
        RXT_action.completer = rxt_completer
        diff_action.completer = rxt_completer


def _trace_env(opts, rc, rxt_file, parent_env):
    from rez.utils.env_trace_report import build_report, format_text, format_json

    fmt = opts.trace_format or opts.format or "text"
    if fmt not in TRACE_FORMATS:
        print("--trace-env supports formats: %s" % ", ".join(TRACE_FORMATS),
              file=sys.stderr)
        sys.exit(1)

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


def command(opts, parser, extra_arg_groups=None):
    from rez.system import system
    from rez.cli._util import print_items
    from rez.status import status
    from rez.utils.formatting import columnise, PackageRequest
    from rez.resolved_context import ResolvedContext
    from rez.utils.graph_utils import save_graph, view_graph, prune_graph
    from pprint import pformat

    rxt_file = opts.RXT if opts.RXT else status.context_file
    if not rxt_file:
        print("not in a resolved environment context.", file=sys.stderr)
        sys.exit(1)

    if rxt_file == '-':  # read from stdin
        rc = ResolvedContext.read_from_buffer(sys.stdin, 'STDIN')
    else:
        rc = ResolvedContext.load(rxt_file)

    def _graph():
        if rc.has_graph:
            if opts.dependency_graph:
                return rc.get_dependency_graph(as_dot=True)
            else:
                return rc.graph(as_dot=True)
        else:
            print("The context does not contain a graph.", file=sys.stderr)
            sys.exit(1)

    parent_env = {} if opts.no_env else None

    if opts.trace_env:
        _trace_env(opts, rc, rxt_file, parent_env)
        return

    if opts.format is None:
        opts.format = system.shell
    elif opts.format in ("text", "html"):
        print("--format %s requires --trace-env" % opts.format, file=sys.stderr)
        sys.exit(1)

    if not opts.interpret:
        if opts.print_request:
            print_items(rc.requested_packages(False))
        elif opts.print_resolve:
            if opts.show_uris:
                print_items(x.uri for x in rc.resolved_packages)
            else:
                print_items(x.qualified_package_name for x in rc.resolved_packages)
        elif opts.tools:
            rc.print_tools()
        elif opts.diff:
            rc_other = ResolvedContext.load(opts.diff)
            rc.print_resolve_diff(rc_other, True)
        elif opts.fetch:
            rc_new = ResolvedContext(rc.requested_packages(),
                                     package_paths=rc.package_paths,
                                     verbosity=opts.verbose)
            rc.print_resolve_diff(rc_new, heading=("current", "updated"))
        elif opts.which:
            cmd = opts.which
            path = rc.which(cmd, parent_environ=parent_env)
            if path:
                print(path)
            else:
                print("'%s' not found in the context" % cmd, file=sys.stderr)
        elif opts.print_graph:
            gstr = _graph()
            print(gstr)
        elif opts.graph or opts.dependency_graph or opts.write_graph:
            gstr = _graph()
            if opts.prune_pkg:
                req = PackageRequest(opts.prune_pkg)
                gstr = prune_graph(gstr, req.name)
            func = view_graph if (opts.graph or opts.dependency_graph) else save_graph
            func(gstr, dest_file=opts.write_graph)
        else:
            rc.print_info(verbosity=opts.verbose,
                          source_order=opts.source_order,
                          show_resolved_uris=opts.show_uris)
        return

    if opts.format in ("dict", "table", "json"):
        env = rc.get_environ(parent_environ=parent_env)

        if opts.format == 'table':
            rows = [x for x in sorted(env.items())]
            print('\n'.join(columnise(rows)))
        elif opts.format == 'dict':
            print(pformat(env))
        else:  # json
            print(json.dumps(env, sort_keys=True, indent=4))
    else:
        code = rc.get_shell_code(shell=opts.format,
                                 parent_environ=parent_env,
                                 style=OutputStyle[opts.style])
        print(code)
