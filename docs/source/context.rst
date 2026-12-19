=======
Context
=======

When you use :ref:`rez-env` to create a resolved environment, you are actually
creating something called a *context*. A context is a store of information
including:

* The initial :ref:`package request <package-requests-concept>` list;
* The *resolve* (the list of variants that were chosen);
* A graph which shows the resolve visually.

The context does not store copies of the packages it resolved to; rather, it
stores a kind of handle for each, which gives enough information to know where
to fetch the full package definition and contents from.

Contexts themselves are quite small, and are stored in JSON format in a file
with the extension ``rxt``. When you use :ref:`rez-env`, it actually creates a temporary
context file on disk, which is removed when the shell is exited:

.. code-block:: console

   $ rez-env foo bah

   You are now in a rez-configured environment.

   resolved by ajohns@14jun01.methodstudios.com, on Wed Oct 22 12:44:00 2014,
   using Rez v2.0.rc1.10

   requested packages:
   foo
   bah

   resolved packages:
   eek-2.6   /packages/inhouse/eek/2.6
   foo-1.2   /packages/inhouse/foo/1.2
   bah-4     /packages/inhouse/bah/4

   > $ echo $REZ_RXT_FILE
   /tmp/rez_context_0tMS4U/context.rxt

.. _context-baking-resolves:

Baking Resolves
===============

You can use the :option:`rez-env --output` flag to write a resolved context directly
to file, rather than invoking a subshell:

.. code-block:: console

   $ rez-env foo bah --output test.rxt

Later, you can read the context back again, to reconstruct the same environment:

.. code-block:: console

   $ rez-env --input test.rxt

   You are now in a rez-configured environment.

   resolved by ajohns@14jun01.methodstudios.com, on Wed Oct 22 12:44:00 2014,
   using Rez v2.0.rc1.10

   requested packages:
   foo
   bah

   resolved packages:
   eek-2.6   /packages/inhouse/eek/2.6
   foo-1.2   /packages/inhouse/foo/1.2
   bah-4     /packages/inhouse/bah/4

   > $ █

Contexts do not store a copy of the environment that is configured (that is, the
environment variables exported, for example). A context just stores the resolved
list of packages that need to be applied in order to configure the environment.
When you load a context via :option:`rez-env --input`, each of the packages' :attr:`commands`
sections are interpreted once more.

You can think of package :attr:`commands` like fragments of a wrapper script which
configures an environment. By creating a context, you are creating a list of
script fragments which, when run in serial, produce the target environment. So,
if your package added a path to ``$PATH`` which included a reference to ``$USER``
for example, this would work correctly even if Joe created the rxt file, and
Jill read it because the commands are reinterpreted when Jill loads the context.

The rez-context Tool
====================

The :ref:`rez-context` tool inspects context files. When you're within a resolved
subshell, :ref:`rez-context` inspects the current context, unless one is specified
explicitly. For example, we can inspect the context created in the previous
example, without actually being within it:

.. code-block:: console

   $ rez-context test.rxt

   resolved by ajohns@14jun01.methodstudios.com, on Wed Oct 22 12:44:00 2014,
   using Rez v2.0.rc1.10

   requested packages:
   foo
   bah

   resolved packages:
   eek-2.6   /packages/inhouse/eek/2.6
   foo-1.2   /packages/inhouse/foo/1.2
   bah-4     /packages/inhouse/bah/4

Tracing environment variables
-----------------------------

``rez-context --trace-env`` reports which package changed which environment
variable, and when (phase, package variant, requested vs. effective operation,
and the resulting value). For example:

.. code-block:: console

   $ rez-context --trace-env test.rxt                         # overview
   $ rez-context --trace-env --var PYTHONPATH test.rxt        # one variable, in detail
   $ rez-context --trace-env --package foo --no-env test.rxt  # one package, empty parent env
   $ rez-context --trace-env --trace-format html -o trace.html test.rxt

Options: ``--var NAME`` (repeatable), ``--package PKG`` (package name or variant,
eg ``foo`` or ``foo-1.0``), ``--trace-format text|json|html`` (``--format`` also
accepts these together with ``--trace-env``), ``-o/--output FILE``,
``--redact PATTERN`` (repeatable) and ``--show-setup``.

The report is a re-interpretation of the context (the same one used to compute
its environ), not a capture of the shell it was originally created in; use
``--no-env`` to interpret it in an empty parent environment. Event numbers are
stable, so filtered output leaves visible gaps (``... N events omitted ...``).
Routine ``REZ_*`` setup events are hidden from the overview unless
``--show-setup`` is given, but all of them are shown for a requested variable.
Opaque ``command()`` and ``source()`` calls are listed as ``[opaque]`` since
their effect cannot be traced.

The HTML report is a single self-contained file (no external resources) with a
final **Variables** summary, an **Actions by variable** section and the
chronological **Timeline**. *Actions by variable* groups the visible writes of
each variable (set, reset, prepend, append, unset, with the requested and
effective operation, phase, package or rez origin, and the value written) in
sequence order, in collapsible alphabetical groups with a quick search; each
sequence number links to the full timeline event. Variables that end unset are
flagged, and opaque ``command()``/``source()`` calls stay on the timeline only.
The section is built from the same filtered and redacted report data as the
rest of the output. Without JavaScript all sections remain readable; only
searching and expand/collapse need it.

Values of variables whose names match ``*TOKEN*``, ``*SECRET*``, ``*PASSWORD*``,
``*PASSWD*``, ``*KEY*``, ``*CREDENTIAL*`` or ``*AUTH*`` (plus any ``--redact``
patterns) are replaced with ``<redacted>`` in all output formats. Redaction is
computed over the whole trace before any filtering. Variables built from a
sensitive variable (``$NAME``, ``${NAME}``, ``%NAME%`` or ``env.NAME`` in the
operand) are redacted until they are set again from clean input or unset, and
known secret values of four or more characters are also redacted wherever they
appear in other values and in ``command()``/``source()`` operands.

.. warning::
   Redaction is heuristic. It cannot detect secrets that are transformed, split
   or computed by package code, secrets stored in variables with innocuous
   names, short secrets, or values produced by shell commands. Treat reports
   as potentially sensitive and review them before sharing.
