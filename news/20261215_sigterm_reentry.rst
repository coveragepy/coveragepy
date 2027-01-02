- Fix: with ``[run] sigterm = true``, a second SIGTERM that arrived while the
  handler was saving could re-enter the handler and raise out of the interrupted
  program.  The handler now ignores a nested SIGTERM.  (`issue 2310`_)

.. _issue 2310: https://github.com/coveragepy/coveragepy/issues/2310
