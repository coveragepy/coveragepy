- Fix: with the sysmon core and branch measurement on Python 3.14 and later,
  the line after a failed ``assert`` could be reported as executed even though
  it never ran. The same happened after a ``raise`` on the same line as its
  ``if``, and after a ``raise`` with a condition in its expression. Those lines
  are now correctly reported as missing (`pull 2426`_).

.. _pull 2426: https://github.com/coveragepy/coveragepy/pull/2426
