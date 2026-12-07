- Fix: with the sysmon core, a Python signal handler in measured code could
  deadlock the process if the signal arrived while coverage.py was starting or
  stopping measurement. This is now fixed, closing `issue 2437`_.

.. _issue 2437: https://github.com/coveragepy/coveragepy/issues/2437
