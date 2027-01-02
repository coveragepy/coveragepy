- Coverage.py now warns when it detects a greenlet switch without greenlet
  support configured. This can explain missing lines after a switch, as in
  `issue 2245`_. See `pull request 2282`_.

  .. _issue 2245: https://github.com/coveragepy/coveragepy/issues/2245
  .. _pull request 2282: https://github.com/coveragepy/coveragepy/pull/2282
