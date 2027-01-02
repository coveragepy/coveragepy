- Fix: with ``patch = subprocess``, relative ``omit`` and ``include`` patterns
  were not properly communicated to subprocesses that ran in different
  directories.  This is now fixed, part of `issue 1093`_.

.. _issue 1093: https://github.com/coveragepy/coveragepy/issues/1093
