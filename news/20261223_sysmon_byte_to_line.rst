- Performance: with branch coverage, the sysmon core now uses about a tenth of
  the memory it used to map each measured code object's byte code offsets to
  line numbers. In a large test suite that map held hundreds of megabytes per
  process. Closes `issue 2463`_.

.. _issue 2463: https://github.com/coveragepy/coveragepy/issues/2463
