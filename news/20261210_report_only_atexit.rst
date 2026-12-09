- Fix: a ``Coverage`` object that only reports now closes the in-memory data
  it maps through ``[paths]``, avoiding ``ResourceWarning`` messages at
  interpreter shutdown. Closes `issue 2251`_ (`pull 2443`_).

.. _issue 2251: https://github.com/coveragepy/coveragepy/issues/2251
.. _pull 2443: https://github.com/coveragepy/coveragepy/pull/2443
