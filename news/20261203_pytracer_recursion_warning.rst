- Fix: when Python clears the PyTracer trace function, the ``trace-changed``
  warning now mentions that a ``RecursionError`` can be the cause, as requested
  in `issue 1982`_ (`pull 2431`_).

.. _issue 1982: https://github.com/coveragepy/coveragepy/issues/1982
.. _pull 2431: https://github.com/coveragepy/coveragepy/pull/2431
