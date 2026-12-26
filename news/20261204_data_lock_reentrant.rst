- Fix: the collector's data lock is now re-entrant, so measured code run by
  the GC (a ``__del__``, weakref callback, or ``gc.callbacks`` hook) while a
  thread holds the lock no longer deadlocks ``switch_context()``,
  closing `issue 2348`_.

.. _issue 2348: https://github.com/nedbat/coveragepy/issues/2348
