- Fix: with the C tracer, a plugin's file tracer could be freed while it was
  still in use, crashing the process. This could happen when two threads
  started running the same file at the same time, for example in Cython code
  measured with Cython's coverage plugin (`pull 2477`_).

.. _pull 2477: https://github.com/coveragepy/coveragepy/pull/2477
