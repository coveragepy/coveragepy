- Fix: the sysmon core kept every code object that started executing alive
  for the life of the process, including code it was not measuring.  In a
  process that compiles code at runtime, that memory grew without bound.
  Now only measured code objects are kept alive.  Closes `issue 2421`_.

.. _issue 2421: https://github.com/coveragepy/coveragepy/issues/2421
