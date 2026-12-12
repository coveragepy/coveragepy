- Fix: when a ``Coverage`` object was started and stopped while another one was
  already measuring a program with threads, ``Collector.resume()`` could leave
  the current thread using another thread's tracer and its data stack. That
  recorded lines in the wrong files, and could crash the C tracer, as in
  `issue 2313`_. Now a tracer is only installed on the thread that started it.

.. _issue 2313: https://github.com/coveragepy/coveragepy/issues/2313
