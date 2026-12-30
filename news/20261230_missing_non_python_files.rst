- Fix: some code runs with the name of a non-Python file that doesn't exist,
  such as the tracebacks from Cython modules built for the Stable ABI. That
  code was measured, and then reporting failed with "No source for code:
  '.../module.pyx'". Now these files aren't measured. Fixes `issue 2161`_.

.. _issue 2161: https://github.com/coveragepy/coveragepy/issues/2161
