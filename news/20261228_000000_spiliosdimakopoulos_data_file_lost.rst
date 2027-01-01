- Fix: if another process combined or erased a data file that was still being
  used, the next write failed with "no such table: context" or "no such table:
  file". Now coverage starts a new data file and issues a ``data-file-lost``
  warning, since some data may be missing. Refs `issue 1303`_.

.. _issue 1303: https://github.com/coveragepy/coveragepy/issues/1303
