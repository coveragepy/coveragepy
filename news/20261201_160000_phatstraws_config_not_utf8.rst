- Fix: a configuration file that isn't valid UTF-8, such as a legacy
  ``setup.cfg`` saved as Latin-1, made coverage.py fail with a
  ``UnicodeDecodeError`` traceback. Now it is reported as a configuration
  error naming the file, like other unreadable configuration files. `pull 2428`_.

.. _pull 2428: https://github.com/coveragepy/coveragepy/pull/2428
