- Fix: when one source directory was inside another, file and package names in
  the XML report could change from run to run, for example between
  ``test_basic.py`` and ``tests/test_basic.py``. This also happened with a
  directory and an importable package as sources, like ``source = click,
  tests``. Now files are always named relative to the innermost source that
  contains them.
