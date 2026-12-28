- Feature: ``${COVERAGE_CONFIG_DIR}`` is available in configuration files to
  make paths relative to the configuration file's directory. This lets
  processes with different working directories share the same source and data
  paths (`issue 914`_, `issue 1093`_, `pull 2481`_).

.. _issue 914: https://github.com/coveragepy/coveragepy/issues/914
.. _issue 1093: https://github.com/coveragepy/coveragepy/issues/1093
.. _pull 2481: https://github.com/coveragepy/coveragepy/pull/2481
