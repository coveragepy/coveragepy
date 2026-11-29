- Fix: ``isolate_module()`` now rebinds functions inside isolated modules and
  their submodules to the isolated module globals.  Previously, mocking
  ``os.stat`` or ``os.lstat`` still broke coverage's isolated
  ``os.path.exists()`` and ``os.path.realpath()`` calls, which could crash or
  hang async tests (such as ``aiohttp``) under ``core=sysmon`` with branch
  coverage (`issue 2099`_).

.. _issue 2099: https://github.com/coveragepy/coveragepy/issues/2099
