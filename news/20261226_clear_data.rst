- Feature: the new method :meth:`.Coverage.clear_data` clears collected data
  and deletes the data file like :meth:`.Coverage.erase`, but keeps the setup
  from the first ``start()``, so measuring again with the same ``Coverage``
  object is faster. Closes `issue 2139`_.

.. _issue 2139: https://github.com/coveragepy/coveragepy/issues/2139
