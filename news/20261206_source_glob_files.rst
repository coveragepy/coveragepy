- Fix: a ``[run] source`` glob pattern that also matched files, such as
  ``packages/*`` next to a ``README.md``, treated each file as a module name
  and warned that it was never imported. Files matched by a source pattern are
  now ignored, and the no-match warning is issued when a pattern matches no
  directories.
