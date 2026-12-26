- Fix: file patterns with a negated character class, like ``[!a]*.py`` in
  ``include`` or ``omit``, matched the opposite of the shell meaning: the
  ``!`` was treated as a literal member of the class. Negated classes now
  work as in the shell, ``[^a]`` is a class containing ``^`` and ``a``, and
  invalid classes like ``[z-a]`` or ``[]`` produce a configuration error
  instead of a regex error.
