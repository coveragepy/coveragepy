- Fix: TOML configuration files with non-table sections, non-string values for
  string options, or booleans for numeric options now raise ``ConfigError``
  instead of failing with a traceback or accepting the wrong type.
