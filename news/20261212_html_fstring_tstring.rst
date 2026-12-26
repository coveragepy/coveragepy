- Fix: the HTML report showed the braces of ``\N{...}`` escapes in f-strings
  doubled.  In t-strings, doubled braces were shown as a brace and a space, and
  a backslash continuation added an extra line, misaligning the rest of the
  file.
