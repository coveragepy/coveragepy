- Fix: with only empty files to report, the HTML, JSON, LCOV, and XML reports
  showed 100% but ``--fail-under`` treated the total as 0% and failed. The text
  report was fixed for this in `issue 1470`_, now the others are too.
