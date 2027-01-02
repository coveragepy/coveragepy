- Fix: the HTML report did not regenerate a per-file page that had been
  deleted while ``htmlcov/status.json`` was kept, leaving the index linking
  to a missing file. Missing pages are now written again.
