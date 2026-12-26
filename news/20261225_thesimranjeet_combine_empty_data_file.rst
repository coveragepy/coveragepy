- Fix: ``coverage combine`` now warns about a data file that has no data in it,
  and names it in the summary, instead of counting it as a file that added
  data. A process killed while saving can leave such a file behind.
