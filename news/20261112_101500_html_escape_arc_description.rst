- Fix: the HTML report wrote the explanation of a partial branch into the page
  without escaping it. A file tracer plugin's ``missing_arc_description`` can
  quote text from the file being reported, and that text was then read as
  markup. The explanation is now escaped, and so are the region nouns from a
  plugin's ``code_region_kinds`` on the index pages.
