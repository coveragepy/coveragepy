# Licensed under the Apache License: http://www.apache.org/licenses/LICENSE-2.0
# For details: https://github.com/coveragepy/coveragepy/blob/main/NOTICE.txt

"""Reporter foundation for coverage.py."""

# pragma: enforce 100% coverage

from __future__ import annotations

import sys
from collections.abc import Callable, Iterable
from shutil import copyfileobj
from tempfile import SpooledTemporaryFile
from typing import IO, TYPE_CHECKING, Protocol

from coverage.exceptions import NoDataError, NotPython
from coverage.files import GlobMatcher, prep_patterns
from coverage.misc import ensure_dir_for_file
from coverage.plugin import FileReporter
from coverage.results import Analysis
from coverage.types import TMorfs

if TYPE_CHECKING:
    from coverage import Coverage


class Reporter(Protocol):
    """What we expect of reporters."""

    report_type: str

    def report(self, morfs: TMorfs, outfile: IO[str]) -> float:
        """Generate a report of `morfs`, written to `outfile`."""
        ...


def render_report(
    output_path: str,
    reporter: Reporter,
    morfs: TMorfs,
    msgfn: Callable[[str], None],
) -> float:
    """Run a one-file report generator, managing the output file.

    Render to a temporary stream before overwriting a file. Standard output
    is streamed directly.

    """
    if output_path == "-":
        return reporter.report(morfs, outfile=sys.stdout)

    ensure_dir_for_file(output_path, reporter.report_type)
    with SpooledTemporaryFile(
        max_size=1024**2,
        mode="w+",
        encoding="utf-8",
        newline="",
    ) as report:
        result = reporter.report(morfs, outfile=report)
        report.seek(0)
        with open(output_path, "w", encoding="utf-8") as outfile:
            copyfileobj(report, outfile)
    msgfn(f"Wrote {reporter.report_type} to {output_path}")
    return result


def get_analysis_to_report(
    coverage: Coverage,
    morfs: TMorfs,
) -> Iterable[tuple[FileReporter, Analysis]]:
    """Get the files to report on.

    For each morf in `morfs`, if it should be reported on (based on the omit
    and include configuration options), yield a pair, the `FileReporter` and
    `Analysis` for the morf.

    """
    fr_morfs = coverage._get_file_reporters(morfs)
    config = coverage.config

    if config.report_include:
        matcher = GlobMatcher(prep_patterns(config.report_include), "report_include")
        fr_morfs = [(fr, morf) for (fr, morf) in fr_morfs if matcher.match(fr.filename)]

    if config.report_omit:
        matcher = GlobMatcher(prep_patterns(config.report_omit), "report_omit")
        fr_morfs = [(fr, morf) for (fr, morf) in fr_morfs if not matcher.match(fr.filename)]

    if not fr_morfs:
        raise NoDataError("No data to report.")

    # fr_morfs is a complete list of all files. FileReporters start very small,
    # but when you use one, it becomes large. We don't want to hold onto them
    # longer than we need to, so instead of a for loop, we'll pop and discard
    # the file reporters as we go.
    fr_morfs.sort(reverse=True)
    while fr_morfs:
        fr, morf = fr_morfs.pop()
        try:
            analysis = coverage._analyze(morf, file_reporter=fr)
        except NotPython:
            # Only report errors for .py files, and only if we didn't
            # explicitly suppress those errors.
            # NotPython is only raised by PythonFileReporter, which has a
            # should_be_python() method.
            if fr.should_be_python():  # type: ignore[attr-defined]
                if config.ignore_errors:
                    msg = f"Couldn't parse Python file '{fr.filename}'"
                    coverage._warn(msg, slug="couldnt-parse")
                else:
                    raise
        except Exception as exc:
            if config.ignore_errors:
                msg = f"Couldn't parse '{fr.filename}': {exc}".rstrip()
                coverage._warn(msg, slug="couldnt-parse")
            else:
                raise
        else:
            yield (fr, analysis)
