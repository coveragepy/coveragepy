# Licensed under the Apache License: http://www.apache.org/licenses/LICENSE-2.0
# For details: https://github.com/coveragepy/coveragepy/blob/main/NOTICE.txt

"""Tests for the sys.monitoring core in coverage/sysmon.py."""

from __future__ import annotations

from unittest import mock

import pytest

import coverage
from coverage import env
from coverage.files import abs_file
from coverage.sysmon import CodeInfo, SysMonitor, compute_multiline_map
from tests.coveragetest import CoverageTest

MULTI_PY = "x = (\n    1 +\n    2\n)\ny = 5\n"
MULTI_MAP = {1: 1, 2: 1, 3: 1, 4: 1}


class ComputeMultilineMapTest(CoverageTest):
    """Tests of compute_multiline_map."""

    def test_python_file(self) -> None:
        self.make_file("multi.py", MULTI_PY)
        assert compute_multiline_map("multi.py") == MULTI_MAP

    def test_missing_file(self) -> None:
        # A code object can name a file that doesn't exist on disk.
        assert compute_multiline_map("no_such_file.py") == {}

    def test_non_python_file(self) -> None:
        # A code object can point at non-Python source, as with compiled
        # template files.  Tokenizing fails, and the map is empty.
        self.make_file(
            "widget.html",
            # The unbalanced paren makes this untokenizable as Python.
            "<div class=(widget>\n    {% if widget.name %}\n</div>\n",
        )
        assert compute_multiline_map("widget.html") == {}

    def test_indentation_error(self) -> None:
        self.make_file("bad.py", "def f():\n        pass\n  huh = 3\n")
        assert compute_multiline_map("bad.py") == {}


@pytest.mark.skipif(not env.PYBEHAVIOR.pep669, reason="SysMonitor needs sys.monitoring")
class MultilineMapCacheTest(CoverageTest):
    """Tests of SysMonitor's per-tracer multiline map cache."""

    def test_each_file_computed_at_most_once(self) -> None:
        self.make_file("multi.py", MULTI_PY)
        self.make_file("other.py", "a = [1,\n    2]\n")
        tracer = SysMonitor()
        with mock.patch(
            "coverage.sysmon.compute_multiline_map",
            side_effect=compute_multiline_map,
        ) as computer:
            map1 = tracer.get_multiline_map("multi.py")
            map2 = tracer.get_multiline_map("multi.py")
            other = tracer.get_multiline_map("other.py")
        assert computer.call_count == 2
        assert map1 is map2
        assert map1 == MULTI_MAP
        assert other == {1: 1, 2: 1}

    def test_cache_dies_with_the_tracer(self) -> None:
        # The cache is per-instance: a new tracer re-reads the file, so a
        # source file changed between runs can't serve a stale map, the way
        # a module-level cache could.
        self.make_file("multi.py", MULTI_PY)
        tracer = SysMonitor()
        assert tracer.get_multiline_map("multi.py") == MULTI_MAP
        self.make_file("multi.py", "x = 1\ny = (2 +\n    3)\n")
        assert tracer.get_multiline_map("multi.py") == MULTI_MAP  # cached
        assert SysMonitor().get_multiline_map("multi.py") == {2: 2, 3: 2}


@pytest.mark.skipif(not env.PYBEHAVIOR.pep669, reason="SysMonitor needs sys.monitoring")
class RecordBranchArcTest(CoverageTest):
    """Tests of SysMonitor's branch-arc bookkeeping."""

    def make_code_info(self) -> CodeInfo:
        """Make a CodeInfo with an empty arc set, for direct bookkeeping tests."""
        return CodeInfo(tracing=True, file_data=set(), byte_to_line={}, branch_resolver=None)

    def test_exit_arc_commits_immediately(self) -> None:
        # Exit arcs have a negative destination line: no line could ever
        # vouch for them, so they commit right away.
        code_info = self.make_code_info()
        SysMonitor()._record_branch_arc(code_info, (7, -1))
        assert code_info.file_data == {(7, -1)}
        assert code_info.pending_arcs == {}

    def test_unseen_destination_waits_then_promotes(self) -> None:
        # A branch arc to a line that hasn't run is held until the
        # destination line runs, and is then promoted.
        code_info = self.make_code_info()
        code = compile("x = 1\n", "unused.py", "exec")
        SysMonitor()._record_branch_arc(code_info, (10, 20))
        assert code_info.file_data == set()
        assert code_info.pending_arcs == {20: {10}}
        SysMonitor()._promote_pending_arcs(code_info, code, 20)
        assert code_info.file_data == {(10, 20)}
        assert code_info.pending_arcs == {}

    def test_seen_destination_commits_across_a_flush(self) -> None:
        # The has-run marker must survive a flush: the file data is cleared,
        # but the destination's LINE event will never fire again, so a new
        # branch to the already-run line must still commit immediately
        # rather than wait for a promotion that can never happen.
        # https://github.com/nedbat/coveragepy/pull/2319
        code_info = self.make_code_info()
        file_data: set[tuple[int, int]] = set()
        code_info.file_data = file_data
        file_data.add((20, 20))  # the pre-flush has-run self-arc
        code_info.seen_lines.add(20)
        file_data.clear()  # a flush clears the file data
        SysMonitor()._record_branch_arc(code_info, (10, 20))
        assert code_info.file_data == {(10, 20)}
        assert code_info.pending_arcs == {}

    def test_multiline_destination_promotes_from_a_continuation_line(self) -> None:
        # Branch arc destinations are de-multilined to the first line of
        # their statement, but LINE events fire with the actual line, so a
        # continuation line running must promote the pending arc.
        self.make_file("multi.py", MULTI_PY)
        code_info = self.make_code_info()
        code = compile("x = 1\n", "multi.py", "exec")
        SysMonitor()._record_branch_arc(code_info, (5, 1))
        assert code_info.pending_arcs == {1: {5}}
        SysMonitor()._promote_pending_arcs(code_info, code, 3)
        assert code_info.file_data == {(5, 1)}
        assert code_info.pending_arcs == {}

    def test_line_events_record_seen_lines(self) -> None:
        # LINE events remember the line as run, in both its actual and
        # de-multilined form.
        self.make_file("multi.py", MULTI_PY)
        code_info = self.make_code_info()
        code = compile("x = 1\n", "multi.py", "exec")
        tracer = SysMonitor()
        tracer.code_infos[id(code)] = code_info
        tracer.sysmon_line_arcs(code, 3)
        assert code_info.seen_lines == {1, 3}


@pytest.mark.skipif(not env.PYBEHAVIOR.pep669, reason="SysMonitor needs sys.monitoring")
class FlushDuringBranchTest(CoverageTest):
    """A mid-run flush must not lose later branch arcs.

    A branch arc to a line that already ran commits immediately.  But the
    has-run marker can't be the (line, line) self-arc in the file data: a
    save() flushes the file data, and sys.monitoring won't fire that line's
    LINE event again, so the self-arc is never re-added.

    https://github.com/nedbat/coveragepy/pull/2319
    """

    def test_branch_arc_recorded_after_a_flush(self) -> None:
        self.set_environ("COVERAGE_CORE", "sysmon")
        self.make_file(
            "branches.py",
            """\
            def choose(a):
                if a:
                    x = 1
                y = 2
            """,
        )
        cov = coverage.Coverage(branch=True)
        cov.start()
        try:
            import branches  # pylint: disable=import-error

            branches.choose(True)
            cov.save()
            # The `if` branch in the other direction hasn't fired yet, so
            # this call produces a branch arc to line 4, which already ran
            # before the flush.
            branches.choose(False)
        finally:
            cov.stop()
        cov.save()
        arcs = cov.get_data().arcs(abs_file("branches.py"))
        assert arcs is not None
        assert (2, 3) in arcs  # the pre-flush branch survived the flush
        assert (3, 4) in arcs  # fall-through, from before the flush
        assert (2, 4) in arcs  # the post-flush branch: not lost
