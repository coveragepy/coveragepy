# Licensed under the Apache License: http://www.apache.org/licenses/LICENSE-2.0
# For details: https://github.com/coveragepy/coveragepy/blob/main/NOTICE.txt

"""Tests for the sys.monitoring core in coverage/sysmon.py."""

from __future__ import annotations

import sys
from unittest import mock

import pytest

from coverage import Coverage, env
from coverage.collector import Collector
from coverage.files import abs_file
from coverage.sysmon import SysMonitor, compute_multiline_map
from tests.coveragetest import CoverageTest
from tests.testenv import SYS_MON

MULTI_PY = "x = (\n    1 +\n    2\n)\ny = 5\n"
MULTI_MAP = {1: 1, 2: 1, 3: 1, 4: 1}


@pytest.mark.skipif(
    not SYS_MON or not env.PYBEHAVIOR.branch_right_left,
    reason="Requires branch coverage with SysMonitor",
)
class SysMonitorArcsTest(CoverageTest):
    """Tests of arcs recorded by SysMonitor."""

    def test_exception_exit_does_not_link_calls(self) -> None:
        filename = self.make_file(
            "unwind.py",
            """\
            def f(mode):
                if mode == 0:
                    raise ValueError
                if mode == 1:
                    result = 1
                else:
                    result = 2
                return result

            for mode in (0, 1, 2):
                try:
                    f(mode)
                except ValueError:
                    pass
            """,
        )
        cov = Coverage(branch=True)
        unwind = SysMonitor.sysmon_py_unwind
        # Keep metacov running alongside this collector and allow it to trace
        # the unwind callback, where Python normally suppresses tracing.
        with (
            mock.patch.object(Collector, "_collectors", []),
            mock.patch.object(
                SysMonitor,
                "sysmon_py_unwind",
                lambda *args: sys.call_tracing(unwind, args),
            ),
        ):
            self.start_import_stop(cov, "unwind")
        arcs = cov.get_data().arcs(abs_file(filename))
        assert arcs is not None
        assert (2, 3) in arcs
        assert (2, 4) in arcs
        assert (3, 4) not in arcs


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
class SignalHandlerTest(CoverageTest):
    """Tests of signal handlers that run while SysMonitor is starting or stopping."""

    @pytest.mark.parametrize(
        "raise_in",
        [
            "set_events",  # looked up in stop()
            "set_local_events",  # looked up in start(), when restarting
        ],
    )
    def test_signal_handler_in_measured_code(self, raise_in: str) -> None:
        # A Python signal handler runs between bytecodes, so it can run while
        # start() or stop() holds the SysMonitor lock.  If the handler is
        # measured code the SysMonitor hasn't seen yet, entering it calls
        # sysmon_py_start, which takes the lock again on the same thread.
        # To get the handler to run at just that moment every time, the signal
        # is raised when SysMonitor looks up `raise_in` in sys.monitoring.
        self.make_file(
            "handler_mod.py",
            """\
            def warmup():
                return 1

            def handler(signum, frame):
                return 2
            """,
        )
        self.make_file(
            "prog.py",
            """\
            import faulthandler
            import signal
            import sys

            import coverage
            import coverage.sysmon
            import handler_mod

            class RaisingMonitoring:
                # sys.monitoring, but looking up one function raises SIGTERM first.
                def __init__(self, raise_in):
                    self.raise_in = raise_in

                def __getattr__(self, name):
                    if name == self.raise_in:
                        self.raise_in = None
                        signal.raise_signal(signal.SIGTERM)
                    return getattr(sys.monitoring, name)

            # A deadlock should fail the test, not hang it.
            faulthandler.dump_traceback_later(10, exit=True)
            signal.signal(signal.SIGTERM, handler_mod.handler)

            # This file isn't measured, so only the handler re-enters SysMonitor.
            # The core is set here, not with COVERAGE_CORE, so that the test
            # suite's own coverage of this process keeps its usual core.
            cov = coverage.Coverage(include=["handler_mod.py"])
            cov.set_option("run:core", "sysmon")
            cov.start()
            handler_mod.warmup()
            coverage.sysmon.sys_monitoring = RaisingMonitoring(sys.argv[1])
            # A nested Coverage stops the outer SysMonitor when it starts, and
            # starts it again when it stops.
            inner = coverage.Coverage(data_file=None, include=["no_such_file.py"])
            inner.set_option("run:core", "sysmon")
            inner.start()
            inner.stop()
            cov.stop()

            data = cov.get_data()
            [handler_file] = data.measured_files()
            print(sorted(data.lines(handler_file)))
            """,
        )
        out = self.run_command(f"python prog.py {raise_in}")
        assert out == "[2, 5]\n"
