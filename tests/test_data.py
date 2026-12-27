# Licensed under the Apache License: http://www.apache.org/licenses/LICENSE-2.0
# For details: https://github.com/coveragepy/coveragepy/blob/main/NOTICE.txt

"""Tests for coverage.data, and coverage.sqldata."""

from __future__ import annotations

import gc
import glob
import os
import os.path
import re
import sqlite3
import threading
import weakref
from collections.abc import Callable, Collection, Iterable, Mapping
from typing import Any, TypeVar
from unittest import mock

import pytest

from coverage import env
from coverage.data import (
    CoverageData,
    DataFileClassifier,
    add_data_to_hash,
    combine_parallel_data,
    line_counts,
)
from coverage.exceptions import ConfigError, CoverageWarning, DataError, NoDataError
from coverage.files import PathAliases, canonical_filename
from coverage.misc import first
from coverage.sqldata import good_filename_match
from coverage.types import FilePathClasses, FilePathType, TArc, TLineNo
from tests import osinfo
from tests.coveragetest import CoverageTest
from tests.helpers import DebugControlString, assert_count_equal, os_sep

LINES_1 = {
    "a.py": {1, 2},
    "b.py": {3},
}
SUMMARY_1 = {"a.py": 2, "b.py": 1}
MEASURED_FILES_1 = ["a.py", "b.py"]
A_PY_LINES_1 = [1, 2]
B_PY_LINES_1 = [3]

LINES_2 = {
    "a.py": {1, 5},
    "c.py": {17},
}
SUMMARY_1_2 = {"a.py": 3, "b.py": 1, "c.py": 1}
MEASURED_FILES_1_2 = ["a.py", "b.py", "c.py"]

ARCS_3 = {
    "x.py": {(-1, 1), (1, 2), (2, 3), (3, -1)},
    "y.py": {(-1, 17), (17, 23), (23, -1)},
}
X_PY_ARCS_3 = [(-1, 1), (1, 2), (2, 3), (3, -1)]
Y_PY_ARCS_3 = [(-1, 17), (17, 23), (23, -1)]
SUMMARY_3 = {"x.py": 3, "y.py": 2}
MEASURED_FILES_3 = ["x.py", "y.py"]
X_PY_LINES_3 = [1, 2, 3]
Y_PY_LINES_3 = [17, 23]

ARCS_4 = {
    "x.py": {(-1, 2), (2, 5), (5, -1)},
    "z.py": {(-1, 1000), (1000, -1)},
}
SUMMARY_3_4 = {"x.py": 4, "y.py": 2, "z.py": 1}
MEASURED_FILES_3_4 = ["x.py", "y.py", "z.py"]


def DebugCoverageData(*args: Any, **kwargs: Any) -> CoverageData:
    """Factory for CovergeData instances with debugging turned on.

    This lets us exercise the debugging lines in sqldata.py.  We don't make
    any assertions about the debug output, but at least we can know that they
    execute successfully, and they won't be marked as distracting missing
    lines in our coverage reports.

    In the tests in this file, we usually use DebugCoverageData, but sometimes
    a plain CoverageData, and some tests are parameterized to run once with each
    so that we have a mix of debugging or not.
    """
    assert "debug" not in kwargs
    options = ["dataio", "dataop", "sql"]
    if kwargs:
        # There's no logical reason kwargs should imply sqldata debugging.
        # This is just a way to get a mix of debug options across the tests.
        options.extend(["dataop2", "sqldata"])
    debug = DebugControlString(options=options)
    return CoverageData(*args, debug=debug, **kwargs)  # type: ignore[misc]


TCoverageData = Callable[..., CoverageData]


def assert_line_counts(
    covdata: CoverageData,
    counts: Mapping[str, int],
    fullpath: bool = False,
) -> None:
    """Check that the line_counts of `covdata` is `counts`."""
    assert line_counts(covdata, fullpath) == counts


def assert_measured_files(covdata: CoverageData, measured: Iterable[str]) -> None:
    """Check that `covdata`'s measured files are `measured`."""
    assert_count_equal(covdata.measured_files(), measured)


def assert_lines1_data(covdata: CoverageData) -> None:
    """Check that `covdata` has the data from LINES1."""
    assert_line_counts(covdata, SUMMARY_1)
    assert_measured_files(covdata, MEASURED_FILES_1)
    assert_count_equal(covdata.lines("a.py"), A_PY_LINES_1)
    assert not covdata.has_arcs()


def assert_arcs3_data(covdata: CoverageData) -> None:
    """Check that `covdata` has the data from ARCS3."""
    assert_line_counts(covdata, SUMMARY_3)
    assert_measured_files(covdata, MEASURED_FILES_3)
    assert_count_equal(covdata.lines("x.py"), X_PY_LINES_3)
    assert_count_equal(covdata.arcs("x.py"), X_PY_ARCS_3)
    assert_count_equal(covdata.lines("y.py"), Y_PY_LINES_3)
    assert_count_equal(covdata.arcs("y.py"), Y_PY_ARCS_3)
    assert covdata.has_arcs()


TData = TypeVar("TData", bound=TLineNo | TArc)


def dicts_from_sets(file_data: dict[str, set[TData]]) -> dict[str, dict[TData, None]]:
    """Convert a dict of sets into a dict of dicts.

    Before 6.0, file data was a dict with None as the values.  In 6.0, file
    data is a set.  SqlData all along only cared that it was an iterable.
    This function helps us test that the old dict format still works.
    """
    return {k: dict.fromkeys(v) for k, v in file_data.items()}


def hostile_journal(victim: str) -> bytes:
    """Make the bytes of a SQLite journal naming `victim` as its super-journal.

    Rolling back this journal makes SQLite delete `victim`.
    """
    name = os.path.abspath(victim).encode("utf-8")
    return (
        name
        + len(name).to_bytes(4, "big")
        + sum(name).to_bytes(4, "big")
        + b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7"
    )


class CoverageDataTest(CoverageTest):
    """Test cases for CoverageData."""

    def test_empty_data_is_false(self) -> None:
        covdata = DebugCoverageData()
        assert not covdata
        self.assert_doesnt_exist(".coverage")

    def test_empty_data_is_false_when_read(self) -> None:
        covdata = DebugCoverageData()
        covdata.read()
        assert not covdata
        self.assert_doesnt_exist(".coverage")

    def test_line_data_is_true(self) -> None:
        covdata = DebugCoverageData()
        covdata.add_lines(LINES_1)
        assert covdata

    def test_arc_data_is_true(self) -> None:
        covdata = DebugCoverageData()
        covdata.add_arcs(ARCS_3)
        assert covdata

    def test_empty_line_data_is_false(self) -> None:
        covdata = DebugCoverageData()
        covdata.add_lines({})
        assert not covdata

    def test_empty_arc_data_is_false(self) -> None:
        covdata = DebugCoverageData()
        covdata.add_arcs({})
        assert not covdata

    @pytest.mark.parametrize("lines", [LINES_1, dicts_from_sets(LINES_1)])
    def test_adding_lines(self, lines: Mapping[str, Collection[TLineNo]]) -> None:
        covdata = DebugCoverageData()
        covdata.add_lines(lines)
        assert_lines1_data(covdata)

    @pytest.mark.parametrize("arcs", [ARCS_3, dicts_from_sets(ARCS_3)])
    def test_adding_arcs(self, arcs: Mapping[str, Collection[TArc]]) -> None:
        covdata = DebugCoverageData()
        covdata.add_arcs(arcs)
        assert_arcs3_data(covdata)

    def test_ok_to_add_lines_twice(self) -> None:
        covdata = DebugCoverageData()
        covdata.add_lines(LINES_1)
        covdata.add_lines(LINES_2)
        assert_line_counts(covdata, SUMMARY_1_2)
        assert_measured_files(covdata, MEASURED_FILES_1_2)

    def test_ok_to_add_arcs_twice(self) -> None:
        covdata = DebugCoverageData()
        covdata.add_arcs(ARCS_3)
        covdata.add_arcs(ARCS_4)
        assert_line_counts(covdata, SUMMARY_3_4)
        assert_measured_files(covdata, MEASURED_FILES_3_4)

    def test_ok_to_add_empty_arcs(self) -> None:
        covdata = DebugCoverageData()
        covdata.add_arcs(ARCS_3)
        covdata.add_arcs(ARCS_4)
        covdata.add_arcs(dict.fromkeys(ARCS_3, set()))
        assert_line_counts(covdata, SUMMARY_3_4)
        assert_measured_files(covdata, MEASURED_FILES_3_4)

    @pytest.mark.parametrize("klass", [CoverageData, DebugCoverageData])
    def test_cant_add_arcs_with_lines(self, klass: TCoverageData) -> None:
        covdata = klass()
        covdata.add_lines(LINES_1)
        msg = "Can't add branch measurements to existing line data"
        with pytest.raises(DataError, match=msg):
            covdata.add_arcs(ARCS_3)

    @pytest.mark.parametrize("klass", [CoverageData, DebugCoverageData])
    def test_cant_add_lines_with_arcs(self, klass: TCoverageData) -> None:
        covdata = klass()
        covdata.add_arcs(ARCS_3)
        msg = "Can't add line measurements to existing branch data"
        with pytest.raises(DataError, match=msg):
            covdata.add_lines(LINES_1)

    def test_touch_file_with_lines(self) -> None:
        covdata = DebugCoverageData()
        covdata.add_lines(LINES_1)
        covdata.touch_file("zzz.py")
        assert_measured_files(covdata, MEASURED_FILES_1 + ["zzz.py"])

    def test_touch_file_with_arcs(self) -> None:
        covdata = DebugCoverageData()
        covdata.add_arcs(ARCS_3)
        covdata.touch_file("zzz.py")
        assert_measured_files(covdata, MEASURED_FILES_3 + ["zzz.py"])

    def test_set_query_contexts(self) -> None:
        covdata = DebugCoverageData()
        covdata.set_context("test_a")
        covdata.add_lines(LINES_1)
        covdata.set_query_contexts(["te.*a"])
        assert covdata.lines("a.py") == [1, 2]
        covdata.set_query_contexts(["other"])
        assert covdata.lines("a.py") == []

    def test_set_query_contexts_bad_regex(self) -> None:
        covdata = DebugCoverageData()
        covdata.set_context("test_a")
        covdata.add_lines(LINES_1)
        msg = r"Invalid context regex 'foo\(': missing \)"
        with pytest.raises(ConfigError, match=msg):
            covdata.set_query_contexts(["foo("])

    def test_no_lines_vs_unmeasured_file(self) -> None:
        covdata = DebugCoverageData()
        covdata.add_lines(LINES_1)
        covdata.touch_file("zzz.py")
        assert covdata.lines("zzz.py") == []
        assert covdata.lines("no_such_file.py") is None

    def test_lines_with_contexts(self) -> None:
        covdata = DebugCoverageData()
        covdata.set_context("test_a")
        covdata.add_lines(LINES_1)
        assert covdata.lines("a.py") == [1, 2]
        covdata.set_query_contexts(["test"])
        assert covdata.lines("a.py") == [1, 2]
        covdata.set_query_contexts(["other"])
        assert covdata.lines("a.py") == []

    def test_overlapping_lines_across_contexts(self) -> None:
        covdata = DebugCoverageData()
        covdata.set_context("test_a")
        covdata.add_lines({"a.py": {1, 8}})
        covdata.set_context("test_b")
        covdata.add_lines({"a.py": {8, 65}})

        assert_count_equal(covdata.lines("a.py"), [1, 8, 65])
        covdata.set_query_context("test_a")
        assert_count_equal(covdata.lines("a.py"), [1, 8])

    def test_contexts_by_lineno_with_lines(self) -> None:
        covdata = DebugCoverageData()
        covdata.set_context("test_a")
        covdata.add_lines(LINES_1)
        expected = {1: ["test_a"], 2: ["test_a"]}
        assert covdata.contexts_by_lineno("a.py") == expected

    @pytest.mark.parametrize("lines", [LINES_1, dicts_from_sets(LINES_1)])
    def test_no_duplicate_lines(self, lines: Mapping[str, Collection[TLineNo]]) -> None:
        covdata = DebugCoverageData()
        covdata.set_context("context1")
        covdata.add_lines(lines)
        covdata.set_context("context2")
        covdata.add_lines(lines)
        assert covdata.lines("a.py") == A_PY_LINES_1

    @pytest.mark.parametrize("arcs", [ARCS_3, dicts_from_sets(ARCS_3)])
    def test_no_duplicate_arcs(self, arcs: Mapping[str, Collection[TArc]]) -> None:
        covdata = DebugCoverageData()
        covdata.set_context("context1")
        covdata.add_arcs(arcs)
        covdata.set_context("context2")
        covdata.add_arcs(arcs)
        assert covdata.arcs("x.py") == X_PY_ARCS_3

    def test_no_arcs_vs_unmeasured_file(self) -> None:
        covdata = DebugCoverageData()
        covdata.add_arcs(ARCS_3)
        covdata.touch_file("zzz.py")
        assert covdata.lines("zzz.py") == []
        assert covdata.lines("no_such_file.py") is None
        assert covdata.arcs("zzz.py") == []
        assert covdata.arcs("no_such_file.py") is None

    def test_arcs_with_contexts(self) -> None:
        covdata = DebugCoverageData()
        covdata.set_context("test_x")
        covdata.add_arcs(ARCS_3)
        assert covdata.arcs("x.py") == [(-1, 1), (1, 2), (2, 3), (3, -1)]
        covdata.set_query_contexts(["test_.$"])
        assert covdata.arcs("x.py") == [(-1, 1), (1, 2), (2, 3), (3, -1)]
        covdata.set_query_contexts(["other"])
        assert covdata.arcs("x.py") == []

    def test_contexts_by_lineno_with_arcs(self) -> None:
        covdata = DebugCoverageData()
        covdata.set_context("test_x")
        covdata.add_arcs(ARCS_3)
        expected = {1: ["test_x"], 2: ["test_x"], 3: ["test_x"]}
        assert covdata.contexts_by_lineno("x.py") == expected

    def test_contexts_by_lineno_with_unknown_file(self) -> None:
        covdata = DebugCoverageData()
        covdata.set_context("test_x")
        covdata.add_arcs(ARCS_3)
        assert covdata.contexts_by_lineno("xyz.py") == {}

    def test_context_by_lineno_with_query_contexts_with_lines(self) -> None:
        covdata = DebugCoverageData()
        covdata.set_context("test_1")
        covdata.add_lines(LINES_1)
        covdata.set_context("test_2")
        covdata.add_lines(LINES_2)
        covdata.set_query_context("test_1")
        assert covdata.contexts_by_lineno("a.py") == dict.fromkeys([1, 2], ["test_1"])

    def test_context_by_lineno_with_query_contexts_with_arcs(self) -> None:
        covdata = DebugCoverageData()
        covdata.set_context("test_1")
        covdata.add_arcs(ARCS_3)
        covdata.set_context("test_2")
        covdata.add_arcs(ARCS_4)
        covdata.set_query_context("test_1")
        assert covdata.contexts_by_lineno("x.py") == dict.fromkeys([1, 2, 3], ["test_1"])

    def test_file_tracer_name(self) -> None:
        covdata = DebugCoverageData()
        covdata.add_lines(
            {
                "p1.foo": [1, 2, 3],
                "p2.html": [10, 11, 12],
                "main.py": [20],
            }
        )
        covdata.add_file_tracers({"p1.foo": "p1.plugin", "p2.html": "p2.plugin"})
        assert covdata.file_tracer("p1.foo") == "p1.plugin"
        assert covdata.file_tracer("p2.html") == "p2.plugin"
        assert covdata.file_tracer("main.py") == ""
        assert covdata.file_tracer("p3.not_here") is None

    def test_ok_to_repeat_file_tracer(self) -> None:
        covdata = DebugCoverageData()
        covdata.add_lines(
            {
                "p1.foo": [1, 2, 3],
                "p2.html": [10, 11, 12],
            }
        )
        covdata.add_file_tracers({"p1.foo": "p1.plugin", "p2.html": "p2.plugin"})
        covdata.add_file_tracers({"p1.foo": "p1.plugin"})
        assert covdata.file_tracer("p1.foo") == "p1.plugin"

    def test_ok_to_set_empty_file_tracer(self) -> None:
        covdata = DebugCoverageData()
        covdata.add_lines(
            {
                "p1.foo": [1, 2, 3],
                "p2.html": [10, 11, 12],
                "main.py": [20],
            }
        )
        covdata.add_file_tracers({"p1.foo": "p1.plugin", "main.py": ""})
        assert covdata.file_tracer("p1.foo") == "p1.plugin"
        assert covdata.file_tracer("main.py") == ""

    def test_cant_change_file_tracer_name(self) -> None:
        covdata = DebugCoverageData()
        covdata.add_lines({"p1.foo": [1, 2, 3]})
        covdata.add_file_tracers({"p1.foo": "p1.plugin"})

        msg = "Conflicting file tracer name for 'p1.foo': 'p1.plugin' vs 'p1.plugin.foo'"
        with pytest.raises(DataError, match=msg):
            covdata.add_file_tracers({"p1.foo": "p1.plugin.foo"})

    def test_update_lines(self) -> None:
        covdata1 = DebugCoverageData(suffix="1")
        covdata1.add_lines(LINES_1)

        covdata2 = DebugCoverageData(suffix="2")
        covdata2.add_lines(LINES_2)

        covdata3 = DebugCoverageData(suffix="3")
        covdata3.update(covdata1)
        covdata3.update(covdata2)

        assert_line_counts(covdata3, SUMMARY_1_2)
        assert_measured_files(covdata3, MEASURED_FILES_1_2)

    def test_update_arcs(self) -> None:
        covdata1 = DebugCoverageData(suffix="1")
        covdata1.add_arcs(ARCS_3)

        covdata2 = DebugCoverageData(suffix="2")
        covdata2.add_arcs(ARCS_4)

        covdata3 = DebugCoverageData(suffix="3")
        covdata3.update(covdata1)
        covdata3.update(covdata2)

        assert_line_counts(covdata3, SUMMARY_3_4)
        assert_measured_files(covdata3, MEASURED_FILES_3_4)

    def test_update_cant_mix_lines_and_arcs(self) -> None:
        covdata1 = DebugCoverageData(suffix="1")
        covdata1.add_lines(LINES_1)

        covdata2 = DebugCoverageData(suffix="2")
        covdata2.add_arcs(ARCS_3)

        msg = (
            "Can't combine branch coverage data with statement data: "
            + r"data file '.*\.coverage\.2' measured branch coverage, "
            + r"but data file '.*\.coverage\.1' didn't$"
        )
        with pytest.raises(DataError, match=msg) as excinfo:
            covdata1.update(covdata2)
        assert excinfo.value.slug == "cant-combine"

        msg = (
            "Can't combine statement coverage data with branch data: "
            + r"data file '.*\.coverage\.1' didn't measure branch coverage, "
            + r"but data file '.*\.coverage\.2' did$"
        )
        with pytest.raises(DataError, match=msg) as excinfo:
            covdata2.update(covdata1)
        assert excinfo.value.slug == "cant-combine"

    def test_update_file_tracers(self) -> None:
        covdata1 = DebugCoverageData(suffix="1")
        covdata1.add_lines(
            {
                "p1.html": [1, 2, 3, 4],
                "p2.html": [5, 6, 7],
                "main.py": [10, 11, 12],
            }
        )
        covdata1.add_file_tracers(
            {
                "p1.html": "html.plugin",
                "p2.html": "html.plugin2",
            }
        )

        covdata2 = DebugCoverageData(suffix="2")
        covdata2.add_lines(
            {
                "p1.html": [3, 4, 5, 6],
                "p2.html": [7, 8, 9],
                "p3.foo": [1000, 1001],
                "main.py": [10, 11, 12],
            }
        )
        covdata2.add_file_tracers(
            {
                "p1.html": "html.plugin",
                "p2.html": "html.plugin2",
                "p3.foo": "foo_plugin",
            }
        )

        covdata3 = DebugCoverageData(suffix="3")
        covdata3.update(covdata1)
        covdata3.update(covdata2)
        assert covdata3.file_tracer("p1.html") == "html.plugin"
        assert covdata3.file_tracer("p2.html") == "html.plugin2"
        assert covdata3.file_tracer("p3.foo") == "foo_plugin"
        assert covdata3.file_tracer("main.py") == ""

    def test_update_conflicting_file_tracers(self) -> None:
        covdata1 = DebugCoverageData(suffix="1")
        covdata1.add_lines({"p1.html": [1, 2, 3]})
        covdata1.add_file_tracers({"p1.html": "html.plugin"})

        covdata2 = DebugCoverageData(suffix="2")
        covdata2.add_lines({"p1.html": [1, 2, 3]})
        covdata2.add_file_tracers({"p1.html": "html.other_plugin"})

        msg = "Conflicting file tracer name for 'p1.html': 'html.plugin' vs 'html.other_plugin'"
        with pytest.raises(DataError, match=msg):
            covdata1.update(covdata2)

        msg = "Conflicting file tracer name for 'p1.html': 'html.other_plugin' vs 'html.plugin'"
        with pytest.raises(DataError, match=msg):
            covdata2.update(covdata1)

    def test_update_file_tracer_vs_no_file_tracer(self) -> None:
        covdata1 = DebugCoverageData(suffix="1")
        covdata1.add_lines({"p1.html": [1, 2, 3]})
        covdata1.add_file_tracers({"p1.html": "html.plugin"})

        covdata2 = DebugCoverageData(suffix="2")
        covdata2.add_lines({"p1.html": [1, 2, 3]})

        msg = "Conflicting file tracer name for 'p1.html': 'html.plugin' vs ''"
        with pytest.raises(DataError, match=msg):
            covdata1.update(covdata2)

        msg = "Conflicting file tracer name for 'p1.html': '' vs 'html.plugin'"
        with pytest.raises(DataError, match=msg):
            covdata2.update(covdata1)

    def test_update_file_tracer_vs_touched_file(self) -> None:
        covdata1 = DebugCoverageData(suffix="1")
        covdata1.add_lines({"p1.html": [1, 2, 3]})
        covdata1.add_file_tracers({"p1.html": "html.plugin"})

        # A file that was touched but never executed holds no measurements, so
        # it makes no claim about which plugin owns the file.  It shouldn't
        # conflict with plugin-measured data for the same file, and the plugin
        # association should survive the merge in either direction.
        covdata2 = DebugCoverageData(suffix="2")
        covdata2.add_lines({})
        covdata2.touch_files(["p1.html"])

        covdata1.update(covdata2)
        assert covdata1.file_tracer("p1.html") == "html.plugin"

        covdata3 = DebugCoverageData(suffix="3")
        covdata3.add_lines({})
        covdata3.touch_files(["p1.html"])

        covdata3.update(covdata1)
        assert covdata3.file_tracer("p1.html") == "html.plugin"

    def test_update_file_tracer_vs_touched_file_arcs(self) -> None:
        covdata1 = DebugCoverageData(suffix="1")
        covdata1.add_arcs({"p1.html": [(-1, 1), (1, 2), (2, -1)]})
        covdata1.add_file_tracers({"p1.html": "html.plugin"})

        covdata2 = DebugCoverageData(suffix="2")
        covdata2.add_arcs({})
        covdata2.touch_files(["p1.html"])

        covdata2.update(covdata1)
        assert covdata2.file_tracer("p1.html") == "html.plugin"
        assert sorted(covdata2.arcs("p1.html") or []) == [(-1, 1), (1, 2), (2, -1)]

    def test_update_file_tracer_vs_touched_file_other_tracer(self) -> None:
        covdata1 = DebugCoverageData(suffix="1")
        covdata1.add_lines({"p1.html": [1, 2, 3]})
        covdata1.add_file_tracers({"p1.html": "html.plugin"})

        # A file touched with a different plugin is still a conflict.
        covdata2 = DebugCoverageData(suffix="2")
        covdata2.add_lines({})
        covdata2.touch_files(["p1.html"], plugin_name="html.other_plugin")

        msg = "Conflicting file tracer name for 'p1.html': 'html.plugin' vs 'html.other_plugin'"
        with pytest.raises(DataError, match=msg):
            covdata1.update(covdata2)

        msg = "Conflicting file tracer name for 'p1.html': 'html.other_plugin' vs 'html.plugin'"
        with pytest.raises(DataError, match=msg):
            covdata2.update(covdata1)

    def test_update_lines_empty(self) -> None:
        covdata1 = DebugCoverageData(suffix="1")
        covdata1.add_lines(LINES_1)

        covdata2 = DebugCoverageData(suffix="2")
        covdata1.update(covdata2)
        assert_line_counts(covdata1, SUMMARY_1)

    def test_update_arcs_empty(self) -> None:
        covdata1 = DebugCoverageData(suffix="1")
        covdata1.add_arcs(ARCS_3)

        covdata2 = DebugCoverageData(suffix="2")
        covdata1.update(covdata2)
        assert_line_counts(covdata1, SUMMARY_3)

    def test_update_lines_in_memory_twice(self) -> None:
        combined = DebugCoverageData(no_disk=True)
        for index in range(2):
            source = DebugCoverageData(no_disk=True)
            source.add_lines({"example.py": {index + 1}})
            source.write()
            combined.update(source)
        assert combined.lines("example.py") == [1, 2]

    def test_update_arcs_in_memory_twice(self) -> None:
        combined = DebugCoverageData(no_disk=True)
        for index in range(2):
            source = DebugCoverageData(no_disk=True)
            source.add_arcs({"example.py": {(index + 1, 10)}})
            source.write()
            combined.update(source)
        assert combined.arcs("example.py") == [(1, 10), (2, 10)]

    def test_asking_isnt_measuring(self) -> None:
        # Asking about an unmeasured file shouldn't make it seem measured.
        covdata = DebugCoverageData()
        assert_measured_files(covdata, [])
        assert covdata.arcs("missing.py") is None
        assert_measured_files(covdata, [])

    def test_add_to_hash_with_lines(self) -> None:
        covdata = DebugCoverageData()
        covdata.add_lines(LINES_1)
        hasher = mock.Mock()
        add_data_to_hash(covdata, "a.py", hasher)
        assert hasher.method_calls == [
            mock.call.update([1, 2]),  # lines
            mock.call.update(""),  # file_tracer name
        ]

    def test_add_to_hash_with_arcs(self) -> None:
        covdata = DebugCoverageData()
        covdata.add_arcs(ARCS_3)
        covdata.add_file_tracers({"y.py": "hologram_plugin"})
        hasher = mock.Mock()
        add_data_to_hash(covdata, "y.py", hasher)
        assert hasher.method_calls == [
            mock.call.update([(-1, 17), (17, 23), (23, -1)]),  # arcs
            mock.call.update("hologram_plugin"),  # file_tracer name
        ]

    def test_add_to_lines_hash_with_missing_file(self) -> None:
        # https://github.com/coveragepy/coveragepy/issues/403
        covdata = DebugCoverageData()
        covdata.add_lines(LINES_1)
        hasher = mock.Mock()
        add_data_to_hash(covdata, "missing.py", hasher)
        assert hasher.method_calls == [
            mock.call.update([]),
            mock.call.update(None),
        ]

    def test_add_to_arcs_hash_with_missing_file(self) -> None:
        # https://github.com/coveragepy/coveragepy/issues/403
        covdata = DebugCoverageData()
        covdata.add_arcs(ARCS_3)
        covdata.add_file_tracers({"y.py": "hologram_plugin"})
        hasher = mock.Mock()
        add_data_to_hash(covdata, "missing.py", hasher)
        assert hasher.method_calls == [
            mock.call.update([]),
            mock.call.update(None),
        ]

    def test_empty_lines_are_still_lines(self) -> None:
        covdata = DebugCoverageData()
        covdata.add_lines({})
        covdata.touch_file("abc.py")
        assert not covdata.has_arcs()

    def test_empty_arcs_are_still_arcs(self) -> None:
        covdata = DebugCoverageData()
        covdata.add_arcs({})
        covdata.touch_file("abc.py")
        assert covdata.has_arcs()

    def test_cant_touch_in_empty_data(self) -> None:
        covdata = DebugCoverageData()
        msg = "Can't touch files in an empty CoverageData"
        with pytest.raises(DataError, match=msg):
            covdata.touch_file("abc.py")

    def test_read_and_write_are_opposites(self) -> None:
        covdata1 = DebugCoverageData()
        covdata1.add_arcs(ARCS_3)
        covdata1.write()

        covdata2 = DebugCoverageData()
        covdata2.read()
        assert_arcs3_data(covdata2)

    def test_thread_stress(self) -> None:
        covdata = DebugCoverageData()
        exceptions = []

        def thread_main() -> None:
            """Every thread will try to add the same data."""
            try:
                covdata.add_lines(LINES_1)
            except Exception as ex:  # pragma: only failure
                exceptions.append(ex)

        threads = [threading.Thread(target=thread_main) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert_lines1_data(covdata)
        assert not exceptions

    def test_dead_thread_dbs_are_reaped(self) -> None:
        # Each thread that records coverage opens its own SqliteDb. Those
        # connections must be closed and dropped when the thread terminates,
        # so _dbs (and the fds it holds) stays bounded by the live-thread
        # count rather than growing without limit. See issue 2192.
        covdata = CoverageData(no_disk=True)

        nthreads = 50
        # Keep the workers concurrent so they get distinct thread ids. A naive
        # sequential start/join loop can let the OS recycle a single id and
        # hide the leak.
        barrier = threading.Barrier(nthreads + 1)

        def thread_main() -> None:
            covdata.add_lines(LINES_1)
            barrier.wait()

        threads = [threading.Thread(target=thread_main) for _ in range(nthreads)]
        for t in threads:
            t.start()
        barrier.wait()
        for t in threads:
            t.join()

        assert threading.active_count() == 1
        # The dead threads each opened a connection; they are retained until
        # something triggers reaping.
        assert len(covdata._dbs) == nthreads

        # The main thread hasn't recorded any coverage yet, so recording now
        # runs the cold path of _connect, which reaps the dead threads'
        # connections before opening the main thread's own.
        covdata.add_lines(LINES_1)

        # Only the live main thread's connection remains; all of the dead
        # threads were reaped.
        assert threading.active_count() == 1
        assert len(covdata._dbs) == 1

    def test_purge_files_lines(self) -> None:
        covdata = DebugCoverageData()
        covdata.add_lines(LINES_1)
        covdata.add_lines(LINES_2)
        assert_line_counts(covdata, SUMMARY_1_2)
        covdata.purge_files(["a.py", "b.py"])
        assert_line_counts(covdata, {"a.py": 0, "b.py": 0, "c.py": 1})
        covdata.purge_files(["c.py"])
        assert_line_counts(covdata, {"a.py": 0, "b.py": 0, "c.py": 0})
        # It's OK to "purge" a file that wasn't measured.
        covdata.purge_files(["xyz.py"])
        assert_line_counts(covdata, {"a.py": 0, "b.py": 0, "c.py": 0})

    def test_purge_files_arcs(self) -> None:
        covdata = CoverageData()
        covdata.add_arcs(ARCS_3)
        covdata.add_arcs(ARCS_4)
        assert_line_counts(covdata, SUMMARY_3_4)
        covdata.purge_files(["x.py", "y.py"])
        assert_line_counts(covdata, {"x.py": 0, "y.py": 0, "z.py": 1})
        covdata.purge_files(["z.py"])
        assert_line_counts(covdata, {"x.py": 0, "y.py": 0, "z.py": 0})

    def test_cant_purge_in_empty_data(self) -> None:
        covdata = DebugCoverageData()
        msg = "Can't purge files in an empty CoverageData"
        with pytest.raises(DataError, match=msg):
            covdata.purge_files(["abc.py"])


class CoverageDataInTempDirTest(CoverageTest):
    """Tests of CoverageData that need a temporary directory to make files."""

    @pytest.mark.parametrize("file_class", FilePathClasses)
    def test_read_write_lines(self, file_class: FilePathType) -> None:
        self.assert_doesnt_exist("lines.dat")
        covdata1 = DebugCoverageData(file_class("lines.dat"))
        covdata1.add_lines(LINES_1)
        covdata1.write()
        self.assert_exists("lines.dat")

        covdata2 = DebugCoverageData("lines.dat")
        covdata2.read()
        assert_lines1_data(covdata2)

    def test_read_write_arcs(self) -> None:
        covdata1 = DebugCoverageData("arcs.dat")
        covdata1.add_arcs(ARCS_3)
        covdata1.write()

        covdata2 = DebugCoverageData("arcs.dat")
        covdata2.read()
        assert_arcs3_data(covdata2)

    def test_read_errors(self) -> None:
        self.make_file("xyzzy.dat", "xyzzy")
        with pytest.raises(DataError, match=r"Couldn't .* '.*[/\\]xyzzy.dat': \S+"):
            covdata = DebugCoverageData("xyzzy.dat")
            covdata.read()
        assert not covdata

    def test_hard_read_error(self) -> None:
        self.make_file("noperms.dat", "go away")
        os.chmod("noperms.dat", 0)
        with pytest.raises(DataError, match=r"Couldn't .* '.*[/\\]noperms.dat': .*\(\S+\)$"):
            covdata = DebugCoverageData("noperms.dat")
            covdata.read()

    @pytest.mark.parametrize("klass", [CoverageData, DebugCoverageData])
    def test_error_when_closing(self, klass: TCoverageData) -> None:
        msg = r"Couldn't .* '.*[/\\]flaked.dat': \S+"
        with pytest.raises(DataError, match=msg):
            covdata = klass("flaked.dat")
            covdata.add_lines(LINES_1)
            # I don't know how to make a real error, so let's fake one.
            sqldb = first(covdata._dbs.values())
            sqldb.close = lambda: 1 / 0  # type: ignore
            covdata.add_lines(LINES_1)

    def test_wrong_schema_version(self) -> None:
        with sqlite3.connect("wrong_schema.db") as con:
            con.execute("create table coverage_schema (version integer)")
            con.execute("insert into coverage_schema (version) values (99)")
        msg = r"Couldn't .* '.*[/\\]wrong_schema.db': wrong schema: 99 instead of \d+"
        with pytest.raises(DataError, match=msg):
            covdata = DebugCoverageData("wrong_schema.db")
            covdata.read()
        assert not covdata

    def test_wrong_schema_schema(self) -> None:
        with sqlite3.connect("wrong_schema_schema.db") as con:
            con.execute("create table coverage_schema (xyzzy integer)")
            con.execute("insert into coverage_schema (xyzzy) values (99)")
        msg = r"Data file .* isn't a coverage data file: .* no such column"
        with pytest.raises(DataError, match=msg):
            covdata = DebugCoverageData("wrong_schema_schema.db")
            covdata.read()
        assert not covdata


class CoverageDataFilesTest(CoverageTest):
    """Tests of CoverageData file handling."""

    def test_reading_missing(self) -> None:
        self.assert_doesnt_exist(".coverage")
        covdata = DebugCoverageData()
        covdata.read()
        assert_line_counts(covdata, {})

    def test_writing_and_reading(self) -> None:
        covdata1 = DebugCoverageData()
        covdata1.add_lines(LINES_1)
        covdata1.write()

        covdata2 = DebugCoverageData()
        covdata2.read()
        assert_line_counts(covdata2, SUMMARY_1)

    def test_debug_output_with_debug_option(self) -> None:
        # With debug option dataio, we get debug output about reading and
        # writing files.
        debug = DebugControlString(options=["dataio"])
        covdata1 = CoverageData(debug=debug)
        covdata1.add_lines(LINES_1)
        covdata1.write()

        covdata2 = CoverageData(debug=debug)
        covdata2.read()
        assert_line_counts(covdata2, SUMMARY_1)

        print(debug.get_output())

        assert re.fullmatch(
            r"Closing dbs, force=True: {}\n"
            + r"Erasing data file '.*\.coverage' \(does not exist\)\n"
            + r"Opening data file '.*\.coverage' \(does not exist\)\n"
            + r"Initing data file '.*\.coverage' \(0 bytes, modified [-:. 0-9]+\)\n"
            + r"Writing \(no-op\) data file '.*\.coverage' \(\d+ bytes, modified [-:. 0-9]+\)\n"
            + r"Opening data file '.*\.coverage' \(\d+ bytes, modified [-:. 0-9]+\)\n",
            debug.get_output(),
        )

    def test_debug_output_without_debug_option(self) -> None:
        # With a debug object, but not the dataio option, we don't get debug
        # output.
        debug = DebugControlString(options=[])
        covdata1 = CoverageData(debug=debug)
        covdata1.add_lines(LINES_1)
        covdata1.write()

        covdata2 = CoverageData(debug=debug)
        covdata2.read()
        assert_line_counts(covdata2, SUMMARY_1)

        assert debug.get_output() == ""

    def test_explicit_suffix(self) -> None:
        self.assert_doesnt_exist(".coverage.SUFFIX")
        covdata = DebugCoverageData(suffix="SUFFIX")
        covdata.add_lines(LINES_1)
        covdata.write()
        self.assert_exists(".coverage.SUFFIX")
        self.assert_doesnt_exist(".coverage")

    def test_true_suffix(self) -> None:
        self.assert_file_count(".coverage.*", 0)

        # suffix=True will make a randomly named data file.
        covdata1 = DebugCoverageData(suffix=True)
        covdata1.add_lines(LINES_1)
        covdata1.write()
        self.assert_doesnt_exist(".coverage")
        self.assert_file_count(".coverage.*", 1)

        # Another suffix=True will choose a different name.
        covdata2 = DebugCoverageData(suffix=True)
        covdata2.add_lines(LINES_1)
        covdata2.write()
        self.assert_doesnt_exist(".coverage")
        self.assert_file_count(".coverage.*", 2)
        data_files2 = glob.glob(".coverage.*")

        # In addition to being different, the suffixes have the pid in them.
        assert all(str(os.getpid()) in fn for fn in data_files2)

    def test_true_suffix_written_twice(self) -> None:
        # Two files start with the same data, then record different data and
        # are written again. Both have to be combined, so the second write has
        # to update the hash in the file name.
        for more_lines in [LINES_2, {"d.py": {4}}]:
            covdata = DebugCoverageData(suffix=True)
            covdata.add_lines(LINES_1)
            covdata.write()
            covdata.add_lines(more_lines)
            covdata.write()
        self.assert_file_count(".coverage.*", 2)
        data_files = glob.glob(".coverage.*")
        assert all(good_filename_match(fn)["hash"] for fn in data_files)

        covdata3 = DebugCoverageData()
        combine_parallel_data(covdata3)
        assert_line_counts(covdata3, {"a.py": 3, "b.py": 1, "c.py": 1, "d.py": 1})
        self.assert_file_count(".coverage.*", 0)

    def test_true_suffix_written_twice_same_data(self) -> None:
        # Files with the same data are still skipped as duplicates when they
        # were written more than once.
        data_files = []
        for _ in range(2):
            covdata = DebugCoverageData(suffix=True)
            covdata.add_lines(LINES_1)
            covdata.write()
            covdata.add_lines(LINES_2)
            covdata.write()
            data_files.append(covdata.data_filename())
        classifier = DataFileClassifier()
        assert classifier.classify(data_files[0]) == "combine"
        assert classifier.classify(data_files[1]) == "skip"

    def test_true_suffix_written_again_without_new_data(self) -> None:
        covdata = DebugCoverageData(suffix=True)
        covdata.add_lines(LINES_1)
        covdata.write()
        data_file = covdata.data_filename()
        covdata.write()
        assert covdata.data_filename() == data_file
        self.assert_file_count(".coverage.*", 1)

    def test_true_suffix_with_data_written_by_another_object(self) -> None:
        # nbval points a notebook kernel's Coverage at pytest-cov's parallel
        # data file, so the kernel writes its data into a file it doesn't
        # own. The hash in the file name has to include that data, or
        # combining skips the file as a duplicate of a file with no data, like
        # one from a subprocess that measured nothing, and deletes it.
        # https://github.com/coveragepy/coveragepy/issues/2370
        owner = DebugCoverageData(suffix=True)
        owner.add_lines({})
        kernel = DebugCoverageData(basename=owner.data_filename())
        kernel.read()
        kernel.add_lines(LINES_1)
        kernel.write()
        owner.write()

        empty = DebugCoverageData(suffix=True)
        empty.add_lines({})
        empty.write()

        classifier = DataFileClassifier()
        assert classifier.classify(empty.data_filename()) == "combine"
        assert classifier.classify(owner.data_filename()) == "combine"

        covdata = DebugCoverageData()
        combine_parallel_data(covdata)
        assert_line_counts(covdata, SUMMARY_1)

    def test_true_suffix_with_data_from_update(self) -> None:
        # Data added with update() also has to be in the hash in the file name.
        other = DebugCoverageData(basename="other")
        other.add_lines(LINES_1)
        owner = DebugCoverageData(suffix=True)
        owner.update(other)
        owner.write()

        empty = DebugCoverageData(suffix=True)
        empty.add_lines({})
        empty.write()

        classifier = DataFileClassifier()
        assert classifier.classify(empty.data_filename()) == "combine"
        assert classifier.classify(owner.data_filename()) == "combine"

    def test_combining(self) -> None:
        self.assert_file_count(".coverage.*", 0)

        covdata1 = DebugCoverageData(suffix="1")
        covdata1.add_lines(LINES_1)
        covdata1.write()
        self.assert_exists(".coverage.1")
        self.assert_file_count(".coverage.*", 1)

        covdata2 = DebugCoverageData(suffix="2")
        covdata2.add_lines(LINES_2)
        covdata2.write()
        self.assert_exists(".coverage.2")
        self.assert_file_count(".coverage.*", 2)

        covdata3 = DebugCoverageData()
        combine_parallel_data(covdata3)
        assert_line_counts(covdata3, SUMMARY_1_2)
        assert_measured_files(covdata3, MEASURED_FILES_1_2)
        self.assert_file_count(".coverage.*", 0)

    def test_erasing(self) -> None:
        covdata1 = DebugCoverageData()
        covdata1.add_lines(LINES_1)
        covdata1.write()

        covdata1.erase()
        assert_line_counts(covdata1, {})

        covdata2 = DebugCoverageData()
        covdata2.read()
        assert_line_counts(covdata2, {})

    def test_erasing_parallel(self) -> None:
        self.make_file("datafile.1")
        self.make_file("datafile.2")
        self.make_file(".coverage")
        data = DebugCoverageData("datafile")
        data.erase(parallel=True)
        self.assert_file_count("datafile.*", 0)
        self.assert_exists(".coverage")

    def test_combining_with_aliases(self) -> None:
        covdata1 = DebugCoverageData(suffix="1")
        covdata1.add_lines(
            {
                "/home/ned/proj/src/a.py": {1, 2},
                "/home/ned/proj/src/sub/b.py": {3},
                "/home/ned/proj/src/template.html": {10},
            }
        )
        covdata1.add_file_tracers(
            {
                "/home/ned/proj/src/template.html": "html.plugin",
            }
        )
        covdata1.write()

        covdata2 = DebugCoverageData(suffix="2")
        covdata2.add_lines(
            {
                r"c:\ned\test\a.py": {4, 5},
                r"c:\ned\test\sub\b.py": {3, 6},
            }
        )
        covdata2.write()

        self.assert_file_count(".coverage.*", 2)

        self.make_file("a.py", "")
        self.make_file("sub/b.py", "")
        self.make_file("template.html", "")
        covdata3 = DebugCoverageData()
        aliases = PathAliases()
        aliases.add("/home/ned/proj/src/", "./")
        aliases.add(r"c:\ned\test", "./")
        combine_parallel_data(covdata3, aliases=aliases)
        self.assert_file_count(".coverage.*", 0)
        self.assert_exists(".coverage")

        apy = canonical_filename("./a.py")
        sub_bpy = canonical_filename("./sub/b.py")
        template_html = canonical_filename("./template.html")

        assert_line_counts(covdata3, {apy: 4, sub_bpy: 2, template_html: 1}, fullpath=True)
        assert_measured_files(covdata3, [apy, sub_bpy, template_html])
        assert covdata3.file_tracer(template_html) == "html.plugin"

    def test_combining_autofixes_slashes(self) -> None:
        covdata1 = DebugCoverageData(suffix="1")
        covdata1.add_lines(
            {
                "src/a.py": {1, 2},
                "src/sub/b.py": {3},
                "src/template.html": {10},
            }
        )
        covdata1.add_file_tracers(
            {
                "src/template.html": "html.plugin",
            }
        )
        covdata1.write()

        covdata2 = DebugCoverageData(suffix="2")
        covdata2.add_lines(
            {
                r"src\a.py": {4, 5},
                r"src\sub\b.py": {3, 6},
            }
        )
        covdata2.write()

        self.assert_file_count(".coverage.*", 2)

        self.make_file("src/a.py", "")
        self.make_file("src/sub/b.py", "")
        self.make_file("template.html", "")
        covdata3 = DebugCoverageData()
        combine_parallel_data(covdata3)
        self.assert_file_count(".coverage.*", 0)
        self.assert_exists(".coverage")

        apy = os_sep("src/a.py")
        sub_bpy = os_sep("src/sub/b.py")
        template_html = os_sep("src/template.html")

        assert_line_counts(covdata3, {apy: 4, sub_bpy: 2, template_html: 1}, fullpath=True)
        assert_measured_files(covdata3, [apy, sub_bpy, template_html])
        assert covdata3.file_tracer(template_html) == "html.plugin"

    def test_combining_from_different_directories(self) -> None:
        os.makedirs("cov1")
        covdata1 = DebugCoverageData("cov1/.coverage.1")
        covdata1.add_lines(LINES_1)
        covdata1.write()

        os.makedirs("cov2")
        covdata2 = DebugCoverageData("cov2/.coverage.2")
        covdata2.add_lines(LINES_2)
        covdata2.write()

        # This data won't be included.
        covdata_xxx = DebugCoverageData(".coverage.xxx")
        covdata_xxx.add_arcs(ARCS_3)
        covdata_xxx.write()

        covdata3 = DebugCoverageData()
        combine_parallel_data(covdata3, data_paths=["cov1", "cov2"])

        assert_line_counts(covdata3, SUMMARY_1_2)
        assert_measured_files(covdata3, MEASURED_FILES_1_2)
        self.assert_doesnt_exist("cov1/.coverage.1")
        self.assert_doesnt_exist("cov2/.coverage.2")
        self.assert_exists(".coverage.xxx")

    def test_combining_from_files(self) -> None:
        os.makedirs("cov1")
        covdata1 = DebugCoverageData("cov1/.coverage.1")
        covdata1.add_lines(LINES_1)
        covdata1.write()

        # Journal files should never be included in the combining.
        self.make_file("cov1/.coverage.1-journal", "xyzzy")

        os.makedirs("cov2")
        covdata2 = DebugCoverageData("cov2/.coverage.2")
        covdata2.add_lines(LINES_2)
        covdata2.write()

        # This data won't be included.
        covdata_xxx = DebugCoverageData(".coverage.xxx")
        covdata_xxx.add_arcs(ARCS_3)
        covdata_xxx.write()

        covdata_2xxx = DebugCoverageData("cov2/.coverage.xxx")
        covdata_2xxx.add_arcs(ARCS_3)
        covdata_2xxx.write()

        covdata3 = DebugCoverageData()
        combine_parallel_data(covdata3, data_paths=["cov1", "cov2/.coverage.2"])

        assert_line_counts(covdata3, SUMMARY_1_2)
        assert_measured_files(covdata3, MEASURED_FILES_1_2)
        self.assert_doesnt_exist("cov1/.coverage.1")
        self.assert_doesnt_exist("cov2/.coverage.2")
        self.assert_exists(".coverage.xxx")
        self.assert_exists("cov2/.coverage.xxx")

    @pytest.mark.skipif(env.WINDOWS, reason="Windows lets us delete files in read-only directories")
    @pytest.mark.skipif(
        not env.WINDOWS and os.geteuid() == 0,
        reason="root can delete files in read-only directories",
    )
    def test_hostile_journal_matches_sqlite(self) -> None:
        # hostile_journal() builds its bytes by hand.  Check them against a
        # journal SQLite writes itself.  A commit spanning two databases names
        # a super-journal at the end of each database's journal.  SQLite
        # normally deletes the journals when the commit is done, but it can't
        # delete one in a read-only directory.
        os.mkdir("two")
        con = sqlite3.connect("one.db", isolation_level=None)
        con.execute("attach 'two/two.db' as two")
        con.execute("create table main.t (x)")
        con.execute("create table two.t (x)")
        con.execute("begin")
        con.execute("insert into main.t values (1)")
        con.execute("insert into two.t values (1)")
        os.chmod("two", 0o555)
        try:
            con.execute("commit")
        finally:
            os.chmod("two", 0o755)
        # The super-journal is named after the main database, with SQLite's
        # idea of its full path.  The main database is always listed first.
        main_path = con.execute("pragma database_list").fetchone()[2]
        con.close()

        with open("two/two.db-journal", "rb") as fjournal:
            journal = fjournal.read()
        super_name = re.search(re.escape(main_path) + r"-mj[0-9A-F]+", journal.decode("latin-1"))
        assert super_name is not None
        assert journal.endswith(hostile_journal(super_name.group()))

    def test_combining_with_hostile_journal(self) -> None:
        # A data file from somewhere else might have a SQLite journal file
        # beside it.  If we opened the data file read-write, SQLite would roll
        # back the journal, and delete the "super-journal" it names, which can
        # be any file at all.
        covdata1 = DebugCoverageData(".coverage.1")
        covdata1.add_lines(LINES_1)
        covdata1.write()

        self.make_file("victim.txt", "don't delete me")
        self.make_file(".coverage.1-journal", bytes=hostile_journal("victim.txt"))

        covdata2 = DebugCoverageData()
        combine_parallel_data(covdata2)

        assert_line_counts(covdata2, SUMMARY_1)
        self.assert_exists("victim.txt")
        self.assert_doesnt_exist(".coverage.1")

    def test_combining_with_vanishing_file(self) -> None:
        # A process still finishing its write renames its data file after
        # combine has listed it.  The vanished file is reported, not fatal.
        covdata1 = DebugCoverageData(suffix="1")
        covdata1.add_lines(LINES_1)
        covdata1.write()
        self.make_file(".coverage.2", "")

        real_read = CoverageData.read

        def renaming_read(self: CoverageData) -> None:
            fname = self.data_filename()
            if fname.endswith(".coverage.2") and os.path.exists(fname):
                os.rename(fname, fname + ".Hdeadbeefh")
            real_read(self)

        warnings: list[str] = []
        covdata2 = DebugCoverageData(warn=warnings.append)
        with mock.patch.object(CoverageData, "read", renaming_read):
            combine_parallel_data(covdata2)

        assert_line_counts(covdata2, SUMMARY_1)
        assert len(warnings) == 1
        assert re.search(r"Couldn't use data file '.*\.coverage\.2': it doesn't exist", warnings[0])
        self.assert_doesnt_exist(".coverage.1")
        self.assert_exists(".coverage.2.Hdeadbeefh")

    def test_data_file_combined_while_in_use(self) -> None:
        # Another process can combine our file before we are done with it.
        # https://github.com/coveragepy/coveragepy/issues/1303
        warn = mock.Mock()
        covdata = DebugCoverageData(suffix=True, warn=warn)
        covdata.set_context("one")
        covdata.add_lines(LINES_1)
        combine_parallel_data(DebugCoverageData())
        self.assert_doesnt_exist(covdata.data_filename())

        covdata.set_context("two")
        covdata.add_lines({"c.py": [17]})
        covdata.add_lines({"b.py": [4]})
        assert len(warn.mock_calls) == 1
        assert "was empty when reopened" in warn.mock_calls[0].args[0]
        covdata.write()

        covdata2 = DebugCoverageData(covdata.data_filename())
        covdata2.read()
        assert_line_counts(covdata2, {"b.py": 1, "c.py": 1})
        assert covdata2.contexts_by_lineno("b.py") == {4: ["two"]}
        assert covdata2.contexts_by_lineno("c.py") == {17: ["two"]}

        combined = DebugCoverageData()
        combined.read()
        combine_parallel_data(combined)
        assert_line_counts(combined, {"a.py": 2, "b.py": 2, "c.py": 1})

    def test_data_file_erased_while_in_use(self) -> None:
        # The warning can be made into an error, but the new file is still good.
        warn = mock.Mock(side_effect=CoverageWarning("lost"))
        covdata = DebugCoverageData(warn=warn)
        covdata.add_arcs(ARCS_3)
        DebugCoverageData().erase()

        with pytest.raises(CoverageWarning, match="lost"):
            covdata.add_arcs(ARCS_4)
        covdata.add_arcs(ARCS_3)

        covdata2 = DebugCoverageData()
        covdata2.read()
        assert_arcs3_data(covdata2)

    def test_data_file_erased_without_warn(self) -> None:
        # CoverageData can be used without a warning function.
        covdata = DebugCoverageData()
        covdata.add_lines(LINES_1)
        DebugCoverageData().erase()
        covdata.add_lines({"c.py": [17]})
        assert_line_counts(covdata, {"c.py": 1})

    def test_reading_missing_read_only_file(self) -> None:
        covdata = DebugCoverageData("nope", read_only=True)
        msg = r"Couldn't use data file '.*nope': it doesn't exist"
        with pytest.raises(DataError, match=msg):
            covdata.read()

    def test_reading_with_hostile_journal(self) -> None:
        # The main data file has to be opened read-write, so a data file with a
        # journal SQLite would roll back is refused instead.
        covdata1 = DebugCoverageData()
        covdata1.add_lines(LINES_1)
        covdata1.write()

        self.make_file("victim.txt", "don't delete me")
        self.make_file(".coverage-journal", bytes=hostile_journal("victim.txt"))

        covdata2 = DebugCoverageData()
        msg = r"Couldn't use data file '.*\.coverage': it has a journal file to roll back"
        with pytest.raises(DataError, match=msg):
            covdata2.read()
        self.assert_exists("victim.txt")
        self.assert_exists(".coverage-journal")

    @pytest.mark.skipif(env.WINDOWS, reason="Windows can't make symlinks")
    def test_reading_symlink_with_hostile_journal(self) -> None:
        # SQLite looks for the journal beside the real file, not the link.
        os.mkdir("real")
        covdata1 = DebugCoverageData("real/.coverage")
        covdata1.add_lines(LINES_1)
        covdata1.write()
        os.symlink("real/.coverage", ".coverage")

        self.make_file("victim.txt", "don't delete me")
        self.make_file("real/.coverage-journal", bytes=hostile_journal("victim.txt"))

        covdata2 = DebugCoverageData()
        msg = r"Couldn't use data file '.*\.coverage': it has a journal file to roll back"
        with pytest.raises(DataError, match=msg):
            covdata2.read()
        self.assert_exists("victim.txt")

    def test_writing_after_erasing_with_hostile_journal(self) -> None:
        # "coverage run" erases the data file before writing it.  The journal
        # beside it isn't refused then: SQLite discards a journal beside an
        # empty database without rolling it back.
        covdata1 = DebugCoverageData()
        covdata1.add_lines(LINES_1)
        covdata1.write()

        self.make_file("victim.txt", "don't delete me")
        self.make_file(".coverage-journal", bytes=hostile_journal("victim.txt"))

        covdata2 = DebugCoverageData()
        covdata2.erase()
        covdata2.add_lines(LINES_1)
        covdata2.write()

        covdata3 = DebugCoverageData()
        covdata3.read()
        assert_line_counts(covdata3, SUMMARY_1)
        self.assert_exists("victim.txt")

    def test_combining_from_nonexistent_directories(self) -> None:
        covdata = DebugCoverageData()
        msg = "Couldn't combine from non-existent path 'xyzzy'"
        with pytest.raises(NoDataError, match=msg):
            combine_parallel_data(covdata, data_paths=["xyzzy"])

    @pytest.mark.parametrize("arcs_first", [False, True])
    def test_combining_cant_mix_lines_and_arcs(self, arcs_first: bool) -> None:
        # The error names the data file that doesn't match the data already
        # combined, and the data file it is combined into.
        covdata1 = DebugCoverageData(suffix="1")
        covdata2 = DebugCoverageData(suffix="2")
        if arcs_first:
            covdata1.add_arcs(ARCS_3)
            covdata2.add_lines(LINES_1)
            msg = (
                "Can't combine statement coverage data with branch data: "
                + r"data file '.*\.coverage\.2' didn't measure branch coverage, "
                + r"but data file '.*\.coverage' did$"
            )
        else:
            covdata1.add_lines(LINES_1)
            covdata2.add_arcs(ARCS_3)
            msg = (
                "Can't combine branch coverage data with statement data: "
                + r"data file '.*\.coverage\.2' measured branch coverage, "
                + r"but data file '.*\.coverage' didn't$"
            )
        covdata1.write()
        covdata2.write()

        covdata3 = DebugCoverageData()
        with pytest.raises(DataError, match=msg) as excinfo:
            combine_parallel_data(covdata3)
        assert excinfo.value.slug == "cant-combine"

        # The data file named in the message is still there to be examined.
        self.assert_exists(".coverage.2")

    def test_interleaved_erasing_bug716(self) -> None:
        # pytest-cov could produce this scenario. #716
        covdata1 = DebugCoverageData()
        covdata2 = DebugCoverageData()
        # this used to create the .coverage database file..
        covdata2.set_context("")
        # then this would erase it all..
        covdata1.erase()
        # then this would try to use tables that no longer exist.
        # "no such table: meta"
        covdata2.add_lines(LINES_1)

    @pytest.mark.parametrize(
        "dpart, fpart",
        [
            ("", "[b-a]"),
            ("[3-1]", ""),
            ("[3-1]", "[b-a]"),
        ],
    )
    def test_combining_with_crazy_filename(self, dpart: str, fpart: str) -> None:
        dirname = f"py{dpart}"
        basename = f"{dirname}/.coverage{fpart}"
        os.makedirs(dirname)

        covdata1 = CoverageData(basename=basename, suffix="1")
        covdata1.add_lines(LINES_1)
        covdata1.write()

        covdata2 = CoverageData(basename=basename, suffix="2")
        covdata2.add_lines(LINES_2)
        covdata2.write()

        covdata3 = CoverageData(basename=basename)
        combine_parallel_data(covdata3)
        assert_line_counts(covdata3, SUMMARY_1_2)
        assert_measured_files(covdata3, MEASURED_FILES_1_2)
        self.assert_file_count(glob.escape(basename) + ".*", 0)

    def test_meta_data(self) -> None:
        # TODO: do we care about this?
        # The metadata written to the data file shouldn't interfere with
        # hashing to remove duplicates, except for debug=process, which
        # writes debugging info as metadata.
        debug = DebugControlString(options=[])
        covdata1 = CoverageData(basename="meta.1", debug=debug)
        covdata1.add_lines(LINES_1)
        covdata1.write()
        with sqlite3.connect("meta.1") as con:
            data = {k for (k,) in con.execute("select key from meta")}
        assert {"has_arcs", "version"} <= data

        debug = DebugControlString(options=["process"])
        covdata2 = CoverageData(basename="meta.2", debug=debug)
        covdata2.add_lines(LINES_1)
        covdata2.write()
        with sqlite3.connect("meta.2") as con:
            data = {k for (k,) in con.execute("select key from meta")}
        assert {"has_arcs", "sys_argv", "version", "when"} <= data

    def make_data_files(self, spec: str, arcs: bool) -> list[CoverageData]:
        """Make a number data files.

        `spec` is a string dictating the data for each file. Same characters
        in spec produce identical data in the corresponding files.
        """
        datas = []
        for ifile, c in enumerate(spec):
            files_lines = {f"code_{i}.py": list(range(1, 100)) for i in range(10)}
            files_lines[f"more_code_{c}.py"] = list(range(1, 10, 2))
            if arcs:
                files_arcs = {
                    fname: [(lineno, 1000) for lineno in lines]
                    for fname, lines in files_lines.items()
                }
                kwargs: dict[str, Any] = {"arcs": files_arcs}
            else:
                kwargs = {"lines": files_lines}
            datas.append(self.make_data_file(".coverage", suffix=str(ifile), **kwargs))
        return datas

    @pytest.mark.parametrize(
        "spec, combine_or_skip",
        [
            ("abcdef", "cccccc"),
            ("aaaaaa", "csssss"),
            ("ababac", "ccsssc"),
            ("aaaaab", "cssssc"),
        ],
    )
    @pytest.mark.parametrize("arcs", [False, True])
    def test_skipping_duplicates(self, spec: str, combine_or_skip: str, arcs: bool) -> None:
        # Check that DataFileClassifier correctly notices when data is
        # duplicated, and tells us to combine new data and skip duplicates.
        datas = self.make_data_files(spec, arcs=arcs)
        classifier = DataFileClassifier()
        for data_file, c_or_s in zip(datas, combine_or_skip):
            file_action = classifier.classify(data_file.data_filename())
            assert file_action[0] == c_or_s


class DumpsLoadsTest(CoverageTest):
    """Tests of CoverageData.dumps and loads."""

    run_in_temp_dir = False

    @pytest.mark.parametrize("klass", [CoverageData, DebugCoverageData])
    def test_serialization(self, klass: TCoverageData) -> None:
        covdata1 = klass(no_disk=True)
        covdata1.add_lines(LINES_1)
        covdata1.add_lines(LINES_2)
        serial = covdata1.dumps()

        covdata2 = klass(no_disk=True)
        covdata2.loads(serial)
        assert_line_counts(covdata2, SUMMARY_1_2)
        assert_measured_files(covdata2, MEASURED_FILES_1_2)

    def test_misfed_serialization(self) -> None:
        covdata = CoverageData(no_disk=True)
        bad_data = b"Hello, world!\x07 " + b"z" * 100
        msg = rf"Unrecognized serialization: {re.escape(repr(bad_data[:40]))} \(head of {len(bad_data)} bytes\)"
        with pytest.raises(DataError, match=msg):
            covdata.loads(bad_data)


class NoDiskTest(CoverageTest):
    """Tests of in-memory CoverageData."""

    run_in_temp_dir = False

    def test_updating(self) -> None:
        # https://github.com/coveragepy/coveragepy/issues/1323
        a = CoverageData(no_disk=True)
        a.add_lines({"foo.py": [10, 20, 30]})
        assert a.measured_files() == {"foo.py"}

        b = CoverageData(no_disk=True)
        b.update(a)
        assert b.measured_files() == {"foo.py"}

    @pytest.mark.skipif(not env.CPYTHON, reason="Only CPython frees objects right away")
    def test_freed_without_gc(self) -> None:
        # We don't close in-memory connections, so they have to go away with the
        # data object, not at some later garbage collection.
        covdata = CoverageData(no_disk=True)
        covdata.add_lines({"foo.py": [10, 20, 30]})
        ref = weakref.ref(covdata)
        gc.disable()
        try:
            del covdata
            assert ref() is None
        finally:
            gc.enable()

    @pytest.mark.flaky
    def test_erase_doesnt_leak_memory(self) -> None:
        # https://github.com/coveragepy/coveragepy/issues/2138
        # Repeated erase cycles on no_disk data should not leak memory
        # from unclosed in-memory database connections.

        # Keep references to erased data objects, simulating how
        # Coverage._data_to_close accumulates them.
        old_data = []

        # Warmup
        covdata = CoverageData(no_disk=True)
        covdata.add_lines({"foo.py": list(range(1, 1000))})
        covdata.erase()
        old_data.append(covdata)

        gc.collect()
        baseline = osinfo.process_ram()

        for _ in range(200):
            covdata = CoverageData(no_disk=True)
            covdata.add_lines({"foo.py": list(range(1, 1000))})
            covdata.erase()
            old_data.append(covdata)

        gc.collect()
        growth = osinfo.process_ram() - baseline
        # Before fixing 2138, 200 cycles leaked ~44MB from unclosed in-memory
        # SQLite databases.  With the fix, growth is well under 1MB.
        assert growth < 4_000_000, f"Memory grew by {growth:,} bytes over 200 erase cycles"
