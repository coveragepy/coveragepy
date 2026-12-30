/* Licensed under the Apache License: http://www.apache.org/licenses/LICENSE-2.0 */
/* For details: https://github.com/coveragepy/coveragepy/blob/main/NOTICE.txt */

// Tests of coverage.py HTML report chunk navigation.
/*global QUnit, coverage */

// Test helpers

function selection_is(assert, sel) {
    raw_selection_is(assert, sel, true);
}

function raw_selection_is(assert, sel, check_highlight) {
    var beg = sel[0], end = sel[1];
    assert.equal(coverage.sel_begin, beg);
    assert.equal(coverage.sel_end, end);
    if (check_highlight) {
        assert.equal(document.querySelectorAll("#source .n.highlight").length, end-beg);
    }
}

// The spec is a list of "rbw" letters, indicating colors of successive lines.
// We set the show_r and show_b classes for r and b.
function build_fixture(spec) {
    const fixture = document.getElementById("source");

    for (let i = 0; i < spec.length; i++) {
        const number = i + 1;
        const line = document.createElement("p");
        const klass = spec[i];
        line.className = klass === "w" ? klass : `${klass} show_${klass}`;

        const line_number = document.createElement("span");
        line_number.className = "n";
        const link = document.createElement("a");
        link.id = `t${number}`;
        link.href = `#t${number}`;
        link.textContent = number;
        line_number.append(link);
        line.append(line_number);
        fixture.append(line);
    }
    coverage.set_sel(0);
}

// After every test, clear out the source lines we injected with build_fixture.
QUnit.testDone(function() {
    const fixture = document.getElementById("source");
    fixture.replaceChildren();
});

// Tests

// Zero-chunk tests

QUnit.module("Zero-chunk navigation", {
    beforeEach: function () {
        build_fixture("wwww");
    }
});

QUnit.test("set_sel defaults", function (assert) {
    coverage.set_sel(2);
    assert.equal(coverage.sel_begin, 2);
    assert.equal(coverage.sel_end, 3);
});

QUnit.test("No first chunk to select", function (assert) {
    coverage.to_first_chunk();
    assert.expect(0);
});

// One-chunk tests

[
    ['rrrrr', [1,6]],
    ['r', [1,2]],
    ['wwrrrr', [3,7]],
    ['wwrrrrww', [3,7]],
    ['rrrrww', [1,5]]
].forEach(function (params) {

    // Each of these tests uses a fixture with one highlighted chunks.
    var id = params[0];
    var c1 = params[1];

    QUnit.module("One-chunk navigation - " + id, {
        beforeEach: function () {
            build_fixture(id);
        }
    });

    QUnit.test("First chunk", function (assert) {
        coverage.to_first_chunk();
        selection_is(assert, c1);
    });

    QUnit.test("Next chunk is first chunk", function (assert) {
        coverage.to_next_chunk();
        selection_is(assert, c1);
    });

    QUnit.test("There is no next chunk", function (assert) {
        coverage.to_first_chunk();
        coverage.to_next_chunk();
        selection_is(assert, c1);
    });

    QUnit.test("There is no prev chunk", function (assert) {
        coverage.to_first_chunk();
        coverage.to_prev_chunk();
        selection_is(assert, c1);
    });
});

// Two-chunk tests

[
    ['rrwwrrrr', [1,3], [5,9]],
    ['rb', [1,2], [2,3]],
    ['rbbbbbbbbbb', [1,2], [2,12]],
    ['rrrrrrrrrrb', [1,11], [11,12]],
    ['wrrwrrrrw', [2,4], [5,9]],
    ['rrrbbb', [1,4], [4,7]]
].forEach(function (params) {

    // Each of these tests uses a fixture with two highlighted chunks.
    var id = params[0];
    var c1 = params[1];
    var c2 = params[2];

    QUnit.module("Two-chunk navigation - " + id, {
        beforeEach: function () {
            build_fixture(id);
        }
    });

    QUnit.test("First chunk", function (assert) {
        coverage.to_first_chunk();
        selection_is(assert, c1);
    });

    QUnit.test("Next chunk is first chunk", function (assert) {
        coverage.to_next_chunk();
        selection_is(assert, c1);
    });

    QUnit.test("Move to next chunk", function (assert) {
        coverage.to_first_chunk();
        coverage.to_next_chunk();
        selection_is(assert, c2);
    });

    QUnit.test("Move to first chunk", function (assert) {
        coverage.to_first_chunk();
        coverage.to_next_chunk();
        coverage.to_first_chunk();
        selection_is(assert, c1);
    });

    QUnit.test("Move to previous chunk", function (assert) {
        coverage.to_first_chunk();
        coverage.to_next_chunk();
        coverage.to_prev_chunk();
        selection_is(assert, c1);
    });

    QUnit.test("Next doesn't move after last chunk", function (assert) {
        coverage.to_first_chunk();
        coverage.to_next_chunk();
        coverage.to_next_chunk();
        selection_is(assert, c2);
    });

    QUnit.test("Prev doesn't move before first chunk", function (assert) {
        coverage.to_first_chunk();
        coverage.to_next_chunk();
        coverage.to_prev_chunk();
        coverage.to_prev_chunk();
        selection_is(assert, c1);
    });

});

QUnit.module("Miscellaneous");

QUnit.test("Keyboard help can take focus and respond to its shortcut", function (assert) {
    function pressQuestionMark() {
        document.activeElement.dispatchEvent(new KeyboardEvent("keypress", {key: "?", bubbles: true}));
    }

    const toggle = document.getElementById("help_panel_state");
    const panel = document.getElementById("help_panel");
    toggle.focus();
    assert.strictEqual(document.activeElement, toggle, "The help checkbox can take focus");
    toggle.click();
    assert.ok(panel.getClientRects().length, "Activating the checkbox opens help");
    pressQuestionMark();
    assert.notOk(panel.getClientRects().length, "The shortcut closes help");

    document.getElementById("filter").focus();
    pressQuestionMark();
    assert.notOk(toggle.checked, "Typing in the filter leaves help closed");
});

QUnit.test("Jump from a line selected", function (assert) {
    build_fixture("rrwwrr");
    coverage.set_sel(3);
    coverage.to_next_chunk();
    selection_is(assert, [5,7]);
});

QUnit.test("Line numbers include coverage status as alternative text", function (assert) {
    const cases = [
        ["run", "covered"],
        ["mis show_mis", "missing"],
        ["exc show_exc", "excluded"],
        ["par run show_par", "partial"],
        ["pln", ""]
    ];
    build_fixture("w".repeat(cases.length));
    cases.forEach(([classes, status], i) => {
        const link = document.getElementById(`t${i + 1}`);
        link.closest("p").className = classes;
        const content = getComputedStyle(link, "::after").content;
        assert.equal(content, status ? `"" / " ${status}"` : "none", classes);
    });
});

// Tests of select_line_or_chunk.

[
    // The data for each test: a spec for the fixture to build, and an array
    // of the selection that will be selected by select_line_or_chunk for
    // each line in the fixture.
    ['rrwwrr', [[1,3], [1,3], [3,4], [4,5], [5,7], [5,7]]],
    ['rb', [[1,2], [2,3]]],
    ['r', [[1,2]]],
    ['w', [[1,2]]],
    ['www', [[1,2], [2,3], [3,4]]],
    ['wwwrrr', [[1,2], [2,3], [3,4], [4,7], [4,7], [4,7]]],
    ['rrrwww', [[1,4], [1,4], [1,4], [4,5], [5,6], [6,7]]],
    ['rrrbbb', [[1,4], [1,4], [1,4], [4,7], [4,7], [4,7]]]
].forEach(function (params) {

    // Each of these tests uses a fixture with two highlighted chunks.
    var id = params[0];
    var sels = params[1];

    QUnit.module("Select line or chunk - " + id, {
        beforeEach: function () {
            build_fixture(id);
        }
    });

    sels.forEach(function (sel, i) {
        const line_number = i + 1;
        QUnit.test("Select line " + line_number, function (assert) {
            coverage.select_line_or_chunk(line_number);
            raw_selection_is(assert, sel);
        });
    });
});

// Tests of coverage.display_covered.

// The total in the footer of the index page is recomputed here in the browser
// when rows are filtered, and has to clamp the way the server does: rounding
// can never produce "0" or "100".  See issue 2256.
QUnit.module("Display covered");

[
    // [pc, precision, expected]

    // The same cases as test_results.py's test_display_covered.
    [47.87, 0, "48"],
    [47.87, 1, "47.9"],
    [99.995, 0, "99"],
    [99.99995, 2, "99.99"],

    // Rounding must not turn "not quite all" into "all": these used to show
    // 100%, or 0% for the last one.
    [249 * 100 / 250, 0, "99"],
    [199 * 100 / 200, 0, "99"],
    [999 * 100 / 1000, 0, "99"],
    [4 * 100 / 1000, 0, "1"],

    // Truly zero and truly 100 are kept.
    [0, 0, "0"],
    [100, 0, "100"],
    [0, 2, "0.00"],
    [100, 2, "100.00"],

    // Nothing to cover is reported as 100%, like Numbers._percent() does.
    [100, 1, "100.0"]
].forEach(function (params) {
    QUnit.test(
        "display_covered " + params[0] + " at precision " + params[1],
        function (assert) {
            assert.equal(coverage.display_covered(params[0], params[1]), params[2]);
        }
    );
});
