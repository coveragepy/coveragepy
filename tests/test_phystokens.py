# Licensed under the Apache License: http://www.apache.org/licenses/LICENSE-2.0
# For details: https://github.com/coveragepy/coveragepy/blob/main/NOTICE.txt

"""Tests for coverage.py's improved tokenizer."""

from __future__ import annotations

import os.path
import re
import sys
import textwrap
import warnings
from pathlib import Path

import pytest

from coverage import env
from coverage.phystokens import source_encoding, source_token_lines
from coverage.python import get_python_source
from tests.coveragetest import TESTS_DIR, CoverageTest
from tests.helpers import all_our_source_files

# A simple program and its token stream.
SIMPLE = """\
# yay!
def foo():
  say('two = %d' % 2)
"""

SIMPLE_TOKENS = [
    [("com", "# yay!")],
    [("key", "def"), ("ws", " "), ("nam", "foo"), ("op", "("), ("op", ")"), ("op", ":")],
    [
        ("ws", "  "),
        ("nam", "say"),
        ("op", "("),
        ("str", "'two = %d'"),
        ("ws", " "),
        ("op", "%"),
        ("ws", " "),
        ("num", "2"),
        ("op", ")"),
    ],
]

# Mixed-white-space program, and its token stream.
MIXED_WS = """\
def hello():
        a="Hello world!"
\tb="indented"
"""

MIXED_WS_TOKENS = [
    [("key", "def"), ("ws", " "), ("nam", "hello"), ("op", "("), ("op", ")"), ("op", ":")],
    [("ws", "        "), ("nam", "a"), ("op", "="), ("str", '"Hello world!"')],
    [("ws", "        "), ("nam", "b"), ("op", "="), ("str", '"indented"')],
]

# https://github.com/coveragepy/coveragepy/issues/822
BUG_822 = """\
print( "Message 1" )
array = [ 1,2,3,4,       # 4 numbers \\
          5,6,7 ]        # 3 numbers
print( "Message 2" )
"""


class PhysTokensTest(CoverageTest):
    """Tests for coverage.py's improved tokenizer."""

    run_in_temp_dir = False

    def check_tokenization(self, source: str) -> None:
        """Tokenize `source`, then put it back together, should be the same."""
        tokenized = ""
        for line in source_token_lines(source):
            text = "".join(t for _, t in line)
            tokenized += text + "\n"
        # source_token_lines doesn't preserve trailing spaces, so trim all that
        # before comparing. It also expands tabs.
        source = source.replace("\r\n", "\n")
        source = re.sub(r"(?m)[ \t]+$", "", source).expandtabs(8)
        tokenized = re.sub(r"(?m)[ \t]+$", "", tokenized)
        assert source == tokenized

    def check_file_tokenization(self, fname: str) -> None:
        """Use the contents of `fname` for `check_tokenization`."""
        self.check_tokenization(get_python_source(fname))

    def test_simple(self) -> None:
        assert list(source_token_lines(SIMPLE)) == SIMPLE_TOKENS
        self.check_tokenization(SIMPLE)

    def test_missing_final_newline(self) -> None:
        # We can tokenize source that is missing the final newline.
        assert list(source_token_lines(SIMPLE.rstrip())) == SIMPLE_TOKENS

    def test_tab_indentation(self) -> None:
        # Mixed tabs and spaces...
        assert list(source_token_lines(MIXED_WS)) == MIXED_WS_TOKENS

    def test_bug_822(self) -> None:
        self.check_tokenization(BUG_822)

    def test_tokenize_all_our_files(self) -> None:
        bad = []
        for fname, source in all_our_source_files():
            try:
                self.check_tokenization(source)
            except AssertionError:  # pragma: only failure
                bad.append(str(fname.relative_to(Path.cwd())))
        assert bad == []

    def test_1828(self) -> None:
        # https://github.com/coveragepy/coveragepy/pull/1828
        tokens = list(
            source_token_lines(
                textwrap.dedent("""
                    x = \\
                        1
                    a = ["aaa",\\
                         "bbb \\
                         ccc"]
                """)
            )
        )
        assert tokens == [
            [],
            [("nam", "x"), ("ws", " "), ("op", "="), ("ws", " "), ("xx", "\\")],
            [("ws", "    "), ("num", "1")],
            [
                ("nam", "a"),
                ("ws", " "),
                ("op", "="),
                ("ws", " "),
                ("op", "["),
                ("str", '"aaa"'),
                ("op", ","),
                ("xx", "\\"),
            ],
            [("ws", "     "), ("str", '"bbb \\')],
            [("str", '     ccc"'), ("op", "]")],
        ]

    def test_backslash_only_lines(self) -> None:
        # A line with only a backslash continuation has no tokens, but it's
        # still a line of the source.
        source = textwrap.dedent("""\
            a = (b,  # c
                \\
            )
            x = 1 + \\
                \\
                2
            \\
            y = 3
            if a:
                \\
                z = 4
            """)
        self.check_tokenization(source)
        tokens = list(source_token_lines(source))
        assert tokens[1] == [("ws", "    "), ("xx", "\\")]
        assert tokens[6] == [("xx", "\\")]
        assert tokens[7] == [("nam", "y"), ("ws", " "), ("op", "="), ("ws", " "), ("num", "3")]

    @pytest.mark.parametrize(
        "source",
        [
            # The first line of the string ends like the token before it.
            """\
            options = {
                "ciphers": "AES256:\\
                            AES128",
            }
            x = 1
            """,
            """\
            check(result, "Once a month has passed, \\
                records may be set")
            x = 1
            """,
            """\
            query = "SELECT a FROM t WHERE b = \\
                1"
            x = 1
            """,
            # Some backslashes continue the line, and some are in the strings.
            """\
            a = \\
                "b = \\
                c" \\
                "d" + \\
                "+ \\
                e"
            x = 1
            """,
        ],
    )
    def test_backslash_in_string_like_previous_token(self, source: str) -> None:
        # The backslash is part of the string, so it isn't also a continuation.
        source = textwrap.dedent(source)
        self.check_tokenization(source)
        tokens = list(source_token_lines(source))
        assert len(tokens) == source.count("\n")
        assert tokens[-1] == [("nam", "x"), ("ws", " "), ("op", "="), ("ws", " "), ("num", "1")]

    @pytest.mark.parametrize(
        "fname",
        [
            "stress_phystoken.tok",
            "stress_phystoken_dos.tok",
        ],
    )
    def test_stress(self, fname: str) -> None:
        # Check the tokenization of the stress-test files.
        # And check that those files haven't been incorrectly "fixed".
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", message=r".*invalid escape sequence")

            stress = os.path.join(TESTS_DIR, fname)
            self.check_file_tokenization(stress)
            with open(stress, encoding="utf-8") as fstress:
                assert re.search(r"(?m) $", fstress.read()), f"{stress} needs a trailing space."

    def test_fstring_middle(self) -> None:
        tokens = list(
            source_token_lines(
                textwrap.dedent("""\
                    f'Look: {x} {{x}}!'
                """)
            )
        )
        if env.PYBEHAVIOR.fstring_syntax:
            assert tokens == [
                [
                    ("fst", "f'"),
                    ("fst", "Look: "),
                    ("op", "{"),
                    ("nam", "x"),
                    ("op", "}"),
                    ("fst", " {{"),
                    ("fst", "x}}"),
                    ("fst", "!"),
                    ("fst", "'"),
                ],
            ]
        else:
            assert tokens == [[("str", "f'Look: {x} {{x}}!'")]]

    def test_fstring_named_unicode_escapes(self) -> None:
        # The braces of \N{...} escapes aren't doubled, unlike literal braces.
        self.check_tokenization(
            textwrap.dedent("""\
                f'\\N{BULLET} {x} {{x}}'
                f'{x}\\N{BULLET}}}{{ \\N{BULLET}x}}'
                f'\\\\N{{x}} \\\\\\N{BULLET}}}'
                rf'\\N{{x}} {x}'
                f'''{{
                \\N{BULLET}}}
                '''
                """)
        )

    def test_tstrings(self) -> None:
        self.check_tokenization(
            textwrap.dedent("""\
                t'Look: {x} {{x}}! \\N{BULLET}'
                t'continued \\
                line {x}'
                t'''{{
                }}'''
                """)
        )


class SoftKeywordTest(CoverageTest):
    """Tests the tokenizer handling soft keywords."""

    run_in_temp_dir = False

    def test_soft_keywords_match_case(self) -> None:
        source = textwrap.dedent("""\
            match re.match(something):
                case ["what"]:
                    match = case("hello")
                case [_]:
                    match("hello")
                    match another.thing:
                        case 1:
                            pass

            class case(): pass
            def match():
                global case
            """)
        tokens = list(source_token_lines(source))
        assert tokens[0][0] == ("key", "match")
        assert tokens[0][4] == ("nam", "match")
        assert tokens[1][1] == ("key", "case")
        assert tokens[2][1] == ("nam", "match")
        assert tokens[2][5] == ("nam", "case")
        assert tokens[3][1] == ("key", "case")
        assert tokens[4][1] == ("nam", "match")
        assert tokens[5][1] == ("key", "match")
        assert tokens[6][1] == ("key", "case")
        assert tokens[9][2] == ("nam", "case")
        assert tokens[10][2] == ("nam", "match")
        assert tokens[11][3] == ("nam", "case")

    @pytest.mark.skipif(sys.version_info < (3, 12), reason="type isn't a soft keyword until 3.12")
    def test_soft_keyword_type(self) -> None:
        source = textwrap.dedent("""\
            type Point = tuple[float, float]
            type(int)
            """)
        tokens = list(source_token_lines(source))
        assert tokens[0][0] == ("key", "type")
        assert tokens[1][0] == ("nam", "type")

    @pytest.mark.skipif(sys.version_info < (3, 15), reason="lazy isn't a soft keyword until 3.15")
    def test_soft_keyword_lazy(self) -> None:
        source = textwrap.dedent("""\
            lazy import foo
            lazy from foo import bar
            def lazy(f): pass
            lazy(12)
            """)
        tokens = list(source_token_lines(source))
        assert tokens[0][0] == ("key", "lazy")
        assert tokens[1][0] == ("key", "lazy")
        assert tokens[2][2] == ("nam", "lazy")
        assert tokens[3][0] == ("nam", "lazy")


# The default source file encoding.
DEF_ENCODING = "utf-8"


ENCODING_DECLARATION_SOURCES = [
    # Various forms from http://www.python.org/dev/peps/pep-0263/
    (1, b"# coding=cp850\n\n", "cp850"),
    (1, b"# coding=latin-1\n", "iso-8859-1"),
    (1, b"# coding=iso-latin-1\n", "iso-8859-1"),
    (1, b"#!/usr/bin/python\n# -*- coding: cp850 -*-\n", "cp850"),
    (1, b"#!/usr/bin/python\n# vim: set fileencoding=cp850:\n", "cp850"),
    (1, b"# This Python file uses this encoding: cp850\n", "cp850"),
    (1, b"# This file uses a different encoding:\n# coding: cp850\n", "cp850"),
    (1, b"\n# coding=cp850\n\n", "cp850"),
    (2, b"# -*-  coding:cp850 -*-\n# vim: fileencoding=cp850\n", "cp850"),
]


class SourceEncodingTest(CoverageTest):
    """Tests of source_encoding() for detecting encodings."""

    run_in_temp_dir = False

    def test_detect_source_encoding(self) -> None:
        for _, source, expected in ENCODING_DECLARATION_SOURCES:
            assert source_encoding(source) == expected, f"Wrong encoding in {source!r}"

    def test_detect_source_encoding_not_in_comment(self) -> None:
        # Should not detect anything here
        source = b"def parse(src, encoding=None):\n    pass"
        assert source_encoding(source) == DEF_ENCODING

    def test_dont_detect_source_encoding_on_third_line(self) -> None:
        # A coding declaration doesn't count on the third line.
        source = b"\n\n# coding=cp850\n\n"
        assert source_encoding(source) == DEF_ENCODING

    def test_detect_source_encoding_of_empty_file(self) -> None:
        # An important edge case.
        assert source_encoding(b"") == DEF_ENCODING

    def test_bom(self) -> None:
        # A BOM means utf-8.
        source = b"\xef\xbb\xbftext = 'hello'\n"
        assert source_encoding(source) == "utf-8-sig"

    def test_bom_with_encoding(self) -> None:
        source = b"\xef\xbb\xbf# coding: utf-8\ntext = 'hello'\n"
        assert source_encoding(source) == "utf-8-sig"

    def test_bom_is_wrong(self) -> None:
        # A BOM with an explicit non-utf8 encoding is an error.
        source = b"\xef\xbb\xbf# coding: cp850\n"
        with pytest.raises(SyntaxError, match="encoding problem: utf-8"):
            source_encoding(source)

    def test_unknown_encoding(self) -> None:
        source = b"# coding: klingon\n"
        with pytest.raises(SyntaxError, match="unknown encoding: klingon"):
            source_encoding(source)
