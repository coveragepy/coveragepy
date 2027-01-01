# Licensed under the Apache License: http://www.apache.org/licenses/LICENSE-2.0
# For details: https://github.com/coveragepy/coveragepy/blob/main/NOTICE.txt

"""Tests for coverage.py's bytecode analysis."""

from __future__ import annotations

import dis
from textwrap import dedent

from coverage import env
from coverage.bytecode import ByteParser, ByteToLine, op_set
from tests.coveragetest import CoverageTest


class BytecodeTest(CoverageTest):
    """Tests for bytecode.py"""

    def test_code_objects(self) -> None:
        bp = ByteParser(
            text=dedent("""\
                def f(x):
                    def g(y):
                        return {z for z in range(10)}
                    def j():
                        return [z for z in range(10)]
                    return g(x)
                def h(x):
                    return x+1
                """),
        )

        objs = list(bp.code_objects())

        expected = {"<module>", "f", "g", "j", "h"}
        if env.PYVERSION < (3, 12) or env.PYPY:
            # Comprehensions were compiled as implicit functions in earlier
            # versions of CPython. PyPy still compiles them that way.
            expected.update({"<setcomp>", "<listcomp>"})
        assert {c.co_name for c in objs} == expected

    def test_op_set(self) -> None:
        opcodes = op_set("LOAD_CONST", "NON_EXISTENT_OPCODE", "RETURN_VALUE")
        assert opcodes == {dis.opmap["LOAD_CONST"], dis.opmap["RETURN_VALUE"]}


BYTE_TO_LINE_CODE = (
    dedent("""\
        import sys

        def f(x):
            try:
                with open(x) as fx:
                    return [l for l in fx if l]
            except OSError:
                return None
            finally:
                print("done")

        class C:
            def m(self, *args, **kwargs):
                return {k: v for k, v in kwargs.items() if v} or args

        async def g(n):
            async for i in n:
                yield (lambda: i)()

        LONG = [
        """)
    + "".join(f"    {i},\n" for i in range(400))
    + "]\n"
)


def test_byte_to_line() -> None:
    # ByteToLine gives the same answers as a dict built from co_lines().
    for code in ByteParser(text=BYTE_TO_LINE_CODE).code_objects():
        expected = {}
        for start, end, lineno in code.co_lines():
            if lineno is not None:
                for offset in range(start, end, 2):
                    expected[offset] = lineno
        byte_to_line = ByteToLine(code)
        for offset in range(-4, len(code.co_code) + 4, 2):
            assert byte_to_line.get(offset) == expected.get(offset), (code.co_name, offset)


def test_byte_to_line_no_line() -> None:
    # Some code units have no line number.
    source = dedent("""\
        try:
            a = 2
        finally:
            b = 4
        """)
    code = compile(source, "<string>", "exec")
    assert any(lineno is None for _, _, lineno in code.co_lines())
    byte_to_line = ByteToLine(code)
    for start, end, lineno in code.co_lines():
        for offset in range(start, end, 2):
            assert byte_to_line.get(offset) == lineno
