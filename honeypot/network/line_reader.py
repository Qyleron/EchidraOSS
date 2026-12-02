"""Line reading with a size limit, shared by the decoys."""

from __future__ import annotations

import asyncio

# The longest single line a visitor may send. Matches asyncio's own stream
# limit, which is what stops the HTTP, FTP and Telnet reads.
MAX_LINE_LENGTH = 64 * 1024
# How much of an over-long line is kept in the session record.
KEPT_LINE_LENGTH = 1000
_CUT_MARKER = "…[cut: line over 64 KB]"


class LineTooLong(Exception):
    """A visitor sent a line over the limit; `head` is how it started."""

    def __init__(self, head: bytes):
        super().__init__("line over 64 KB")
        self.head = head


def cut_line(text: str) -> str:
    """The start of an over-long line, marked as cut."""
    return text[:KEPT_LINE_LENGTH] + _CUT_MARKER


async def read_line(reader: asyncio.StreamReader) -> bytes:
    """Read one line like StreamReader.readline(), but keep the start of an
    over-long one. readline() throws the buffered bytes away before raising,
    so there would be nothing left to record."""
    try:
        return await reader.readuntil(b"\n")
    except asyncio.IncompleteReadError as exc:
        return exc.partial
    except asyncio.LimitOverrunError:
        raise LineTooLong(await reader.read(KEPT_LINE_LENGTH)) from None
