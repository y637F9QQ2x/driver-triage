from __future__ import annotations

import pytest

from driver_triage.core.errors import DriverTriageError, ParseError
from driver_triage.core.reader import MAX_INPUT_SIZE, ByteReader, as_bytes, check_int


def test_parse_error_is_value_error_and_carries_offset():
    err = ParseError("bad", 0x10)
    assert isinstance(err, ValueError)
    assert isinstance(err, DriverTriageError)
    assert err.offset == 0x10
    assert "0x10" in str(err)
    assert ParseError("plain").offset is None
    assert str(ParseError("neg", -1)) == "neg"


def test_sequential_reads_little_endian():
    reader = ByteReader(bytes(range(16)))
    assert reader.size == 16
    assert reader.u8() == 0x00
    assert reader.u16() == 0x0201
    assert reader.u32() == 0x06050403
    assert reader.u64() == 0x0E0D0C0B0A090807
    assert reader.tell() == 15
    assert reader.remaining() == 1
    assert reader.read(1) == b"\x0f"
    assert reader.remaining() == 0


def test_pointer_and_peek():
    data = bytes.fromhex("efbeadde 11223344 55667788")
    reader = ByteReader(data)
    assert reader.pointer(4) == 0xDEADBEEF
    assert reader.pointer(8) == 0x8877665544332211
    assert reader.peek_uint(0, 2) == 0xBEEF
    assert reader.peek_bytes(4, 2) == b"\x11\x22"
    assert reader.tell() == 12  # peeks do not move


def test_seek_skip_and_offsets():
    reader = ByteReader(b"abcdef", offset=2)
    assert reader.tell() == 2
    reader.skip(2)
    assert reader.read(2) == b"ef"
    reader.seek(0)
    assert reader.read(1) == b"a"
    reader.seek(6)  # end is a valid position
    assert reader.remaining() == 0


@pytest.mark.parametrize("call", [
    lambda r: r.u64(),
    lambda r: r.read(5),
    lambda r: r.skip(9),
    lambda r: r.peek_uint(2, 4),
    lambda r: r.peek_bytes(0, 5),
    lambda r: r.seek(5),
    lambda r: r.seek(-1),
    lambda r: r.peek_uint(-1, 1),
    lambda r: r.read(-1),
    lambda r: r.peek_uint(0, 3),
    lambda r: r.pointer(2),
    lambda r: r.uint(16),
    lambda r: r.seek(True),
    lambda r: r.seek(1.0),
])
def test_out_of_bounds_and_bad_arguments_raise_parse_error(call):
    reader = ByteReader(b"\x00\x01\x02\x03")
    with pytest.raises(ParseError):
        call(reader)


def test_truncated_read_reports_offset():
    reader = ByteReader(b"\x00\x01")
    with pytest.raises(ParseError) as info:
        reader.peek_uint(1, 4)
    assert info.value.offset == 1


def test_accepts_bytes_like_inputs():
    assert ByteReader(bytearray(b"\x01\x00")).u16() == 1
    assert ByteReader(memoryview(b"\x02\x00")).u16() == 2


@pytest.mark.parametrize("bad", ["text", 123, None, [1, 2], object()])
def test_rejects_non_bytes(bad):
    with pytest.raises(ParseError):
        ByteReader(bad)  # type: ignore[arg-type]


def test_released_memoryview_is_parse_error():
    view = memoryview(b"abc")
    view.release()
    with pytest.raises(ParseError):
        as_bytes(view)


def test_size_cap():
    with pytest.raises(ParseError):
        as_bytes(b"x" * 11, max_size=10)
    assert len(as_bytes(b"x" * 10, max_size=10)) == 10
    assert MAX_INPUT_SIZE >= 64 * 1024 * 1024


def test_check_int():
    assert check_int(5, "v", 0, 10) == 5
    for bad in (-1, 11, True, 2.0, "3", None):
        with pytest.raises(ParseError):
            check_int(bad, "v", 0, 10)
