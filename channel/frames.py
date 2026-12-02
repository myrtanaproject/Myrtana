"""Frames of the window/core channel (stage 0, step A). Platform-independent.

Frame: length (4 bytes, big-endian) - number of bytes after this field (type + payload);
type (1 byte); payload - JSON in UTF-8. Frame size limit - MAX_FRAME_BYTES.
"""

import json
import struct

MAX_FRAME_BYTES = 256 * 1024

T_REQUEST = 0x01
T_RESPONSE = 0x02
T_ERROR = 0x03

KNOWN_TYPES = frozenset({T_REQUEST, T_RESPONSE, T_ERROR})


class FrameError(Exception):
    """Frame format violated. The connection must be closed."""


def encode(frame_type: int, payload: dict) -> bytes:
    if frame_type not in KNOWN_TYPES:
        raise FrameError(f"unknown frame type: {frame_type:#x}")
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    length = 1 + len(body)
    if length > MAX_FRAME_BYTES:
        raise FrameError("frame larger than the limit")
    return struct.pack(">I", length) + bytes([frame_type]) + body


class Decoder:
    """Stream parser. feed() takes arbitrary chunks and returns complete frames."""

    def __init__(self) -> None:
        self._buf = bytearray()

    def feed(self, data: bytes) -> list:
        self._buf.extend(data)
        frames = []
        while True:
            if len(self._buf) < 4:
                break
            (length,) = struct.unpack(">I", self._buf[:4])
            if length < 1:
                raise FrameError("frame length is zero")
            if length > MAX_FRAME_BYTES:
                raise FrameError("frame length larger than the limit")
            if len(self._buf) < 4 + length:
                break
            frame_type = self._buf[4]
            body = bytes(self._buf[5:4 + length])
            del self._buf[:4 + length]
            if frame_type not in KNOWN_TYPES:
                raise FrameError(f"unknown frame type: {frame_type:#x}")
            try:
                payload = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise FrameError("payload is not JSON") from exc
            if not isinstance(payload, dict):
                raise FrameError("payload is not an object")
            frames.append((frame_type, payload))
        return frames

    def pending(self) -> int:
        return len(self._buf)
