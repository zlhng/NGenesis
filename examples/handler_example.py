"""Example simulator handler: bustap simulate --serial COM11 --handler examples/handler_example.py

handle() is tried before the rules file. Return bytes to answer, or None to fall through.
This one answers Modbus RTU 'read holding registers' (function 0x03) with incrementing values.
"""
import struct

_counter = 0


def crc16(data: bytes) -> bytes:
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return struct.pack("<H", crc)


def handle(req: bytes):
    global _counter
    if len(req) == 8 and req[1] == 0x03 and crc16(req[:6]) == req[6:]:
        count = struct.unpack(">H", req[4:6])[0]
        _counter += 1
        body = bytes([req[0], 0x03, count * 2]) + b"".join(
            struct.pack(">H", (_counter + i) & 0xFFFF) for i in range(count))
        return body + crc16(body)
    return None
