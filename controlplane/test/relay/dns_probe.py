"""Check exit DNS and the exit-local RTT responder over the authenticated outbound."""

import os
import struct
import subprocess
import sys


def challenge(pipe, name):
    ident = os.urandom(2)
    query = ident + bytes.fromhex("01000001000000000000") + name + bytes.fromhex("00010001")
    pipe.stdin.write(struct.pack("!H", len(query)) + query)
    pipe.stdin.flush()
    size = struct.unpack("!H", pipe.stdout.read(2))[0]
    assert 12 <= size <= 512
    reply = pipe.stdout.read(size)
    assert reply[:2] == ident and reply[2] & 128
    return reply


def connect(destination):
    return subprocess.Popen(
        [
            "/bin/lab/sing-box",
            "-c",
            sys.argv[1],
            "tools",
            "connect",
            "--outbound",
            "egress",
            destination,
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )

if __name__ == "__main__":
    import signal

    signal.alarm(5)
    pipe = connect("192.0.2.254:53053")
    try:

        for _ in range(2):
            reply = challenge(pipe, b"\x03rtt\x06aifree\x07invalid\x00")
            assert reply[3] & 15 == 0 and reply[-4:] == bytes([192, 0, 2, 42])
        other = challenge(pipe, b"\x07example\x03org\x00")
        assert other[3] & 15 == 5, "other names must be refused before system DNS"
    finally:
        pipe.kill()
        pipe.wait()

    pipe = connect("192.0.2.53:53")
    try:
        reply = challenge(pipe, b"\x09localhost\x00")
        assert reply[3] & 15 == 0 and reply[-4:] == bytes([127, 0, 0, 1]), "exit DNS must resolve while RTT is enrolled"
    finally:
        pipe.kill()
        pipe.wait()
