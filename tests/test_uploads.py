#!/usr/bin/env python3
"""File uploads through a real listener.

Covers the multipart parser for pages and form actions (binary content that
contains CRLFs and dashes, text fields, empty values, malformed bodies) and that
a large upload does not leave its receive buffer allocated on the connection.

Usage:
    python test_uploads.py <path-to-test_uploads_server[.exe]>
"""
import ctypes
import http.client
import os
import socket
import subprocess
import sys
import time

CHECKS = 0
FAILURES = 0
BOUNDARY = "----webemtestboundary"


def check(cond, label):
    global CHECKS, FAILURES
    CHECKS += 1
    print(("  PASS  " if cond else "  FAIL  ") + label)
    if not cond:
        FAILURES += 1
    return bool(cond)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def fnv(data):
    h = 14695981039346656037
    for b in data:
        h = ((h ^ b) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return "%016x" % h


def line(name, data):
    return "%s:%d:%s" % (name, len(data), fnv(data))


def multipart(parts, tail=b"\r\n"):
    """parts: (name, data, content_type or None for a text field)"""
    body = b""
    for name, data, ctype in parts:
        body += ('--%s\r\nContent-Disposition: form-data; name="%s"' % (BOUNDARY, name)).encode()
        if ctype:
            body += ('; filename="f.bin"\r\nContent-Type: %s' % ctype).encode()
        body += b"\r\n\r\n" + data + b"\r\n"
    return body + ("--%s--" % BOUNDARY).encode() + tail


def post(conn, path, body, ctype="multipart/form-data; boundary=" + BOUNDARY):
    conn.request("POST", path, body, {"Content-Type": ctype, "Connection": "keep-alive"})
    r = conn.getresponse()
    return r.status, r.read()


def private_bytes(pid):
    if os.name == "nt":
        from ctypes import wintypes

        class PMC(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
                (n, ctypes.c_size_t) for n in (
                    "PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage",
                    "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage",
                    "PagefileUsage", "PeakPagefileUsage")]

        k32 = ctypes.windll.kernel32
        k32.OpenProcess.restype = wintypes.HANDLE
        handle = k32.OpenProcess(0x1000, False, pid)
        if not handle:
            return None
        c = PMC(cb=ctypes.sizeof(PMC))
        ok = ctypes.windll.psapi.GetProcessMemoryInfo(wintypes.HANDLE(handle), ctypes.byref(c), c.cb)
        k32.CloseHandle(wintypes.HANDLE(handle))
        return c.PagefileUsage if ok and c.PagefileUsage else None
    try:
        with open("/proc/%d/status" % pid) as f:
            for row in f:
                if row.startswith("VmData:"):
                    return int(row.split()[1]) * 1024
    except OSError:
        pass
    return None


def parser_tests(port):
    binary = os.urandom(100000) + b"\r\n--\r\n\x00--" + BOUNDARY[:-1].encode() + os.urandom(5000)
    parts = [("name", b"hello world", None), ("empty", b"", None), ("file", binary, "application/octet-stream"),
             ("icon", b"\x89PNG\r\n\x1a\n", "image/png")]
    expected = sorted(line(n, d) for n, d, _ in parts)

    for path in ("/api/upload", "/upload.webem"):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        status, answer = post(conn, path, multipart(parts))
        check(status == 200 and sorted(answer.decode().split()) == expected, path + ": all parts arrive intact")
        status, answer = post(conn, path, multipart(parts))
        check(status == 200 and sorted(answer.decode().split()) == expected, path + ": again on the same connection")
        conn.close()

    good = multipart([("a", b"1", None)])
    bad = {
        "no line end after the closing boundary": multipart([("a", b"1", None)], tail=b""),
        "no closing boundary": good[: good.rindex(b"--" + BOUNDARY.encode())],
        "no CRLF at all": b"garbage",
        "unknown part type": multipart([("a", b"1", "application/unknown")]),
        "boundary glued to the value start": ("--%s\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n--%s--\r\n"
                                             % (BOUNDARY, BOUNDARY)).encode(),
    }
    for label, body in bad.items():
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        status, answer = post(conn, "/upload.webem", body)
        check(status != 200, "form action refuses: " + label)
        conn.close()

    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    status, answer = post(conn, "/upload.webem", good)
    check(status == 200 and answer.decode().split() == [line("a", b"1")], "server still serves uploads afterwards")
    conn.close()


def buffer_test(port, pid):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    big = os.urandom(24 * 1024 * 1024)
    small = multipart([("a", b"1", None)])
    post(conn, "/upload.webem", small)
    before = private_bytes(pid)
    if before is None:
        print("  SKIP  memory check (no way to read process memory here)")
        return
    status, answer = post(conn, "/upload.webem", multipart([("file", big, "application/octet-stream")]))
    check(status == 200 and answer.decode().split() == [line("file", big)], "large upload arrives intact")
    # A second request on the same, still open connection
    status, _ = post(conn, "/upload.webem", small)
    check(status == 200, "keep-alive connection survives a large upload")
    time.sleep(0.5)
    kept = private_bytes(pid) - before
    check(kept < 16 * 1024 * 1024, "receive buffer released after the upload (%.1f MB kept)" % (kept / 2**20))
    conn.close()


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    port = free_port()
    proc = subprocess.Popen([sys.argv[1], str(port)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        if not proc.stdout.readline().startswith(b"READY"):
            print("server did not start")
            return 1
        time.sleep(0.3)
        parser_tests(port)
        buffer_test(port, proc.pid)
    finally:
        proc.kill()
        proc.wait()
    print("%d checks, %d failures" % (CHECKS, FAILURES))
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
