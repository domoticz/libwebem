#!/usr/bin/env python3
"""File uploads through a real listener.

Covers the multipart parser for pages and form actions (binary content that
contains CRLFs and dashes, text fields, empty values, malformed bodies) and that
a large upload does not leave its receive buffer allocated on the connection,
and large uploads of an action named with AllowFileUpload going to disk: only
for administrators, intact, without a matching amount of memory, and with the
temporary file gone afterwards.

Usage:
    python test_uploads.py <path-to-test_uploads_server[.exe]>
"""
import ctypes
import http.client
import os
import shutil
import socket
import subprocess
import sys
import tempfile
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

    for path in ("/api/upload", "/plain.webem"):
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
        status, answer = post(conn, "/plain.webem", body)
        check(status != 200, "form action refuses: " + label)
        conn.close()

    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    status, answer = post(conn, "/plain.webem", good)
    check(status == 200 and answer.decode().split() == [line("a", b"1")], "server still serves uploads afterwards")
    conn.close()


def buffer_test(port, pid):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    big = os.urandom(24 * 1024 * 1024)
    small = multipart([("a", b"1", None)])
    post(conn, "/plain.webem", small)
    before = private_bytes(pid)
    if before is None:
        print("  SKIP  memory check (no way to read process memory here)")
        return
    status, answer = post(conn, "/plain.webem", multipart([("file", big, "application/octet-stream")]))
    check(status == 200 and answer.decode().split() == [line("file", big)], "large upload arrives intact")
    # A second request on the same, still open connection
    status, _ = post(conn, "/plain.webem", small)
    check(status == 200, "keep-alive connection survives a large upload")
    time.sleep(0.5)
    kept = private_bytes(pid) - before
    check(kept < 16 * 1024 * 1024, "receive buffer released after the upload (%.1f MB kept)" % (kept / 2**20))
    conn.close()


def raw_head(path, length, extra=""):
    return ("POST %s HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: multipart/form-data; boundary=%s\r\n"
            "Content-Length: %d\r\n%s\r\n" % (path, BOUNDARY, length, extra)).encode()


def first_status(sock, timeout):
    """Status code of the response, or None when none came within timeout."""
    sock.settimeout(timeout)
    try:
        data = sock.recv(64)
    except socket.timeout:
        return None
    except OSError:
        return 0
    return int(data.split()[1]) if data else 0


def files_in(directory):
    return sorted(os.listdir(directory)) if os.path.isdir(directory) else []


def wait_empty(directory):
    for _ in range(100):
        if not files_in(directory):
            return True
        time.sleep(0.1)
    return False


def streaming_tests(port, pid, spill):
    binary = os.urandom(700000) + b"\r\n--\r\n\x00--" + BOUNDARY[:-1].encode() + os.urandom(5000)
    parts = [("name", b"hello world", None), ("file", binary, "application/octet-stream"),
             ("empty", b"", None), ("icon", os.urandom(300000), "image/png")]
    expected = sorted(["streamed"] + [line(n, d) for n, d, _ in parts if n != "empty"] + [line("empty", b"")])
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    for label in ("streamed upload arrives intact", "again on the same connection"):
        status, answer = post(conn, "/upload.webem", multipart(parts))
        check(status == 200 and sorted(answer.decode().split()) == expected, label)
    status, answer = post(conn, "/upload.webem", multipart([("a", b"1", None)]))
    check(status == 200 and answer.decode().split() == [line("a", b"1")], "a small upload stays in memory")
    conn.close()
    check(wait_empty(spill), "no file left after the requests")

    # The next request starts in the same packets as the end of a streamed body:
    # none of it may be lost with that body. (The server looks at a waiting
    # request only when more data arrives, so its last byte is sent afterwards.)
    body = multipart([("file", binary, "application/octet-stream")])
    second = multipart([("a", b"1", None)])
    follow = raw_head("/upload.webem", len(second), "Connection: close\r\n") + second
    with socket.create_connection(("127.0.0.1", port), timeout=30) as s:
        s.sendall(raw_head("/upload.webem", len(body)) + body + follow[:-1])
        answer = b""
        while line("file", binary).encode() not in answer:
            chunk = s.recv(65536)
            if not chunk:
                break
            answer += chunk
        s.sendall(follow[-1:])
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            answer += chunk
    check(line("file", binary).encode() in answer and line("a", b"1").encode() in answer,
          "a request following a streamed body is served too")
    # More than the 100 MB a body in memory may have
    block = os.urandom(1024 * 1024)
    huge = multipart([("file", block * 120, "application/octet-stream")])
    memory_before = private_bytes(pid)
    with socket.create_connection(("127.0.0.1", port), timeout=120) as s:
        s.sendall(raw_head("/upload.webem", len(huge), "Connection: close\r\n") + huge[: len(huge) // 2])
        time.sleep(1.5)
        check(len(files_in(spill)) == 1, "the body is being written to disk")
        memory_during = private_bytes(pid)
        if memory_before is not None and memory_during is not None:
            grown = memory_during - memory_before
            check(grown < 16 * 1024 * 1024, "memory stays flat while 60 MB arrives (%.1f MB)" % (grown / 2**20))
        s.sendall(huge[len(huge) // 2:])
        answer = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            answer += chunk
    check(line("file", block * 120).encode() in answer, "a 120 MB upload arrives intact")
    check(wait_empty(spill), "no file left after it")

    with socket.create_connection(("127.0.0.1", port)) as s:
        s.sendall(raw_head("/upload.webem", 50 * 1024 * 1024) + os.urandom(2 * 1024 * 1024))
        time.sleep(0.7)
        check(len(files_in(spill)) == 1, "half an upload is on disk")
    check(wait_empty(spill), "and is removed when the client goes away")

    # A first line that is no boundary must not be read into memory as one
    memory_before = private_bytes(pid)
    status, _ = post(http.client.HTTPConnection("127.0.0.1", port, timeout=60), "/upload.webem",
                     b"x" * (30 * 1024 * 1024) + b"\r\n")
    memory_after = private_bytes(pid)
    check(status != 200, "an oversized boundary line is refused")
    if memory_before is not None and memory_after is not None:
        check(memory_after - memory_before < 16 * 1024 * 1024, "without taking memory for it")

    big = 150 * 1024 * 1024
    for path, extra, label in (
            ("/plain.webem", "", "an action without AllowFileUpload keeps the memory limit"),
            ("/upload.webem", "X-Forwarded-For: 203.0.113.5\r\n", "a caller who is no administrator may not exceed it"),
            ("/api/upload", "", "neither may a page")):
        with socket.create_connection(("127.0.0.1", port)) as s:
            s.sendall(raw_head(path, big, extra))
            check(first_status(s, 5) == 413, label + " (413)")
    with socket.create_connection(("127.0.0.1", port)) as s:
        s.sendall(raw_head("/upload.webem", 5 * 1024 * 1024, "X-Forwarded-For: 203.0.113.5\r\n") + os.urandom(1024 * 1024))
        time.sleep(0.5)
        check(not files_in(spill), "nothing is written to disk for that caller")
    with socket.create_connection(("127.0.0.1", port)) as s:
        s.sendall(raw_head("/upload.webem", 201 * 1024 * 1024))
        check(first_status(s, 5) == 413, "the limit for streamed uploads is enforced (413)")


def default_limit_test(binary, spill):
    """Streamed uploads together with the default limit for a client that is not signed in."""
    port = free_port()
    proc = subprocess.Popen([binary, str(port), spill, "default-limits"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        proc.stdout.readline()
        time.sleep(0.3)
        stranger = "X-Forwarded-For: 203.0.113.5\r\n"
        with socket.create_connection(("127.0.0.1", port)) as s:
            s.sendall(raw_head("/upload.webem", 5 * 1024 * 1024, stranger))
            check(first_status(s, 5) == 401, "a large upload without a login is refused on its head (401)")
            check(not files_in(spill), "and leaves no file")
        # The whole body is sent before the answer is read; it is more than the
        # 128 MiB that are discarded without a directory for uploads
        chunk = bytes(1024 * 1024)
        with socket.create_connection(("127.0.0.1", port), timeout=30) as s:
            s.sendall(raw_head("/upload.webem", 180 * len(chunk), stranger))
            try:
                for _ in range(180):
                    s.sendall(chunk)
                status = first_status(s, 10)
            except OSError:
                status = None
            check(status == 401, "the answer reaches a client that sends 180 MB first")
        data = os.urandom(5 * 1024 * 1024)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        status, answer = post(conn, "/upload.webem", multipart([("file", data, "application/octet-stream")]))
        check(status == 200 and sorted(answer.decode().split()) == sorted(["streamed", line("file", data)]),
              "the same upload of an administrator is written to disk")
        conn.close()
        check(wait_empty(spill), "no file left after it")
    finally:
        proc.kill()
        proc.wait()


def storage_failure_test(binary, unusable):
    """A directory that cannot be created (it is a file) must fail the upload."""
    port = free_port()
    proc = subprocess.Popen([binary, str(port), unusable], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        proc.stdout.readline()
        time.sleep(0.3)
        with socket.create_connection(("127.0.0.1", port)) as s:
            s.sendall(raw_head("/upload.webem", 5 * 1024 * 1024))
            check(first_status(s, 5) == 503, "an upload that cannot be stored is refused (503)")
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        status, _ = post(conn, "/upload.webem", multipart([("a", b"1", None)]))
        check(status == 200, "and the server carries on")
        conn.close()
    finally:
        proc.kill()
        proc.wait()

def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    port = free_port()
    work = tempfile.mkdtemp(prefix="webem-uploads-test-")
    spill = os.path.join(work, "spill")
    os.mkdir(spill)
    for name in ("webem-upload-left-behind", "keep-me"):
        open(os.path.join(spill, name), "wb").close()
    # glibc otherwise keeps a freed large block in its own pool, and the process
    # looks as large as before although the buffer has been released
    env = dict(os.environ, MALLOC_MMAP_THRESHOLD_="131072")
    proc = subprocess.Popen([sys.argv[1], str(port), spill], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
    try:
        if not proc.stdout.readline().startswith(b"READY"):
            print("server did not start")
            return 1
        time.sleep(0.3)
        check(files_in(spill) == ["keep-me"], "files left by an earlier run are removed at start, others kept")
        os.remove(os.path.join(spill, "keep-me"))
        parser_tests(port)
        buffer_test(port, proc.pid)
        streaming_tests(port, proc.pid, spill)
        default_limit_test(sys.argv[1], spill)
        storage_failure_test(sys.argv[1], os.path.abspath(__file__))
    finally:
        proc.kill()
        proc.wait()
        shutil.rmtree(work, ignore_errors=True)
    print("%d checks, %d failures" % (CHECKS, FAILURES))
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
