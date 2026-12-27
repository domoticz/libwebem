#!/usr/bin/env python3
"""End-to-end test: the answer to a refused request reaches the client, also
when its body is still on the way.

A request can be refused on its head alone: a body that is too large (413), a
body for which the server has no room right now (503), or a large one of a client
that is not signed in (401). A client such as Python's http.client sends the
whole body first and reads the answer after that. When the server closes the
socket at once, the data it has not read turns the close into a TCP reset, and
the client gets a connection error instead of the answer. So the server shuts
down its sending side only, and reads and discards until the client closes: at
most 5 s without data, 30 s in total and 128 MiB.

Every upload below is really sent, several times, plain and over TLS.

Usage:
    python test_refused_body.py <path-to-test_auth_bypass_server[.exe]> [<cert_file> <key_file>]
"""
import http.client
import os
import socket
import ssl
import sys
import threading
import time

import test_auth_bypass as base
from test_auth_bypass import ADMIN_BASIC, COMMAND, Server, WHITELISTED, check, header, raw, status_of

REPEAT = 8
FREE = "/json.htm?type=command&param=%s" % WHITELISTED


def upload(port, tls, size, headers=None):
    """Send a whole request, then read the answer. Returns (status, headers)."""
    if tls:
        conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=20, context=ssl._create_unverified_context())
    else:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    try:
        conn.request("POST", COMMAND, body=b"x" * size,
                     headers=dict(headers or {}, **{"Content-Type": "application/octet-stream"}))
        response = conn.getresponse()
        response.read()
        return response.status, response.headers
    except (OSError, http.client.HTTPException) as e:
        return type(e).__name__, {}
    finally:
        conn.close()


def expect_uploads(port, tls, size, status, headers=None, repeat=REPEAT):
    results = [upload(port, tls, size, headers) for _ in range(repeat)]
    got = [r[0] for r in results]
    check(got == [status] * repeat, "%d bytes -> %d, %d times of %d (got %s)"
          % (size, status, got.count(status), repeat, sorted(set(map(str, got)))))
    check(all(r[1].get("Connection") == "close" for r in results), "with Connection: close")
    return results[-1][1]


def test_uploads(exe, tls_args):
    tls = bool(tls_args)
    print("\n[%s] a refused upload gets its answer" % ("TLS" if tls else "plain"))
    basic = {"Authorization": ADMIN_BASIC.split(": ", 1)[1].strip()}
    with Server(exe, "cors", *tls_args) as srv:
        for size in (1048577, 5000000):
            headers = expect_uploads(srv.port, tls, size, 401, {"Origin": "http://app.example"})
        check(headers.get("Access-Control-Allow-Origin") == "http://app.example", "a listed Origin is echoed")
        check("SID=" in (headers.get("Set-Cookie") or ""), "the session cookie is removed")
        check(headers.get("X-Content-Type-Options") == "nosniff", "the security headers are there")
        check(headers.get("WWW-Authenticate") is None, "no WWW-Authenticate with the login page")
        if not tls:
            expect_uploads(srv.port, tls, 100 * 1024 * 1024 + 1, 413, repeat=2)
        check(upload(srv.port, tls, 5000000, basic)[0] == 200, "with credentials the same body is accepted")
    with Server(exe, "basic", *tls_args) as srv:
        headers = expect_uploads(srv.port, tls, 5000000, 401, repeat=2)
        check((headers.get("WWW-Authenticate") or "").startswith("Basic realm="), "AUTH_BASIC asks for credentials")
        check(headers.get("Access-Control-Allow-Origin") is None, "no CORS header when none is configured")
    with Server(exe, "maxbody=2000000", *tls_args) as srv:
        expect_uploads(srv.port, tls, 5000000, 413)
    with Server(exe, "maxbody=6000000", "inflight=2000000", *tls_args) as srv:
        expect_uploads(srv.port, tls, 5000000, 503, basic)


def test_redirect_log(exe, tls_args):
    print("\n[TLS] plain HTTP on the TLS port")
    with Server(exe, *tls_args) as srv:
        with socket.create_connection(("127.0.0.1", srv.port), timeout=10) as s:
            s.sendall(b"GET /json.htm?param=logincheck&password=s3cretTyped HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            answer = s.recv(4096).decode()
        check("password=s3cretTyped" in answer, "the redirect keeps the address as it is")
        deadline = time.monotonic() + 5
        while (time.monotonic() < deadline) and not any("plain HTTP" in x for x in srv.log()):
            time.sleep(0.05)
        lines = [x for x in srv.log() if "plain HTTP" in x]
        check(len(lines) == 1 and "password=***" in lines[0], "the log line does not hold the password")
        check(not any("s3cretTyped" in x for x in srv.log()), "nor does any other line")


def refused(port, size=50000000):
    """A connection that has the 401, and with it the end of the server's data."""
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    s.sendall(("POST %s HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: %d\r\n\r\n" % (COMMAND, size)).encode())
    answer = b""
    while True:
        c = s.recv(65536)
        if not c:
            break
        answer += c
    return s, answer.decode("latin-1")


def seconds_until_dropped(s, chunk, pause, limit):
    """Keep sending until the server resets the connection."""
    start = time.time()
    sent = 0
    s.settimeout(limit)
    try:
        while time.time() - start < limit:
            s.sendall(chunk)
            sent += len(chunk)
            time.sleep(pause)
        return None, sent
    except OSError:
        return time.time() - start, sent
    finally:
        s.close()


def test_limits(exe):
    print("\n[limits] a client that does not close is dropped")
    with Server(exe) as srv:
        p = srv.port
        results = {}

        def dribble():
            s, _ = refused(p)
            results["dribble"] = seconds_until_dropped(s, b"x", 0.5, 45)

        def silent():
            s, answer = refused(p)
            results["answer"] = status_of(answer)
            time.sleep(2)
            s.sendall(b"x")
            time.sleep(8)
            results["silent"] = seconds_until_dropped(s, b"x", 0.2, 2)

        threads = [threading.Thread(target=t) for t in (dribble, silent)]
        for t in threads:
            t.start()

        # In between, other clients are served as always
        both = 0
        for _ in range(8):
            conn = http.client.HTTPConnection("127.0.0.1", p, timeout=10)
            try:
                conn.request("GET", FREE)
                first = conn.getresponse()
                first.read()
                conn.request("POST", COMMAND, b"x" * 5000000)
                both += (first.status == 200) and (conn.getresponse().status == 401)
            except (OSError, http.client.HTTPException):
                pass
            finally:
                conn.close()
        check(both == 8, "a request refused later on a connection gets its answer too (%d of 8)" % both)
        s, _ = refused(p)
        seconds, sent = seconds_until_dropped(s, b"x" * 1048576, 0, 25)
        check(seconds is not None and 100 * 1048576 < sent < 200 * 1048576,
              "a client that goes on sending is dropped after 128 MiB (%d MiB sent)" % (sent // 1048576))
        for t in threads:
            t.join()
        check(results["answer"] == "401", "the answer comes before the body is sent")
        check(results["silent"][0] is not None, "a silent client is dropped within 8 s")
        seconds = results["dribble"][0]
        check(seconds is not None and 25 < seconds < 35, "a client that sends a byte now and then is dropped after 30 s (%s)" % seconds)
        check(status_of(base.get(p, FREE)) == "200", "the server still answers")


def test_stop(exe):
    print("\n[stop] the server does not wait for such a client")
    with Server(exe) as srv:
        clients = [refused(srv.port)[0] for _ in range(5)]
        for s in clients:
            s.sendall(b"x" * 100000)
        start = time.time()
        base.get(srv.port, "/test/stop")
        try:
            code = srv.proc.wait(timeout=15)
        except Exception:
            code = "still running"
        check(code == 0 and time.time() - start < 4, "stopped at once (exit code %s, %.1f s)" % (code, time.time() - start))
        for s in clients:
            s.close()


def main():
    if len(sys.argv) < 2 or not os.path.exists(sys.argv[1]):
        print("usage: %s <path-to-test_auth_bypass_server> [<cert_file> <key_file>]" % sys.argv[0])
        return 2
    exe = sys.argv[1]
    test_uploads(exe, [])
    if len(sys.argv) > 3:
        tls_args = ["cert=" + os.path.abspath(sys.argv[2]), "key=" + os.path.abspath(sys.argv[3])]
        test_uploads(exe, tls_args)
        test_redirect_log(exe, tls_args)
    test_limits(exe)
    test_stop(exe)
    print("\n%d checks, %d failure(s)" % (base.CHECKS, base.FAILURES))
    return 0 if base.FAILURES == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
