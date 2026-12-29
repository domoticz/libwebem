#!/usr/bin/env python3
"""End-to-end test of ssl_server_settings::redirect_plain_http.

With the setting on, a TLS listener that receives plain HTTP on its port
answers with a redirect to https and closes: 301 for GET and HEAD, 308 for
other methods, Location https://<Host>:<real port><path and query>. A TLS
client on the same port is served exactly as before. Anything that is
neither TLS nor HTTP is closed without an answer, and silent or slow
clients are dropped by tls_handshake_timeout.

With the setting off, plain HTTP on the TLS port still fails in the TLS
layer (no HTTP response at all) and TLS works: the regression guard for
every host that does not opt in.

Usage:
    python test_https_redirect.py <path-to-test_https_redirect_server[.exe]> <cert_file> <key_file>
"""
import os
import socket
import ssl
import subprocess
import sys
import time
import urllib.request

CHECKS = 0
FAILURES = 0
TIMEOUT_SECS = 2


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


class Server:
    def __init__(self, exe, redirect, cert_file, key_file, extra=()):
        self.port = free_port()
        # Lines the server printed before READY: the startup log, where the
        # SSL setup reports its errors as "LOG ERROR ...".
        self.startup_lines = []
        exe = os.path.abspath(exe)
        self.proc = subprocess.Popen(
            [exe, str(self.port), "1" if redirect else "0", str(TIMEOUT_SECS), cert_file, key_file] + list(extra),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1, cwd=os.path.dirname(exe))
        deadline = time.time() + 20
        while time.time() < deadline:
            line = self.proc.stdout.readline()
            if not line:
                break
            self.startup_lines.append(line.rstrip())
            if line.startswith("READY"):
                time.sleep(0.3)   # let the acceptor arm
                return
        raise RuntimeError("server did not become ready")

    def alive(self):
        return self.proc.poll() is None

    def stop(self):
        try:
            self.proc.terminate()
            self.proc.wait(timeout=10)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.stop()


def unverified_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def tls_request(port, raw, timeout=5.0):
    """Send raw bytes over a real TLS connection; return the full response."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s0:
            with unverified_context().wrap_socket(s0, server_hostname="127.0.0.1") as s:
                s.settimeout(timeout)
                s.sendall(raw)
                buf = b""
                while True:
                    try:
                        c = s.recv(65536)
                    except (socket.timeout, ssl.SSLError, OSError):
                        break
                    if not c:
                        break
                    buf += c
                    if b"\r\n\r\n" in buf and b"}" in buf:
                        break
                return buf
    except Exception:
        return b""


def tls_ping(port):
    resp = tls_request(port, b"GET /api/ping HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
    return resp.startswith(b"HTTP/1.1 200")


def plain_exchange(port, raw, timeout=TIMEOUT_SECS + 8.0, drip=None):
    """Send raw bytes in plain TCP; return (response bytes, closed, seconds).

    closed is True when the server ended the connection (EOF or reset)
    within the timeout. drip=(chunk, delay) sends raw in small pieces.
    """
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    started = time.time()
    buf = b""
    closed = False
    try:
        if drip:
            # No Nagle: each piece goes out as its own segment.
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            size, delay = drip
            for i in range(0, len(raw), size):
                try:
                    s.sendall(raw[i:i + size])
                except OSError:
                    break
                time.sleep(delay)
                if time.time() - started > timeout:
                    break
        elif raw:
            s.sendall(raw)
        while True:
            try:
                c = s.recv(65536)
            except socket.timeout:
                break
            except OSError:
                closed = True
                break
            if not c:
                closed = True
                break
            buf += c
    finally:
        s.close()
    return buf, closed, time.time() - started


def header(resp, name):
    head = resp.split(b"\r\n\r\n", 1)[0].decode("latin-1")
    for line in head.split("\r\n")[1:]:
        k, _, v = line.partition(":")
        if k.strip().lower() == name.lower():
            return v.strip()
    return None


def body(resp):
    parts = resp.split(b"\r\n\r\n", 1)
    return parts[1] if len(parts) == 2 else b""


def test_redirect_on(exe, cert_file, key_file):
    print("\n[redirect on] plain HTTP on the TLS port gets a redirect, TLS is unchanged")
    with Server(exe, True, cert_file, key_file) as srv:
        port = srv.port
        base = "https://127.0.0.1:%d" % port
        check(tls_ping(port), "TLS request on the port succeeds")

        resp, closed, _ = plain_exchange(port, b"GET /api/ping?x=1&y=%%20z HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n" % port)
        check(resp.startswith(b"HTTP/1.1 301 Moved Permanently\r\n"), "plain GET gets 301")
        check(header(resp, "Location") == base + "/api/ping?x=1&y=%20z",
              "Location keeps path and query (got %r)" % header(resp, "Location"))
        check(header(resp, "Connection") == "close", "Connection: close")
        check(closed, "server closes the connection after the redirect")
        check(len(body(resp)) == int(header(resp, "Content-Length") or -1), "Content-Length matches the body")

        resp, closed, _ = plain_exchange(port, b"HEAD /x HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        check(resp.startswith(b"HTTP/1.1 301"), "HEAD gets 301")
        check(body(resp) == b"", "HEAD gets no body")

        post_body = b"b" * 65536
        resp, closed, _ = plain_exchange(
            port, b"POST /api/echo HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: %d\r\n\r\n" % len(post_body) + post_body)
        check(resp.startswith(b"HTTP/1.1 308 Permanent Redirect\r\n"),
              "POST with a 64 KiB body gets 308, not a reset (got %r)" % resp[:40])
        check(header(resp, "Location") == base + "/api/echo", "POST Location is the same path over https")

        resp, _, _ = plain_exchange(port, b"GET / HTTP/1.1\r\nHost: evil.example/x\r\n\r\n")
        check(header(resp, "Location") == base + "/",
              "a Host that fails the whitelist is replaced by the local address (got %r)" % header(resp, "Location"))

        resp, _, _ = plain_exchange(port, b"GET /v6 HTTP/1.1\r\nHost: [::1]:9999\r\n\r\n")
        check(header(resp, "Location") == "https://[::1]:9999/v6",
              "IPv6 Host keeps brackets and its port (got %r)" % header(resp, "Location"))

        resp, _, _ = plain_exchange(port, b"GET /mapped HTTP/1.1\r\nHost: 127.0.0.1:8443\r\n\r\n")
        check(header(resp, "Location") == "https://127.0.0.1:8443/mapped",
              "a port mapping: the Host port is used, not the local one (got %r)" % header(resp, "Location"))

        resp, _, _ = plain_exchange(port, b"GET /p HTTP/1.1\r\nHost: 127.0.0.1:99999\r\n\r\n")
        check(header(resp, "Location") == base + "/p",
              "an out-of-range Host port falls back to the real port (got %r)" % header(resp, "Location"))

        resp, _, _ = plain_exchange(port, b"GET /p HTTP/1.1\r\nHost: named.lan:abc\r\n\r\n")
        check(header(resp, "Location") == base + "/p",
              "a non-numeric Host port falls back to local address and port (got %r)" % header(resp, "Location"))

        head = b"GET /tiny?q=1 HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nX: y\r\n\r\n" % port
        resp, closed, secs = plain_exchange(port, head, drip=(1, 0.005))
        check(resp.startswith(b"HTTP/1.1 301") and header(resp, "Location") == base + "/tiny?q=1",
              "a head sent one byte per segment is answered (%d segments, %.2fs)" % (len(head), secs))

        resp, _, _ = plain_exchange(port, b"GET /old HTTP/1.0\r\n\r\n")
        check(header(resp, "Location") == base + "/old", "no Host falls back to the local address")

        resp, closed, _ = plain_exchange(port, b"GET http://evil.example/ HTTP/1.1\r\nHost: a\r\n\r\n")
        check(resp.startswith(b"HTTP/1.1 400"), "absolute-form target gets 400")
        check(header(resp, "Location") is None, "400 carries no Location")
        check(closed, "server closes after the 400")

        resp, _, _ = plain_exchange(port, b"GET /a\rX: y HTTP/1.1\r\nHost: a\r\n\r\n")
        check(resp.startswith(b"HTTP/1.1 400") and b"X: y" not in resp, "raw CR in the target gets 400, nothing echoed")

        resp, closed, _ = plain_exchange(port, b"GET / HTTP/1.1\r\nX-Pad: " + b"p" * 9000)
        check(resp.startswith(b"HTTP/1.1 400"), "a head over 8 KiB without an end gets 400")
        check(closed, "server closes after the over-long head")

        resp, closed, secs = plain_exchange(port, b"\x00\x01\x02garbage\r\n\r\n")
        check(resp == b"" and closed, "a non-TLS, non-HTTP first byte is closed without an answer")
        check(secs < TIMEOUT_SECS, "and closed at once (%.2fs)" % secs)

        resp, closed, secs = plain_exchange(port, b"")
        check(resp == b"" and closed, "a silent client is dropped")
        check(TIMEOUT_SECS * 0.4 <= secs <= TIMEOUT_SECS + 8.0,
              "near the handshake timeout (%.2fs for %ds)" % (secs, TIMEOUT_SECS))

        resp, closed, secs = plain_exchange(port, b"GET / HTTP/1.1\r\nHost: a\r\nX-Slow: " + b"s" * 40, drip=(1, 0.2))
        check(resp == b"" and closed, "a slow client that never ends its head is dropped without an answer")
        check(secs <= TIMEOUT_SECS + 3.0,
              "by the one handshake deadline, not re-armed per read (%.2fs for %ds)" % (secs, TIMEOUT_SECS))

        # A real HTTP client follows the redirect to the TLS port.
        try:
            opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=unverified_context()))
            with opener.open("http://127.0.0.1:%d/api/ping" % port, timeout=5) as r:
                followed = (r.status == 200 and r.geturl() == base + "/api/ping" and b'"ok":true' in r.read())
        except Exception as e:
            print("        urllib error: %r" % e)
            followed = False
        check(followed, "urllib follows the redirect from http to https and gets 200")

        check(srv.alive(), "server process is still running")
        check(all(tls_ping(port) for _ in range(5)), "5 TLS requests after all of the above succeed")
        resp = tls_request(port, b"POST /api/echo HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
        check(resp.startswith(b"HTTP/1.1 200") and b'"length":5' in resp, "TLS POST still works")
        errors = [l for l in srv.startup_lines if l.startswith("LOG ERROR")]
        check(not errors, "no error logged at startup with an empty DH file path (got %r)" % errors)


def test_redirect_allowed_hosts(exe, cert_file, key_file):
    print("\n[redirect on, allowed_hosts, ECDHE only, no DH file] the list is applied to the redirect")
    ecdhe_only = ("ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
                  "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384")
    with Server(exe, True, cert_file, key_file,
                extra=["allowed=127.0.0.1,localhost", "ciphers=" + ecdhe_only]) as srv:
        port = srv.port
        base = "https://127.0.0.1:%d" % port
        errors = [l for l in srv.startup_lines if l.startswith("LOG ERROR")]
        check(not errors, "no error logged at startup (got %r)" % errors)
        check(tls_ping(port), "TLS works with ECDHE-only ciphers and no DH file")

        resp, _, _ = plain_exchange(port, b"GET /a HTTP/1.1\r\nHost: localhost:8443\r\n\r\n")
        check(header(resp, "Location") == "https://localhost:8443/a",
              "a listed Host is used with its port (got %r)" % header(resp, "Location"))

        resp, _, _ = plain_exchange(port, b"GET /a HTTP/1.1\r\nHost: attacker.example:9999\r\n\r\n")
        check(header(resp, "Location") == base + "/a",
              "a Host outside allowed_hosts gets the local address and port (got %r)" % header(resp, "Location"))
        check(srv.alive(), "server process is still running")


def test_websocket_origin(exe, cert_file, key_file):
    print("\n[websocket] Origin and Host over TLS, with and without the default port 443")
    with Server(exe, True, cert_file, key_file, extra=["trust=127.0.0.1/32"]) as srv:
        for origin, host, wanted in (
                ("https://example.com", "example.com", b"101"),
                ("https://example.com:443", "example.com", b"101"),
                ("https://example.com", "example.com:443", b"101"),
                ("https://example.com:8443", "example.com:8443", b"101"),
                ("https://[2001:db8::1]:443", "[2001:db8::1]", b"101"),
                ("https://example.com:80", "example.com", b"403"),
                ("https://example.com:8443", "example.com", b"403"),
                ("http://example.com", "example.com", b"403"),
                ("https://other.example", "example.com", b"403")):
            resp = tls_request(srv.port, (
                "GET /ws/any HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                "Origin: %s\r\nSec-WebSocket-Version: 13\r\n"
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n" % (host, origin)).encode(), timeout=2.0)
            check(resp.startswith(b"HTTP/1.1 " + wanted),
                  "Origin %s with Host %s gets %s (got %r)" % (origin, host, wanted.decode(), resp[:12]))
        check(srv.alive(), "server process is still running")


def test_bad_dh_file_still_logged(exe, cert_file, key_file):
    print("\n[DH file] a configured DH file that does not exist is still an error")
    with Server(exe, True, cert_file, key_file, extra=["dh=does_not_exist_dhparam.pem"]) as srv:
        errors = [l for l in srv.startup_lines if l.startswith("LOG ERROR") and "DH" in l]
        check(len(errors) == 1, "one DH error logged at startup (got %r)" % errors)
        check(tls_ping(srv.port), "TLS still works (ECDHE)")


def test_redirect_off(exe, cert_file, key_file):
    print("\n[redirect off] plain HTTP still fails in the TLS layer, TLS unchanged")
    with Server(exe, False, cert_file, key_file) as srv:
        port = srv.port
        check(tls_ping(port), "TLS request on the port succeeds")
        resp, closed, _ = plain_exchange(port, b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        check(not resp.startswith(b"HTTP/"), "plain GET gets no HTTP response (got %r)" % resp[:20])
        check(closed, "the connection is closed by the TLS layer")
        resp, closed, secs = plain_exchange(port, b"")
        check(resp == b"" and closed and TIMEOUT_SECS * 0.4 <= secs <= TIMEOUT_SECS + 8.0,
              "a silent client is still dropped near the handshake timeout (%.2fs)" % secs)
        check(srv.alive(), "server process is still running")
        check(tls_ping(port), "TLS request still succeeds")
        errors = [l for l in srv.startup_lines if l.startswith("LOG ERROR")]
        check(not errors, "no error logged at startup with an empty DH file path (got %r)" % errors)


def main():
    if len(sys.argv) < 4:
        print("usage: %s <path-to-test_https_redirect_server> <cert_file> <key_file>" % sys.argv[0])
        return 2
    exe, cert_file, key_file = sys.argv[1], sys.argv[2], sys.argv[3]
    if not os.path.exists(exe):
        print("server binary not found: %s" % exe)
        return 2
    if not os.path.exists(cert_file) or not os.path.exists(key_file):
        print("cert/key file not found: %s / %s" % (cert_file, key_file))
        return 2

    test_redirect_on(exe, cert_file, key_file)
    test_redirect_off(exe, cert_file, key_file)
    test_redirect_allowed_hosts(exe, cert_file, key_file)
    test_bad_dh_file_still_logged(exe, cert_file, key_file)
    test_websocket_origin(exe, cert_file, key_file)

    print("\n%d checks, %d failure(s)" % (CHECKS, FAILURES))
    return 0 if FAILURES == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
