#!/usr/bin/env python3
"""
Application code that throws, against a real server.

A page, WebSocket or SSE handler belongs to the application. When it throws,
the request or connection concerned gets an error and everything else keeps
running:

- a page that throws is answered with 500, not with an empty or partial 200
- a WebSocket factory, OnUpgrade, Start or Handle that throws closes that
  WebSocket with 1011; a second WebSocket that was open stays usable
- an SSE factory or Start that throws, or a factory that returns nothing,
  closes that stream only
- an OPTIONS handler may call back into the server
- a form action URL without an action code is an ordinary request

Also here, because the server prints its log: credentials, cookies and tokens
of a request do not appear in the log lines, and behind a proxy the access log
names the client, also for a request that was answered with an error.

Usage:
    python test_handler_errors.py <path-to-test_handler_errors_server[.exe]>
"""
import base64
import os
import socket
import struct
import subprocess
import sys
import threading
import time

CHECKS = 0
FAILURES = 0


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
    def __init__(self, exe, *args):
        self.port = free_port()
        self.lines = []
        exe = os.path.abspath(exe)
        self.proc = subprocess.Popen(
            [exe, str(self.port)] + list(args), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1, cwd=os.path.dirname(exe))
        self.ready = threading.Event()
        threading.Thread(target=self._drain, daemon=True).start()
        if not self.ready.wait(20):
            self.stop()
            raise RuntimeError("server did not become ready")
        time.sleep(0.3)   # let the acceptor arm

    def _drain(self):
        for line in self.proc.stdout:
            line = line.rstrip()
            self.lines.append(line)
            if line.startswith("READY"):
                self.ready.set()

    def alive(self):
        return self.proc.poll() is None

    def logged(self, text, timeout=3.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if any(text in line for line in list(self.lines)):
                return True
            time.sleep(0.05)
        return False

    def stop(self):
        self.proc.terminate()
        self.proc.wait(timeout=10)


def exchange(port, data, timeout=5.0):
    """Send raw bytes, return everything until the server closes."""
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    buf = b""
    try:
        s.sendall(data)
        while True:
            c = s.recv(65536)
            if not c:
                break
            buf += c
    except OSError:
        pass
    s.close()
    return buf


def http(port, method, path, headers=(), body=b""):
    lines = ["%s %s HTTP/1.1" % (method, path), "Host: 127.0.0.1", "Connection: close"]
    lines += ["%s: %s" % h for h in headers]
    if body or method == "POST":
        lines.append("Content-Length: %d" % len(body))
    return exchange(port, ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body)


def status(answer):
    parts = answer.split(b" ", 2)
    return int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0


def ping(server):
    return server.alive() and http(server.port, "GET", "/api/ping").endswith(b"pong")


class WsClient:
    def __init__(self, port, path, extra=""):
        self.s = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        self.s.settimeout(5.0)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        self.s.sendall((
            "GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\n"
            "Upgrade: websocket\r\nOrigin: http://127.0.0.1\r\n"
            "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n%s\r\n" % (path, key, extra)).encode("ascii"))
        self.buf = b""
        while b"\r\n\r\n" not in self.buf and self._fill():
            pass
        self.head, _, self.buf = self.buf.partition(b"\r\n\r\n")

    def _fill(self):
        try:
            c = self.s.recv(4096)
        except OSError:
            return False
        self.buf += c
        return bool(c)

    def send(self, opcode, payload, fin=True):
        key = os.urandom(4)
        self.s.sendall(bytes([(0x80 if fin else 0) | opcode, 0x80 | len(payload)]) + key +
                       bytes(c ^ key[i % 4] for i, c in enumerate(payload)))

    def read(self):
        """(opcode, payload) of a short frame, None when the stream ended."""
        while len(self.buf) < 2 or len(self.buf) < 2 + (self.buf[1] & 0x7F):
            if not self._fill():
                return None
        n = self.buf[1] & 0x7F
        frame = (self.buf[0] & 0x0F, self.buf[2:2 + n])
        self.buf = self.buf[2 + n:]
        return frame

    def close_code(self):
        """Status code of the close frame that ends the stream, None without one."""
        while True:
            f = self.read()
            if f is None:
                return None
            if f[0] == 0x8:
                return struct.unpack("!H", f[1][:2])[0] if len(f[1]) >= 2 else 0

    def close(self):
        self.s.close()


def test_pages(server):
    print("pages")
    for path in ("/api/throw", "/api/throwint"):
        answer = http(server.port, "GET", path)
        check(status(answer) == 500, "%s: 500 (got %d)" % (path, status(answer)))
        check(b"half an answ" not in answer and b"X-Partial" not in answer,
              "%s: nothing of the partial answer" % path)
        check(b"Cache-Control: no-cache" in answer, "%s: not cached" % path)
    check(server.logged("page failed"), "the exception text is in the log")
    check(ping(server), "server still answers")

    # The connection itself stays usable after the error
    req = b"GET /api/throw HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
    last = b"GET /api/ping HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    answer = exchange(server.port, req + last)
    check(answer.count(b"HTTP/1.1 ") == 2 and answer.endswith(b"pong"), "keep-alive survives the 500")


def test_websockets(server):
    print("websockets")
    other = WsClient(server.port, "/ws/handle")
    check(other.head.startswith(b"HTTP/1.1 101"), "second websocket is open")

    for message in (b"throw", b"throwint"):
        ws = WsClient(server.port, "/ws/handle")
        ws.send(0x1, b"hi")
        check(ws.read() == (0x1, b"echo:hi"), "message before the error is handled")
        ws.send(0x1, message)
        code = ws.close_code()
        check(code == 1011, "Handle() %s: closed with 1011 (got %s)" % (message.decode(), code))
        check(ws.read() is None, "Handle() %s: connection ends" % message.decode())
        ws.close()
        check(ping(server), "server still answers")

    for path in ("/ws/factory", "/ws/upgrade", "/ws/start"):
        ws = WsClient(server.port, path)
        code = ws.close_code()
        check(code == 1011, "%s: closed with 1011 (got %s)" % (path, code))
        ws.close()
        check(ping(server), "server still answers")

    ws = WsClient(server.port, "/ws/null")
    ws.send(0x1, b"hello")
    ws.close()
    check(ping(server), "/ws/null: server still answers")

    # A ping between two fragments: answered at once, not part of the message
    other.send(0x1, b"first ", fin=False)
    other.send(0x9, b"beat")
    check(other.read() == (0xA, b"beat"), "ping between fragments gets its pong")
    other.send(0x0, b"second")
    check(other.read() == (0x1, b"echo:first second"), "the message is complete and unchanged")
    other.close()


def test_streams(server):
    print("event streams")
    head = "GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: text/event-stream\r\n\r\n"
    s = socket.create_connection(("127.0.0.1", server.port), timeout=5.0)
    s.settimeout(5.0)
    s.sendall((head % "/sse/ok").encode("ascii"))
    buf = b""
    while b"data: hello" not in buf:
        c = s.recv(4096)
        if not c:
            break
        buf += c
    check(b"data: hello" in buf, "a normal stream works")

    for path in ("/sse/factory", "/sse/null", "/sse/start"):
        start = time.time()
        exchange(server.port, (head % path).encode("ascii"))
        check(time.time() - start < 4.0, "%s: stream is closed" % path)
        check(ping(server), "server still answers")
    s.close()


def test_options(server):
    print("OPTIONS")
    # A handler that calls back into the server used to wait for itself
    answer = http(server.port, "OPTIONS", "/api/options", [("Origin", "http://127.0.0.1")])
    check(status(answer) == 204 and b"Allow: GET, OPTIONS" in answer,
          "handler using the server answers (got %d)" % status(answer))
    check(ping(server), "server still answers")


def test_actions(server):
    print("form actions")
    form = [("Content-Type", "application/x-www-form-urlencoded")]
    for path in ("/?.webem", "/?x=.webem", "/.webem", "/unknown.webem", "?.webem"):
        answer = http(server.port, "POST", path, form, b"a=1")
        check(status(answer) != 0, "POST %s is answered (got %d)" % (path, status(answer)))
        check(ping(server), "server still answers")


def test_log(server):
    print("log")
    basic = base64.b64encode(b"test:wrong-Secret-1").decode("ascii")
    token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzZWNyZXRUb2tlbiJ9.c2lnbmF0dXJlU2VjcmV0"
    secrets = (basic, "wrong-Secret-1", token, "c2lnbmF0dXJlU2VjcmV0",
               "5e55104a5e55104a5e55104a5e55104a", "a07470ken-a07470ken-a07470ken")
    cookie = "DMZSID=%s_%s.1999999999; SID=%s_%s.1999999999" % (secrets[4], secrets[5], secrets[4], secrets[5])
    for value in ("Basic " + basic, "Bearer " + token, "Basic", "Bearer x.y"):
        http(server.port, "GET", "/json.htm", [("Authorization", value), ("Cookie", cookie)])
    # Correct credentials, too: MD5 of the password is what the server keeps
    good = base64.b64encode(b"test:test").decode("ascii")
    answer = http(server.port, "GET", "/json.htm", [("Authorization", "Basic " + good)])
    check(status(answer) == 200, "login with the right password (got %d)" % status(answer))
    http(server.port, "GET", "/json.htm", [("Cookie", cookie)])
    time.sleep(0.5)
    text = "\n".join(server.lines)
    check("LOG " in text, "the server logs")
    for secret in secrets + (good, "098f6bcd4621d373cade4e832627b4f6"):
        check(secret not in text, "not in the log: %s..." % secret[:6])
    for line in answer.split(b"\r\n"):
        if line.lower().startswith(b"set-cookie:"):
            sid = line.split(b"SID=", 1)[-1].split(b";", 1)[0].split(b"_", 1)[0].decode("ascii")
            check(len(sid) >= 16 and sid not in text, "the new session id is not in the log")


def test_client_address(server):
    print("client address behind a proxy")
    viewer = base64.b64encode(b"viewer:test").decode("ascii")
    cases = (("GET", "/api/ping", (), "8.8.4.1", 200),
             ("GET", "/api/throw", (), "8.8.4.2", 500),
             ("POST", "/save.webem", (("Authorization", "Basic " + viewer),), "8.8.4.3", 403))
    for method, path, headers, client, expected in cases:
        answer = http(server.port, method, path, list(headers) + [("X-Forwarded-For", client)])
        check(status(answer) == expected, "%s: %d (got %d)" % (path, expected, status(answer)))
        check(server.logged(client + " "), "%s: the access log has the address of the client" % path)
    ws = WsClient(server.port, "/ws/handle", "X-Forwarded-For: 8.8.4.4\r\n")
    check(ws.head.startswith(b"HTTP/1.1 101"), "websocket through the proxy is open")
    check(server.logged("UPGRADE from 8.8.4.4"), "the websocket handler gets the address of the client")
    ws.close()


def main():
    if len(sys.argv) < 2:
        print("usage: test_handler_errors.py <server executable>")
        return 2
    server = Server(sys.argv[1])
    try:
        for test in (test_pages, test_websockets, test_streams, test_options, test_actions, test_log):
            test(server)
        check(server.alive(), "server ran until the end")
    finally:
        server.stop()
    server = Server(sys.argv[1], "proxy")
    try:
        test_client_address(server)
    finally:
        server.stop()
    print("%d checks, %d failure(s)" % (CHECKS, FAILURES))
    return 0 if FAILURES == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
