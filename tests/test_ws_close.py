#!/usr/bin/env python3
"""WebSocket close handshake and connection ending, from a raw socket client.

The server under test is test_ws_close_server.cpp. Checks:

- A client close frame is answered with a close frame that echoes its status
  code, and the server closes the TCP connection promptly (well under a
  second), instead of leaving it to the 20-minute abandoned timeout.
- A handler returning false from Handle() closes with the status code and
  reason from GetCloseStatus(), or 1000 when it does not override it (a
  handler written against the original three-method interface).
- A code that may not be sent (0 included) becomes 1000 with the reason
  kept; a reason is cut to 123 bytes
  without splitting a UTF-8 character.
- WebsocketUpgradeInfo::close works from an application thread: frames
  written before it arrive before the close frame, frames after it never do,
  and a second close is ignored.
- OnUpgrade() receives the Origin, Host and path of the upgrade request, and
  a close from OnUpgrade() (before the 101 is written) reaches the client.
- A frame over ws_max_frame_size and a fragmented message over
  ws_max_message_size are answered with 1009, an unmasked frame with 1002,
  each followed promptly by the TCP close.
- Nothing ever arrives after a close frame, also when the handler closes in
  OnUpgrade() and writes a greeting in Start().
- After its close frame the server half-closes and keeps reading: a client
  still sending after the FIN gets no reset.
- A client that never reads and never closes is dropped by the 5 s close
  grace timer.
- A client that stops reading a push feed gets a 1013 close frame after the
  frames already in flight, then the TCP close.
- With ws_pong_timeout set, a client that ignores the server ping is dropped
  shortly after the timeout while a client that answers stays connected (a
  pong that does not echo the ping counts too); with
  it off (the default) a silent client stays connected.

Usage:
    python test_ws_close.py <path-to-test_ws_close_server[.exe]>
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
_lock = threading.Lock()


def check(cond, label):
    global CHECKS, FAILURES
    with _lock:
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
    def __init__(self, exe, pong_timeout):
        self.port = free_port()
        exe = os.path.abspath(exe)
        self.proc = subprocess.Popen(
            [exe, str(self.port), str(pong_timeout)], stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, bufsize=1, cwd=os.path.dirname(exe))
        deadline = time.time() + 20
        while time.time() < deadline:
            line = self.proc.stdout.readline()
            if not line:
                break
            if line.startswith("READY"):
                time.sleep(0.3)   # let the acceptor arm
                # Keep draining the server's output so it never blocks on a full pipe.
                threading.Thread(target=self._drain, daemon=True).start()
                return
        raise RuntimeError("server did not become ready")

    def _drain(self):
        try:
            for _ in self.proc.stdout:
                pass
        except Exception:
            pass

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


def http_ping(port, timeout=5.0):
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        s.settimeout(timeout)
        s.sendall(b"GET /api/ping HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        buf = b""
        while b"\r\n\r\n" not in buf:
            c = s.recv(4096)
            if not c:
                break
            buf += c
        s.close()
        return buf.startswith(b"HTTP/1.1 200")
    except Exception:
        return False


def mask_frame(opcode, payload, fin=True, masked=True):
    """A client frame (masked unless told otherwise)."""
    b0 = (0x80 if fin else 0) | opcode
    n = len(payload)
    mbit = 0x80 if masked else 0
    if n < 126:
        hdr = struct.pack("!BB", b0, mbit | n)
    elif n <= 0xFFFF:
        hdr = struct.pack("!BBH", b0, mbit | 126, n)
    else:
        hdr = struct.pack("!BBQ", b0, mbit | 127, n)
    if not masked:
        return hdr + payload
    key = os.urandom(4)
    body = bytes(c ^ key[i % 4] for i, c in enumerate(payload))
    return hdr + key + body


def close_payload(code, reason=b""):
    return struct.pack("!H", code) + reason


class WsClient:
    """Minimal raw WebSocket client: upgrade, send frames, read server frames."""

    def __init__(self, port, path="/ws/test", host="127.0.0.1", origin="http://127.0.0.1",
                 timeout=5.0):
        self.s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        self.s.settimeout(timeout)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        self.s.sendall((
            "GET %s HTTP/1.1\r\n"
            "Host: %s\r\n"
            "Connection: Upgrade\r\n"
            "Upgrade: websocket\r\n"
            "Origin: %s\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "Sec-WebSocket-Key: %s\r\n"
            "\r\n" % (path, host, origin, key)).encode("ascii"))
        self.buf = b""
        while b"\r\n\r\n" not in self.buf:
            c = self.s.recv(4096)
            if not c:
                break
            self.buf += c
        head, _, self.buf = self.buf.partition(b"\r\n\r\n")
        self.status_line = head.split(b"\r\n", 1)[0]
        self.upgraded = self.status_line.startswith(b"HTTP/1.1 101")
        self.eof = False

    def send(self, opcode, payload, fin=True, masked=True):
        self.s.sendall(mask_frame(opcode, payload, fin, masked))

    def send_text(self, text):
        self.send(0x1, text.encode("utf-8"))

    def _fill(self):
        c = self.s.recv(65536)
        if not c:
            self.eof = True
            return False
        self.buf += c
        return True

    def read_frame(self):
        """(opcode, payload), or None on EOF/reset/timeout."""
        try:
            while True:
                if len(self.buf) >= 2:
                    b0, b1 = self.buf[0], self.buf[1]
                    n = b1 & 0x7F
                    off = 2
                    if n == 126:
                        if len(self.buf) < 4:
                            n = None
                        else:
                            n = struct.unpack("!H", self.buf[2:4])[0]
                            off = 4
                    elif n == 127:
                        if len(self.buf) < 10:
                            n = None
                        else:
                            n = struct.unpack("!Q", self.buf[2:10])[0]
                            off = 10
                    if n is not None and len(self.buf) >= off + n:
                        payload = self.buf[off:off + n]
                        self.buf = self.buf[off + n:]
                        return (b0 & 0x0F, payload)
                if not self._fill():
                    return None
        except socket.timeout:
            return None
        except OSError:
            # reset or aborted: the server is gone as surely as on EOF
            self.eof = True
            return None

    def read_until_close(self):
        """Read frames until a close frame. Returns (frames_before, close_payload)
        or (frames_before, None) when the stream ended without one."""
        frames = []
        while True:
            f = self.read_frame()
            if f is None:
                return frames, None
            if f[0] == 0x8:
                return frames, f[1]
            frames.append(f)

    def wait_eof(self, timeout):
        """(seconds until the server closed the TCP connection or None, bytes
        that arrived first). Called after the close frame was read: any byte
        counted here was sent after the close frame, which must never happen."""
        start = time.time()
        extra = len(self.buf)
        self.buf = b""
        self.s.settimeout(0.2)
        while time.time() - start < timeout:
            try:
                c = self.s.recv(65536)
                if not c:
                    return time.time() - start, extra
                extra += len(c)
            except socket.timeout:
                continue
            except OSError:
                return time.time() - start, extra
        return None, extra

    def close(self):
        try:
            self.s.close()
        except Exception:
            pass


def parse_close(payload):
    if payload is None or len(payload) < 2:
        return None, b""
    return struct.unpack("!H", payload[:2])[0], payload[2:]


def expect_close(c, code, reason, label, eof_within=1.0):
    frames, payload = c.read_until_close()
    got_code, got_reason = parse_close(payload)
    check(got_code == code, "%s: close code %s (got %s)" % (label, code, got_code))
    if reason is not None:
        check(got_reason == reason, "%s: close reason %r (got %r)" % (label, reason, got_reason))
    t, extra = c.wait_eof(5.0)
    check(extra == 0, "%s: nothing follows the close frame (%d bytes did)" % (label, extra))
    check(t is not None and t < eof_within,
          "%s: server closed the TCP connection promptly (%s s)" % (
              label, "never" if t is None else "%.2f" % t))
    return frames


def test_client_close(srv):
    print("\n[client close] answered with the client's code, then the TCP close")
    c = WsClient(srv.port)
    check(c.upgraded, "upgrade accepted")
    c.read_frame()  # hello
    c.send(0x8, close_payload(1001, b"bye"))
    expect_close(c, 1001, b"", "close 1001 from the client")
    c.close()

    c = WsClient(srv.port)
    c.read_frame()
    c.send(0x8, b"")
    frames, payload = c.read_until_close()
    check(payload == b"", "a close without a code is answered with an empty close")
    t, extra = c.wait_eof(5.0)
    check(extra == 0 and t is not None and t < 1.0,
          "empty close: nothing follows it and the TCP close follows promptly")
    c.close()


def test_handler_false(srv):
    print("\n[handler close] Handle() returning false, GetCloseStatus")
    c = WsClient(srv.port, path="/ws/legacy")
    check(c.upgraded, "legacy handler: upgrade accepted")
    c.send_text("quit")
    expect_close(c, 1000, b"", "legacy handler returns false")
    c.close()

    c = WsClient(srv.port)
    c.read_frame()
    c.send_text("quit")
    expect_close(c, 1000, b"", "handler without a custom status")
    c.close()

    c = WsClient(srv.port)
    c.read_frame()
    c.send_text("close:4401:session ended")
    expect_close(c, 4401, b"session ended", "GetCloseStatus 4401")
    c.close()

    c = WsClient(srv.port)
    c.read_frame()
    c.send_text("close:1009:too large")
    expect_close(c, 1009, b"too large", "GetCloseStatus 1009")
    c.close()

    c = WsClient(srv.port)
    c.read_frame()
    c.send_text("close:1005:not allowed on the wire")
    expect_close(c, 1000, b"not allowed on the wire",
                 "code 1005 may not be sent, becomes 1000, reason kept")
    c.close()

    c = WsClient(srv.port)
    c.read_frame()
    c.send_text("close:0:zero")
    expect_close(c, 1000, b"zero", "code 0 becomes 1000, reason kept")
    c.close()

    c = WsClient(srv.port)
    c.read_frame()
    c.send_text("long")
    frames, payload = c.read_until_close()
    code, reason = parse_close(payload)
    check(code == 4000 and reason == b"r" * 122,
          "long reason cut to 122 bytes, not through the 2-byte character (got %s, %d bytes)"
          % (code, len(reason)))
    check(payload is not None and len(payload) <= 125, "close payload fits a control frame")
    c.close()


def test_close_from_thread(srv):
    print("\n[close function] from an application thread, ordered with writes")
    c = WsClient(srv.port)
    c.read_frame()
    c.send_text("burst")
    frames = expect_close(c, 1008, b"policy", "close from another thread")
    texts = [p for op, p in frames if op == 0x1]
    check(texts == [b"a", b"b"], "frames written before the close arrive first, none after (got %r)" % texts)
    c.close()


def test_upgrade_info(srv):
    print("\n[OnUpgrade] Origin, Host and path; close before the 101 is out")
    c = WsClient(srv.port)
    f = c.read_frame()
    check(f is not None and f[1] == b"hello origin=http://127.0.0.1 host=127.0.0.1 path=/ws/test",
          "OnUpgrade sees Origin, Host and path (got %r)" % (f[1] if f else None))
    c.send_text("echo:x")
    f = c.read_frame()
    check(f is not None and f[1] == b"echo:x", "the connection works normally after that")
    c.close()

    c = WsClient(srv.port, host="localhost", origin="http://localhost")
    check(c.upgraded, "localhost origin passes the library check (same origin), upgrade sent")
    frames = expect_close(c, 1008, b"origin not allowed", "close from OnUpgrade")
    texts = [p for op, p in frames if op == 0x1]
    check(texts == [], "nothing written after the early close reaches the client (got %r)" % texts)
    c.close()


def test_limits(srv):
    print("\n[limits] oversized frame and message get 1009, a protocol error 1002")
    c = WsClient(srv.port)
    c.read_frame()
    # Over ws_max_frame_size (4096): the header alone is refused, the client
    # keeps sending the payload, which the server must read and discard.
    c.send(0x1, b"x" * 10000)
    expect_close(c, 1009, b"", "frame over ws_max_frame_size")
    c.close()

    c = WsClient(srv.port)
    c.read_frame()
    c.send(0x1, b"a" * 3000, fin=False)
    c.send(0x0, b"b" * 3000, fin=False)
    c.send(0x0, b"c" * 3000, fin=True)   # 9000 > ws_max_message_size (8192)
    expect_close(c, 1009, b"", "message over ws_max_message_size")
    c.close()

    c = WsClient(srv.port)
    c.read_frame()
    c.send(0x1, b"hello", masked=False)
    expect_close(c, 1002, b"", "unmasked client frame")
    c.close()


def test_slow_client(srv):
    print("\n[slow client] write queue bound -> 1013, then the TCP close")
    c = WsClient(srv.port, path="/ws/flood", timeout=10.0)
    check(c.upgraded, "flood: upgrade accepted")
    # Stop reading long enough for the kernel buffers and then the 256 KB queue
    # bound to fill, but less than the 5 s close grace, then drain at full
    # speed. The receive buffer is left at its default on purpose: shrunk to a
    # few KB, the window stays that small while draining, and with the
    # megabytes some kernels buffer on the sending side (Linux send buffer
    # autotuning) the drain would take longer than the grace, which then
    # rightly drops the connection before the close frame is out.
    time.sleep(2.5)
    c.s.settimeout(10.0)
    frames, payload = c.read_until_close()
    code, _ = parse_close(payload)
    check(code == 1013, "close 1013 after %d data frames (got %s)" % (len(frames), code))
    check(all(op == 0x1 and len(p) == 16 * 1024 for op, p in frames),
          "every frame before the close is a whole data frame")
    t, extra = c.wait_eof(5.0)
    check(extra == 0 and t is not None and t < 1.0,
          "nothing follows the close frame and the TCP close follows promptly")
    c.close()


def test_half_close(srv):
    print("\n[half-close] after its close frame the server half-closes and keeps "
          "reading, so a client still sending gets no reset")
    c = WsClient(srv.port)
    c.read_frame()
    c.send_text("quit")
    frames, payload = c.read_until_close()
    t, extra = c.wait_eof(5.0)
    check(parse_close(payload)[0] == 1000 and t is not None and t < 1.0,
          "close frame and end of stream received")
    # The client has not closed its end: data it still sends must be taken
    # (read and discarded), not answered with a reset as a fully closed
    # socket would.
    failed = None
    for _ in range(5):
        try:
            c.s.sendall(mask_frame(0x1, b"late" * 256))
        except OSError as e:
            failed = e
            break
        time.sleep(0.1)
    check(failed is None, "data sent after the server's FIN is not refused (%r)" % (failed,))
    c.close()


def test_close_grace(srv):
    print("\n[close grace] a client that stops reading and never closes is dropped "
          "about 5 s after its 1013 close")
    c = WsClient(srv.port, path="/ws/flood", timeout=10.0)
    check(c.upgraded, "flood: upgrade accepted")
    try:
        c.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    except OSError:
        pass
    # Never read. The queue bound trips within a second; the close frame then
    # waits behind a write that never completes, so only the grace timer can
    # end the connection. Probe it by sending: once the server has dropped the
    # socket, the next send is answered with a reset.
    start = time.time()
    dropped = None
    while time.time() - start < 12.0:
        try:
            c.s.sendall(mask_frame(0x1, b"p"))
        except OSError:
            dropped = time.time() - start
            break
        time.sleep(0.25)
    check(dropped is not None and dropped < 8.0,
          "connection dropped by the close grace timer (after %s s)" % (
              "never" if dropped is None else "%.1f" % dropped))
    c.close()


def ignore_pings(port, seconds, result, key):
    """Open a socket and read without ever answering a ping. Records whether
    the server dropped us, and after how long."""
    c = WsClient(port, timeout=1.0)
    c.read_frame()  # hello
    start = time.time()
    pinged = False
    while time.time() - start < seconds:
        f = c.read_frame()
        if f is None:
            if c.eof:
                result[key] = ("dropped", time.time() - start, pinged)
                c.close()
                return
            continue
        if f[0] == 0x9:
            pinged = True
    result[key] = ("alive", time.time() - start, pinged)
    c.close()


def answer_pings(port, seconds, result, key, pong_payload=None):
    """Answer each ping; with pong_payload, with a pong that does not echo the
    ping (any pong counts as a sign of life)."""
    c = WsClient(port, timeout=1.0)
    c.read_frame()
    start = time.time()
    pongs = 0
    while time.time() - start < seconds:
        f = c.read_frame()
        if f is None:
            if c.eof:
                result[key] = ("dropped", time.time() - start, pongs)
                c.close()
                return
            continue
        if f[0] == 0x9:
            c.send(0xA, f[1] if pong_payload is None else pong_payload)
            pongs += 1
    # Still usable?
    c.s.settimeout(3.0)
    c.send_text("echo:alive")
    ok = False
    while True:
        f = c.read_frame()
        if f is None:
            break
        if f[0] == 0x1:
            ok = f[1] == b"echo:alive"
            break
    result[key] = ("alive" if ok else "dead", time.time() - start, pongs)
    c.close()


def test_pong_timeout(exe):
    print("\n[pong timeout] ws_pong_timeout=2 drops a client that ignores the ping "
          "(ping after 20 s of silence); ws_pong_timeout=0 keeps it")
    with Server(exe, 2) as on, Server(exe, 0) as off:
        result = {}
        threads = [
            threading.Thread(target=ignore_pings, args=(on.port, 26, result, "ignore_on")),
            threading.Thread(target=answer_pings, args=(on.port, 25, result, "answer_on")),
            threading.Thread(target=answer_pings, args=(on.port, 25, result, "other_on", b"other")),
            threading.Thread(target=ignore_pings, args=(off.port, 25, result, "ignore_off")),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        r = result.get("ignore_on")
        check(r is not None and r[0] == "dropped" and r[2] and 21.0 <= r[1] <= 25.0,
              "silent client pinged and dropped about 2 s after the ping (%r)" % (r,))
        r = result.get("answer_on")
        check(r is not None and r[0] == "alive" and r[2] >= 1,
              "client that answers the ping stays connected and usable (%r)" % (r,))
        r = result.get("other_on")
        check(r is not None and r[0] == "alive" and r[2] >= 1,
              "a pong that does not echo the ping also counts (%r)" % (r,))
        r = result.get("ignore_off")
        check(r is not None and r[0] == "alive" and r[2],
              "with ws_pong_timeout=0 a client that ignores the ping stays (%r)" % (r,))
        check(on.alive() and off.alive(), "both servers still running")


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    exe = sys.argv[1]
    with Server(exe, 2) as srv:
        test_client_close(srv)
        test_handler_false(srv)
        test_close_from_thread(srv)
        test_upgrade_info(srv)
        test_limits(srv)
        test_slow_client(srv)
        test_half_close(srv)
        test_close_grace(srv)
        check(srv.alive() and http_ping(srv.port), "server alive and answering HTTP afterwards")
    test_pong_timeout(exe)
    print("\n%d checks, %d failure(s)" % (CHECKS, FAILURES))
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
