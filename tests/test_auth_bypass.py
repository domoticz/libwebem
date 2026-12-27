#!/usr/bin/env python3
"""End-to-end test: the API command whitelist must be judged on the parsed
parameters the page handler dispatches on, never on a raw-URI substring search.

CheckAuthByPass used to find the command with uri.find("?param=") /
uri.find("&param="), while CheckForPageOverride tokenised the query string into
request::parameters and the handler dispatched on findValue("param"). Any input
that makes those two disagree lets an unauthenticated caller run a command that
is not on the whitelist, e.g.

    /json.htm?foo=?param=logincheck&type=command&param=getsettings

The raw search found "logincheck" inside foo's VALUE and granted the bypass; the
tokeniser handed the handler param=getsettings.

Every case below sends one request and checks the status plus, for a 200, the
"param" the handler actually dispatched on and the session user it ran as. A
non-whitelisted "param" served with an empty user is the bug.

The second half checks who may use or end a session (the id of one is worth
nothing without its token), what a client that is not signed in may send, which
static paths are refused, and that no secret ends up in the log.

Usage:
    python test_auth_bypass.py <path-to-test_auth_bypass_server[.exe]>
"""
import base64
import json
import os
import socket
import subprocess
import sys
import threading
import time

CHECKS = 0
FAILURES = 0

WHITELISTED = "logincheck"
PROTECTED = "getsettings"
ADMIN_BASIC = "Authorization: Basic %s\r\n" % base64.b64encode(b"admin:test").decode()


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
    def __init__(self, exe, *options):
        self.lines = []
        self.port = free_port()
        exe = os.path.abspath(exe)
        self.proc = subprocess.Popen(
            [exe, str(self.port)] + list(options), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1, cwd=os.path.dirname(exe))
        deadline = time.time() + 20
        while time.time() < deadline:
            line = self.proc.stdout.readline()
            if not line:
                break
            if line.strip().startswith("READY"):
                # The server logs a lot: keep reading, or it blocks on a full pipe
                threading.Thread(target=self._drain, daemon=True).start()
                time.sleep(0.3)
                return
        raise RuntimeError("server did not become ready")

    def _drain(self):
        for line in self.proc.stdout:
            self.lines.append(line.rstrip("\n"))

    def log(self, kind=""):
        time.sleep(0.3)   # what was logged last may still be under way
        return [x for x in list(self.lines) if x.startswith(kind)]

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


def request(port, path, method="GET", body=None, content_type=None, extra_headers="", timeout=5):
    """Send one request and return (status_code, body_dict_or_None). Any
    socket-level failure is surfaced as status_code None."""
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    except OSError:
        return None, None
    s.settimeout(timeout)
    data = body.encode() if body is not None else b""
    head = "%s %s HTTP/1.1\r\nHost: 127.0.0.1\r\n%s" % (method, path, extra_headers)
    if content_type:
        head += "Content-Type: %s\r\n" % content_type
    if body is not None:
        head += "Content-Length: %d\r\n" % len(data)
    head += "Connection: close\r\n\r\n"
    try:
        s.sendall(head.encode() + data)
        buf = b""
        while True:
            c = s.recv(4096)
            if not c:
                break
            buf += c
    except socket.timeout:
        s.close()
        return None, None
    s.close()
    if not buf:
        return None, None
    status_line = buf.split(b"\r\n", 1)[0].decode("latin-1")
    try:
        status_code = int(status_line.split(" ", 2)[1])
    except (IndexError, ValueError):
        return None, None
    _, _, payload = buf.partition(b"\r\n\r\n")
    payload = payload.strip()
    parsed = None
    if payload:
        try:
            parsed = json.loads(payload.decode("latin-1"))
        except Exception:
            parsed = None
    return status_code, parsed


def expect_denied(port, path, label, **kw):
    status, body = request(port, path, **kw)
    check(status == 401, "%s -> 401 (status=%s body=%s)" % (label, status, body))


def expect_served(port, path, label, param, user="", **kw):
    status, body = request(port, path, **kw)
    check(status == 200, "%s -> 200 (status=%s)" % (label, status))
    check(bool(body) and body.get("param") == param,
          "%s: handler dispatched on param=%s (body=%s)" % (label, param, body))
    check(bool(body) and body.get("user") == user,
          "%s: ran as user '%s' (body=%s)" % (label, user, body))


FORM = "application/x-www-form-urlencoded"
MULTIPART = "multipart/form-data; boundary=XyZ"
LOGIN = "/json.htm?type=command&param=%s&user=admin" % WHITELISTED
COMMAND = "/json.htm?type=command&param=%s" % PROTECTED


def multipart(size):
    return ("--XyZ\r\nContent-Disposition: form-data; name=\"field\"\r\n\r\n"
            + "v" * size + "\r\n--XyZ--\r\n")


def raw(port, data, timeout=10):
    """Send data and return all that comes back."""
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.sendall(data)
        buf = b""
        try:
            while True:
                c = s.recv(65536)
                if not c:
                    break
                buf += c
        except (socket.timeout, ConnectionError):
            pass
        return buf.decode("latin-1")


def get(port, path, extra=""):
    return raw(port, ("GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\n%sConnection: close\r\n\r\n" % (path, extra)).encode())


def status_of(response):
    return response.split(" ", 2)[1] if response.startswith("HTTP/") else "none"


def header(response, name):
    for line in response.split("\r\n\r\n", 1)[0].split("\r\n")[1:]:
        key, _, value = line.partition(": ")
        if key.lower() == name.lower():
            return value
    return None


def login(port, extra=""):
    """Returns (session id, token, expiry) from the cookie."""
    cookie = header(get(port, LOGIN, extra), "Set-Cookie") or ""
    value = cookie.split(";", 1)[0].partition("=")[2]
    sid, _, rest = value.partition("_")
    token, _, expires = rest.partition(".")
    return sid, token, expires


def cookie(sid, token, expires):
    return "Cookie: SID=%s_%s.%s\r\n" % (sid, token, expires)


def test_sessions(exe):
    typed = "s3cretTyped"
    with Server(exe) as srv:
        p = srv.port
        sid, token, expires = login(p)
        check(len(sid) == 64 and len(token) == 64, "[session] login gives a cookie")
        good = cookie(sid, token, expires)
        wrong = cookie(sid, "0" * 64, expires)

        answer = get(p, COMMAND, good)
        check(status_of(answer) == "200" and '"user":"admin"' in answer, "[session] the cookie is accepted")
        check(header(answer, "Cache-Control") == "no-store", "[session] a signed-in API answer is not stored")
        value = good[len("Cookie: "):].strip()
        for other in ("PHPSESSID=abc123; " + value, "PHPSESSID=a_b.c; " + value, "a=1;" + value + ";b=2",
                      "SID=broken; " + value, value + "; XSID=a_b.c"):
            answer = get(p, COMMAND, "Cookie: %s\r\n" % other)
            check(status_of(answer) == "200" and '"user":"admin"' in answer,
                  "[session] found between the other cookies in %s" % other.replace(value, "<cookie>"))
        for other in ("X" + value, "a=" + value):
            check(status_of(get(p, COMMAND, "Cookie: %s\r\n" % other)) == "401",
                  "[session] the value of another cookie is not a session: %s" % other.replace(value, "<cookie>"))
        check(header(get(p, LOGIN.replace("&user=admin", "")), "Cache-Control") == "no-cache",
              "[session] an API answer without a user stays no-cache")

        print("\n[session] with only the id, nobody uses or ends the session of somebody else")
        action = "POST /do.webem HTTP/1.1\r\nHost: 127.0.0.1\r\n%sContent-Type: " + FORM \
                 + "\r\nContent-Length: 3\r\nConnection: close\r\n\r\na=b"
        answer = raw(p, (action % wrong).encode())
        check(status_of(answer) == "403" and "action done" not in answer, "action with a wrong token is refused")
        check("Set-Cookie" not in answer or token not in answer, "and the answer does not hold the real cookie")
        # A resource needs no sign-in, so the request goes all the way through
        check(token not in get(p, "/index.html", wrong), "nor does the answer for a static file")
        for _ in range(3):
            check(status_of(get(p, COMMAND, wrong)) == "401", "command with a wrong token is refused")
        check(status_of(get(p, COMMAND, good)) == "200", "the session survives a wrong token")
        logout = "/json.htm?type=command&param=dologout"
        answer = get(p, logout, wrong)
        check(status_of(answer) == "204" and "Set-Cookie" in answer, "logout with a wrong token drops that cookie")
        check(status_of(get(p, COMMAND, good)) == "200", "the session survives a logout with a wrong token")
        check("set" in get(p, "/test/expires?sid=%s&in=-10" % sid), "the session is made to expire")
        check(status_of(get(p, COMMAND, wrong)) == "401", "command with a wrong token on an expired session is refused")
        check("set" in get(p, "/test/expires?sid=%s&in=600" % sid), "and does not end that session")
        check(status_of(get(p, COMMAND, good)) == "200", "the session survives a wrong token while it was expired")
        answer = raw(p, (action % good).encode())
        check(status_of(answer) == "200" and "action done" in answer, "action with the right cookie runs")

        print("\n[stale cookie] a login with a cookie that is no longer valid gets a new one")
        expired = login(p)
        get(p, "/test/expires?sid=%s&in=-10" % expired[0])
        for name, stale in (("an unknown session", cookie("1" * 64, "2" * 64, expires)), ("an expired session", cookie(*expired)),
                            ("a wrong token", wrong), ("half a cookie", "Cookie: SID=_.\r\n")):
            new = login(p, stale)
            check(len(new[0]) == 64 and new[0] != sid and status_of(get(p, COMMAND, cookie(*new))) == "200",
                  "login with the cookie of %s" % name)
        check(status_of(get(p, COMMAND, cookie(*expired))) == "401", "the expired session itself is gone")
        check(status_of(get(p, COMMAND, good)) == "200", "and the other session is still there")

        print("\n[cache] an image from the API")
        image = "/json.htm?type=command&param=%s&image=1"
        check(header(get(p, image % PROTECTED, good), "Cache-Control") == "max-age=3600, private",
              "for a signed-in user only the browser may keep it")
        check(header(get(p, image % WHITELISTED), "Cache-Control") == "max-age=3600, public",
              "without a user any cache may, as before")

        print("\n[body] what a client may send without signing in")
        big = 2 * 1024 * 1024
        head = "POST %s HTTP/1.1\r\nHost: 127.0.0.1\r\n%sContent-Type: " + MULTIPART \
               + "\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"
        start = time.time()
        for name, extra in (("no credentials", ""), ("a wrong token", wrong)):
            answer = raw(p, (head % (COMMAND, extra, big)).encode(), timeout=3)
            check(status_of(answer) == "401", "2 MB with %s -> 401 (got %s)" % (name, status_of(answer)))
        check(time.time() - start < 2.5, "refused on the head, without waiting for the body")
        body = multipart(big)
        for name, extra in (("the session cookie", good), ("Basic credentials", ADMIN_BASIC)):
            answer = raw(p, (head % (COMMAND, extra, len(body)) + body).encode())
            check(status_of(answer) == "200" and '"field":"%d"' % big in answer, "2 MB with %s is accepted" % name)
        body = multipart(1000)
        whitelisted = "/json.htm?type=command&param=%s" % WHITELISTED
        answer = raw(p, (head % (whitelisted, "", len(body)) + body).encode())
        check('"field":"1000"' in answer, "a small multipart body is parsed by default")

        print("\n[log] no session id, token or typed name in any line")
        get(p, COMMAND, "Authorization: Basic %s\r\n" % base64.b64encode((typed + ":x").encode()).decode())
        get(p, COMMAND, "Authorization: Bearer %s\r\n" % ("b" * 40))
        query = "/json.htm?type=command&param=%s&username=typedInUrl&p%%61ssword=pass%%26InUrl&apikey=keyInUrl&last=1" % WHITELISTED
        get(p, query, "Referer: http://127.0.0.1%s\r\nX-Original-URI: %s\r\nX-Api-Key: keyInHeader\r\n" % (query, query))
        get(p, logout, good)
        check(status_of(get(p, COMMAND, good)) == "401", "logout with the right cookie ends the session")
        log = srv.log()
        text = "\n".join(log)
        check("CheckAuthToken" in text and "Request Headers" in text, "the debug lines are there")
        for name, secret in (("session id", sid), ("token", token), ("typed user name", typed),
                             ("user name from the URI", "typedInUrl"), ("password from the URI", "InUrl"),
                             ("key from a header", "keyInHeader"), ("bearer token", "b" * 40), ("Basic credentials", ADMIN_BASIC.split()[2])):
            check(secret not in text, "no %s in the log" % name)
        for kind in ("DEBUG", "ACCESS"):
            check(any(x.startswith(kind) and "param=%s&username=***&p%%61ssword=***&apikey=***&last=1" % WHITELISTED in x for x in log),
                  "the rest of the URI is in the %s lines" % kind)
        check(len([x for x in log if x.startswith("LOG Failed login attempt from 127.0.0.1")]) == 1,
              "the failed login itself is logged, with the address")
        mismatches = [x for x in log if x.startswith("LOG ") and "token mismatch" in x]
        check(len(mismatches) == 1, "one line for all wrong tokens of one address (got %d)" % len(mismatches))


def test_static_paths(exe):
    print("\n[paths] names that are not plain files on Windows")
    with Server(exe) as srv:
        p = srv.port
        check("index page" in get(p, "/index.html"), "a normal file is served")
        check("console script" in get(p, "/console.js"), "console.js is not the device CON")
        if os.name == "nt":
            for path in ("/nul", "/NUL.js", "/con", "/aux.html", "/styles/com1.css", "/lpt9", "/CONOUT$",
                         "/index.html.", "/index.html%20", "/index.html::$DATA", "/index.html%3a%3a$DATA",
                         "/nul/index.html", "/index.html./"):
                answer = get(p, path)
                check(status_of(answer) == "400", "%s -> 400 (got %s)" % (path, status_of(answer)))
        for path in ("/styles/", "/styles/x"):
            answer = get(p, path)
            # 400 is the answer for any missing file without an extension
            check(status_of(answer) == "400", "%s -> 400 with a theme set (got %s)" % (path, status_of(answer)))


def test_options(exe):
    print("\n[options] multipart off for a client that is not signed in")
    body = multipart(1000)
    head = "POST %s HTTP/1.1\r\nHost: 127.0.0.1\r\n%sContent-Type: " + MULTIPART \
           + "\r\nContent-Length: " + str(len(body)) + "\r\nConnection: close\r\n\r\n" + body
    with Server(exe, "nomultipart") as srv:
        p = srv.port
        answer = raw(p, (head % ("/json.htm?type=command&param=%s" % WHITELISTED, "")).encode())
        check(status_of(answer) == "200" and '"field":"0"' in answer, "not parsed for a whitelisted command")
        answer = raw(p, (head % (COMMAND, cookie(*login(p)))).encode())
        check('"field":"1000"' in answer, "parsed for a signed-in user")

    print("\n[trusted] a trusted address with somebody's session id")
    with Server(exe, "trusted") as srv:
        p = srv.port
        sid, token, expires = login(p)
        check(sid == "", "a trusted address gets no session")
        sid, token, expires = "1" * 64, "2" * 64, str(int(time.time()) + 500)
        check("made" in get(p, "/test/session?sid=%s&tok=%s" % (sid, token)), "somebody else has a session")
        answer = get(p, COMMAND, cookie(sid, token, expires))
        check('"user":"viewer"' in answer, "its own cookie is accepted")
        answer = get(p, COMMAND, cookie(sid, "0" * 64, expires))
        check(status_of(answer) == "200" and '"user":"admin"' in answer,
              "a cookie with a wrong token leaves the trust of the address alone")
        check(sid not in answer and token not in answer, "and the answer holds nothing of that session")
        check("memory store" in get(p, "/test/exists?sid=%s" % sid), "which is still there")
        check("set" in get(p, "/test/expires?sid=%s&in=-10" % sid), "the session is made to expire")
        for name in ("expired", "unknown"):
            answer = get(p, COMMAND, cookie(sid, token, expires))
            check(status_of(answer) == "200" and '"user":"admin"' in answer,
                  "the cookie of an %s session does too (status %s)" % (name, status_of(answer)))
        sid, token = "3" * 64, "4" * 64
        check("made" in get(p, "/test/session?stored=1&sid=%s&tok=%s" % (sid, token)), "a session from before a restart")
        for _ in range(2):
            answer = get(p, COMMAND, cookie(sid, token, expires))
            check('"user":"viewer"' in answer, "keeps its own user on a trusted address")
        check("memory store" in get(p, "/test/exists?sid=%s" % sid), "and is in memory again")
        sid, token = "5" * 64, "6" * 64
        get(p, "/test/session?stored=1&sid=%s&tok=%s" % (sid, token))
        answer = get(p, COMMAND, cookie(sid, "0" * 64, expires))
        check('"user":"admin"' in answer, "with a wrong token the address is trusted as without a cookie")
    # A server of its own: the refused token above used the log line of this address
    with Server(exe, "trusted") as srv:
        p = srv.port
        upgrade = ("Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                   "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nOrigin: http://evil.example\r\n")
        for _ in range(5):
            answer = raw(p, ("GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\n%s\r\n" % upgrade).encode(), timeout=1)
            check(status_of(answer) == "403", "WebSocket from a foreign origin is refused")
        lines = [x for x in srv.log("LOG") if "Rejected WebSocket" in x]
        check(len(lines) == 1, "and logged once, not five times (got %d)" % len(lines))


def main():
    if len(sys.argv) < 2:
        print("usage: %s <path-to-test_auth_bypass_server>" % sys.argv[0])
        return 2
    exe = sys.argv[1]
    if not os.path.exists(exe):
        print("server binary not found: %s" % exe)
        return 2

    with Server(exe) as srv:
        p = srv.port

        print("\n[baseline] the whitelist itself still works, and nothing else gets in for free")
        expect_served(p, "/json.htm?type=command&param=%s" % WHITELISTED,
                      "whitelisted command, no credentials", WHITELISTED)
        expect_denied(p, "/json.htm?type=command&param=%s" % PROTECTED,
                      "protected command, no credentials")
        expect_denied(p, "/json.htm?param=%s" % WHITELISTED,
                      "whitelisted command without type=command")
        expect_denied(p, "/json.htm?type=command",
                      "type=command with no param at all")
        expect_served(p, "/json.htm?type=command&param=%s" % PROTECTED,
                      "protected command with valid Basic credentials", PROTECTED, user="admin",
                      extra_headers=ADMIN_BASIC)

        print("\n[reported bypass] '?param=<whitelisted>' hidden inside another parameter's value")
        # Verbatim from the report: the raw-URI search found "?param=logincheck"
        # inside foo's value, the tokeniser dispatched param=getsettings.
        expect_denied(p, "/json.htm?foo=?param=%s&type=command&param=%s" % (WHITELISTED, PROTECTED),
                      "foo=?param=<whitelisted> then real param=<protected>")
        expect_denied(p, "/json.htm?type=command&foo=?param=%s&param=%s" % (WHITELISTED, PROTECTED),
                      "same, type first")
        expect_denied(p, "/json.htm?type=command&param=%s&foo=?param=%s" % (PROTECTED, WHITELISTED),
                      "real param=<protected> first, decoy in a later value")
        # The decoy spelled with the other separator the raw search looked for.
        expect_denied(p, "/json.htm?foo=bar%%26param=%s&type=command&param=%s" % (WHITELISTED, PROTECTED),
                      "decoy '&param=' url-encoded inside a value")

        print("\n[original report] a bare segment in front of the whitelisted command")
        # The first PoC for GHSA-gwf6-ff7h-484q: with '=' found before '&', the
        # bare "foo" segment swallowed the next name ("foo&param"=logincheck), so
        # the raw search saw logincheck while the dispatcher saw only getsettings.
        expect_denied(p, "/json.htm?type=command&foo&param=%s&param=%s" % (WHITELISTED, PROTECTED),
                      "&foo&param=<whitelisted>&param=<protected>")
        expect_denied(p, "/json.htm?type=command&foo&param=%s" % PROTECTED,
                      "&foo&param=<protected>")
        expect_served(p, "/json.htm?type=command&foo&param=%s" % WHITELISTED,
                      "&foo&param=<whitelisted>", WHITELISTED)

        print("\n[duplicate param] a request naming both a whitelisted and a protected command")
        # Whichever duplicate a multimap lookup happens to return, the bypass is
        # granted for the request as a whole, so every value must be whitelisted.
        expect_denied(p, "/json.htm?type=command&param=%s&param=%s" % (WHITELISTED, PROTECTED),
                      "param=<whitelisted>&param=<protected>")
        expect_denied(p, "/json.htm?type=command&param=%s&param=%s" % (PROTECTED, WHITELISTED),
                      "param=<protected>&param=<whitelisted>")
        expect_served(p, "/json.htm?type=command&param=%s&param=%s" % (WHITELISTED, WHITELISTED),
                      "param=<whitelisted> twice", WHITELISTED)

        print("\n[exact match] regression for the prefix-match fix (GHSA-gwf6-ff7h-484q)")
        expect_denied(p, "/json.htm?type=command&param=%sextra" % WHITELISTED,
                      "whitelisted command name as a prefix of a longer name")
        expect_denied(p, "/json.htm?type=command&param=%s" % WHITELISTED.upper(),
                      "whitelisted command name in a different case")

        print("\n[consistency] the bypass sees the same decoded values the handler does")
        # "%6c" decodes to "l": the handler dispatches logincheck, so the bypass
        # must agree (the old raw search would have said 'not whitelisted').
        expect_served(p, "/json.htm?type=command&param=%6cogincheck",
                      "url-encoded whitelisted command", WHITELISTED)
        expect_denied(p, "/json.htm?type=command&param=%67etsettings",
                      "url-encoded protected command")
        # A '+' in the value becomes a blank before matching.
        expect_denied(p, "/json.htm?type=command&param=%s+" % WHITELISTED,
                      "whitelisted command followed by an encoded blank")

        print("\n[POST body] form-encoded parameters are part of the same parsed set")
        # The bypass is decided on the query string before the body is parsed
        # (the body stays behind authentication), and re-checked on the completed
        # set afterwards. So a body can never EARN the bypass, but it can lose it.
        form = "application/x-www-form-urlencoded"
        expect_denied(p, "/json.htm?type=command",
                      "whitelisted command supplied only in the POST body",
                      method="POST", body="param=%s" % WHITELISTED, content_type=form)
        expect_denied(p, "/json.htm?type=command",
                      "protected command supplied only in the POST body",
                      method="POST", body="param=%s" % PROTECTED, content_type=form)
        expect_denied(p, "/json.htm?type=command&param=%s" % WHITELISTED,
                      "whitelisted in the URI, protected in the POST body",
                      method="POST", body="param=%s" % PROTECTED, content_type=form)
        expect_denied(p, "/json.htm?type=command&param=%s" % PROTECTED,
                      "protected in the URI, whitelisted in the POST body",
                      method="POST", body="param=%s" % WHITELISTED, content_type=form)
        expect_denied(p, "/json.htm?foo=?param=%s" % WHITELISTED,
                      "decoy in the URI, real type/param in the POST body",
                      method="POST", body="type=command&param=%s" % PROTECTED, content_type=form)

        print("\n[liveness] the server still answers a plain request afterwards")
        status, _ = request(p, "/json.htm?type=command&param=%s" % WHITELISTED)
        check(status == 200, "server alive (status=%s)" % status)

    test_sessions(exe)
    test_static_paths(exe)
    test_options(exe)

    print("\n%d checks, %d failure(s)" % (CHECKS, FAILURES))
    return 0 if FAILURES == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
