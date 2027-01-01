#!/usr/bin/env python3
"""Test of cWebem::AddDocumentOverlay.

A file below the overlay's URL prefix is served from the overlay directory when
it is there, and from the document root when it is not. Nothing outside the
prefix is served from the overlay, and a stylesheet which is in the overlay only
as its .gz is served from that.

Usage:
    python test_document_overlay.py <path-to-test_document_overlay_server[.exe]>
"""
import gzip
import os
import socket
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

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


def write(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(content)


def fetch(port, path, gz=False):
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path),
                                 headers={"Accept-Encoding": "gzip" if gz else "identity"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            body = r.read()
            if r.headers.get("Content-Encoding") == "gzip":
                body = gzip.decompress(body)
            return r.status, body
    except urllib.error.HTTPError as e:
        return e.code, b""


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)

    with tempfile.TemporaryDirectory() as tmp:
        root = os.path.join(tmp, "www")
        overlay = os.path.join(tmp, "overlay")
        write(os.path.join(root, "images", "both.txt"), b"root both")
        write(os.path.join(root, "images", "root.txt"), b"root only")
        write(os.path.join(root, "images2", "x.txt"), b"root images2")
        write(os.path.join(root, "other", "x.txt"), b"root other")
        write(os.path.join(root, "images", "logo.svg"), b"root svg")
        write(os.path.join(overlay, "both.txt"), b"overlay both")
        write(os.path.join(overlay, "over.txt"), b"overlay only")
        write(os.path.join(overlay, "sub", "deep.txt"), b"overlay deep")
        write(os.path.join(overlay, "x.txt"), b"overlay x")
        write(os.path.join(overlay, "style.css.gz"), gzip.compress(b".overlay{}"))
        write(os.path.join(overlay, "logo.svg.gz"), gzip.compress(b"overlay svg"))
        write(os.path.join(overlay, "v1.js", "readme.gz"), gzip.compress(b"overlay readme"))
        write(os.path.join(root, "images", "v1.js", "readme"), b"root readme")
        write(os.path.join(tmp, "secret.txt"), b"secret")

        port = free_port()
        server = subprocess.Popen([sys.argv[1], str(port), root, overlay], stdout=subprocess.PIPE)
        try:
            ready = server.stdout.readline().decode().strip()
            check(ready == "READY %d" % port, "the server started")

            check(fetch(port, "/images/over.txt") == (200, b"overlay only"), "a file which is only in the overlay is served from it")
            check(fetch(port, "/images/both.txt") == (200, b"overlay both"), "a file which is in both is served from the overlay")
            check(fetch(port, "/images/root.txt") == (200, b"root only"), "a file which is not in the overlay is served from the document root")
            check(fetch(port, "/images/sub/deep.txt") == (200, b"overlay deep"), "a file in a subdirectory of the overlay is served")
            check(fetch(port, "/images/none.txt")[0] == 404, "a file which is in neither is not found")
            check(fetch(port, "/images2/x.txt") == (200, b"root images2"), "a path which only begins like the prefix is not served from the overlay")
            check(fetch(port, "/other/x.txt") == (200, b"root other"), "a path outside the prefix is not served from the overlay")
            check(fetch(port, "/images/style.css", gz=True) == (200, b".overlay{}"), "a stylesheet which is only a .gz in the overlay is served, compressed")
            check(fetch(port, "/images/style.css") == (200, b".overlay{}"), "and uncompressed for a client which does not take gzip")
            check(fetch(port, "/images/logo.svg") == (200, b"root svg"), "a .gz alone in the overlay is ignored for a type which has no gzip versions")
            check(fetch(port, "/images/v1.js/readme") == (200, b"root readme"), "an extensionless file under a dotted directory is not taken from a .gz in the overlay")
            check(fetch(port, "/images/../secret.txt")[0] == 400, "a path with .. does not leave the overlay")
            check(fetch(port, "/images/%2e%2e/secret.txt")[0] == 400, "nor one with an encoded ..")
            check(fetch(port, "/images/%2e%2e%2fsecret.txt")[0] == 400, "nor one with an encoded .. and slash")
            check(fetch(port, "/images/..%5csecret.txt")[0] == 400, "nor one with ..%5c")
            check(fetch(port, "/images/over.txt%00.png")[0] == 400, "a NUL byte in the path is refused")
            check(fetch(port, "/images//over.txt") == (200, b"overlay only"), "a double slash stays inside the overlay")
        finally:
            server.kill()
            server.wait()

    print("%d checks, %d failures" % (CHECKS, FAILURES))
    sys.exit(1 if FAILURES else 0)


if __name__ == "__main__":
    main()
