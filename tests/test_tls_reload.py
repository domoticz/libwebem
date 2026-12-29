#!/usr/bin/env python3
"""
Replacing the certificate files of a running HTTPS server.

A renewal writes the certificate and the key one after the other, and a tool
can leave a damaged file for a while. The server must keep its old certificate
until the new files are complete and fit together, pick them up without a
restart, and keep accepting connections all the time.

- same files: the same certificate is served
- a damaged certificate, a certificate without its new key, a missing file:
  the old certificate stays, the reason is logged once
- the matching key arrives, with the certificate file itself unchanged: the
  new pair is served
- a renewal from an RSA to an EC key: only the new certificate is served, also
  to a client that prefers RSA
- a connection that was open during the change keeps working
- a missing or damaged DH parameters file, or one without its DH block,
  changes nothing: also after a renewal of the certificate a client that can
  only do DHE still connects

Usage:
    python test_tls_reload.py <path-to-test_tls_reload_server[.exe]> <openssl>
"""
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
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
    def __init__(self, exe, *files):
        self.port = free_port()
        self.lines = []
        exe = os.path.abspath(exe)
        self.proc = subprocess.Popen(
            [exe, str(self.port)] + list(files), stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, bufsize=1, cwd=os.path.dirname(exe))
        self.ready = threading.Event()
        threading.Thread(target=self._drain, daemon=True).start()
        if not self.ready.wait(20):
            self.stop()
            raise RuntimeError("server did not become ready")
        time.sleep(0.3)   # let the acceptor arm

    def _drain(self):
        for line in self.proc.stdout:
            self.lines.append(line.rstrip())
            if line.startswith("READY"):
                self.ready.set()

    def alive(self):
        return self.proc.poll() is None

    def count(self, text):
        return sum(1 for line in list(self.lines) if text in line)

    def stop(self):
        self.proc.terminate()
        self.proc.wait(timeout=10)


def connect(port, ciphers=None):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if ciphers:
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers(ciphers)
    raw = socket.create_connection(("127.0.0.1", port), timeout=5.0)
    raw.settimeout(5.0)
    try:
        return ctx.wrap_socket(raw)
    except Exception:
        raw.close()
        raise


def ping(tls, close=True):
    tls.sendall(b"GET /api/ping HTTP/1.1\r\nHost: 127.0.0.1\r\n" +
                (b"Connection: close\r\n" if close else b"") + b"\r\n")
    buf = b""
    while not buf.endswith(b"pong"):
        c = tls.recv(4096)
        if not c:
            break
        buf += c
    return buf.startswith(b"HTTP/1.1 200") and buf.endswith(b"pong")


def served(port, ciphers=None):
    """The certificate a new connection gets, None when it does not work."""
    try:
        with connect(port, ciphers) as tls:
            der = tls.getpeercert(True)
            return der if ping(tls) else None
    except OSError:
        return None


def settled(port):
    """The certificate served after a change of the files. The connection
    object that is waiting in accept was made before the change, and a
    second one may be under way."""
    result = None
    for _ in range(4):
        result = served(port)
    return result


def make_pair(openssl, folder, name, key_args):
    cert = os.path.join(folder, name + ".crt")
    key = os.path.join(folder, name + ".key")
    subprocess.run([openssl, "req", "-new", "-x509"] + key_args +
                   ["-keyout", key, "-out", cert, "-days", "3650", "-nodes", "-subj", "/CN=" + name],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    with open(cert) as f:
        return cert, key, ssl.PEM_cert_to_DER_cert(f.read())


def install(source, target, seconds):
    """Copy a file into place with its own modification time."""
    shutil.copyfile(source, target)
    stamp = time.time() + seconds
    os.utime(target, (stamp, stamp))


def run(exe, openssl, folder):
    rsa = ["-newkey", "rsa:2048"]
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"]
    cert_a, key_a, der_a = make_pair(openssl, folder, "first", rsa)
    cert_b, key_b, der_b = make_pair(openssl, folder, "second", rsa)
    cert_c, key_c, der_c = make_pair(openssl, folder, "third", ec)
    broken = os.path.join(folder, "broken.pem")
    with open(broken, "w") as f:
        f.write("-----BEGIN CERTIFICATE-----\nMIIBdamaged\n-----END CERTIFICATE-----\n")
    broken_dh = os.path.join(folder, "broken_dh.pem")
    with open(broken_dh, "w") as f:
        f.write("-----BEGIN DH PARAMETERS-----\ndamaged\n-----END DH PARAMETERS-----\n")

    cert = os.path.join(folder, "live.crt")
    key = os.path.join(folder, "live.key")
    dh = os.path.join(folder, "live_dh.pem")
    good_dh = os.path.join(folder, "good_dh.pem")
    subprocess.run([openssl, "dhparam", "-dsaparam", "-out", good_dh, "2048"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    dhe = "DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384"
    install(cert_a, cert, -1000)
    install(key_a, key, -1000)

    server = Server(exe, cert, key, dh)
    try:
        port = server.port
        check(served(port) == der_a, "the certificate from startup is served")
        check(settled(port) == der_a and server.count("Reloaded") == 0, "unchanged files are not loaded again")
        check(served(port, dhe) is None, "without DH parameters a client that can only do DHE is refused")
        install(good_dh, dh, -1000)
        check(settled(port) == der_a and served(port, dhe) == der_a, "the DH parameters file is loaded when it appears")
        long_lived = connect(port)
        check(ping(long_lived, close=False), "a connection stays open during the changes")

        install(broken, cert, -900)
        check(settled(port) == der_a, "damaged certificate: the old one is still served")
        check(server.count("failed to reload") == 1, "the reason is logged once, not per connection")

        install(cert_b, cert, -800)
        check(settled(port) == der_a, "new certificate without its key: the old pair is still served")
        check(server.count("failed to reload") == 2, "the mismatch is logged")

        os.remove(cert)
        check(settled(port) == der_a, "missing certificate file: the old one is still served")
        install(cert_b, cert, -800)
        check(settled(port) == der_a, "still waiting for the key")

        os.remove(dh)
        install(key_b, key, -700)   # the certificate file does not change any more
        check(settled(port) == der_b, "key complete: the new certificate is served")
        check(server.count("Reloaded") == 1, "the reload is logged once")

        check(served(port, dhe) == der_b, "DH parameters file missing at the renewal: DHE still works")

        install(broken_dh, dh, -600)
        check(settled(port) == der_b, "damaged DH parameters: connections still work")
        check(served(port, dhe) == der_b, "damaged DH parameters: DHE still works")

        install(cert_b, dh, -590)
        install(key_a, key, -580)
        install(cert_a, cert, -580)
        check(settled(port) == der_a, "renewal with a DH file without its block: the new certificate is served")
        check(served(port, dhe) == der_a, "and DHE still works")
        install(good_dh, dh, -570)
        check(settled(port) == der_a and served(port, dhe) == der_a, "the DH parameters file is complete again")

        # Not a renewal of the same kind: the old RSA certificate must be gone
        install(key_c, key, -500)
        install(cert_c, cert, -500)
        check(settled(port) == der_c, "change of the key type: the new certificate is served")
        rsa_only = served(port, "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384")
        check(rsa_only is None, "a client that wants RSA does not get the old certificate")
        check(served(port) == der_c, "and the server keeps answering")

        check(ping(long_lived), "the connection from before the changes still works")
        long_lived.close()
        check(server.alive(), "server ran until the end")
    finally:
        server.stop()


def main():
    if len(sys.argv) < 3:
        print("usage: test_tls_reload.py <server executable> <openssl executable>")
        return 2
    with tempfile.TemporaryDirectory() as folder:
        run(sys.argv[1], sys.argv[2], folder)
    print("%d checks, %d failure(s)" % (CHECKS, FAILURES))
    return 0 if FAILURES == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
