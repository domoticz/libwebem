#!/usr/bin/env python3
"""Runs one of the drivers in this directory over TLS.

usage: run_over_tls.py <cert_file> <key_file> <driver.py> [driver arguments]

The driver itself is not changed: its connections (http.client uses the same
function) are wrapped in TLS, and the server under test finds the certificate in
its environment (see tls_from_environment.h).
"""

import os
import runpy
import socket
import ssl
import sys

if len(sys.argv) < 4:
    print(__doc__)
    sys.exit(2)

os.environ["WEBEM_TEST_CERT"] = os.path.abspath(sys.argv[1])
os.environ["WEBEM_TEST_KEY"] = os.path.abspath(sys.argv[2])

context = ssl.create_default_context(cafile=sys.argv[1])
context.check_hostname = False
plain_connection = socket.create_connection


def create_connection(*args, **kwargs):
    s = plain_connection(*args, **kwargs)
    try:
        return context.wrap_socket(s)
    except BaseException:
        s.close()
        raise


socket.create_connection = create_connection
sys.argv = sys.argv[3:]
runpy.run_path(sys.argv[0], run_name="__main__")
