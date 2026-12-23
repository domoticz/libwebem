# libwebem threat model (for the OSS Scanner)

## What libwebem is

libwebem is a small embedded HTTP/HTTPS/WebSocket server library written in C++17 (an
evolution of the Boost.Asio `http::server` example). It is the web layer used by Domoticz.
It parses raw HTTP requests, serves files and in-memory replies, upgrades connections to
WebSockets, terminates TLS, applies gzip, and implements session cookies, auth tokens and
JWT handling. The attack surface is almost entirely **remote and pre-authentication**:
whatever reaches the socket reaches this code.

## Where untrusted input enters

- **Request line, headers and body** parsed in `src/request_parser.cpp`,
  `src/request_handler.cpp` and `src/cWebem.cpp`: method, URL, header names/values,
  Content-Length, chunked framing, multipart/form uploads, cookies.
- **WebSocket frames** in `src/Websockets.cpp`: frame headers, length fields, masking,
  close frames, fragmentation.
- **TLS handshake** (handshake timeout, record parsing) when `WEBEM_ENABLE_SSL=ON`.
- **Session and auth tokens**: cookie/session values and the JWT path (jwt-cpp), including
  malformed or forged tokens.
- **Proxy and host headers**: `X-Forwarded-For` / proxy-trust handling and Host-header /
  DNS-rebinding and CORS checks.

## Highest-value components

1. `src/request_parser.cpp` / `src/request_handler.cpp`: HTTP framing and header parsing
   (buffer handling, integer/length math, state machine edge cases).
2. `src/cWebem.cpp`: authentication, session lifetime, auth-token verification. The repo's
   own tests (`tests/test_auth_bypass*`, `tests/test_auth_hardening*`,
   `tests/test_session_lifetime.cpp`) document the properties that must hold.
3. `src/Websockets.cpp`: frame parsing and the write path. Asynchronous lifetime and
   lambda-capture bugs (use-after-free on a connection that is closing while a write is
   queued) have a history here; see `tests/test_ws_write_race*` and `tests/test_ws_close*`.
4. Download/reply buffer ownership (`tests/test_download_leak*`): per-request buffers must
   not leak or be freed twice.
5. `url_encode`, `Base64`, `mime_types` and `GZipHelper`: decoding of attacker-controlled
   data.
6. Proxy trust, CORS and DNS-rebinding defenses (`tests/test_proxy_trust*`,
   `tests/test_cors*`, `tests/test_dns_rebinding*`).

## Severity guidance

- **Critical**: remote, pre-authentication memory corruption (use-after-free, buffer
  overflow, double-free) in the request or WebSocket parsers that is reachable by any
  client; authentication or session bypass; request smuggling that crosses a trust
  boundary.
- **High**: remotely triggerable memory-safety bug that needs an unusual but reachable
  input; an information leak that exposes session tokens, keys or other memory; a
  use-after-free gated on a race that a remote client can provoke (the write/close races
  above).
- **Medium**: denial of service through unbounded allocation or an unclosed connection that
  the existing timeout/limit code is meant to prevent; weaker-than-intended proxy-trust,
  CORS or DNS-rebinding handling; reflected header injection needing specific config.
- **Low / informational**: hardening gaps already partially mitigated, and issues that need
  a non-default build option.

A finding should state the exact bytes or sequence that reach the sink and whether TLS or
authentication is required, since nearly everything here is pre-auth.

## Already-present hardening (don't re-report as missing)

The library ships an extensive security test suite under `tests/` and an opt-in
AddressSanitizer build (`-DWEBEM_ENABLE_ASAN=ON`). There are deliberate limits and timeouts
for connection count, initial-request timeout and TLS-handshake timeout, and explicit
proxy-trust, CORS and DNS-rebinding checks. Treat these as the intended behaviour; a
finding should show where one of them is actually defeated, not that a mitigation "could be
stronger".

## Out of scope

- The FetchContent dependencies `jsoncpp` and `jwt-cpp`: report bugs in those upstream. How
  libwebem *uses* them (for example trusting a JWT claim it should verify) is in scope.
- Misuse by a consumer application (Domoticz) rather than a defect in libwebem itself:
  that belongs in the Domoticz enrollment.
- Behaviour only reachable with a non-default, explicitly insecure build configuration.

## Build and test notes

The Dockerfile builds the `master` branch on Ubuntu 24.04 as RelWithDebInfo with frame
pointers, SSL on, and `WEBEM_BUILD_TESTS=ON`, mirroring the CI. The unit-test binaries
(`webem_tests`, `webem_test_http_framing`, `webem_test_session_lifetime`, ...) and the
Python-driven integration tests (which each launch their own `*_server` binary) are the
intended offline reproducers; `ctest --test-dir /src/build` runs them all.
