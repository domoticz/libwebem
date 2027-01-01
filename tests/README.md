# libwebem test suite

This directory holds two kinds of tests:

- **Unit tests** (`webem_tests`, `webem_test_http_framing`, `webem_test_session_lifetime`,
  `webem_test_hash_and_reply`, `webem_test_response_headers`, `webem_test_https_redirect`,
  `webem_test_input_handling`) - standalone executables,
  each with its own `main()` and a lightweight `CHECK()` macro harness (no external test
  framework). They exercise the library in-process: parsing, framing, hashing, session
  bookkeeping, header/CORS primitives.
- **Integration tests** (`test_*.py`) — Python drivers that launch a small purpose-built
  server binary (`test_*_server`, built from the matching `.cpp` file) and exercise it from
  outside the process over real loopback TCP sockets. These cover what an in-process unit
  test structurally cannot: accept()/socket teardown races, actual process memory growth,
  TCP-level framing across many small reads, and concurrent access from independent threads.

## What each suite covers

| Suite | What it proves |
|---|---|
| `webem_tests` | Secure token generation, constant-time comparison, SHA-256/MD5 hashing, control-character/NUL-injection rejection in paths and URL decoding, strict `Content-Length` parsing, WebSocket frame bounds checks, connection resource limits (global/per-address caps, defaults), proxy header trust (`X-Forwarded-For`/`Forwarded` resolution and filtering), and that the single query-string/form-body tokeniser behind `request::parameters` gives the authentication bypass check and the page dispatch the same view of `type`/`param` (decoy `?param=` inside a value, encoded separators, duplicates, query + POST body merge). Also: which paths have a special meaning to Windows (`is_special_windows_path`) and which look like it but are plain names, prefix lengths and wildcard masks of trusted networks and the one error line for each entry that is refused, the default compression mode, that multipart values arrive byte for byte and a large form or upload with many parts is parsed in linear time, and the masking of user names, passwords and tokens in a logged URI. |
| `webem_test_http_framing` | `Content-Length` is honoured for every HTTP method (not just POST), so a declared body can't be left in the buffer to be reparsed as a smuggled second request; `Transfer-Encoding` is rejected; disagreeing duplicate `Content-Length` headers are rejected; pipelined requests are parsed correctly and in order; request-line/header-count/header-size/total-size limits reject oversized input; incremental parsing across many small chunks consumes each byte exactly once (no re-walking from byte 0). An HTTP version part of more than one digit and a `Content-Length` with a sign or another character are refused; the body authorization check sees the complete head and refuses a body before any of it is read. Empty lines before a request line are skipped. |
| `webem_test_session_lifetime` | Sessions are handed out by value, never by pointer into the locked map (no use-after-free under concurrent read/renew/clear); `TouchSessionExpiry`'s renewal thresholds; the per-instance, locked, size-capped remote-client tracking map (bounded inline, not only after a periodic sweep, and evicted oldest-by-last-seen rather than by map key). |
| `webem_test_hash_and_reply` | `request::print()` returns each request's own parameters rather than a cached first result; `ConstantTimeEquals` never treats two empty inputs as equal; hash functions match known vectors; `reply::set_content_from_file` succeeds on a real file and fails cleanly (no throw) on a missing one. |
| `webem_test_response_headers` | `reply::add_header`/`add_header_attachment`/`set_download_file` reject embedded control characters (CRLF header injection, including via a user-supplied download attachment name) instead of emitting them; `add_cors_headers` never echoes an unlisted Origin or emits a bare `*`, and adds `Vary: Origin` only when it does echo one. A download with `delete_after` deletes its file exactly once, with the last copy of the reply; a refused call leaves the file alone; HSTS has no `preload`. |
| `webem_test_https_redirect` | The byte-level logic behind `ssl_server_settings::redirect_plain_http` (`redirect.h`): first-byte classification (0x16 is TLS, a letter is HTTP, anything else is closed); 301 for GET/HEAD and 308 for other methods; the Location keeps path and query and uses the Host port when it is 1..65535 (a port mapping), else the listening port (no port, out of range, non-numeric, or a Host that is not used); the incremental head-end search finds the end at every split and with one-byte segments without rescanning; a Host that fails the character whitelist (bare IPv6, `/`, `@`, spaces, non-ASCII, over-long) or is outside `allowed_hosts` is never echoed, the local address is used instead (IPv6 bracketed, IPv4-mapped shown as IPv4, zone id dropped); IPv6 literals keep their brackets; a malformed request line, absolute-form/`*`/CONNECT targets, raw CR/LF/NUL (response splitting), a duplicate Host and a head over 8 KiB all get a 400 with no Location. |
| `webem_test_input_handling` | Control frames between the fragments of a WebSocket message are answered and leave the message intact; a continuation without a message, a new message inside an unfinished one and a reserved opcode are closed with 1002; `url_decode` gives the same result as its slower predecessor, also for damaged escapes, and large form values decode in linear time; damaged trusted network entries are ignored; a request path without an action code is not an action. |
| `test_connection_limits.py` | End-to-end: the per-connection request budget closes a keep-alive connection at the configured count and advertises it honestly; the global connection cap refuses excess connections and frees slots on close; the per-address cap is disabled by default (so a reverse-proxy deployment isn't throttled) and enforced when configured; a client that stops reading a push feed is dropped once the write-queue bound is hit; a POST body dribbled across many small, delayed TCP writes still parses completely and correctly. |
| `test_proxy_trust.py` | The rightmost entry in a forwarded-header chain is trusted, never the leftmost (the client-controlled end); a forged loopback/link-local/unspecified address is filtered out of the chain rather than falling back to the trusted proxy's own address; private-range addresses are not filtered (they're legitimate LAN clients); `Forwarded:` header parsing handles RFC 7239 forms including the `for=` precedence case. |
| `test_accept_resilience.py` | The accept loop keeps re-arming itself after accept-time errors (a connection reset before accept, or exceeding the connection cap) instead of silently dying and leaving the listener unreachable until a restart. |
| `test_auth_hardening.py` | A malformed `Authorization` header (too few JWT segments, non-JSON payload, an empty `"aud"` array) is rejected without taking the server thread down or hitting undefined behaviour; a validly signed token still authenticates; a wrong signature is rejected. |
| `test_auth_bypass.py` | The API command whitelist (`RegisterWhitelistCommandsString`) is judged on the same parsed `request::parameters` the page handler dispatches on, not on a raw-URI substring search: a whitelisted command name planted inside another parameter's value (`?foo=?param=logincheck&type=command&param=getsettings`), url-encoded inside a value, or paired with a protected command as a duplicate `param` (in the URI or the form-encoded POST body) does not grant the bypass; a genuinely whitelisted command still works without credentials, including url-encoded, and a valid Basic login still reaches protected commands. A session cookie with a wrong token neither ends the session nor gets its user, rights or cookie, and its log line is throttled per address, as is the one for a rejected WebSocket Origin; no log line, the access log included, holds a session id, a token, a typed user name or the value of a sensitive query parameter; a large body needs valid credentials; a session also survives a wrong token while it is expired, and a trusted address stays signed in whatever cookie it sends; a login with a cookie that is no longer valid gets a new one; an image from the API is `private` for a signed-in user; device names, streams and trailing dots in static paths get a 400 on Windows; API answers of a signed-in user are `no-store`. |
| `test_refused_body.py` | The answer to a request refused on its head reaches a client that sends its whole body first: 401, 413 and 503, eight uploads each, plain and over TLS (with the certificate of `test_tls_handshake_timeout.py`; without it only plain), and also as a later request on a connection. The 401 has the security and CORS headers, removes the session cookie, and has `WWW-Authenticate` with `AUTH_BASIC`. A client that never closes is dropped after 5 s of silence, 30 s in total or 128 MiB, and a server stop does not wait for one. Uses the server of `test_auth_bypass.py`. Takes about 45 s. |
| `test_download_leak.py` | Many completed and aborted `download_file` responses do not grow the server's committed memory (the per-download 16 KB buffer leak); an attachment name containing control characters is rejected as a 500 rather than silently streaming the file with no `Content-Disposition` header. A file sent with `delete_after` is gone after a complete download, an aborted one, a HEAD request, a failed open and a server stop, and one without it stays. An empty line after a request body does not spoil the next request; a slow reader gets a long answer whole, one that does not read at all is dropped, and an event stream gets its keepalive. |
| `test_uploads.py` | Multipart uploads through a real listener: binary content, text fields and empty values arrive intact, malformed bodies are refused, and a large upload does not leave its receive buffer on the connection. A large upload of an action named with `AllowFileUpload` goes to disk: only for administrators, intact, without a matching amount of memory, and its temporary file is removed afterwards, also when the client goes away. Without a login it is refused on its head (401), above the limit with 413, and when it cannot be stored with 503. |
| `test_document_overlay.py` | `AddDocumentOverlay`: a file below the prefix is served from the overlay directory when it is there (also in a subdirectory, and a stylesheet which is there only as its `.gz`) and from the document root when it is not; a path outside the prefix, or one which only begins like it, is not served from the overlay; `..`, encoded or not, and a NUL byte are refused by the path filter before any overlay lookup, and a double slash stays inside the overlay; a `.gz` alone in the overlay counts only for the types which have gzip versions (js, htm, css). |
| `test_cors.py` | API/page responses carry no CORS header by default; an unlisted Origin gets nothing; an allow-listed Origin is echoed exactly with `Vary: Origin`; static assets are unaffected (still unconditional `*`); a WebSocket upgrade from a foreign Origin is rejected for a trusted-network-authenticated session, including same-origin default-port normalisation. The policy is runtime-switchable via `cWebem::SetCorsPolicy()`: a `*` entry echoes any Origin (never a literal `*`), `cors_allow_trusted_networks` echoes IP-literal origins inside trusted ranges (hostnames never resolved), and both apply to WebSocket upgrades too. |
| `test_ws_write_race.py` | `WS_Write()` called from an independent application thread while the io thread is tearing a connection down (client RST) does not crash or hang the server under sustained load. This is a stress test, not a proof — MSVC has no ThreadSanitizer, so a clean run demonstrates survival under load, not the absence of a data race. |
| `test_tls_handshake_timeout.py` | A client that completes the TCP handshake but never sends a TLS ClientHello is dropped near the configured `tls_handshake_timeout` instead of being held open indefinitely (previously bounded only by the 20-minute abandoned-connection timeout). Needs `openssl` at configure time to generate a throwaway self-signed certificate; see below. |
| `test_https_redirect.py` | `redirect_plain_http` against a real TLS listener. On: plain GET/HEAD get 301 and POST (with a 64 KiB body, not reset) gets 308 to the same path and query, a Host port is kept (port mapping) and an out-of-range or non-numeric one falls back to the real port, a head sent one byte per segment is answered, a forged Host is replaced by the local address, an IPv6 Host keeps its brackets, a missing Host falls back to the local address, a malformed or over-long request gets 400, a non-HTTP first byte is closed at once, a silent client and a client dripping its head a byte at a time are both dropped by the one handshake deadline, urllib follows the redirect to https and gets 200, and TLS GET and POST keep working. With `allowed_hosts` set, a listed Host is used and one outside the list gets the local address and port; that server also runs ECDHE-only ciphers with no DH file. No error is logged at startup with an empty DH file path, while a missing DH file still logs one. Off: plain HTTP gets no HTTP response (the TLS layer closes it), the handshake timeout still applies and TLS works. Uses the same throwaway certificate as `test_tls_handshake_timeout.py`. |
| `test_ws_close.py` | The WebSocket close handshake: a client close frame is answered with its own status code and the TCP connection closed promptly; a handler returning false closes with `GetCloseStatus()` (1000 by default, also for a handler written against the original interface); `WebsocketUpgradeInfo::close` works from an application thread and from `OnUpgrade()` before the 101, keeps frame order and ignores a second close; `OnUpgrade()` sees Origin, Host and path; nothing ever follows a close frame (also after a close from `OnUpgrade()` with a greeting written in `Start()`); invalid codes (0 included) become 1000 with the reason kept and long reasons are cut on a UTF-8 boundary; an oversized frame or message gets 1009 and a protocol error 1002, each closed promptly; the server half-closes after its close frame and still takes data from the client; a client that stops reading gets 1013 and one that never reads at all is dropped by the 5 s close grace timer; `ws_pong_timeout` drops a client that ignores the ping and keeps one that answers (any pong counts), and nothing changes with it off. Every handler the factory creates gets exactly one `Stop()` and none is destroyed without it: under a storm of upgrades aborted with a TCP reset, on normal closes, and when the server shuts down before the 101 response or the SSE headers are written (an SSE handler alike), where `Stop()` must come from the shutdown itself, not from a later fallback; a `Stop()` queued for the cleanup thread just before the shutdown still runs, also when a handler's `Stop()` itself calls `cWebem::Stop()`, on the cleanup thread or on the io thread during a shutdown already under way. Takes about 30 s (the server pings after 20 s of silence). |
| `test_handler_errors.py` | A page handler that throws is answered with 500; an exception from a WebSocket or SSE handler or its factory ends that connection only; an OPTIONS handler may call back into the server; damaged action paths are answered; the server keeps answering after each of these, and its log holds no credentials, tokens or session ids. |
| `test_tls_reload.py` | Certificate, key and DH files replaced while the server runs are picked up; damaged, missing or mismatching files keep the loaded certificate in use, are logged once per distinct error, and are retried until the new files load. Needs `openssl`, see below. |

## Running everything

```
cmake -S . -B build -DWEBEM_BUILD_TESTS=ON ...
cmake --build build
ctest --test-dir build --output-on-failure
```

All unit-test and Python-driven suites are registered with `add_test`, so `ctest` is
the one command that runs the whole thing — nobody needs to know which server binary pairs
with which Python driver. Python-driven tests are skipped at configure time (with a
`message(STATUS ...)` explaining why, not a hard failure) if no Python 3 interpreter is
found; `test_tls_handshake_timeout`, `test_https_redirect`, `test_tls_reload`, `test_uploads_tls` and `test_download_leak_tls` are
additionally skipped if no `openssl` executable is found, or if `WEBEM_ENABLE_SSL` is off.

Expected check counts as of this suite — every unit binary and Python driver prints
`N checks, M failure(s)` on exit, so a drop in any of these numbers (with `ctest` still
reporting the suite as "Passed") is a regression worth investigating even though `ctest`
itself only checks the process exit code, not the count:

| Suite | Checks |
|---|---|
| `webem_tests` | 561 |
| `webem_test_http_framing` | 217 |
| `webem_test_session_lifetime` | 54 |
| `webem_test_hash_and_reply` | 26 |
| `webem_test_response_headers` | 65 |
| `webem_test_https_redirect` | 199 |
| `webem_test_input_handling` | 185 |
| `webem_test_httpoxy` | 4 |
| `test_connection_limits.py` | 10 |
| `test_proxy_trust.py` | 24 |
| `test_accept_resilience.py` | 6 |
| `test_auth_hardening.py` | 16 |
| `test_auth_bypass.py` | 128 |
| `test_refused_body.py` | 46 |
| `test_download_leak.py` | 57 |
| `test_uploads.py` | 39 |
| `test_download_leak.py` over TLS (`test_download_leak_tls`) | 57 |
| `test_uploads.py` over TLS (`test_uploads_tls`) | 39 |
| `test_document_overlay.py` | 12 |
| `test_cors.py` | 23 |
| `test_ws_write_race.py` | 7 |
| `test_dns_rebinding.py` | 5 |
| `test_initial_request_timeout.py` | 10 |
| `test_ws_close.py` | 97 |
| `test_tls_handshake_timeout.py` | 7 |
| `test_https_redirect.py` | 48 |
| `test_handler_errors.py` | 65 |
| `test_tls_reload.py` | 24 |

**2031 checks across 28 suites, 0 failures**, on a clean build.

## Running one suite manually

Unit test binaries take no arguments and print `N checks, M failure(s)` on exit:

```
build/tests/webem_tests
```

Python drivers take the path to their server binary (built alongside them in
`build/tests/`):

```
python tests/test_connection_limits.py  build/tests/test_connection_limits_server
python tests/test_proxy_trust.py        build/tests/test_proxy_trust_server
python tests/test_accept_resilience.py  build/tests/test_connection_limits_server
python tests/test_auth_hardening.py     build/tests/test_auth_hardening_server
python tests/test_auth_bypass.py        build/tests/test_auth_bypass_server
python tests/test_download_leak.py      build/tests/test_download_leak_server
python tests/test_uploads.py            build/tests/test_uploads_server
python tests/run_over_tls.py <cert> <key> tests/test_uploads.py build/tests/test_uploads_server
python tests/test_document_overlay.py   build/tests/test_document_overlay_server
python tests/test_cors.py               build/tests/test_cors_server
python tests/test_ws_write_race.py      build/tests/test_ws_write_race_server
python tests/test_tls_handshake_timeout.py build/tests/test_tls_handshake_timeout_server <cert> <key>
python tests/test_https_redirect.py      build/tests/test_https_redirect_server <cert> <key>
python tests/test_handler_errors.py      build/tests/test_handler_errors_server
python tests/test_tls_reload.py          build/tests/test_tls_reload_server <openssl>
```

(`.exe` suffix on Windows.) `test_tls_handshake_timeout.py` additionally needs a
certificate/key pair; when driven through `ctest`, CMake generates a throwaway self-signed
one at configure time into `<build>/tests/tls_handshake_timeout_certs/`. To run it by hand,
either point it at that pair or generate your own with
`openssl req -new -x509 -newkey rsa:2048 -keyout server.key -out server.crt -days 3650 -nodes -subj "/CN=127.0.0.1"`.

## AddressSanitizer

`WEBEM_ENABLE_ASAN` (default `OFF`) builds the library and every test binary with
`/fsanitize=address` (MSVC) or `-fsanitize=address` (everything else):

```
cmake -S . -B build-asan -DWEBEM_BUILD_TESTS=ON -DWEBEM_ENABLE_ASAN=ON ...
cmake --build build-asan
ctest --test-dir build-asan --output-on-failure
```

**On MSVC, the built binaries will not start unless the ASan runtime DLL is on `PATH`.**
`clang_rt.asan_dynamic-x86_64.dll` ships with the MSVC toolchain itself (it is not copied
next to the executables), at:

```
<Visual Studio install>\VC\Tools\MSVC\<version>\bin\Hostx64\x64\
```

A shell that has already run `vcvars64.bat` (or the equivalent Developer Command Prompt)
has this directory on `PATH` automatically — it's the same directory `cl.exe` lives in — so
building and running from that same shell works with no extra step. A *different* shell, a
CI runner that never sourced `vcvars64.bat`, or launching the binary directly (double-click,
a debugger, a service) will fail at process start with `STATUS_DLL_NOT_FOUND`
(`0xC0000135`) instead of a useful error message. If that happens, add the directory above
to `PATH` for whatever launched the process.

MSVC has supported `/fsanitize=address` since VS 16.9 but has no ThreadSanitizer
equivalent; data races around shared connection state (see `test_ws_write_race.py`) are
only checkable with TSan on a non-MSVC toolchain (gcc/clang with `-fsanitize=thread`).

`WEBEM_ENABLE_ASAN` is not on by default and this document does not claim a full ASan
build/run was exercised as part of this change — treat enabling it as its own verification
step, not something implied by the option existing.

## Known pre-existing breakage: `webem.vcxproj` Release|x64

Not caused by anything in this test suite. `webem.vcxproj` builds the library only (it has
no test target). `Debug|x64` builds clean — it resolves vcpkg packages against the
`x64-windows` triplet. `Release|x64` sets `VcpkgTriplet` to `x64-windows-static`, and that
triplet on this machine is missing the `boost-logic` package specifically: the include
directory has most of Boost but not `boost/logic/tribool.hpp`, so `Release|x64` fails with
`C1083: Cannot open include file: 'boost/logic/tribool.hpp'` in every translation unit that
(transitively) includes `request_parser.h` or `Websockets.h`. Installing `boost-logic` for
`x64-windows-static` (`vcpkg install boost-logic:x64-windows-static`) would resolve it; this
has not been done here since it changes machine-wide vcpkg state outside this repository.
