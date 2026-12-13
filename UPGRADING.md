# Upgrading libwebem

## 1.35.0: an overlay directory for the files the application writes

No source change for hosts, and no behavior change unless the new function is
called. The ABI changed (`cWebem` gained a member), so the version is 1.35.0
and hosts must be rebuilt against the new headers.

New function:

- `void cWebem::AddDocumentOverlay(const std::string &urlPrefix, const
  std::string &directory)`. A request below `urlPrefix` (for example
  `/images/`) is looked for in `directory` first, and in the document root
  when it is not there. It is for the files which a host writes while it runs,
  so that the document root can be read-only or replaced on an upgrade. A
  stylesheet or script which is in the directory only as its `.gz` is served
  from that. It has no effect on a document root which is a zip file.

## 1.34.0: optional redirect of plain HTTP on the TLS port

No source change for hosts, and no behavior change unless the new setting is
turned on. The ABI changed (`ssl_server_settings` and `connection` gained
members), so the version is 1.34.0 and hosts must be rebuilt against the new
headers.

New setting:

- `bool ssl_server_settings::redirect_plain_http` (default `false`). With it
  on, a TLS listener peeks at the first byte of each connection: a TLS
  ClientHello gets the normal handshake, plain HTTP gets `301` (GET, HEAD) or
  `308` (other methods) to `https://<host>:<port><path and query>` and the
  connection is closed, anything else is closed without an answer. The host
  is the `Host` header only when it passes a strict character check (and
  `allowed_hosts`, when set); otherwise it is the local address the client
  connected to. The port is the one in that `Host` (1..65535, so a port
  mapping such as Docker `-p 8443:443` redirects to the port the client
  used), else the port the client connected to. A malformed request gets
  `400`. The whole exchange runs under `tls_handshake_timeout`; keep that
  above 0. See "Plain HTTP on the TLS port" in `docs/INTEGRATION.md`.
- `set()` and `to_string()` of `ssl_server_settings` carry the new field.

Also changed:

- An empty `tmp_dh_file_path` no longer logs the error "missing SSL DH file
  parameter"; it is a valid setup (the DHE suites are not available, ECDHE
  works) and is now logged at debug level only. A configured DH file that is
  missing or holds no DH parameters is still logged as an error.

New header:

- `include/libwebem/redirect.h`, header-only, namespace
  `http::server::https_redirect`: `ClassifyFirstByte`, `FindRequestHeadEnd`
  and `BuildHttpsRedirect`, the byte-level logic behind the setting, usable
  and testable without sockets.

With the setting off (the default) the TLS handshake starts at once, exactly
as in 1.33.0: Domoticz and every other host that does not set it sees no
change.

## 1.33.0: every WebSocket handler gets Stop()

No source change for hosts. The ABI changed (`cWebem` gained members), so the
version is 1.33.0 and hosts must be rebuilt against the new headers (a host
that builds the library with it, as a subdirectory, does so anyway). Behavior
changes:

- **A handler created by the factory always gets `Stop()`, exactly once**,
  WebSocket and SSE alike. A connection stopped between the factory call and
  the 101 response (or the SSE headers), a server shutdown at that moment for
  one, used to skip `Stop()`, and the handler was destroyed without it (an SSE
  handler stayed in the registry, never stopped).
- **A cleanup queued just before `cWebem::Stop()` is no longer lost.** It used
  to be discarded with the cleanup thread when that thread was busy (another
  handler's slow `Stop()`); it now runs during `cWebem::Stop()` (or `~cWebem`).
- **Where `Stop()` runs:** on cWebem's cleanup thread when a connection ends
  while the server runs; inline on the server io thread for connections closed
  by `cWebem::Stop()`; on the thread calling `cWebem::Stop()` or `~cWebem` for
  a cleanup queued just before the shutdown; on the thread that drops the last
  reference, as a last resort for a connection that was never stopped. So
  `Stop()` must not block on anything the io thread has to do, and must not
  need a lock held by the code that calls `cWebem::Stop()`, which waits for
  these `Stop()` calls. A `Stop()` may itself call `cWebem::Stop()`: that
  shuts the server down and runs the cleanups queued behind it, without
  waiting for the cleanup thread it runs on. Only the first `cWebem::Stop()`
  does anything: a nested one, from a handler's `Stop()` that the shutdown
  runs, returns at once. Destroying the `cWebem` from a handler's `Stop()` is
  not supported.
- **A shutdown runs only handler cleanups.** Handler `Stop()` calls now have
  their own queue; `cWebem::Stop()` and `~cWebem` run what is left of it and
  leave the session tasks alone, so a session store already destroyed by the
  host is never called during shutdown.
- **Do not rely on `Start()` having run when `Stop()` comes.** `Start()` is
  still called right after the factory, but `Stop()` is the one call every
  handler is guaranteed. A `Stop()` that tolerates a missing `Start()` and a
  second call (an idempotent one) stays the safe choice.
- A connection stopped before its 101 response went out no longer writes that
  response to the closed socket.

## 1.32.0: WebSocket close codes, Origin for handlers, pong deadline

The ABI changed (new virtual methods, new members), so the version is 1.32.0.
A host that relies on the new API can check it at compile time:

```cpp
#include <libwebem/webem_version.h>
static_assert(WEBEM_VERSION_MAJOR > 1 || (WEBEM_VERSION_MAJOR == 1 && WEBEM_VERSION_MINOR >= 32),
              "needs libwebem 1.32.0 or later (IWebsocketHandler::OnUpgrade)");
```

Source-compatible: no host code has to change. A host that subclasses
`IWebsocketHandler` must be rebuilt, because the interface gained two virtual
methods (with default bodies). See "Closing a connection, and the upgrade
request" in `docs/INTEGRATION.md`.

New API:

- `virtual void IWebsocketHandler::OnUpgrade(const WebsocketUpgradeInfo& info)`:
  called after the factory and before `Start()`. `WebsocketUpgradeInfo` carries
  `origin`, `host`, `path`, `remote_address` and
  `std::function<void(uint16_t code, const std::string& reason)> close`, which
  closes the connection with that status from any thread. A host can now apply
  its own allowed-origin list to cookie logins as well (close 1008).
- `virtual void IWebsocketHandler::GetCloseStatus(uint16_t& code, std::string& reason)`:
  the status sent when `Handle()` returns false (default 1000).
- `server_settings::ws_pong_timeout` (int seconds, default 0 = off): drop a
  client that answers no server ping within this time.
- `http::server::ws_close_code` constants; `CWebsocket::SendClose(code, reason)`,
  `CWebsocket::MakeClosePayload()`, `CWebsocket::IsSendableCloseCode()`.
  A code that may not be sent, 0 included, becomes 1000 and the reason is kept.

Behavior changes an integrator can notice:

- **A close frame from the library now carries a status code** (was empty):
  1000 when a handler returns false, the client's own code in answer to its
  close, 1009 for an oversized frame or message, 1002 for a protocol error.
- **An oversized frame or a protocol error closes the connection at once**
  (close frame, then TCP close). It used to stop reading and leave the socket
  open until the 20-minute abandoned timeout.
- **A WebSocket client that stops reading gets close 1013** before the TCP
  close: frames still waiting in the write queue are dropped, the close frame
  follows the write in flight, and the connection is dropped after 5 seconds
  if even that is not read. SSE and plain HTTP keep the plain TCP close.
- **After its close frame is written the server half-closes the socket** and
  reads (discarding) until the client closes or 5 seconds pass, instead of
  closing the socket outright, so a client still sending does not get a reset
  that could hide the close frame.

## Streamed downloads

`reply::set_download_file()` is source-compatible and now suits files of any
size (see "Answering with a file from disk" in `docs/INTEGRATION.md`). Changes
an integrator can notice:

- **The download travels in new `reply` fields.** `set_download_file()` fills
  `download_path`, `download_name` and the new optional
  `download_content_type` and leaves `content` empty. A handler that sets
  `status = download_file` and `content = "<path>\r\n<name>"` itself still
  works.
- **New overload** `set_download_file(rep, path, name, content_type)` to set the
  Content-Type instead of deriving it from the extension of the path.
- **`Content-Disposition` quotes the file name**, as
  `attachment; filename="name"`, for downloads and for
  `add_header_attachment()` / `set_content_from_file(..., attachment)`.
  A name with non-ASCII characters also gets an RFC 8187 `filename*`.
  `reply::make_content_disposition()` returns the value. Code that parses this
  header back out of a `reply` must allow for the quotes.
- **The response says `Accept-Ranges: none` and `Connection: close`**, which is
  what it does: no `Range` support, and the connection closes after the
  transfer. It now carries the security headers (`add_security_headers`) and
  answers `HEAD` with the header only.
- **A long transfer is no longer cut off** by the 20-minute abandoned-connection
  timeout, which now restarts after every chunk; and a file that grows during
  the transfer is sent up to its size at the start, matching `Content-Length`.
- **The `FILE_SEND_BUFFER_SIZE` macro is gone** from `connection.h`; the chunk
  size (256 KB) is now a private constant of `connection`.

## From the 2026-07 security remediation

Most of this release is additive: new `server_settings` fields with safe
defaults, new checks, no source change required. Three public symbols did change
incompatibly, and a handful of behaviours changed at runtime without changing
any signature.

In the one real-world integration this was validated against (Domoticz), exactly
**one** symbol broke — `m_remote_web_clients`. The other two breaking changes are
listed because they are public API, not because they were hit in practice.

---

### Breaking: source changes required

#### 1. `m_remote_web_clients` is no longer a global

```cpp
// before -- reached from the integrator via an extern declaration
extern std::map<std::string, connection::_tRemoteClients> m_remote_web_clients;
for (const auto &it : m_remote_web_clients) { ... }

// after
for (const auto &rc : webem.GetRemoteClients()) { ... }
```

It was a namespace-scope global, written from the io thread and read from
application threads with no synchronisation, and never pruned. It is now a
private, mutex-guarded member of `cWebem` with an LRU bound.

`GetRemoteClients()` returns a **snapshot by value**, taken under the lock. That
is deliberate: handing back a reference or iterator would reintroduce exactly the
race being fixed. Note the map is now per-`cWebem`, so an application running
both a plain and a secure server has two of them and must combine the results —
see `CWebServerHelper::GetRemoteClients()` in Domoticz for the pattern.

Symptom if missed: `LNK2001: unresolved external symbol m_remote_web_clients`.

#### 2. `cWebem::GetSession()` returns a copy, not a pointer

```cpp
// before
WebEmSession *s = webem.GetSession(sid);
if (s) { use(s->username); }          // pointer outlived the lock

// after
WebEmSession s;
if (webem.GetSession(sid, s)) { use(s.username); }
```

The old signature *was* the bug: the pointer was taken under `m_sessionsMutex`
and returned after the lock was dropped, so another thread expiring or replacing
that session freed it under the caller. There is no way to keep a
pointer-returning overload and also fix this, so it was removed rather than
deprecated.

If you only need to refresh a session's expiry, use `TouchSessionExpiry(sid, out)`
instead of reading, mutating and writing back.

#### 3. `reply::add_cors_headers()` takes an origin and an allow-list

```cpp
// before -- unconditionally emitted "Access-Control-Allow-Origin: *"
reply::add_cors_headers(&rep);

// after
reply::add_cors_headers(&rep, GetRequestOrigin(req), settings.allowed_cors_origins);
```

The wildcard combined with IP-based trusted-network authentication meant any
website could read authenticated responses from a server that trusts the local
network. The new form echoes the request's origin only when it exactly matches
an entry in `allowed_cors_origins`, and adds `Vary: Origin` when it does.

`allowed_cors_origins` is empty by default, so **no** CORS headers are emitted
unless you configure it. If you relied on the wildcard, that is the setting to
populate — and worth re-examining before you do.

Hosting applications that surface this to end users have three knobs, all
runtime-switchable via `cWebem::SetCorsPolicy(origins, allowTrustedNetworks)`
(no restart; in-flight requests see either the old or the new policy, never a
mix):

- exact origins in `allowed_cors_origins`;
- a single `"*"` entry in that list as an explicit allow-any opt-out (the
  request's Origin is echoed, never a literal `*`);
- `cors_allow_trusted_networks`, which echoes Origins whose host is an
  IP literal inside an `AddTrustedNetworks()` range (hostnames are never
  resolved). See the field comments in `server_settings.h` for the risk each
  one carries.

The same policy also admits cookie-less WebSocket upgrade origins (see
"WebSocket upgrades are authenticated when users exist" below).

---

### Source-compatible, but worth acting on

- **`reply::add_header_attachment()` now returns `bool`.** Existing callers that
  ignore it still compile. They should not: it returns `false` when the
  attachment name contains CR/LF (a response-splitting attempt), and ignoring
  that sends the response anyway. `connection::send_file()` now checks it and
  replies 500.
- **`reply::status_type` gained `payload_too_large` (413) and `uri_too_long`
  (414).** Only affects an exhaustive `switch` over the enum.
- **`server_settings` gained many fields.** Assigning members is fine;
  aggregate-initialising the struct positionally (`server_settings s = {...}`)
  is not, and never was advisable.
- **`AddTrustedNetworks()` now takes `const std::string&`.** No caller change.
- **`IWebsocketHandler` is unchanged.** WebSocket handlers do not need edits.
  `CWebsocketFrame::Parse()` did change, but it is an internal frame parser.

---

### Behavioural changes (no signature change)

These need no code edit but will be visible at runtime.

| Change | Effect |
|---|---|
| **HTTP/1.1 keep-alive now defaults on** | Persistence previously required an explicit `Connection: Keep-Alive`, contrary to RFC 9112 §9.3, so clients relying on the default got one request per connection. They now reuse it — and `max_requests_per_connection` (100), formerly unreachable for those clients, now applies. Connections are also held between requests rather than freed immediately. |
| **Size limits return specific statuses** | Previously every size breach returned `431`. Now: `414` for an over-long URI, `413` for an oversized body, `431` for the header block, and `503` (retryable) when the server-wide in-flight budget is momentarily full. |
| **WebSocket upgrades are authenticated when users exist** | With no user accounts configured the upgrade is allowed unauthenticated, matching HTTP on such a server. The same-origin check is **not** relaxed with it — WebSocket is not subject to CORS, so a cookie-less upgrade from a foreign origin is refused either way. |
| **New limits are enforced by default** | Request line 8 KiB, single header 8 KiB, 100 headers, 64 KiB header block, 100 MB body, 128 MB bodies in flight, 512 connections, 10 s TLS handshake, 30 s to first request. All configurable; see `docs/INTEGRATION.md`. |
| **Malformed-request logging moved to Debug** | It was `Error` level and unthrottled, so any client could fill the log by sending junk. |

---

### Settings that ship inert

Three protections default to off so that upgrading changes no behaviour. They do
nothing until configured:

- `trusted_proxy_header_family` — **required** if you sit behind a reverse proxy.
  Until set, no `X-Forwarded-For` / `Forwarded` / `X-Real-IP` header is consulted
  at all, and the peer address is used. Setting it wrong is worse than leaving it
  unset: it names which header your proxy actually writes, and everything else is
  ignored — including when several families arrive on the same request, which is
  normal (nginx Proxy Manager writes `X-Forwarded-For` and `X-Real-IP` together).
- `allowed_hosts` — validates the `Host` header on every request. Without it,
  DNS rebinding against a trusted-network deployment is not blocked.
- `max_connections_per_ip` — 0 (disabled), because behind a proxy every client
  shares one address and a non-zero value would throttle the whole server. If you
  enable it, list the proxy in `trusted_proxy_addresses` to exempt it.
