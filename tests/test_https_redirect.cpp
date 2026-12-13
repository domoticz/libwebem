//
// test_https_redirect.cpp
// ~~~~~~~~~~~~~~~~~~~~~~~
//
// Standalone tests (own main(), no external test framework) for the pure
// part of ssl_server_settings::redirect_plain_http in redirect.h:
//
//   - ClassifyFirstByte: 0x16 is TLS, an ASCII letter is plain HTTP,
//     anything else is closed.
//   - FindRequestHeadEnd: the head ends at the first blank line.
//   - BuildHttpsRedirect: 301 for GET/HEAD, 308 for other methods, the
//     Location built from a Host that passes the whitelist (IPv6 literals
//     keep their brackets) or else from the local address, always with the
//     real listening port; a 400 for a malformed request line, control
//     characters (CR/LF injection), a duplicate Host or an over-long head.
//
// The socket side (peek, read cap, timer, TLS still working, flag off
// unchanged) is covered end-to-end by test_https_redirect.py.
//
// Lightweight harness (same style as test_response_headers.cpp).
//

#include <libwebem/redirect.h>

#include <cstdio>
#include <string>
#include <vector>

using namespace http::server::https_redirect;

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond)                                                        \
    do {                                                                   \
        ++g_checks;                                                        \
        if (!(cond)) {                                                     \
            ++g_failures;                                                  \
            std::printf("FAIL: %s (line %d)\n", #cond, __LINE__);          \
        }                                                                  \
    } while (0)

static HttpsRedirectResult Get(const std::string &target, const std::string &host_header,
                               unsigned short port = 1570, const std::string &local = "192.168.1.10",
                               const std::vector<std::string> &allowed = {})
{
    std::string req = "GET " + target + " HTTP/1.1\r\n";
    if (!host_header.empty())
        req += "Host: " + host_header + "\r\n";
    req += "User-Agent: test\r\n\r\n";
    return BuildHttpsRedirect(req, port, local, allowed);
}

static bool Contains(const std::string &s, const std::string &part)
{
    return s.find(part) != std::string::npos;
}

static bool HasHeaderLine(const std::string &response, const std::string &line)
{
    return Contains(response, "\r\n" + line + "\r\n");
}

static std::string Body(const std::string &response)
{
    const std::size_t p = response.find("\r\n\r\n");
    return p == std::string::npos ? std::string() : response.substr(p + 4);
}

static void test_classify()
{
    std::printf("[classify] first byte\n");
    CHECK(ClassifyFirstByte(0x16) == FirstByteKind::Tls);
    CHECK(ClassifyFirstByte('G') == FirstByteKind::PlainHttp);
    CHECK(ClassifyFirstByte('P') == FirstByteKind::PlainHttp);
    CHECK(ClassifyFirstByte('H') == FirstByteKind::PlainHttp);
    CHECK(ClassifyFirstByte('g') == FirstByteKind::PlainHttp);
    CHECK(ClassifyFirstByte('Z') == FirstByteKind::PlainHttp);
    CHECK(ClassifyFirstByte(0x00) == FirstByteKind::Other);
    CHECK(ClassifyFirstByte(0x80) == FirstByteKind::Other); // SSLv2-style hello
    CHECK(ClassifyFirstByte(0xFF) == FirstByteKind::Other);
    CHECK(ClassifyFirstByte(0x15) == FirstByteKind::Other); // TLS alert record
    CHECK(ClassifyFirstByte(' ') == FirstByteKind::Other);
    CHECK(ClassifyFirstByte('\r') == FirstByteKind::Other);
    CHECK(ClassifyFirstByte('1') == FirstByteKind::Other);
    CHECK(ClassifyFirstByte('@') == FirstByteKind::Other);
    CHECK(ClassifyFirstByte('[') == FirstByteKind::Other);
}

static void test_head_end()
{
    std::printf("[head end] blank line detection\n");
    CHECK(FindRequestHeadEnd("") == std::string::npos);
    CHECK(FindRequestHeadEnd("GET / HTTP/1.1\r\n") == std::string::npos);
    CHECK(FindRequestHeadEnd("GET / HTTP/1.1\r\nHost: a\r\n") == std::string::npos);
    CHECK(FindRequestHeadEnd("GET / HTTP/1.1\n\n") == std::string::npos);
    const std::string head = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    CHECK(FindRequestHeadEnd(head) == head.size());
    CHECK(FindRequestHeadEnd(head + "body") == head.size());

    // Searching from HeadScanStart(old size) after each append finds the
    // end at the same place for every split, a terminator straddling the
    // boundary included, and with one-byte segments.
    CHECK(HeadScanStart(0) == 0);
    CHECK(HeadScanStart(3) == 0);
    CHECK(HeadScanStart(4) == 1);
    CHECK(HeadScanStart(100) == 97);
    const std::string full = "GET /x HTTP/1.1\r\nHost: a\r\nX: " + std::string(200, 'y') + "\r\n\r\nbody";
    const std::size_t want = full.find("\r\n\r\n") + 4;
    bool all_splits_ok = true;
    for (std::size_t split = 1; split < full.size(); ++split) {
        std::string buf = full.substr(0, split);
        std::size_t found = FindRequestHeadEnd(buf, 0);
        if (found == std::string::npos) {
            const std::size_t from = HeadScanStart(buf.size());
            buf += full.substr(split);
            found = FindRequestHeadEnd(buf, from);
        }
        if (found != want)
            all_splits_ok = false;
    }
    CHECK(all_splits_ok);
    std::string drip;
    std::size_t found_at = std::string::npos;
    std::size_t scanned = 0;
    for (std::size_t i = 0; i < full.size() && found_at == std::string::npos; ++i) {
        const std::size_t from = HeadScanStart(drip.size());
        drip += full[i];
        scanned += drip.size() - from;
        found_at = FindRequestHeadEnd(drip, from);
    }
    CHECK(found_at == want);
    CHECK(drip.size() == want); // found with the byte that completes it
    CHECK(scanned <= 4 * want); // linear, not quadratic
}

static void test_basic_get()
{
    std::printf("[get] typical requests\n");
    auto r = Get("/", "monitor.lan:1570");
    CHECK(r.status == 301);
    CHECK(r.location == "https://monitor.lan:1570/");
    CHECK(r.response.compare(0, 32, "HTTP/1.1 301 Moved Permanently\r\n") == 0);
    CHECK(HasHeaderLine(r.response, "Location: https://monitor.lan:1570/"));
    CHECK(HasHeaderLine(r.response, "Connection: close"));
    CHECK(HasHeaderLine(r.response, "Content-Type: text/plain"));
    CHECK(Contains(r.response, "Content-Length: " + std::to_string(Body(r.response).size()) + "\r\n"));
    CHECK(!Body(r.response).empty());

    r = Get("/index.html?a=1&b=%20x#", "monitor.lan");
    CHECK(r.status == 400); // a raw '#' never reaches a server

    r = Get("/index.html?a=1&b=%20x", "monitor.lan");
    CHECK(r.status == 301);
    CHECK(r.location == "https://monitor.lan:1570/index.html?a=1&b=%20x");

    r = Get("/json.htm?type=command&param=getversion", "10.0.0.5:1570");
    CHECK(r.location == "https://10.0.0.5:1570/json.htm?type=command&param=getversion");

    r = Get("/a/b/c;x=y/@:!$&'()*+,=~_-.", "host");
    CHECK(r.status == 301);
    CHECK(r.location == "https://host:1570/a/b/c;x=y/@:!$&'()*+,=~_-.");

    // A path that looks like an authority stays a path: the host is fixed.
    r = Get("//evil.example/x", "monitor.lan");
    CHECK(r.status == 301);
    CHECK(r.location == "https://monitor.lan:1570//evil.example/x");

    // HTTP/1.0 is fine too.
    r = BuildHttpsRedirect("GET /x HTTP/1.0\r\nHost: a.b\r\n\r\n", 1570, "127.0.0.1");
    CHECK(r.status == 301);
    CHECK(r.location == "https://a.b:1570/x");
}

static void test_methods()
{
    std::printf("[methods] 301 for GET/HEAD, 308 otherwise\n");
    const std::string tail = " /loudness_trigger.webem HTTP/1.1\r\nHost: m\r\nContent-Length: 4\r\n\r\nabcd";
    auto r = BuildHttpsRedirect("POST" + tail, 1570, "127.0.0.1");
    CHECK(r.status == 308);
    CHECK(r.response.compare(0, 33, "HTTP/1.1 308 Permanent Redirect\r\n") == 0);
    CHECK(r.location == "https://m:1570/loudness_trigger.webem");
    CHECK(!Body(r.response).empty());

    CHECK(BuildHttpsRedirect("PUT" + tail, 1570, "127.0.0.1").status == 308);
    CHECK(BuildHttpsRedirect("DELETE" + tail, 1570, "127.0.0.1").status == 308);
    CHECK(BuildHttpsRedirect("PATCH" + tail, 1570, "127.0.0.1").status == 308);
    CHECK(BuildHttpsRedirect("OPTIONS" + tail, 1570, "127.0.0.1").status == 308);
    CHECK(BuildHttpsRedirect("GET" + tail, 1570, "127.0.0.1").status == 301);
    // Methods are case-sensitive: "get" is not GET.
    CHECK(BuildHttpsRedirect("get" + tail, 1570, "127.0.0.1").status == 308);

    r = BuildHttpsRedirect("HEAD /x HTTP/1.1\r\nHost: m\r\n\r\n", 1570, "127.0.0.1");
    CHECK(r.status == 301);
    CHECK(HasHeaderLine(r.response, "Location: https://m:1570/x"));
    CHECK(Body(r.response).empty()); // HEAD gets no body
    CHECK(!Contains(r.response, "Content-Length: 0\r\n")); // but the GET length

    // Method syntax
    CHECK(BuildHttpsRedirect("G3T /x HTTP/1.1\r\nHost: m\r\n\r\n", 1570, "127.0.0.1").status == 400);
    CHECK(BuildHttpsRedirect("ABCDEFGHIJKLMNOPQ /x HTTP/1.1\r\nHost: m\r\n\r\n", 1570, "127.0.0.1").status == 400);
}

static void test_ports()
{
    std::printf("[ports] the Host port if valid, else the listening port\n");
    // Behind a port mapping (Docker -p 8443:1570, a router forward) the port
    // the client used is the one in Host, not the local one.
    auto r = Get("/", "monitor.lan:8443", 1570);
    CHECK(r.location == "https://monitor.lan:8443/");
    r = Get("/", "monitor.lan", 1570);
    CHECK(r.location == "https://monitor.lan:1570/"); // no Host port: local port
    r = Get("/", "monitor.lan", 443);
    CHECK(r.location == "https://monitor.lan/"); // default port left out
    r = Get("/", "monitor.lan:443", 8443);
    CHECK(r.location == "https://monitor.lan/"); // Host port 443 left out too
    r = Get("/", "monitor.lan:00443", 8443);
    CHECK(r.location == "https://monitor.lan/");
    r = Get("/", "monitor.lan:80", 443);
    CHECK(r.location == "https://monitor.lan:80/");
    r = Get("/", "[::1]:8443", 443);
    CHECK(r.location == "https://[::1]:8443/");
    r = Get("/", "[::1]", 8443);
    CHECK(r.location == "https://[::1]:8443/");
    r = Get("/p", "m", 65535);
    CHECK(r.location == "https://m:65535/p");
    r = Get("/p", "m:65535", 1570);
    CHECK(r.location == "https://m:65535/p");
    r = Get("/p", "m:1", 1570);
    CHECK(r.location == "https://m:1/p");
    // Out of range: the Host name is kept, the port falls back.
    r = Get("/", "monitor.lan:0", 1570);
    CHECK(r.location == "https://monitor.lan:1570/");
    r = Get("/", "monitor.lan:65536", 1570);
    CHECK(r.location == "https://monitor.lan:1570/");
    r = Get("/", "monitor.lan:99999", 1570);
    CHECK(r.location == "https://monitor.lan:1570/");
    r = Get("/", "[::1]:70000", 1570);
    CHECK(r.location == "https://[::1]:1570/");
    // A malformed port makes the Host unusable: local address and local port.
    r = Get("/", "monitor.lan:12345678");
    CHECK(r.location == "https://192.168.1.10:1570/");
    r = Get("/", "monitor.lan:abc");
    CHECK(r.location == "https://192.168.1.10:1570/");
    r = Get("/", "monitor.lan:-1");
    CHECK(r.location == "https://192.168.1.10:1570/");
    r = Get("/", "monitor.lan:+80");
    CHECK(r.location == "https://192.168.1.10:1570/");
    r = Get("/", "monitor.lan:");
    CHECK(r.location == "https://192.168.1.10:1570/");
    r = Get("/", "[::1]:x");
    CHECK(r.location == "https://192.168.1.10:1570/");
    // A port never comes from a Host that is not used.
    r = Get("/", "evil.example/x:8080");
    CHECK(r.location == "https://192.168.1.10:1570/");
    r = Get("/", "attacker.example:9999", 1570, "192.168.1.10", { "monitor.lan" });
    CHECK(r.location == "https://192.168.1.10:1570/");
}

static void test_hosts()
{
    std::printf("[hosts] whitelist and fallback\n");
    auto r = Get("/", "MyPC");
    CHECK(r.location == "https://MyPC:1570/");
    r = Get("/", "my_pc.local");
    CHECK(r.location == "https://my_pc.local:1570/");
    r = Get("/", "  spaced.lan  ");
    CHECK(r.location == "https://spaced.lan:1570/"); // optional whitespace trimmed

    // IPv6 literal keeps its brackets and its port.
    r = Get("/x", "[::1]:1570");
    CHECK(r.location == "https://[::1]:1570/x");
    r = Get("/x", "[fe80::1:2:3:4]");
    CHECK(r.location == "https://[fe80::1:2:3:4]:1570/x");
    r = Get("/x", "[::ffff:192.168.1.2]:99");
    CHECK(r.location == "https://[::ffff:192.168.1.2]:99/x");

    // Bare IPv6, zone ids, broken brackets: not echoed.
    CHECK(Get("/", "::1").location == "https://192.168.1.10:1570/");
    CHECK(Get("/", "fe80::1").location == "https://192.168.1.10:1570/");
    CHECK(Get("/", "[fe80::1%25eth0]").location == "https://192.168.1.10:1570/");
    CHECK(Get("/", "[::1").location == "https://192.168.1.10:1570/");
    CHECK(Get("/", "[]").location == "https://192.168.1.10:1570/");
    CHECK(Get("/", "[abcd]").location == "https://192.168.1.10:1570/");
    CHECK(Get("/", "[::1]x").location == "https://192.168.1.10:1570/");
    CHECK(Get("/", "[::g]").location == "https://192.168.1.10:1570/");

    // Characters outside the whitelist: never echoed.
    CHECK(Get("/", "evil.example/path").location == "https://192.168.1.10:1570/");
    CHECK(Get("/", "evil.example@x").location == "https://192.168.1.10:1570/");
    CHECK(Get("/", "evil example").location == "https://192.168.1.10:1570/");
    CHECK(Get("/", "evil.example?x").location == "https://192.168.1.10:1570/");
    CHECK(Get("/", "evil.example#x").location == "https://192.168.1.10:1570/");
    CHECK(Get("/", "evil%2eexample").location == "https://192.168.1.10:1570/");
    CHECK(Get("/", "<script>").location == "https://192.168.1.10:1570/");
    CHECK(Get("/", "\"q\"").location == "https://192.168.1.10:1570/");
    CHECK(Get("/", ".lead").location == "https://192.168.1.10:1570/");
    CHECK(Get("/", "-lead").location == "https://192.168.1.10:1570/");
    CHECK(Get("/", "trail-").location == "https://192.168.1.10:1570/");
    CHECK(Get("/", "a..b").location == "https://192.168.1.10:1570/");
    CHECK(Get("/", "h\xC3\xA9.lan").location == "https://192.168.1.10:1570/"); // raw UTF-8
    CHECK(Get("/", std::string(256, 'a')).location == "https://192.168.1.10:1570/");
    CHECK(Get("/", std::string(250, 'a')).location == "https://" + std::string(250, 'a') + ":1570/");

    // Missing or empty Host: the local address.
    CHECK(Get("/m", "").location == "https://192.168.1.10:1570/m");
    r = BuildHttpsRedirect("GET /m HTTP/1.1\r\nHost:\r\n\r\n", 1570, "192.168.1.10");
    CHECK(r.status == 301);
    CHECK(r.location == "https://192.168.1.10:1570/m");
    r = BuildHttpsRedirect("GET /m HTTP/1.0\r\n\r\n", 1570, "10.1.2.3");
    CHECK(r.location == "https://10.1.2.3:1570/m");
    // The header name is case-insensitive.
    r = BuildHttpsRedirect("GET /m HTTP/1.1\r\nhOsT: named\r\n\r\n", 1570, "10.1.2.3");
    CHECK(r.location == "https://named:1570/m");
    // A header that merely starts with "Host" is not Host.
    r = BuildHttpsRedirect("GET /m HTTP/1.1\r\nHostX: named\r\n\r\n", 1570, "10.1.2.3");
    CHECK(r.location == "https://10.1.2.3:1570/m");
}

static void test_local_address()
{
    std::printf("[local address] fallback forms\n");
    CHECK(Get("/", "", 1570, "::1").location == "https://[::1]:1570/");
    CHECK(Get("/", "", 1570, "fe80::1%12").location == "https://[fe80::1]:1570/"); // zone dropped
    CHECK(Get("/", "", 1570, "::ffff:192.168.1.7").location == "https://192.168.1.7:1570/"); // dual stack
    CHECK(Get("/", "", 1570, "::FFFF:10.0.0.1").location == "https://10.0.0.1:1570/");
    CHECK(Get("/", "", 1570, "2001:db8::5").location == "https://[2001:db8::5]:1570/");
    CHECK(Get("/", "", 443, "127.0.0.1").location == "https://127.0.0.1/");
    // Something that is not an address never ends up in the Location.
    CHECK(Get("/", "", 1570, "").location == "https://localhost:1570/");
    CHECK(Get("/", "", 1570, "evil\r\nX: y").location == "https://localhost:1570/");
}

static void test_allowed_hosts()
{
    std::printf("[allowed hosts] a Host outside the list is replaced\n");
    const std::vector<std::string> allowed = { "monitor.lan", "192.168.1.10", "::1" };
    CHECK(Get("/", "monitor.lan", 1570, "192.168.1.10", allowed).location == "https://monitor.lan:1570/");
    CHECK(Get("/", "MONITOR.lan:1570", 1570, "192.168.1.10", allowed).location == "https://MONITOR.lan:1570/");
    CHECK(Get("/", "[::1]:1570", 1570, "192.168.1.10", allowed).location == "https://[::1]:1570/");
    CHECK(Get("/", "attacker.example", 1570, "192.168.1.10", allowed).location == "https://192.168.1.10:1570/");
    CHECK(Get("/", "monitor.lan.attacker.example", 1570, "192.168.1.10", allowed).location == "https://192.168.1.10:1570/");
    const std::vector<std::string> bracketed = { "[fe80::2]" };
    CHECK(Get("/", "[fe80::2]", 1570, "10.0.0.1", bracketed).location == "https://[fe80::2]:1570/");
}

static void test_malformed()
{
    std::printf("[malformed] request line and headers\n");
    auto bad = [](const std::string &raw) { return BuildHttpsRedirect(raw, 1570, "127.0.0.1").status == 400; };
    CHECK(bad(""));
    CHECK(bad("\r\n\r\n"));
    CHECK(bad("GET\r\n\r\n"));
    CHECK(bad("GET /\r\n\r\n"));
    CHECK(bad("GET  / HTTP/1.1\r\n\r\n"));           // double space
    CHECK(bad("GET / HTTP/1.1 \r\n\r\n"));           // trailing space
    CHECK(bad("GET / HTTP/1.1 extra\r\n\r\n"));
    CHECK(bad("GET / HTTX/1.1\r\n\r\n"));
    CHECK(bad("GET / HTTP/11\r\n\r\n"));
    CHECK(bad("GET / HTTP/1.11\r\n\r\n"));
    CHECK(bad("GET http://evil.example/ HTTP/1.1\r\n\r\n")); // absolute-form
    CHECK(bad("OPTIONS * HTTP/1.1\r\n\r\n"));                 // asterisk-form
    CHECK(bad("CONNECT evil.example:443 HTTP/1.1\r\n\r\n"));  // authority-form
    CHECK(bad("GET x HTTP/1.1\r\n\r\n"));
    CHECK(bad("GET /a\tb HTTP/1.1\r\n\r\n"));
    CHECK(bad("GET /a\"b HTTP/1.1\r\n\r\n"));
    CHECK(bad("GET /a<b HTTP/1.1\r\n\r\n"));
    CHECK(bad("GET /a\\b HTTP/1.1\r\n\r\n"));
    CHECK(bad("GET /a\x7F HTTP/1.1\r\n\r\n"));
    CHECK(bad("GET /\xC3\xA9 HTTP/1.1\r\n\r\n"));      // raw non-ASCII
    CHECK(bad("GET /a%zz HTTP/1.1\r\n\r\n"));
    CHECK(bad("GET /a% HTTP/1.1\r\n\r\n"));
    CHECK(bad("GET /a%2 HTTP/1.1\r\n\r\n"));
    CHECK(bad("GET / HTTP/1.1\r\nNoColon\r\n\r\n"));
    CHECK(bad("GET / HTTP/1.1\r\n: value\r\n\r\n"));
    CHECK(bad("GET / HTTP/1.1\r\nHost : a\r\n\r\n"));   // space before colon
    CHECK(bad("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n")); // duplicate Host
    CHECK(!bad("GET / HTTP/1.1\r\nX-Tab: a\tb\r\n\r\n")); // tab in a value is fine

    // A head that never ends is a 400, whatever it holds.
    CHECK(bad("GET / HTTP/1.1\r\nHost: a\r\n"));
    CHECK(bad("GET / HTTP/1.1\r\nHost: a\r\n\r"));
    CHECK(bad("GET / HTTP/1.1\nHost: a\n\n"));        // bare LF line ends
}

static void test_injection()
{
    std::printf("[injection] CR/LF and response splitting\n");
    // Raw CR or LF inside the request line or a header value never reaches
    // the response: the request is rejected.
    auto r = BuildHttpsRedirect("GET /a\rLocation: x HTTP/1.1\r\nHost: m\r\n\r\n", 1570, "127.0.0.1");
    CHECK(r.status == 400);
    CHECK(!Contains(r.response, "Location"));
    r = BuildHttpsRedirect("GET /a\nSet-Cookie: x HTTP/1.1\r\nHost: m\r\n\r\n", 1570, "127.0.0.1");
    CHECK(r.status == 400);
    CHECK(!Contains(r.response, "Set-Cookie"));
    r = BuildHttpsRedirect("GET / HTTP/1.1\r\nHost: m\nSet-Cookie: x=1\r\n\r\n", 1570, "127.0.0.1");
    CHECK(r.status == 400);
    CHECK(!Contains(r.response, "Set-Cookie"));
    r = BuildHttpsRedirect("GET / HTTP/1.1\r\nHost: m\rSet-Cookie: x=1\r\n\r\n", 1570, "127.0.0.1");
    CHECK(r.status == 400);
    static const char with_nul[] = "GET / HTTP/1.1\r\nHost: m\0x\r\n\r\n";
    r = BuildHttpsRedirect(std::string(with_nul, sizeof(with_nul) - 1), 1570, "127.0.0.1");
    CHECK(r.status == 400);

    // Percent-encoded CR/LF is copied as is: it is not a line break.
    r = Get("/a%0d%0aSet-Cookie:%20x=1", "m");
    CHECK(r.status == 301);
    CHECK(r.location == "https://m:1570/a%0d%0aSet-Cookie:%20x=1");
    CHECK(!Contains(r.response, "\r\nSet-Cookie"));

    // Every response has exactly one header block and Connection: close.
    for (const auto &res : { Get("/", "m"), BuildHttpsRedirect("POST / HTTP/1.1\r\nHost: m\r\n\r\n", 1570, "127.0.0.1"),
                             BuildHttpsRedirect("garbage", 1570, "127.0.0.1") }) {
        CHECK(HasHeaderLine(res.response, "Connection: close"));
        const std::size_t first = res.response.find("\r\n\r\n");
        CHECK(first != std::string::npos);
        CHECK(res.response.find("\r\n\r\n", first + 4) == std::string::npos);
    }
}

static void test_lengths()
{
    std::printf("[lengths] caps on target and head\n");
    const std::string ok_target = "/" + std::string(kMaxTargetLength - 1, 'a');
    auto r = Get(ok_target, "m");
    CHECK(r.status == 301);
    CHECK(r.location == "https://m:1570" + ok_target);
    CHECK(Get(ok_target + "a", "m").status == 400);

    // A complete head within the cap is fine, even with large other headers.
    std::string big = "GET /x HTTP/1.1\r\nHost: m\r\nX-Pad: " + std::string(7000, 'p') + "\r\n\r\n";
    CHECK(big.size() < kMaxPlainRequestHead);
    CHECK(BuildHttpsRedirect(big, 1570, "127.0.0.1").status == 301);

    // A head whose blank line lies beyond the cap is a 400, even though the
    // full string would parse.
    std::string huge = "GET /x HTTP/1.1\r\nHost: m\r\nX-Pad: " + std::string(kMaxPlainRequestHead, 'p') + "\r\n\r\n";
    CHECK(BuildHttpsRedirect(huge, 1570, "127.0.0.1").status == 400);

    // Body bytes after the head do not matter.
    std::string with_body = "POST /x HTTP/1.1\r\nHost: m\r\nContent-Length: 20000\r\n\r\n" + std::string(20000, 'b');
    r = BuildHttpsRedirect(with_body, 1570, "127.0.0.1");
    CHECK(r.status == 308);
    CHECK(r.location == "https://m:1570/x");
}

static void test_bad_request_response()
{
    std::printf("[400] response shape\n");
    auto r = BuildHttpsRedirect("junk", 1570, "127.0.0.1");
    CHECK(r.status == 400);
    CHECK(r.location.empty());
    CHECK(r.response.compare(0, 26, "HTTP/1.1 400 Bad Request\r\n") == 0);
    CHECK(!Contains(r.response, "Location"));
    CHECK(Contains(r.response, "Content-Length: " + std::to_string(Body(r.response).size()) + "\r\n"));
}

int main()
{
    test_classify();
    test_head_end();
    test_basic_get();
    test_methods();
    test_ports();
    test_hosts();
    test_local_address();
    test_allowed_hosts();
    test_malformed();
    test_injection();
    test_lengths();
    test_bad_request_response();

    std::printf("\n%d checks, %d failure(s)\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
