//
// test_https_redirect_server.cpp
// ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
//
// Server used by test_https_redirect.py.
//
// ssl_server_settings::redirect_plain_http lets a TLS listener answer plain
// HTTP on its port with a redirect to https (301 for GET/HEAD, 308 for other
// methods) instead of a failed handshake. The driver starts this server once
// with the setting on and once with it off, and checks both the redirect and
// that TLS (and, with the setting off, the old handling of plain HTTP) is
// unchanged.
//
//   test_https_redirect_server <port> <redirect_plain_http 0|1>
//       <tls_handshake_timeout_seconds> <cert_file> <key_file>
//       [allowed=<host>,<host>...] [ciphers=<openssl cipher list>]
//       [dh=<DH parameters file>] [trust=<network>]
//
// Every Error-level log line is printed on stdout as "LOG ERROR <text>",
// so the driver can check that a configuration logs no error (an empty DH
// file path) or does (a DH file that does not exist).
//
// Endpoints:
//   /api/ping  -> 200, tiny JSON body, over a completed TLS handshake.
//   /api/echo  -> 200, the POST body length as JSON, so a redirected POST
//                 that a client re-sends over TLS can be checked.
//   /ws/any    -> WebSocket; needs trust=, because it asks for a sign-in.
//
// Prints "READY <port>" on stdout once listening.
//
#include <libwebem/cWebem.h>

#ifndef WWW_ENABLE_SSL
#  error "test_https_redirect_server requires libwebem built with WEBEM_ENABLE_SSL=ON"
#endif

#include <libwebem/IWebServerLogger.h>
#include <libwebem/IWebsocketHandler.h>

#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

using namespace http::server;

class StdoutErrorLogger : public IWebServerLogger
{
      public:
	void Log(LogLevel level, const char *fmt, ...) override
	{
		if (level != LogLevel::Error)
			return;
		char buf[1024];
		va_list ap;
		va_start(ap, fmt);
		std::vsnprintf(buf, sizeof(buf), fmt, ap);
		va_end(ap);
		std::printf("LOG ERROR %s\n", buf);
		std::fflush(stdout);
	}
	void Debug(DebugCategory, const char *, ...) override {}
};

// Does nothing: only the answer to the upgrade request matters.
class SilentWsHandler : public IWebsocketHandler
{
      public:
	bool Handle(const std::string &, bool) override { return true; }
	void Start() override {}
	void Stop() override {}
};

static std::vector<std::string> SplitComma(const std::string &s)
{
	std::vector<std::string> out;
	std::size_t start = 0;
	while (start <= s.size()) {
		const std::size_t comma = s.find(',', start);
		const std::string item = s.substr(start, comma == std::string::npos ? std::string::npos : comma - start);
		if (!item.empty())
			out.push_back(item);
		if (comma == std::string::npos)
			break;
		start = comma + 1;
	}
	return out;
}

int main(int argc, char **argv)
{
	if (argc < 6)
	{
		std::fprintf(stderr, "usage: %s <port> <redirect_plain_http 0|1> <tls_handshake_timeout_seconds> <cert_file> <key_file>\n", argv[0]);
		return 2;
	}

	ssl_server_settings settings;
	settings.listening_address = "127.0.0.1";
	settings.listening_port = argv[1];
	settings.server_name = "libwebem-https-redirect-test/1.0";
	settings.redirect_plain_http = std::strtol(argv[2], nullptr, 10) != 0;
	settings.tls_handshake_timeout = static_cast<int>(std::strtol(argv[3], nullptr, 10));

	// Self-signed test certificate, no DH params (see
	// test_tls_handshake_timeout_server.cpp).
	settings.cert_file_path = argv[4];
	settings.certificate_chain_file_path = argv[4];
	settings.private_key_file_path = argv[5];

	std::string trusted_network;
	for (int i = 6; i < argc; ++i) {
		const std::string arg = argv[i];
		if (arg.rfind("allowed=", 0) == 0)
			settings.allowed_hosts = SplitComma(arg.substr(8));
		else if (arg.rfind("ciphers=", 0) == 0)
			settings.cipher_list = arg.substr(8);
		else if (arg.rfind("dh=", 0) == 0)
			settings.tmp_dh_file_path = arg.substr(3);
		else if (arg.rfind("trust=", 0) == 0)
			trusted_network = arg.substr(6);
	}

	cWebem server(settings, "./www", std::make_shared<StdoutErrorLogger>());

	// CheckAuthentication fails closed when the user table is empty, so
	// register one even though every endpoint below bypasses it anyway.
	server.AddUserPassword(1, "test", "098f6bcd4621d373cade4e832627b4f6", "", "",
			       URIGHTS_ADMIN, 0);

	if (!trusted_network.empty())
		server.AddTrustedNetworks(trusted_network);

	server.RegisterWebsocketEndpoint(
		"/ws/any",
		[](cWebem *, std::function<void(const std::string &)>,
		   std::function<void(const std::string &)>, const WebEmSession &) {
			return std::make_shared<SilentWsHandler>();
		},
		/*protocol=*/"");

	server.RegisterPageCode(
		"/api/ping",
		[](WebEmSession &, const request &, reply &rep) {
			rep.status = reply::ok;
			rep.content = R"({"ok":true})";
			reply::add_header(&rep, "Content-Type", "application/json");
		},
		/*bypassAuthentication=*/true);

	server.RegisterPageCode(
		"/api/echo",
		[](WebEmSession &, const request &req, reply &rep) {
			rep.status = reply::ok;
			rep.content = std::string(R"({"method":")") + req.method + R"(","length":)" +
				      std::to_string(req.content.size()) + "}";
			reply::add_header(&rep, "Content-Type", "application/json");
		},
		/*bypassAuthentication=*/true);

	std::printf("READY %s\n", settings.listening_port.c_str());
	std::fflush(stdout);

	server.Run();
	return 0;
}
