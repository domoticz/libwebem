//
// test_tls_reload_server.cpp
// ~~~~~~~~~~~~~~~~~~~~~~~~~~
//
// Server for test_tls_reload.py, which replaces the certificate files while the
// server runs.
//
//   test_tls_reload_server <port> <cert_file> <key_file> <dh_file>
//
//   /api/ping  -> 200
//
// Log lines go to stdout with a "LOG " prefix. Prints "READY <port>" once set up.
//
#include <libwebem/cWebem.h>

#ifndef WWW_ENABLE_SSL
#  error "test_tls_reload_server requires libwebem built with WEBEM_ENABLE_SSL=ON"
#endif

#include <cstdarg>
#include <cstdio>
#include <memory>
#include <mutex>
#include <string>

using namespace http::server;

namespace {

class StdoutLogger : public IWebServerLogger
{
public:
	void Log(LogLevel, const char *fmt, ...) override
	{
		char buffer[1024];
		va_list args;
		va_start(args, fmt);
		std::vsnprintf(buffer, sizeof(buffer), fmt, args);
		va_end(args);
		std::lock_guard<std::mutex> lock(mutex_);
		std::printf("LOG %s\n", buffer);
		std::fflush(stdout);
	}
	void Debug(DebugCategory, const char *, ...) override {}

private:
	std::mutex mutex_;
};

} // namespace

int main(int argc, char **argv)
{
	if (argc < 5)
	{
		std::fprintf(stderr, "usage: %s <port> <cert_file> <key_file> <dh_file>\n", argv[0]);
		return 2;
	}

	ssl_server_settings settings;
	settings.listening_address = "127.0.0.1";
	settings.listening_port = argv[1];
	settings.server_name = "libwebem-tls-reload-test/1.0";
	settings.certificate_chain_file_path = argv[2];
	settings.cert_file_path = argv[2];
	settings.private_key_file_path = argv[3];
	settings.tmp_dh_file_path = argv[4];
	settings.ssl_options = "default_workarounds,single_dh_use";

	cWebem server(settings, "./www", std::make_shared<StdoutLogger>());
	server.AddUserPassword(1, "test", "098f6bcd4621d373cade4e832627b4f6", "", "", URIGHTS_ADMIN, 0);
	server.RegisterPageCode(
		"/api/ping",
		[](WebEmSession &, const request &, reply &rep) {
			rep.status = reply::ok;
			rep.content = "pong";
		},
		/*bypassAuthentication=*/true);

	std::printf("READY %s\n", settings.listening_port.c_str());
	std::fflush(stdout);
	server.Run();
	return 0;
}
