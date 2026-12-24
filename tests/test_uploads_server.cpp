//
// test_uploads_server.cpp
// ~~~~~~~~~~~~~~~~~~~~~~~
//
// Server used by test_uploads.py to exercise file uploads end to end: the
// multipart parser behind both pages and form actions, and what a large upload
// leaves behind on a keep-alive connection.
//
//   test_uploads_server <port>
//
// Both endpoints answer with one "name:length:fnv1a64" line per parameter:
//   /api/upload    a page, open to anyone
//   /upload.webem  a form action, for administrators (loopback is trusted)
//
// Prints "READY <port>" once listening.
//
#include <libwebem/cWebem.h>

#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <string>

using namespace http::server;

namespace {

std::string describe(const request &req)
{
	std::string out;
	for (const auto &param : req.parameters)
	{
		uint64_t hash = 14695981039346656037ULL;
		for (unsigned char c : param.second)
		{
			hash ^= c;
			hash *= 1099511628211ULL;
		}
		char line[64];
		std::snprintf(line, sizeof(line), ":%zu:%016" PRIx64 "\n", param.second.size(), hash);
		out += param.first + line;
	}
	return out;
}

} // namespace

int main(int argc, char **argv)
{
	if (argc < 2)
	{
		std::fprintf(stderr, "usage: %s <port>\n", argv[0]);
		return 2;
	}

	server_settings settings;
	settings.listening_address = "127.0.0.1";
	settings.listening_port = argv[1];
	settings.server_name = "libwebem-uploads-test/1.0";

	cWebem server(settings, "./www");
	server.AddUserPassword(1, "admin", "098f6bcd4621d373cade4e832627b4f6", "", "", URIGHTS_ADMIN, 0);
	server.AddTrustedNetworks("127.0.0.1");

	server.RegisterPageCode(
		"/api/upload",
		[](WebEmSession &, const request &req, reply &rep) {
			rep.status = reply::ok;
			rep.content = describe(req);
			reply::add_header(&rep, "Content-Type", "text/plain");
		},
		/*bypassAuthentication=*/true);

	server.RegisterActionCode("upload", [](WebEmSession &, const request &req, std::string &redirect_uri) {
		// Not starting with '/', so it is sent back as the response body
		redirect_uri = describe(req);
	});

	std::printf("READY %s\n", settings.listening_port.c_str());
	std::fflush(stdout);

	server.Run();
	return 0;
}
