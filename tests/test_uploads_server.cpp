//
// test_uploads_server.cpp
// ~~~~~~~~~~~~~~~~~~~~~~~
//
// Server used by test_uploads.py to exercise file uploads end to end: the
// multipart parser behind both pages and form actions, large uploads streamed
// to disk, and what a large upload leaves behind on a keep-alive connection.
//
//   test_uploads_server <port> <spill-directory>
//
// Both endpoints answer with one "name:length:fnv1a64" line per parameter:
//   /api/upload    a page, open to anyone
//   /upload.webem  a form action, for administrators (loopback is trusted),
//                  whose large uploads go to <spill-directory>
//   /plain.webem   the same, without AllowFileUpload
// A client named by X-Forwarded-For is not trusted and so not an administrator.
//
// Prints "READY <port>" once listening.
//
#include "tls_from_environment.h"

#include <libwebem/cWebem.h>

#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>

using namespace http::server;

namespace {

std::string describe_one(const std::string &name, const std::string &value)
{
	uint64_t hash = 14695981039346656037ULL;
	for (unsigned char c : value)
	{
		hash ^= c;
		hash *= 1099511628211ULL;
	}
	char line[64];
	std::snprintf(line, sizeof(line), ":%zu:%016" PRIx64 "\n", value.size(), hash);
	return name + line;
}

std::string describe(const request &req, const std::string &copy)
{
	std::string out = req.body_file ? "streamed\n" : "";
	for (const auto &param : req.parameters)
	{
		if (req.uploads.count(param.first) == 0)
			out += describe_one(param.first, param.second);
		else if (req.save_upload(param.first.c_str(), copy))
		{
			std::ifstream in(copy, std::ios::binary);
			out += describe_one(param.first, std::string(std::istreambuf_iterator<char>(in), {}));
			in.close();
			std::remove(copy.c_str());
		}
		else
			out += param.first + ":0:not-saved\n";
	}
	return out;
}
} // namespace

int main(int argc, char **argv)
{
	if (argc < 3)
	{
		std::fprintf(stderr, "usage: %s <port> <spill-directory> [default-limits]\n", argv[0]);
		return 2;
	}

	const auto pSettings = settings_from_environment();
	server_settings &settings = *pSettings;
	settings.listening_address = "127.0.0.1";
	settings.listening_port = argv[1];
	settings.server_name = "libwebem-uploads-test/1.0";

	settings.body_spill_directory = argv[2];
	settings.max_spill_body_size = 200u * 1024 * 1024;
	// Off, so that a caller who is not signed in reaches the check for an administrator,
	// unless the default is asked for
	if (argc < 4)
		settings.max_unauthenticated_body_size = 0;
	settings.trusted_proxy_header_family = ProxyHeaderFamily::XForwardedFor;
	const std::string copy = std::string(argv[2]) + ".copy";

	cWebem server(settings, "./www");
	server.AddUserPassword(1, "admin", "098f6bcd4621d373cade4e832627b4f6", "", "", URIGHTS_ADMIN, 0);
	server.AddTrustedNetworks("127.0.0.1");

	server.RegisterPageCode(
		"/api/upload",
		[](WebEmSession &, const request &req, reply &rep) {
			rep.status = reply::ok;
			rep.content = describe(req, "");
			reply::add_header(&rep, "Content-Type", "text/plain");
		},
		/*bypassAuthentication=*/true);

	const auto action = [copy](WebEmSession &, const request &req, std::string &redirect_uri) {
		// Not starting with '/', so it is sent back as the response body
		redirect_uri = describe(req, copy);
	};
	server.RegisterActionCode("upload", action);
	server.AllowFileUpload("upload");
	server.RegisterActionCode("plain", action);
	std::printf("READY %s\n", settings.listening_port.c_str());
	std::fflush(stdout);

	server.Run();
	return 0;
}
