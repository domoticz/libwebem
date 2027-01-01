//
// test_document_overlay_server.cpp
// ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
//
// Server for test_document_overlay.py: serves a document root, with the files
// below /images/ looked for in an overlay directory first
// (cWebem::AddDocumentOverlay).
//
#include <libwebem/cWebem.h>

#include <cstdio>
#include <string>

using namespace http::server;

int main(int argc, char **argv)
{
	if (argc < 4)
	{
		std::fprintf(stderr, "usage: %s <port> <document root> <overlay directory>\n", argv[0]);
		return 2;
	}

	server_settings settings;
	settings.listening_address = "127.0.0.1";
	settings.listening_port = argv[1];
	settings.server_name = "libwebem-document-overlay-test/1.0";

	cWebem server(settings, argv[2]);

	// CheckAuthentication fails closed when the user table is empty, so
	// register one user. Password is the MD5 of "test".
	server.AddUserPassword(1, "test", "098f6bcd4621d373cade4e832627b4f6", "", "", URIGHTS_ADMIN, 0);
	// The files are fetched without logging in
	server.RegisterWhitelistURLString("/images/");
	server.RegisterWhitelistURLString("/images2/");
	server.RegisterWhitelistURLString("/other/");

	// Without the slashes, to see that they are added
	server.AddDocumentOverlay("images", argv[3]);

	std::printf("READY %s\n", settings.listening_port.c_str());
	std::fflush(stdout);

	server.Run();
	return 0;
}
