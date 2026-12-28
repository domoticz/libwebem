#pragma once

#include <libwebem/server_settings.h>

#include <cstdlib>
#include <memory>

// The settings of a test server: with TLS when run_over_tls.py gave a certificate.
inline std::unique_ptr<http::server::server_settings> settings_from_environment()
{
#ifdef WWW_ENABLE_SSL
	const char *cert = std::getenv("WEBEM_TEST_CERT");
	const char *key = std::getenv("WEBEM_TEST_KEY");
	if (cert && key)
	{
		auto tls = std::make_unique<http::server::ssl_server_settings>();
		tls->cert_file_path = cert;
		tls->certificate_chain_file_path = cert;
		tls->private_key_file_path = key;
		return tls;
	}
#endif
	return std::make_unique<http::server::server_settings>();
}
