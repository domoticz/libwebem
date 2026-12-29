//
// test_handler_errors_server.cpp
// ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
//
// Server for test_handler_errors.py: application code that throws or hands
// out nothing. Only the request or connection concerned may notice.
//
//   /api/ping      plain HTTP, to show the server is still alive
//   /api/throw     page that fills in part of a reply and throws
//   /api/throwint  the same with something that is no std::exception
//   /api/options   page with an OPTIONS handler that uses the server itself
//   /ws/handle     handler whose Handle() throws on "throw" and echoes the rest
//   /ws/factory    factory that throws
//   /ws/null       factory that returns nothing
//   /ws/upgrade    handler whose OnUpgrade() throws
//   /ws/start      handler whose Start() throws
//   /sse/ok        normal event stream
//   /sse/factory   factory that throws
//   /sse/null      factory that returns nothing
//   /sse/start     handler whose Start() throws
//   /json.htm      API page that needs a login
//   /save.webem    form action
//
// Everything the server logs goes to stdout with a "LOG " prefix, so the driver
// can check what is and what is not in it.
//
// Usage: test_handler_errors_server <port> [proxy]
//
// With "proxy", 127.0.0.1 is a reverse proxy that sends X-Forwarded-For.
//
#include <libwebem/cWebem.h>
#include <libwebem/ISseHandler.h>
#include <libwebem/IWebsocketHandler.h>

#include <cstdarg>
#include <cstdio>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>

using namespace http::server;

namespace {

class StdoutLogger : public IWebServerLogger
{
public:
	void Log(LogLevel, const char *fmt, ...) override
	{
		va_list args;
		va_start(args, fmt);
		Print(fmt, args);
		va_end(args);
	}
	void Debug(DebugCategory, const char *fmt, ...) override
	{
		va_list args;
		va_start(args, fmt);
		Print(fmt, args);
		va_end(args);
	}

	bool IsAccessLogEnabled() override { return true; }
	void AccessLog(const char *fmt, ...) override
	{
		va_list args;
		va_start(args, fmt);
		Print(fmt, args);
		va_end(args);
	}

private:
	void Print(const char *fmt, va_list args)
	{
		char buffer[4096];
		std::vsnprintf(buffer, sizeof(buffer), fmt, args);
		std::lock_guard<std::mutex> lock(mutex_);
		std::printf("LOG %s\n", buffer);
		std::fflush(stdout);
	}
	std::mutex mutex_;
};

enum class ThrowIn
{
	Handle,
	Upgrade,
	Start
};

class ThrowingHandler : public IWebsocketHandler
{
public:
	ThrowingHandler(std::function<void(const std::string &)> writer, ThrowIn where)
		: writer_(std::move(writer)), where_(where)
	{
	}
	void OnUpgrade(const WebsocketUpgradeInfo &info) override
	{
		std::printf("UPGRADE from %s\n", info.remote_address.c_str());
		std::fflush(stdout);
		if (where_ == ThrowIn::Upgrade)
			throw std::runtime_error("OnUpgrade failed");
	}
	void Start() override
	{
		if (where_ == ThrowIn::Start)
			throw std::runtime_error("Start failed");
	}
	void Stop() override {}
	bool Handle(const std::string &msg, bool) override
	{
		if (msg == "throw")
			throw std::runtime_error("Handle failed");
		if (msg == "throwint")
			throw 1;
		writer_("echo:" + msg);
		return true;
	}

private:
	std::function<void(const std::string &)> writer_;
	ThrowIn where_;
};

class StreamHandler : public ISseHandler
{
public:
	StreamHandler(std::function<void(const std::string &)> writer, bool bThrow)
		: writer_(std::move(writer)), throw_(bThrow)
	{
	}
	void Start() override
	{
		if (throw_)
			throw std::runtime_error("SSE Start failed");
		writer_("data: hello\n\n");
	}
	void Stop() override {}
	bool IsAlive() const override { return true; }

private:
	std::function<void(const std::string &)> writer_;
	bool throw_;
};

} // namespace

int main(int argc, char **argv)
{
	if (argc < 2)
	{
		std::fprintf(stderr, "usage: %s <port> [proxy]\n", argv[0]);
		return 2;
	}

	server_settings settings;
	settings.listening_address = "127.0.0.1";
	settings.listening_port = argv[1];
	settings.server_name = "libwebem-handler-errors-test/1.0";

	const bool behind_proxy = (argc > 2) && (std::string(argv[2]) == "proxy");
	if (behind_proxy)
		settings.trusted_proxy_header_family = ProxyHeaderFamily::XForwardedFor;

	cWebem server(settings, "./www", std::make_shared<StdoutLogger>());
	server.SetAuthenticationMethod(AUTH_BASIC);
	server.SetAllowPlainBasicAuth(true);
	// Password is the MD5 of "test".
	server.AddUserPassword(1, "test", "098f6bcd4621d373cade4e832627b4f6", "", "", URIGHTS_ADMIN, 0);
	server.AddUserPassword(2, "viewer", "098f6bcd4621d373cade4e832627b4f6", "", "", URIGHTS_VIEWER, 0);
	if (behind_proxy)
		server.AddTrustedNetworks("127.0.0.1");

	auto page = [&server](const char *path, const webem_page_function &fun) {
		server.RegisterPageCode(path, fun, /*bypassAuthentication=*/true);
	};
	page("/api/ping", [](WebEmSession &, const request &, reply &rep) {
		rep.status = reply::ok;
		rep.content = "pong";
	});
	page("/api/throw", [](WebEmSession &, const request &, reply &rep) {
		rep.status = reply::ok;
		rep.content = "half an answ";
		reply::add_header(&rep, "X-Partial", "yes");
		throw std::runtime_error("page failed");
	});
	page("/api/throwint", [](WebEmSession &, const request &, reply &) {
		throw 1;
	});
	page("/api/options", [](WebEmSession &, const request &, reply &rep) {
		rep.status = reply::ok;
		rep.content = "options page";
	});
	server.RegisterOptionsCode("/api/options", [&server](WebEmSession &, const request &req, reply &rep) {
		// Both use the configuration of the server
		server.ApplyCorsHeaders(rep, req);
		server.IsHostInTrustedNetworks("127.0.0.1");
		rep.status = reply::no_content;
		reply::add_header(&rep, "Allow", "GET, OPTIONS");
	});
	// Needs a login: used to send credentials the log must not show.
	server.RegisterPageCode("/json.htm", [](WebEmSession &, const request &, reply &rep) {
		rep.status = reply::ok;
		rep.content = "private";
	});
	server.RegisterActionCode("save", [](WebEmSession &, const request &, std::string &) {});

	auto websocket = [&server, &page](const char *path, const WebsocketHandlerFactory &factory) {
		page(path, [](WebEmSession &, const request &, reply &) {});
		server.RegisterWebsocketEndpoint(path, factory);
	};
	typedef std::function<void(const std::string &)> writer_t;
	auto throwing = [](ThrowIn where) {
		return [where](cWebem *, writer_t writer, writer_t, const WebEmSession &) {
			return std::make_shared<ThrowingHandler>(std::move(writer), where);
		};
	};
	websocket("/ws/handle", throwing(ThrowIn::Handle));
	websocket("/ws/upgrade", throwing(ThrowIn::Upgrade));
	websocket("/ws/start", throwing(ThrowIn::Start));
	websocket("/ws/factory", [](cWebem *, writer_t, writer_t, const WebEmSession &) -> std::shared_ptr<IWebsocketHandler> {
		throw std::runtime_error("factory failed");
	});
	websocket("/ws/null", [](cWebem *, writer_t, writer_t, const WebEmSession &) {
		return std::shared_ptr<IWebsocketHandler>();
	});

	auto stream = [&server, &page](const char *path, const SseHandlerFactory &factory) {
		page(path, [](WebEmSession &session, const request &, reply &rep) {
			rep.status = reply::sse_stream;
			rep.sse_session = session;
		});
		server.RegisterSseEndpoint(path, factory);
	};
	stream("/sse/ok", [](writer_t writer, const WebEmSession &, const std::string &) {
		return std::make_shared<StreamHandler>(std::move(writer), false);
	});
	stream("/sse/start", [](writer_t writer, const WebEmSession &, const std::string &) {
		return std::make_shared<StreamHandler>(std::move(writer), true);
	});
	stream("/sse/factory", [](writer_t, const WebEmSession &, const std::string &) -> std::shared_ptr<ISseHandler> {
		throw std::runtime_error("SSE factory failed");
	});
	stream("/sse/null", [](writer_t, const WebEmSession &, const std::string &) {
		return std::shared_ptr<ISseHandler>();
	});

	std::printf("READY %s\n", settings.listening_port.c_str());
	std::fflush(stdout);
	server.Run();
	return 0;
}
