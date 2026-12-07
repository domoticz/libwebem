//
// test_ws_close_server.cpp
// ~~~~~~~~~~~~~~~~~~~~~~~~
//
// Server for test_ws_close.py: the WebSocket close handshake and the ways a
// connection ends.
//
//   - a client close frame is answered (echoing its status code) and the
//     connection is closed promptly;
//   - a handler returning false from Handle() closes with the status it gives
//     in GetCloseStatus() (1000 when it does not override it);
//   - a handler closes its connection from any thread, or from OnUpgrade()
//     before the 101 has gone out, through WebsocketUpgradeInfo::close;
//   - OnUpgrade() receives the Origin and Host headers of the upgrade request;
//   - a frame or message over ws_max_frame_size / ws_max_message_size is
//     answered with 1009, a protocol error with 1002, both promptly closed;
//   - a client that stops reading a push feed gets 1013 before it is dropped;
//   - with ws_pong_timeout set, a client that answers no ping is dropped.
//
// Usage: test_ws_close_server <port> <ws_pong_timeout>
//
// Endpoints (all whitelisted, no login needed):
//   /ws/test    TestHandler: overrides OnUpgrade and GetCloseStatus
//   /ws/legacy  LegacyHandler: only the original three methods
//   /ws/flood   FloodHandler: pushes 16 KB frames until stopped
//   /api/ping   plain HTTP, to show the server is still alive
//
#include <libwebem/cWebem.h>
#include <libwebem/IWebsocketHandler.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <thread>

using namespace http::server;

namespace {

class TestHandler : public IWebsocketHandler
{
public:
	explicit TestHandler(std::function<void(const std::string &)> writer)
		: writer_(std::move(writer))
	{
	}

	void OnUpgrade(const WebsocketUpgradeInfo &info) override
	{
		info_ = info;
		// A host-side origin rule: refuse any page served from "localhost".
		// libwebem's own check has already let it through (the Origin matches
		// the Host header), so this proves a close from OnUpgrade, before the
		// 101 response is written, reaches the client.
		if (info.origin.find("localhost") != std::string::npos)
			info.close(1008, "origin not allowed");
	}

	void Start() override
	{
		writer_("hello origin=" + info_.origin + " host=" + info_.host + " path=" + info_.path);
	}

	void Stop() override {}

	bool Handle(const std::string &msg, bool /*outbound*/) override
	{
		if (msg == "quit")
			return false; // default close status
		if (msg.compare(0, 6, "close:") == 0)
		{
			// close:<code>:<reason>
			const size_t colon = msg.find(':', 6);
			code_ = static_cast<uint16_t>(std::strtoul(msg.substr(6, colon - 6).c_str(), nullptr, 10));
			reason_ = (colon == std::string::npos) ? std::string() : msg.substr(colon + 1);
			custom_ = true;
			return false;
		}
		if (msg == "long")
		{
			// 122 ASCII bytes and a 2-byte UTF-8 character (e-acute) at bytes
			// 122-123: a cut at 123 bytes would split the character.
			code_ = 4000;
			reason_ = std::string(122, 'r') + "\xc3\xa9" + std::string(50, 's');
			custom_ = true;
			return false;
		}
		if (msg == "burst")
		{
			// From an application thread: two frames, a close, one more frame.
			// The client must see a, b and the close, never c.
			auto writer = writer_;
			auto close = info_.close;
			std::thread([writer, close]() {
				writer("a");
				writer("b");
				close(1008, "policy");
				writer("c");
				close(1000, "second close is ignored");
			}).detach();
			return true;
		}
		if (msg.compare(0, 5, "echo:") == 0)
		{
			writer_(msg);
			return true;
		}
		return true;
	}

	void GetCloseStatus(uint16_t &code, std::string &reason) override
	{
		if (custom_)
		{
			code = code_;
			reason = reason_;
		}
	}

private:
	std::function<void(const std::string &)> writer_;
	WebsocketUpgradeInfo info_;
	bool custom_ = false;
	uint16_t code_ = 0;
	std::string reason_;
};

// A handler written against the original interface: no OnUpgrade, no
// GetCloseStatus. Must keep compiling and closing with 1000.
class LegacyHandler : public IWebsocketHandler
{
public:
	bool Handle(const std::string &msg, bool /*outbound*/) override { return msg != "quit"; }
	void Start() override {}
	void Stop() override {}
};

// Pushes 16 KB frames from its own thread until Stop(). The thread holds only
// the writer (weak reference to the connection) and a shared stop flag, so the
// handler can be destroyed on any thread without joining.
class FloodHandler : public IWebsocketHandler
{
public:
	explicit FloodHandler(std::function<void(const std::string &)> writer)
		: writer_(std::move(writer)), stop_(std::make_shared<std::atomic<bool>>(false))
	{
	}
	~FloodHandler() override { *stop_ = true; }

	bool Handle(const std::string &, bool) override { return true; }
	void Start() override
	{
		auto writer = writer_;
		auto stop = stop_;
		std::thread([writer, stop]() {
			const std::string payload(16 * 1024, 'f');
			while (!*stop)
			{
				writer(payload);
				std::this_thread::sleep_for(std::chrono::milliseconds(1));
			}
		}).detach();
	}
	void Stop() override { *stop_ = true; }

private:
	std::function<void(const std::string &)> writer_;
	std::shared_ptr<std::atomic<bool>> stop_;
};

} // namespace

int main(int argc, char **argv)
{
	if (argc < 3)
	{
		std::fprintf(stderr, "usage: %s <port> <ws_pong_timeout>\n", argv[0]);
		return 2;
	}

	server_settings settings;
	settings.listening_address = "127.0.0.1";
	settings.listening_port = argv[1];
	settings.server_name = "libwebem-ws-close-test/1.0";
	settings.ws_pong_timeout = static_cast<int>(std::strtol(argv[2], nullptr, 10));
	settings.ws_max_frame_size = 4096;
	settings.ws_max_message_size = 8192;
	settings.max_write_queue_bytes = 256 * 1024;

	cWebem server(settings, "./www");

	// CheckAuthentication fails closed when the user table is empty, so
	// register one user. Password is the MD5 of "test".
	server.AddUserPassword(1, "test", "098f6bcd4621d373cade4e832627b4f6", "", "",
			       URIGHTS_ADMIN, 0);

	for (const char *path : { "/ws/test", "/ws/legacy", "/ws/flood" })
	{
		server.RegisterPageCode(
			path, [](WebEmSession &, const request &, reply &) {},
			/*bypassAuthentication=*/true);
	}

	server.RegisterWebsocketEndpoint(
		"/ws/test",
		[](cWebem *, std::function<void(const std::string &)> text_writer,
		   std::function<void(const std::string &)>, const WebEmSession &) {
			return std::make_shared<TestHandler>(std::move(text_writer));
		});
	server.RegisterWebsocketEndpoint(
		"/ws/legacy",
		[](cWebem *, std::function<void(const std::string &)>,
		   std::function<void(const std::string &)>, const WebEmSession &) {
			return std::make_shared<LegacyHandler>();
		});
	server.RegisterWebsocketEndpoint(
		"/ws/flood",
		[](cWebem *, std::function<void(const std::string &)> text_writer,
		   std::function<void(const std::string &)>, const WebEmSession &) {
			return std::make_shared<FloodHandler>(std::move(text_writer));
		});

	server.RegisterPageCode(
		"/api/ping",
		[](WebEmSession &, const request &, reply &rep) {
			rep.status = reply::ok;
			rep.content = R"({"ok":true})";
			reply::add_header(&rep, "Content-Type", "application/json");
		},
		/*bypassAuthentication=*/true);

	std::printf("READY %s\n", settings.listening_port.c_str());
	std::fflush(stdout);

	server.Run();
	return 0;
}
