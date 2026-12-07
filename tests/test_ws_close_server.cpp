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
//   /ws/count    CountingHandler: counts Start/Stop/destruction per handler
//   /ws/slowstop CountingHandler whose Stop() takes 600 ms
//   /ws/stopinstop CountingHandler whose Stop() waits 300 ms and then shuts
//                the server down itself, on the cleanup thread
//   /ws/stopsrv  CountingHandler whose creation also shuts the server down,
//                so the shutdown reaches the connection before its 101
//                response is written
//   /sse/stopsrv the same for an SSE stream (CountingSseHandler), before the
//                SSE headers are written
//   /api/shutdown shut the server down
//   /api/stats   the counters as text
// After a shutdown the process prints FINAL counters and exits.
//
// Usage: test_ws_close_server <port> <ws_pong_timeout> [<shutdown wait ms>]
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

// Lifecycle counters for the counting handlers. Every handler a factory
// creates must get exactly one Stop() and must never be destroyed without one.
std::atomic<int> g_created{ 0 };
std::atomic<int> g_started{ 0 };
std::atomic<int> g_stopped{ 0 };
std::atomic<int> g_stopped_twice{ 0 };
std::atomic<int> g_stopped_unstarted{ 0 };
std::atomic<int> g_stopped_after_shutdown{ 0 };
std::atomic<int> g_destroyed{ 0 };
std::atomic<int> g_destroyed_unstopped{ 0 };

cWebem *g_server = nullptr;
std::thread g_stopper;
std::atomic<bool> g_shutdown_begun{ false };
// Set right after cWebem::Stop() returns: a Stop() that comes later did not
// come from the shutdown itself (only from a destructor fallback).
std::atomic<bool> g_shutdown_returned{ false };
int g_shutdown_wait_ms = 300;

// Shut the server down from another thread. With wait set, called on the io
// thread: wait until the shutdown has been asked for and has had time to post
// its stop task, so that task runs on the io thread before anything the
// caller posts afterwards (the 101 or SSE header task). The test checks that
// the window was really hit (the client got no 101 or headers).
void StartShutdown(bool wait)
{
	if (g_stopper.joinable())
		return;
	g_stopper = std::thread([]() {
		g_shutdown_begun = true;
		g_server->Stop();
		g_shutdown_returned = true;
	});
	if (!wait)
		return;
	while (!g_shutdown_begun)
		std::this_thread::sleep_for(std::chrono::milliseconds(1));
	std::this_thread::sleep_for(std::chrono::milliseconds(g_shutdown_wait_ms));
}

// Shared by the WebSocket and SSE counting handlers.
class LifeCounter
{
public:
	LifeCounter() { ++g_created; }
	~LifeCounter()
	{
		++g_destroyed;
		if (stops_ == 0)
			++g_destroyed_unstopped;
	}
	void OnStart()
	{
		started_ = true;
		++g_started;
	}
	void OnStop()
	{
		if (++stops_ == 1)
			++g_stopped;
		else
			++g_stopped_twice;
		if (!started_)
			++g_stopped_unstarted;
		if (g_shutdown_returned)
			++g_stopped_after_shutdown;
	}
	bool Stopped() const { return stops_ > 0; }

private:
	std::atomic<int> stops_{ 0 };
	std::atomic<bool> started_{ false };
};

class CountingHandler : public IWebsocketHandler
{
public:
	explicit CountingHandler(int stop_delay_ms = 0, bool stop_server = false)
		: stop_delay_ms_(stop_delay_ms), stop_server_(stop_server) {}
	bool Handle(const std::string &msg, bool) override { return msg != "quit"; }
	void Start() override { life_.OnStart(); }
	void Stop() override
	{
		if (stop_delay_ms_ > 0)
			std::this_thread::sleep_for(std::chrono::milliseconds(stop_delay_ms_));
		life_.OnStop();
		if (stop_server_)
		{
			// cWebem::Stop() from a handler's Stop(), on the cleanup thread.
			g_shutdown_begun = true;
			g_server->Stop();
			g_shutdown_returned = true;
		}
	}

private:
	int stop_delay_ms_;
	bool stop_server_;
	LifeCounter life_;
};

class CountingSseHandler : public ISseHandler
{
public:
	void Start() override { life_.OnStart(); }
	void Stop() override { life_.OnStop(); }
	bool IsAlive() const override { return !life_.Stopped(); }

private:
	LifeCounter life_;
};

std::string Counters()
{
	return "created=" + std::to_string(g_created) + " started=" + std::to_string(g_started) +
	       " stopped=" + std::to_string(g_stopped) + " stopped_twice=" + std::to_string(g_stopped_twice) +
	       " stopped_unstarted=" + std::to_string(g_stopped_unstarted) +
	       " stopped_after_shutdown=" + std::to_string(g_stopped_after_shutdown) +
	       " destroyed=" + std::to_string(g_destroyed) +
	       " destroyed_unstopped=" + std::to_string(g_destroyed_unstopped);
}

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
	if (argc > 3)
		g_shutdown_wait_ms = static_cast<int>(std::strtol(argv[3], nullptr, 10));

	// The server lives in this block, so it is destroyed before the FINAL
	// counters are printed below.
	{
	auto server_owner = std::make_unique<cWebem>(settings, "./www");
	cWebem &server = *server_owner;
	g_server = &server;

	// CheckAuthentication fails closed when the user table is empty, so
	// register one user. Password is the MD5 of "test".
	server.AddUserPassword(1, "test", "098f6bcd4621d373cade4e832627b4f6", "", "",
			       URIGHTS_ADMIN, 0);

	for (const char *path : { "/ws/test", "/ws/legacy", "/ws/flood", "/ws/count", "/ws/slowstop", "/ws/stopinstop", "/ws/stopsrv" })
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

	server.RegisterWebsocketEndpoint(
		"/ws/count",
		[](cWebem *, std::function<void(const std::string &)>,
		   std::function<void(const std::string &)>, const WebEmSession &) {
			return std::make_shared<CountingHandler>();
		});
	server.RegisterWebsocketEndpoint(
		"/ws/stopsrv",
		[](cWebem *, std::function<void(const std::string &)>,
		   std::function<void(const std::string &)>, const WebEmSession &) {
			// Runs on the io thread, inside the read handler that answers the
			// upgrade, before the strand task that writes the 101 is posted.
			StartShutdown(true);
			return std::make_shared<CountingHandler>();
		});
	server.RegisterWebsocketEndpoint(
		"/ws/slowstop",
		[](cWebem *, std::function<void(const std::string &)>,
		   std::function<void(const std::string &)>, const WebEmSession &) {
			return std::make_shared<CountingHandler>(600);
		});
	server.RegisterWebsocketEndpoint(
		"/ws/stopinstop",
		[](cWebem *, std::function<void(const std::string &)>,
		   std::function<void(const std::string &)>, const WebEmSession &) {
			return std::make_shared<CountingHandler>(300, true);
		});

	// The page code runs on the io thread before the strand task that writes
	// the SSE headers is posted.
	server.RegisterPageCode(
		"/sse/stopsrv",
		[](WebEmSession &session, const request &, reply &rep) {
			rep.status = reply::sse_stream;
			rep.sse_session = session;
			StartShutdown(true);
		},
		/*bypassAuthentication=*/true);
	server.RegisterSseEndpoint(
		"/sse/stopsrv",
		[](std::function<void(const std::string &)>, const WebEmSession &, const std::string &) {
			return std::make_shared<CountingSseHandler>();
		});
	server.RegisterPageCode(
		"/api/shutdown",
		[](WebEmSession &, const request &, reply &rep) {
			StartShutdown(false);
			rep.status = reply::ok;
			rep.content = "bye";
		},
		/*bypassAuthentication=*/true);
	server.RegisterPageCode(
		"/api/stats",
		[](WebEmSession &, const request &, reply &rep) {
			rep.status = reply::ok;
			rep.content = Counters();
			reply::add_header(&rep, "Content-Type", "text/plain");
		},
		/*bypassAuthentication=*/true);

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
	if (g_stopper.joinable())
		g_stopper.join();
	}
	// The server and everything it still held are gone now.
	std::printf("FINAL %s\n", Counters().c_str());
	std::fflush(stdout);
	return 0;
}
