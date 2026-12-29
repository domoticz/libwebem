//
// test_input_handling.cpp
// ~~~~~~~~~~~~~~~~~~~~~~~
//
// In-process checks of input that is unusual, damaged or very large:
//
//   - WebSocket control frames between the fragments of a message, and
//     fragment sequences RFC 6455 section 5.4 does not allow
//   - form decoding: the same results as the original character-by-character
//     code, in linear time
//   - trusted network entries that are not valid are ignored and logged,
//     never widened
//   - form action paths without an action code
//
#include <libwebem/cWebem.h>
#include <libwebem/Websockets.h>
#include <libwebem/request.h>
#include <libwebem/request_handler.h>

#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <iomanip>
#include <map>
#include <memory>
#include <random>
#include <sstream>
#include <string>
#include <vector>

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

using namespace http::server;

namespace {

unsigned short free_tcp_port()
{
	boost::asio::io_context io;
	boost::asio::ip::tcp::acceptor acceptor(io, boost::asio::ip::tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
	return acceptor.local_endpoint().port();
}

class CaptureLogger : public IWebServerLogger
{
public:
	std::vector<std::string> lines;
	void Log(LogLevel, const char *fmt, ...) override
	{
		va_list args;
		va_start(args, fmt);
		Add(fmt, args);
		va_end(args);
	}
	void Debug(DebugCategory, const char *fmt, ...) override
	{
		va_list args;
		va_start(args, fmt);
		Add(fmt, args);
		va_end(args);
	}
	int Count(const std::string &text) const
	{
		int n = 0;
		for (const auto &line : lines)
			if (line.find(text) != std::string::npos)
				n++;
		return n;
	}

private:
	void Add(const char *fmt, va_list args)
	{
		char buffer[1024];
		std::vsnprintf(buffer, sizeof(buffer), fmt, args);
		lines.emplace_back(buffer);
	}
};

class CaptureHandler : public IWebsocketHandler
{
public:
	std::vector<std::string> received;
	bool Handle(const std::string &packet_data, bool outbound) override
	{
		if (!outbound)
			received.push_back(packet_data);
		return true;
	}
	void Start() override {}
	void Stop() override {}
};

/// A masked client frame with a payload of less than 126 bytes.
std::string client_frame(uint8_t opcode, const std::string &payload, bool fin)
{
	static const uint8_t mask_key[4] = { 0x12, 0x34, 0x56, 0x78 };
	std::string out;
	out += static_cast<char>((fin ? 0x80 : 0x00) | opcode);
	out += static_cast<char>(0x80 | payload.size());
	for (uint8_t k : mask_key)
		out += static_cast<char>(k);
	for (size_t i = 0; i < payload.size(); i++)
		out += static_cast<char>(static_cast<uint8_t>(payload[i]) ^ mask_key[i % 4]);
	return out;
}

/// One websocket parser with everything it hands out.
struct Socket
{
	std::shared_ptr<CaptureHandler> handler = std::make_shared<CaptureHandler>();
	std::vector<std::string> written;
	std::vector<uint16_t> closed;
	CWebsocket ws;
	bool keep_alive = true;

	Socket()
		: ws([this](const std::string &data) { written.push_back(data); }, [this](const std::string &data) { written.push_back(data); })
	{
		ws.SetHandler(handler);
		ws.SetCloseWriter([this](const std::string &payload) {
			if (payload.size() >= 2)
				closed.push_back(static_cast<uint16_t>((static_cast<uint8_t>(payload[0]) << 8) | static_cast<uint8_t>(payload[1])));
		});
	}

	/// True when the frame was taken in and the connection stays open.
	bool feed(uint8_t opcode, const std::string &payload, bool fin)
	{
		const std::string frame = client_frame(opcode, payload, fin);
		size_t consumed = 0;
		ws.parse(reinterpret_cast<const uint8_t *>(frame.data()), frame.size(), consumed, keep_alive);
		return keep_alive && (consumed == frame.size());
	}
};

constexpr uint8_t op_continuation = 0x0;
constexpr uint8_t op_text = 0x1;
constexpr uint8_t op_close = 0x8;
constexpr uint8_t op_ping = 0x9;
constexpr uint8_t op_pong = 0xA;

} // namespace

static void test_control_frames_between_fragments()
{
	{
		Socket s;
		CHECK(s.feed(op_text, "one ", false));
		CHECK(s.feed(op_ping, "beat", true));
		CHECK(s.feed(op_continuation, "two ", false));
		CHECK(s.feed(op_pong, "PONG", true));
		CHECK(s.feed(op_continuation, "three", true));
		CHECK(s.handler->received.size() == 1);
		CHECK(!s.handler->received.empty() && (s.handler->received[0] == "one two three"));
		// The ping is answered with its own payload only
		bool bPong = false;
		for (const auto &frame : s.written)
			if (frame == std::string("\x8A\x04" "beat", 6))
				bPong = true;
		CHECK(bPong);
		// The parser is ready for the next message
		CHECK(s.feed(op_text, "next", true));
		CHECK(s.handler->received.size() == 2);
		CHECK(s.handler->received.back() == "next");
	}
	// A close between fragments ends the connection, the unfinished message is dropped
	{
		Socket s;
		CHECK(s.feed(op_text, "unfinished", false));
		CHECK(!s.feed(op_close, std::string("\x03\xE8", 2), true));
		CHECK(s.handler->received.empty());
	}
}

static void test_invalid_fragment_sequences()
{
	// A continuation without a message to continue
	{
		Socket s;
		CHECK(!s.feed(op_continuation, "lost", true));
		CHECK(!s.keep_alive);
		CHECK(s.handler->received.empty());
		CHECK((s.closed.size() == 1) && (s.closed[0] == 1002));
	}
	// The same after a message that was completed
	{
		Socket s;
		CHECK(s.feed(op_text, "a", false));
		CHECK(s.feed(op_continuation, "b", true));
		CHECK(!s.feed(op_continuation, "c", true));
		CHECK(s.handler->received.size() == 1);
		CHECK((s.closed.size() == 1) && (s.closed[0] == 1002));
	}
	// A new message while another one is still open
	{
		Socket s;
		CHECK(s.feed(op_text, "first", false));
		CHECK(!s.feed(op_text, "second", true));
		CHECK(!s.keep_alive);
		CHECK(s.handler->received.empty());
		CHECK((s.closed.size() == 1) && (s.closed[0] == 1002));
	}
	// A message whose first fragment is empty is still an open message
	{
		Socket s;
		CHECK(s.feed(op_text, "", false));
		CHECK(s.feed(op_continuation, "late", true));
		CHECK((s.handler->received.size() == 1) && (s.handler->received[0] == "late"));
	}
}

/// url_decode as it was before it was made faster: the reference for equality.
static bool reference_url_decode(const std::string &in, std::string &out)
{
	out.clear();
	out.reserve(in.size());
	for (std::size_t i = 0; i < in.size(); ++i)
	{
		if (in[i] == '%')
		{
			if (i + 3 <= in.size())
			{
				int value;
				std::istringstream is(in.substr(i + 1, 2));
				if (is >> std::hex >> value)
				{
					out += static_cast<char>(value);
					i += 2;
				}
				else
					return false;
			}
			else
				return false;
		}
		else if (in[i] == '+')
			out += ' ';
		else
			out += in[i];
	}
	return true;
}

static void test_url_decode_equality()
{
	int mismatches = 0;
	std::string a;
	std::string b;
	// Every pair of characters behind a '%'
	for (int h = 0; h < 256; h++)
	{
		for (int l = 0; l < 256; l++)
		{
			std::string in = "x%";
			in += static_cast<char>(h);
			in += static_cast<char>(l);
			in += "y";
			const bool ra = request_handler::url_decode(in, a);
			const bool rb = reference_url_decode(in, b);
			if ((ra != rb) || (a != b))
				mismatches++;
		}
	}
	CHECK(mismatches == 0);

	// Random text in which the special characters are common
	static const char alphabet[] = "%%%++&=;0129abfgABFGxX- /\\\"";
	std::mt19937 rnd(20260101);
	for (int i = 0; i < 20000; i++)
	{
		std::string in;
		const size_t len = rnd() % 24;
		for (size_t j = 0; j < len; j++)
			in += alphabet[rnd() % (sizeof(alphabet) - 1)];
		const bool ra = request_handler::url_decode(in, a);
		const bool rb = reference_url_decode(in, b);
		if ((ra != rb) || (a != b))
			mismatches++;
	}
	CHECK(mismatches == 0);

	CHECK(!request_handler::url_decode("abc%", a));
	CHECK(!request_handler::url_decode("abc%4", a));
	CHECK(request_handler::url_decode("%c3%A9", a));
	CHECK(a == "\xc3\xa9");
}

static void test_large_form_values()
{
	typedef std::chrono::steady_clock clock;
	const size_t size = 8 * 1024 * 1024;
	std::multimap<std::string, std::string> parameters;

	// With a search from the start for every '+' this takes hours
	const auto start = clock::now();
	cWebem::ParseUrlEncodedParameters("text=" + std::string(size, '+') + "&other=1+2", parameters);
	CHECK(parameters.count("text") == 1);
	CHECK(parameters.find("text")->second == std::string(size, ' '));
	CHECK(parameters.count("other") == 1);
	CHECK(parameters.find("other")->second == "1 2");

	std::string encoded;
	encoded.reserve(size);
	while (encoded.size() + 3 <= size)
		encoded += "%2B";
	std::string decoded;
	CHECK(request_handler::url_decode(encoded, decoded));
	CHECK(decoded == std::string(encoded.size() / 3, '+'));
	CHECK(clock::now() - start < std::chrono::seconds(30));
}

static void test_trusted_networks()
{
	server_settings settings;
	settings.listening_address = "127.0.0.1";
	settings.listening_port = std::to_string(free_tcp_port());
	auto logger = std::make_shared<CaptureLogger>();
	cWebem web(settings, "./www", logger);

	auto add = [&](const std::string &network) {
		web.ClearTrustedNetworks();
		logger->lines.clear();
		web.AddTrustedNetworks(network);
	};
	const std::string outside = "8.8.8.8";
	const std::string outside6 = "2001:db8:ffff::1";

	// Entries that must not trust anyone, and must be reported
	for (const char *network : {
		"192.168.1.0/256", "192.168.1.0/512", "192.168.1.0/33", "192.168.1.0/-1",
		"192.168.1.0/4294967296", "192.168.1.0/99999999999999999999",
		"192.168.1.0/abc", "192.168.1.0/24abc", "192.168.1.0/", "/24", "/", "192.168.1/24", "300.1.1.1/8",
		"fe80::/129", "fe80::/256", "fe80::/384", "fe80::/x", "fe80::/-1", "zz::/64",
		"1.2.3.4.*", "1.2.3.4.5.6.7.8.9.10.11.12.13.14.15.16.17.18.19.20.*",
		"1:2:3:4:5:6:7:8:*", "1:2:3:4:5:6:7:8:9:a:b:c:d:e:f:10:11:12:13:*",
		"300.*", "x.*" })
	{
		add(network);
		const bool bEmpty = web.m_localnetworks.empty();
		CHECK(bEmpty);
		CHECK(!web.IsHostInTrustedNetworks(outside));
		CHECK(!web.IsHostInTrustedNetworks(outside6));
		const bool bLogged = (logger->Count("is ignored") == 1);
		CHECK(bLogged);
		if (!bEmpty || !bLogged)
			std::printf("      entry: %s\n", network);
	}
	// 256 parts used to be counted as 0
	{
		std::string many;
		for (int i = 0; i < 256; i++)
			many += "1.";
		add(many + "*");
		CHECK(web.m_localnetworks.empty());
	}

	// Entries that keep working as they did
	add("192.168.1.0/24");
	CHECK(web.m_localnetworks.size() == 1);
	CHECK(logger->Count("is ignored") == 0);
	CHECK(web.IsHostInTrustedNetworks("192.168.1.77"));
	CHECK(!web.IsHostInTrustedNetworks("192.168.2.77"));
	CHECK(!web.IsHostInTrustedNetworks(outside));

	add("192.168.1.10/32");
	CHECK(web.IsHostInTrustedNetworks("192.168.1.10"));
	CHECK(!web.IsHostInTrustedNetworks("192.168.1.11"));

	add("10.0.0.0/8 ");
	CHECK(web.IsHostInTrustedNetworks("10.200.3.4"));
	CHECK(!web.IsHostInTrustedNetworks("11.0.0.1"));

	add("192.168.*.*");
	CHECK(web.IsHostInTrustedNetworks("192.168.44.5"));
	CHECK(!web.IsHostInTrustedNetworks("192.169.44.5"));

	add("192.168.0.*");
	CHECK(web.IsHostInTrustedNetworks("192.168.0.5"));
	CHECK(!web.IsHostInTrustedNetworks("192.168.1.5"));

	add("192.168.0.5");
	CHECK(web.IsHostInTrustedNetworks("192.168.0.5"));
	CHECK(!web.IsHostInTrustedNetworks("192.168.0.6"));

	// An explicit "everything" stays possible: it is what the user typed
	add("0.0.0.0/0");
	CHECK(web.m_localnetworks.size() == 1);
	CHECK(web.IsHostInTrustedNetworks(outside));

	add("fd00::/8");
	CHECK(web.IsHostInTrustedNetworks("fd12:3456::1"));
	CHECK(!web.IsHostInTrustedNetworks(outside6));

	add("::1");
	CHECK(web.IsHostInTrustedNetworks("::1"));
	CHECK(!web.IsHostInTrustedNetworks("::2"));

	add("::");
	CHECK(web.m_localnetworks.size() == 1);
	CHECK(logger->Count("is ignored") == 0);

	// One wrong entry does not affect the others
	web.ClearTrustedNetworks();
	web.AddTrustedNetworks("192.168.1.0/24");
	web.AddTrustedNetworks("192.168.2.0/256");
	web.AddTrustedNetworks("192.168.3.0/24");
	CHECK(web.m_localnetworks.size() == 2);
	CHECK(web.IsHostInTrustedNetworks("192.168.3.1"));
	CHECK(!web.IsHostInTrustedNetworks("192.168.2.1"));
}

static void test_action_paths()
{
	server_settings settings;
	settings.listening_address = "127.0.0.1";
	settings.listening_port = std::to_string(free_tcp_port());
	cWebem web(settings, "./www");
	int calls = 0;
	web.RegisterActionCode("save", [&calls](WebEmSession &, const request &, std::string &redirect) {
		calls++;
		redirect = "/done.html";
	});

	auto post = [&web](const std::string &uri) {
		request req;
		req.method = "POST";
		req.uri = uri;
		req.http_version_major = 1;
		req.http_version_minor = 1;
		req.content = "a=1";
		req.headers.push_back({ "Content-Type", "application/x-www-form-urlencoded" });
		WebEmSession session;
		bool threw = false;
		try
		{
			web.CheckForAction(session, req);
		}
		catch (...)
		{
			threw = true;
		}
		return threw;
	};

	CHECK(!post("/save.webem"));
	CHECK(calls == 1);
	CHECK(!post("/save.webem?x=1"));
	CHECK(calls == 2);

	for (const char *uri : { "?.webem", "/?.webem", "/?x=.webem", ".webem", "/.webem", "/other.webem",
				 "", "/", "/page.html?next=/save.webem" })
		CHECK(!post(uri));
	CHECK(calls == 2);
}

int main()
{
	test_control_frames_between_fragments();
	test_invalid_fragment_sequences();
	test_url_decode_equality();
	test_large_form_values();
	test_trusted_networks();
	test_action_paths();

	std::printf("%d checks, %d failure(s)\n", g_checks, g_failures);
	return (g_failures == 0) ? 0 : 1;
}
