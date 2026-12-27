//
// test_auth_bypass_server.cpp
// ~~~~~~~~~~~~~~~~~~~~~~~~~~~
//
// Server used by test_auth_bypass.py to prove that the authentication bypass
// whitelist for API commands is decided on the SAME parsed parameter set the
// page handler dispatches on.
//
// CheckAuthByPass used to locate the command by searching the raw URI for
// "?param=" / "&param=", while the page handler tokenised the query string into
// request::parameters and dispatched on request::findValue("param"). The two
// disagreed whenever the substring "?param=<whitelisted>" appeared INSIDE the
// value of another parameter:
//
//   /json.htm?foo=?param=logincheck&type=command&param=getsettings
//
// The raw search saw "logincheck" (whitelisted, bypass granted); the tokeniser
// handed the handler param=getsettings, which then ran without authentication.
//
//   test_auth_bypass_server <port>
//
// The server mirrors the Domoticz shape: a single protected page "/json.htm"
// (RegisterPageCode without bypass) whose handler echoes the "type" and "param"
// values it dispatched on plus the resolved session user, and a whitelisted
// command "logincheck" (RegisterWhitelistCommandsString) that may be called
// without credentials. Plain Basic auth is enabled so the driver can also show
// that a properly authenticated caller still reaches non-whitelisted commands.
//
// The same server also has what a session needs, for the checks on who may use
// or end one: "logincheck" with user=admin logs in, sessions are kept in a
// store, "/do.webem" is an action, and everything the library logs, debug
// lines included, is printed for the driver to search. Options after the port:
//
//   nomultipart  parse_multipart_when_not_signed_in off
//   trusted      127.0.0.1 is a trusted network
//   basic        AUTH_BASIC, which asks for credentials with WWW-Authenticate
//   cors         http://app.example is an allowed CORS origin
//   maxbody=N    max_request_body_size
//   inflight=N   max_body_bytes_in_flight
//   cert=F key=F listen with TLS
//
// Pages for the drivers only, free for everybody: "/test/session" makes a
// session of the user "viewer" with a given id and token (with "stored" only in
// the store, as after a restart of the server), "/test/expires" sets
// how many seconds the session in memory is still valid, "/test/exists" tells
// whether a session is there, and "/test/stop" stops the server.
//
// test_refused_body.py uses this server too.
//
// Prints "READY <port>" once listening.
//
#include <libwebem/cWebem.h>
#include <libwebem/IWebsocketHandler.h>
#include <libwebem/webem_utils.h>

#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

using namespace http::server;

namespace {

const char *kWebRoot = "./www_auth_bypass";

class PrintLogger : public IWebServerLogger
{
public:
	void Log(LogLevel level, const char *fmt, ...) override
	{
		va_list args;
		va_start(args, fmt);
		Print((level == LogLevel::Debug) ? "DEBUG" : "LOG", fmt, args);
		va_end(args);
	}
	void Debug(DebugCategory, const char *fmt, ...) override
	{
		va_list args;
		va_start(args, fmt);
		Print("DEBUG", fmt, args);
		va_end(args);
	}

	bool IsAccessLogEnabled() override { return true; }
	void AccessLog(const char *fmt, ...) override
	{
		va_list args;
		va_start(args, fmt);
		Print("ACCESS", fmt, args);
		va_end(args);
	}

private:
	void Print(const char *kind, const char *fmt, va_list args)
	{
		char text[4096];
		std::vsnprintf(text, sizeof(text), fmt, args);
		std::lock_guard<std::mutex> lock(m_mutex);
		std::printf("%s %s\n", kind, text);
		std::fflush(stdout);
	}
	std::mutex m_mutex;
};

class MemorySessionStore : public session_store
{
public:
	WebEmStoredSession GetSession(const std::string &sessionId) override
	{
		std::lock_guard<std::mutex> lock(m_mutex);
		auto it = m_sessions.find(sessionId);
		return (it != m_sessions.end()) ? it->second : WebEmStoredSession{};
	}
	void StoreSession(const WebEmStoredSession &session) override
	{
		std::lock_guard<std::mutex> lock(m_mutex);
		m_sessions[session.id] = session;
	}
	void RenewSessionExpiration(const std::string &sessionId, time_t expires) override
	{
		std::lock_guard<std::mutex> lock(m_mutex);
		auto it = m_sessions.find(sessionId);
		if (it != m_sessions.end())
			it->second.expires = expires;
	}
	void RemoveSession(const std::string &sessionId) override
	{
		std::lock_guard<std::mutex> lock(m_mutex);
		m_sessions.erase(sessionId);
	}
	void CleanSessions() override {}

private:
	std::mutex m_mutex;
	std::map<std::string, WebEmStoredSession> m_sessions;
};

class IdleWsHandler : public IWebsocketHandler
{
public:
	bool Handle(const std::string &, bool) override { return true; }
	void Start() override {}
	void Stop() override {}
};

void write_file(const std::string &name, const std::string &content)
{
	std::ofstream f(std::string(kWebRoot) + "/" + name, std::ios::binary | std::ios::trunc);
	f << content;
}

} // namespace

int main(int argc, char **argv)
{
	if (argc < 2)
	{
		std::fprintf(stderr, "usage: %s <port>\n", argv[0]);
		return 2;
	}

	std::string cert, key;
	for (int i = 2; i < argc; i++)
	{
		if (std::strncmp(argv[i], "cert=", 5) == 0)
			cert = argv[i] + 5;
		else if (std::strncmp(argv[i], "key=", 4) == 0)
			key = argv[i] + 4;
	}
	auto pSettings = std::make_unique<server_settings>();
#ifdef WWW_ENABLE_SSL
	if (!cert.empty())
	{
		auto pTls = std::make_unique<ssl_server_settings>();
		pTls->cert_file_path = cert;
		pTls->certificate_chain_file_path = cert;
		pTls->private_key_file_path = key;
		pTls->redirect_plain_http = true;
		pSettings = std::move(pTls);
	}
#endif
	server_settings &settings = *pSettings;
	settings.listening_address = "127.0.0.1";
	settings.listening_port = argv[1];
	settings.server_name = "libwebem-auth-bypass-test/1.0";
	bool trusted = false;
	bool basic = false;
	for (int i = 2; i < argc; i++)
	{
		if (std::strcmp(argv[i], "nomultipart") == 0)
			settings.parse_multipart_when_not_signed_in = false;
		else if (std::strcmp(argv[i], "trusted") == 0)
			trusted = true;
		else if (std::strcmp(argv[i], "basic") == 0)
			basic = true;
		else if (std::strcmp(argv[i], "cors") == 0)
			settings.allowed_cors_origins.push_back("http://app.example");
		else if (std::strncmp(argv[i], "maxbody=", 8) == 0)
			settings.max_request_body_size = std::strtoul(argv[i] + 8, nullptr, 10);
		else if (std::strncmp(argv[i], "inflight=", 9) == 0)
			settings.max_body_bytes_in_flight = std::strtoul(argv[i] + 9, nullptr, 10);
	}

	std::filesystem::create_directories(kWebRoot);
	write_file("index.html", "index page");
	write_file("console.js", "console script");

	MemorySessionStore store;
	cWebem server(settings, kWebRoot, std::make_shared<PrintLogger>());
	server.SetSessionStore(&store);
	server.SetWebTheme("dark");
	if (trusted)
		server.AddTrustedNetworks("127.0.0.1/32");
	if (basic)
		server.SetAuthenticationMethod(AUTH_BASIC);

	// No trusted network unless asked for: every request is judged on its own credentials, so an
	// unauthenticated request can only reach a page through the bypass whitelist.

	// Password is the MD5 of "test", the form AddUserPassword expects.
	server.AddUserPassword(1, "admin", "098f6bcd4621d373cade4e832627b4f6", "", "", URIGHTS_ADMIN, 0);

	server.AddUserPassword(2, "viewer", "098f6bcd4621d373cade4e832627b4f6", "", "", URIGHTS_VIEWER, 0);

	// Basic auth over plain HTTP is normally refused; allow it here so the driver
	// can send "Authorization: Basic" without setting up TLS.
	server.SetAllowPlainBasicAuth(true);

	// The Domoticz API page. Deliberately NOT bypassAuthentication: only the
	// command whitelist below may let an unauthenticated request through.
	server.RegisterPageCode(
		"/json.htm",
		[](WebEmSession &session, const request &req, reply &rep) {
			// Echo exactly what a real dispatcher would act on: findValue() over
			// the parsed parameter set. If the bypass decision and this dispatch
			// ever disagree, the driver sees a non-whitelisted "param" served
			// with an empty user.
			// "logincheck" with a user logs in, as an application does after
			// checking the password; the library then issues the cookie.
			if ((request::findValue(&req, "param") == "logincheck") && (request::findValue(&req, "user") == "admin"))
			{
				session.username = "admin";
				session.rights = URIGHTS_ADMIN;
			}
			rep.status = reply::ok;
			rep.content = std::string("{\"type\":\"") + request::findValue(&req, "type") +
				      "\",\"param\":\"" + request::findValue(&req, "param") +
				      "\",\"field\":\"" + std::to_string(request::findValue(&req, "field").size()) +
				      "\",\"user\":\"" + session.username + "\"}";
			if (request::hasValue(&req, "image"))
				reply::add_header_attachment(&rep, "snapshot.jpg");
			else
				reply::add_header(&rep, "Content-Type", "application/json");
		},
		/*bypassAuthentication=*/false);

	// The one command an unauthenticated caller may run.
	server.RegisterWhitelistCommandsString("logincheck");

	server.RegisterActionCode("do", [](WebEmSession &, const request &, std::string &uri) {
		uri = "action done";
	});

	server.RegisterWebsocketEndpoint(
		"/ws",
		[](cWebem *, std::function<void(const std::string &)>, std::function<void(const std::string &)>,
		   const WebEmSession &) { return std::make_shared<IdleWsHandler>(); },
		"");

	server.RegisterPageCode(
		"/test/session",
		[&](WebEmSession &, const request &req, reply &rep) {
			WebEmSession session;
			session.id = request::findValue(&req, "sid");
			session.auth_token = request::findValue(&req, "tok");
			session.username = "viewer";
			session.rights = URIGHTS_VIEWER;
			session.expires = std::time(nullptr) + 600;
			WebEmStoredSession stored{};
			stored.id = session.id;
			stored.auth_token = utils::GenerateSHA256Hash(session.auth_token);
			stored.username = session.username;
			stored.expires = session.expires;
			store.StoreSession(stored);
			if (!request::hasValue(&req, "stored"))
				server.AddSession(session);
			rep.status = reply::ok;
			rep.content = "made";
		},
		/*bypassAuthentication=*/true);
	server.RegisterPageCode(
		"/test/expires",
		[&](WebEmSession &, const request &req, reply &rep) {
			WebEmSession session;
			const bool found = server.GetSession(request::findValue(&req, "sid"), session);
			if (found)
			{
				session.expires = std::time(nullptr) + std::atoi(request::findValue(&req, "in").c_str());
				server.AddSession(session);
			}
			rep.status = reply::ok;
			rep.content = found ? "set" : "gone";
		},
		/*bypassAuthentication=*/true);
	server.RegisterPageCode(
		"/test/exists",
		[&](WebEmSession &, const request &req, reply &rep) {
			WebEmSession session;
			const std::string id = request::findValue(&req, "sid");
			rep.status = reply::ok;
			rep.content = std::string(server.GetSession(id, session) ? "memory " : "") + (store.GetSession(id).id.empty() ? "" : "store");
		},
		/*bypassAuthentication=*/true);
	std::thread stopper;
	server.RegisterPageCode(
		"/test/stop",
		[&](WebEmSession &, const request &, reply &rep) {
			if (!stopper.joinable())
				stopper = std::thread([&server]() { server.Stop(); });
			rep.status = reply::ok;
		},
		/*bypassAuthentication=*/true);

	std::printf("READY %s\n", settings.listening_port.c_str());
	std::fflush(stdout);

	server.Run();
	if (stopper.joinable())
		stopper.join();
	return 0;
}
