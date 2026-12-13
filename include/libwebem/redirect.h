// libwebem - Lightweight C++17 HTTP/WebSocket server library
// SPDX-License-Identifier: BSD-3-Clause
//
// redirect.h
// ~~~~~~~~~~
//
// The pure part of ssl_server_settings::redirect_plain_http: a TLS listener
// that receives a plain HTTP request on its port answers it with a redirect
// to the same path over https and closes the connection.
//
// Everything here works on bytes only (no sockets, no Asio), so it can be
// unit tested on its own. connection.cpp does the I/O: it peeks the first
// byte (ClassifyFirstByte), reads the plain request head up to
// kMaxPlainRequestHead bytes (FindRequestHeadEnd) and writes what
// BuildHttpsRedirect returns.
//
// The input is untrusted and arrives before any authentication, so the
// parser is strict and small: a request line in origin-form only, a
// whitelist of characters for the target and the Host, no header is copied
// into the response except a Host that passes the whitelist (and the
// allowed_hosts list when one is configured). The port in the Location is
// the one in that Host (what the client used, which differs from the local
// port behind a port mapping) or else the port the client connected to.
#pragma once
#ifndef WEBEM_REDIRECT_H
#define WEBEM_REDIRECT_H

#include <cstddef>
#include <string>
#include <vector>

namespace http {
namespace server {
namespace https_redirect {

	/// What the first byte of a connection on a TLS port says it is.
	enum class FirstByteKind {
		Tls,       ///< 0x16, a TLS handshake record (ClientHello)
		PlainHttp, ///< an ASCII letter, the start of an HTTP method
		Other      ///< anything else: close without an answer
	};

	inline FirstByteKind ClassifyFirstByte(unsigned char b)
	{
		if (b == 0x16)
			return FirstByteKind::Tls;
		if ((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z'))
			return FirstByteKind::PlainHttp;
		return FirstByteKind::Other;
	}

	/// Most bytes of a plain request head that are read before answering.
	/// A head that does not end within this many bytes gets a 400.
	constexpr std::size_t kMaxPlainRequestHead = 8 * 1024;
	/// Longest request target that is redirected.
	constexpr std::size_t kMaxTargetLength = 2048;
	/// Longest host name (DNS limit 253; 255 leaves room for an IPv6 literal).
	constexpr std::size_t kMaxHostLength = 255;

	/// Offset just past the blank line that ends the request head
	/// ("\r\n\r\n"), or std::string::npos while the head is incomplete.
	/// `from` is where the search starts: a reader that appends data passes
	/// HeadScanStart(size before the append), so every byte is scanned a
	/// bounded number of times however small the segments are.
	inline std::size_t FindRequestHeadEnd(const std::string &data, std::size_t from = 0)
	{
		const std::size_t pos = data.find("\r\n\r\n", from);
		return pos == std::string::npos ? std::string::npos : pos + 4;
	}

	/// Where the next FindRequestHeadEnd call has to start after the data
	/// grew from old_size bytes: 3 bytes back, since a terminator can
	/// straddle the boundary.
	inline std::size_t HeadScanStart(std::size_t old_size)
	{
		return old_size > 3 ? old_size - 3 : 0;
	}

	struct HttpsRedirectResult {
		/// 301 (GET, HEAD), 308 (any other method) or 400 (malformed request)
		int status{ 400 };
		/// The Location sent with a redirect; empty for a 400
		std::string location;
		/// The complete response to write before closing the connection
		std::string response;
	};

	namespace detail {

		inline bool IsAlpha(char c) { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'); }
		inline bool IsDigit(char c) { return c >= '0' && c <= '9'; }
		inline bool IsHex(char c) { return IsDigit(c) || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f'); }

		inline char ToLower(char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; }

		inline bool EqualsNoCase(const std::string &a, const std::string &b)
		{
			if (a.size() != b.size())
				return false;
			for (std::size_t i = 0; i < a.size(); ++i)
				if (ToLower(a[i]) != ToLower(b[i]))
					return false;
			return true;
		}

		/// A character allowed in a redirected request target: visible ASCII
		/// except the characters that are never valid unencoded in a URI and
		/// that some clients would treat specially ('"', '<', '>', '\', '^',
		/// '`', '{', '|', '}') and '#' (a fragment never reaches a server).
		/// Space, CR, LF, other controls, DEL and every byte >= 0x80 are out.
		inline bool IsTargetChar(char c)
		{
			const unsigned char u = static_cast<unsigned char>(c);
			if (u <= 0x20 || u >= 0x7F)
				return false;
			switch (c) {
			case '"': case '<': case '>': case '\\': case '^':
			case '`': case '{': case '|': case '}': case '#':
				return false;
			default:
				return true;
			}
		}

		/// Origin-form target: "/" followed by target characters, every '%'
		/// followed by two hex digits. Percent-encoded bytes are copied as is.
		inline bool IsValidTarget(const std::string &t)
		{
			if (t.empty() || t.size() > kMaxTargetLength || t[0] != '/')
				return false;
			for (std::size_t i = 0; i < t.size(); ++i) {
				if (!IsTargetChar(t[i]))
					return false;
				if (t[i] == '%') {
					if (i + 2 >= t.size() || !IsHex(t[i + 1]) || !IsHex(t[i + 2]))
						return false;
				}
			}
			return true;
		}

		/// An optional ":port" suffix: up to 5 digits. Its numeric value is read by PortSuffixValue.
		inline bool IsValidPortSuffix(const std::string &s)
		{
			if (s.empty())
				return true;
			if (s[0] != ':' || s.size() < 2 || s.size() > 6)
				return false;
			for (std::size_t i = 1; i < s.size(); ++i)
				if (!IsDigit(s[i]))
					return false;
			return true;
		}

		/// The value of a ":port" suffix that IsValidPortSuffix accepted, or 0
		/// when there is none or it is outside 1..65535.
		inline unsigned int PortSuffixValue(const std::string &s)
		{
			if (s.size() < 2)
				return 0;
			unsigned long v = 0;
			for (std::size_t i = 1; i < s.size(); ++i)
				v = v * 10 + static_cast<unsigned long>(s[i] - '0');
			return (v >= 1 && v <= 65535) ? static_cast<unsigned int>(v) : 0;
		}

		/// Splits a Host header value into the host part to use in the
		/// Location (an IPv6 literal keeps its brackets), the bare name to
		/// compare with allowed_hosts (brackets removed) and its port (0 when
		/// absent or outside 1..65535). False when the value fails the
		/// whitelist: then it must not be echoed at all.
		inline bool ParseHost(const std::string &value, std::string &host, std::string &bare, unsigned int &port)
		{
			port = 0;
			if (value.empty() || value.size() > kMaxHostLength)
				return false;
			if (value[0] == '[') {
				const std::size_t close = value.find(']');
				if (close == std::string::npos || close < 3)
					return false;
				const std::string inner = value.substr(1, close - 1);
				bool has_colon = false;
				for (char c : inner) {
					if (c == ':')
						has_colon = true;
					else if (!IsHex(c) && c != '.')
						return false;
				}
				if (!has_colon)
					return false;
				if (!IsValidPortSuffix(value.substr(close + 1)))
					return false;
				port = PortSuffixValue(value.substr(close + 1));
				host = value.substr(0, close + 1);
				bare = inner;
				return true;
			}
			// A name or an IPv4 address, with an optional :port. A second
			// colon means an IPv6 address without brackets, which is invalid
			// in a Host header (browsers never send it).
			const std::size_t colon = value.find(':');
			const std::string name = value.substr(0, colon);
			if (colon != std::string::npos && !IsValidPortSuffix(value.substr(colon)))
				return false;
			if (name.empty() || name[0] == '.' || name[0] == '-' || name.back() == '-')
				return false;
			for (char c : name) {
				if (!IsAlpha(c) && !IsDigit(c) && c != '.' && c != '-' && c != '_')
					return false;
			}
			if (name.find("..") != std::string::npos)
				return false;
			if (colon != std::string::npos)
				port = PortSuffixValue(value.substr(colon));
			host = name;
			bare = name;
			return true;
		}

		/// The local endpoint address the client connected to, in URL form:
		/// an IPv4-mapped IPv6 address (dual-stack listener) becomes plain
		/// IPv4, an IPv6 zone id is dropped, IPv6 gets brackets. Empty when
		/// the address does not look like an address at all.
		inline std::string LocalAddressForUrl(const std::string &address)
		{
			std::string a = address;
			const std::size_t pct = a.find('%');
			if (pct != std::string::npos)
				a.erase(pct);
			if (a.empty() || a.size() > 45)
				return std::string();
			const std::string mapped = "::ffff:";
			if (a.size() > mapped.size() && EqualsNoCase(a.substr(0, mapped.size()), mapped)
				&& a.find(':', mapped.size()) == std::string::npos)
				a.erase(0, mapped.size());
			bool has_colon = false;
			for (char c : a) {
				if (c == ':')
					has_colon = true;
				else if (!IsHex(c) && c != '.')
					return std::string();
			}
			return has_colon ? "[" + a + "]" : a;
		}

		inline std::string BuildResponse(int status, const std::string &location, bool head_only)
		{
			std::string status_line;
			std::string body;
			if (status == 301) {
				status_line = "HTTP/1.1 301 Moved Permanently\r\n";
				body = "This server only accepts HTTPS: " + location + "\r\n";
			} else if (status == 308) {
				status_line = "HTTP/1.1 308 Permanent Redirect\r\n";
				body = "This server only accepts HTTPS: " + location + "\r\n";
			} else {
				status_line = "HTTP/1.1 400 Bad Request\r\n";
				body = "Bad Request\r\n";
			}
			std::string r = status_line;
			if (!location.empty())
				r += "Location: " + location + "\r\n";
			r += "Content-Type: text/plain\r\n";
			r += "X-Content-Type-Options: nosniff\r\n";
			r += "Content-Length: " + std::to_string(body.size()) + "\r\n";
			r += "Connection: close\r\n";
			r += "\r\n";
			if (!head_only)
				r += body;
			return r;
		}

		inline HttpsRedirectResult BadRequest()
		{
			HttpsRedirectResult res;
			res.status = 400;
			res.response = BuildResponse(400, std::string(), false);
			return res;
		}

	} // namespace detail

	/// Build the answer to a plain HTTP request that arrived on a TLS port.
	///
	/// raw            the bytes read so far (at most kMaxPlainRequestHead are
	///                looked at); a head that has not ended there gets a 400
	/// listening_port the port the client connected to, used when the Host
	///                that is used carries no port in 1..65535 (or when the
	///                local address replaces the Host). A Host port is what
	///                the client really used, which differs from the local
	///                port behind a port mapping (Docker, a router forward).
	///                ":port" is left out of the Location only for 443
	/// local_address  the local endpoint address the client connected to,
	///                used when the Host header is absent, fails the
	///                whitelist or is not in allowed_hosts
	/// allowed_hosts  server_settings::allowed_hosts; when not empty, a Host
	///                must match an entry (case-insensitive, port and IPv6
	///                brackets ignored) to be used
	///
	/// The status is 301 for GET and HEAD and 308 for any other method, so a
	/// redirected POST keeps its method and body. A malformed request line, a
	/// header line with a control character, a duplicate Host header or an
	/// over-long head gets a 400. Every response carries Connection: close.
	inline HttpsRedirectResult BuildHttpsRedirect(const std::string &raw, unsigned short listening_port,
		const std::string &local_address, const std::vector<std::string> &allowed_hosts = {})
	{
		using namespace detail;

		const std::string data = raw.substr(0, kMaxPlainRequestHead);
		const std::size_t head_end = FindRequestHeadEnd(data);
		if (head_end == std::string::npos)
			return BadRequest();

		// Split the head into lines; it ends with the empty line before head_end.
		std::vector<std::string> lines;
		std::size_t pos = 0;
		while (pos < head_end - 2) {
			const std::size_t eol = data.find("\r\n", pos);
			lines.push_back(data.substr(pos, eol - pos));
			pos = eol + 2;
		}
		if (lines.empty())
			return BadRequest();

		// Request line: METHOD SP origin-form-target SP HTTP/x.y
		const std::string &request_line = lines[0];
		const std::size_t sp1 = request_line.find(' ');
		if (sp1 == std::string::npos)
			return BadRequest();
		const std::size_t sp2 = request_line.find(' ', sp1 + 1);
		if (sp2 == std::string::npos || request_line.find(' ', sp2 + 1) != std::string::npos)
			return BadRequest();
		const std::string method = request_line.substr(0, sp1);
		const std::string target = request_line.substr(sp1 + 1, sp2 - sp1 - 1);
		const std::string version = request_line.substr(sp2 + 1);
		if (method.empty() || method.size() > 16)
			return BadRequest();
		for (char c : method)
			if (!IsAlpha(c))
				return BadRequest();
		if (version.size() != 8 || version.compare(0, 5, "HTTP/") != 0 || !IsDigit(version[5])
			|| version[6] != '.' || !IsDigit(version[7]))
			return BadRequest();
		if (!IsValidTarget(target))
			return BadRequest();

		// Header lines: no control characters (a bare CR or LF included), a
		// name, a colon. Only Host is used; more than one Host is a 400.
		bool have_host = false;
		std::string host_value;
		for (std::size_t i = 1; i < lines.size(); ++i) {
			const std::string &line = lines[i];
			for (char c : line) {
				const unsigned char u = static_cast<unsigned char>(c);
				if ((u < 0x20 && c != '\t') || u == 0x7F)
					return BadRequest();
			}
			const std::size_t colon = line.find(':');
			if (colon == std::string::npos || colon == 0)
				return BadRequest();
			const std::string name = line.substr(0, colon);
			for (char c : name)
				if (c == ' ' || c == '\t')
					return BadRequest();
			if (!EqualsNoCase(name, "host"))
				continue;
			if (have_host)
				return BadRequest();
			have_host = true;
			std::size_t b = colon + 1;
			std::size_t e = line.size();
			while (b < e && (line[b] == ' ' || line[b] == '\t'))
				++b;
			while (e > b && (line[e - 1] == ' ' || line[e - 1] == '\t'))
				--e;
			host_value = line.substr(b, e - b);
		}

		std::string host;
		std::string bare;
		unsigned int host_port = 0;
		bool use_header_host = have_host && ParseHost(host_value, host, bare, host_port);
		if (use_header_host && !allowed_hosts.empty()) {
			bool allowed = false;
			for (const auto &entry : allowed_hosts) {
				if (EqualsNoCase(entry, bare) || EqualsNoCase(entry, host)) {
					allowed = true;
					break;
				}
			}
			use_header_host = allowed;
		}
		if (!use_header_host) {
			host = LocalAddressForUrl(local_address);
			if (host.empty())
				host = "localhost";
			host_port = 0;
		}
		const unsigned int port = host_port != 0 ? host_port : listening_port;

		HttpsRedirectResult res;
		res.status = (method == "GET" || method == "HEAD") ? 301 : 308;
		res.location = "https://" + host;
		if (port != 443)
			res.location += ":" + std::to_string(port);
		res.location += target;
		res.response = BuildResponse(res.status, res.location, method == "HEAD");
		return res;
	}

} // namespace https_redirect
} // namespace server
} // namespace http

#endif // WEBEM_REDIRECT_H
