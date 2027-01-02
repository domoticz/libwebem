//
// connection.cpp
// ~~~~~~~~~~~~~~
//
// Copyright (c) 2003-2008 Christopher M. Kohlhoff (chris at kohlhoff dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//
#include "webem_stdafx.h"
#include <libwebem/connection.h>
#include <boost/algorithm/string.hpp>
#include <iomanip>
#include <set>
#include <sstream>
#include <libwebem/connection_manager.h>
#include <libwebem/request_handler.h>
#include "mime_types.h"
#include <libwebem/cWebem.h>
#include <libwebem/webem_utils.h>
#include <libwebem/redirect.h>
#include <cstdlib>
#include <limits>
#include <optional>
#include <stdexcept>

namespace http {
	namespace server {

		namespace {
			// Matches the size passed to _buf->prepare() in read_more(). Named so the
			// slack term in compute_buf_max_size() below documents itself.
			constexpr std::size_t kReadChunkBytes = 4096;

			/// A request body above this has the receive buffer rebuilt afterwards.
			constexpr std::size_t kReleaseBufferAbove = 1024 * 1024;

			/// Seconds a websocket may spend closing: from the moment its close
			/// frame is queued until the client has read it and closed its end.
			/// Long enough for a client on a slow link to drain a few frames,
			/// short enough that a client that stopped reading is gone quickly.
			constexpr int kWsCloseGraceSeconds = 5;

			/// How long and how much a client may go on sending after its request
			/// was refused: without any data, in total, and in bytes (more than the
			/// largest body that is accepted in memory, so that a file just too large
			/// fits; setup_body_files() raises it where larger ones go to disk).
			constexpr int kLingerIdleSeconds = 5;
			constexpr int kLingerTotalSeconds = 30;
			constexpr std::size_t kLingerMaxBytes = 128u * 1024 * 1024;
			constexpr std::size_t kLingerChunkBytes = 64 * 1024;
			static_assert(kLingerMaxBytes > request_parser::kMaxContentLength, "a body just over the limit must fit");

			/// Upper bound for _buf, the connection's receive buffer.
			///
			/// A default-constructed boost::asio::streambuf has max_size() ==
			/// SIZE_MAX; nothing is consumed from it until a complete request has
			/// been parsed, so without an explicit bound a client that never
			/// finishes a request grows it without limit. request_parser_ enforces
			/// settings.max_request_size on the header block byte by byte, so it
			/// always rejects a header-only attack long before _buf could approach
			/// this bound. This is the hard backstop for the rest: it still has to
			/// be big enough to hold one entire legitimate request -- header block
			/// plus a body up to request_parser::kMaxContentLength -- because _buf
			/// isn't drained until the whole request has been parsed. settings.
			/// max_request_size == 0 (unlimited header block, an explicit opt-out
			/// like the other settings that use that convention) is honoured as
			/// max_size() == SIZE_MAX, matching pre-fix behaviour.
			///
			/// _buf is reused after a connection is upgraded to WebSocket, so the
			/// bound also has to cover one legitimate WebSocket frame: header (up
			/// to 14 bytes for the extended-length + masking-key form) plus a
			/// payload up to ws_max_frame_size. The HTTP-derived bound above is
			/// normally far bigger than that (it embeds the 100 MB body limit),
			/// so this only changes anything for a deployment that raises
			/// ws_max_frame_size past it; getting this wrong would silently drop
			/// otherwise-legitimate large WebSocket frames at the streambuf
			/// level, before Parse() ever saw them.
			std::size_t compute_buf_max_size(const server_settings& settings)
			{
				constexpr std::size_t kMaxFrameHeaderBytes = 14;

				const bool http_unlimited = (settings.max_request_size == 0);
				const bool ws_unlimited = (settings.ws_max_frame_size == 0);
				if (http_unlimited && ws_unlimited)
					return (std::numeric_limits<std::size_t>::max)();

				const std::size_t http_bound = http_unlimited
					? (std::numeric_limits<std::size_t>::max)()
					: settings.max_request_size
						+ static_cast<std::size_t>(request_parser::kMaxContentLength)
						+ kReadChunkBytes;
				const std::size_t ws_bound = ws_unlimited
					? (std::numeric_limits<std::size_t>::max)()
					: settings.ws_max_frame_size + kMaxFrameHeaderBytes + kReadChunkBytes;

				return (std::max)(http_bound, ws_bound);
			}
		}

		// this is the constructor for plain connections
		connection::connection(boost::asio::io_context &io_context, connection_manager &manager, request_handler &handler, int read_timeout, const server_settings &settings, WebServerLogger logger)
			: m_logger(std::move(logger))
			, send_buffer_(nullptr)
			, writeQ_bytes_(0)
			, max_write_queue_bytes_(settings.max_write_queue_bytes)
			, strand_(io_context.get_executor())
			, read_timeout_(read_timeout)
			, read_timer_(io_context, std::chrono::seconds(read_timeout))
			, default_abandoned_timeout_(20 * 60)
			// 20mn before stopping abandoned connection
			, abandoned_timer_(io_context, std::chrono::seconds(default_abandoned_timeout_))
			, tls_handshake_timeout_(settings.tls_handshake_timeout)
			, handshake_timer_(io_context)
			, initial_request_timeout_(settings.initial_request_timeout)
			, initial_request_timer_(io_context)
			, min_request_body_rate_(settings.min_request_body_rate)
			, ws_session_renewal_timer_(io_context)
			, ws_close_timer_(io_context)
			, ws_pong_timeout_(settings.ws_pong_timeout)
			, ws_pong_timer_(io_context)
			, linger_timer_(io_context)
			, connection_manager_(manager)
			, request_handler_(handler)
			, _buf(std::in_place, compute_buf_max_size(settings))
			, buf_parsed_offset_(0)
			, status_(INITIALIZING)
			, default_max_requests_(20)
			, max_requests_per_connection_(settings.max_requests_per_connection)
			, request_count_(0)
			// The lambdas capture `this` but are only stored; the parser invokes them
			// when it processes data, which cannot happen before construction ends.
			, websocket_parser([this](auto &&r) { MyWrite(r); }, [this](auto &&r) { WS_Write(r); })
		{
			secure_ = false;
			keepalive_ = false;
			write_in_progress = false;
			connection_type = ConnectionType::connection_http;
			// Advertise the limit we actually enforce, so "Keep-Alive: max=" is honest.
			if (max_requests_per_connection_ > 0)
				default_max_requests_ = max_requests_per_connection_;
			request_parser_.set_limits(settings.max_request_line_length, settings.max_header_length,
				settings.max_header_count, settings.max_request_size);
			request_parser_.set_max_request_body_size(settings.max_request_body_size);
			install_body_authorization_check(settings.max_unauthenticated_body_size);
			// Wire the parser's per-request body admission check to
			// connection_manager's server-wide budget. Captures `this` (safe: the
			// parser is a member with the same lifetime as the connection it
			// belongs to, and is never invoked after destruction). On success the
			// granted amount is remembered in body_bytes_reserved_ so handle_read
			// (normal completion) or stop() (connection torn down mid-body) can
			// release exactly that much later -- see body_bytes_reserved_'s doc
			// comment in connection.h.
			request_parser_.set_body_admission_check([this](long content_length) {
				const size_t n = static_cast<size_t>(content_length);
				if (!connection_manager_.reserve_body_bytes(n, host_remote_endpoint_address_))
					return false;
				body_bytes_reserved_ = n;
				// The body has been admitted, so the flat initial-request deadline
				// is now the wrong bound: it was sized for a client that has not
				// yet produced a complete request at all, and a large legitimate
				// upload cannot finish inside it (see min_request_body_rate).
				// Give this request time proportional to the length it committed
				// to, so the connection still cannot be held open indefinitely.
				extend_initial_request_timeout_for_body(n);
				return true;
			});
			websocket_parser.SetLimits(settings.ws_max_frame_size, settings.ws_max_message_size);
			setup_body_files(settings);
			// Close frames go through WS_Close so the frame is written and the closing
			// state entered in one strand task. Like the writers above, these capture
			// `this` and are only invoked from handle_read on a live connection.
			websocket_parser.SetCloseWriter([this](const std::string &payload) { WS_ClosePayload(payload); });
			websocket_parser.SetPongCallback([this]() { OnWebsocketPong(); });
			socket_ = std::make_unique<boost::asio::ip::tcp::socket>(io_context);
		}

#ifdef WWW_ENABLE_SSL
		// this is the constructor for secure connections
		connection::connection(boost::asio::io_context &io_context, connection_manager &manager, request_handler &handler, int read_timeout, boost::asio::ssl::context &context, const server_settings &settings, WebServerLogger logger)
			: m_logger(std::move(logger))
			, send_buffer_(nullptr)
			, writeQ_bytes_(0)
			, max_write_queue_bytes_(settings.max_write_queue_bytes)
			, strand_(io_context.get_executor())
			, read_timeout_(read_timeout)
			, read_timer_(io_context, std::chrono::seconds(read_timeout))
			, default_abandoned_timeout_(20 * 60)
			// 20mn before stopping abandoned connection
			, abandoned_timer_(io_context, std::chrono::seconds(default_abandoned_timeout_))
			, tls_handshake_timeout_(settings.tls_handshake_timeout)
			, handshake_timer_(io_context)
			, initial_request_timeout_(settings.initial_request_timeout)
			, initial_request_timer_(io_context)
			, min_request_body_rate_(settings.min_request_body_rate)
			, ws_session_renewal_timer_(io_context)
			, ws_close_timer_(io_context)
			, ws_pong_timeout_(settings.ws_pong_timeout)
			, ws_pong_timer_(io_context)
			, linger_timer_(io_context)
			, connection_manager_(manager)
			, request_handler_(handler)
			, _buf(std::in_place, compute_buf_max_size(settings))
			, buf_parsed_offset_(0)
			, status_(INITIALIZING)
			, default_max_requests_(20)
			, max_requests_per_connection_(settings.max_requests_per_connection)
			, request_count_(0)
			// The lambdas capture `this` but are only stored; the parser invokes them
			// when it processes data, which cannot happen before construction ends.
			, websocket_parser([this](auto &&r) { MyWrite(r); }, [this](auto &&r) { WS_Write(r); })
		{
			secure_ = true;
			keepalive_ = false;
			write_in_progress = false;
			connection_type = ConnectionType::connection_http;
			// Advertise the limit we actually enforce, so "Keep-Alive: max=" is honest.
			if (max_requests_per_connection_ > 0)
				default_max_requests_ = max_requests_per_connection_;
			request_parser_.set_limits(settings.max_request_line_length, settings.max_header_length,
				settings.max_header_count, settings.max_request_size);
			request_parser_.set_max_request_body_size(settings.max_request_body_size);
			install_body_authorization_check(settings.max_unauthenticated_body_size);
			// Wire the parser's per-request body admission check to
			// connection_manager's server-wide budget. Captures `this` (safe: the
			// parser is a member with the same lifetime as the connection it
			// belongs to, and is never invoked after destruction). On success the
			// granted amount is remembered in body_bytes_reserved_ so handle_read
			// (normal completion) or stop() (connection torn down mid-body) can
			// release exactly that much later -- see body_bytes_reserved_'s doc
			// comment in connection.h.
			request_parser_.set_body_admission_check([this](long content_length) {
				const size_t n = static_cast<size_t>(content_length);
				if (!connection_manager_.reserve_body_bytes(n, host_remote_endpoint_address_))
					return false;
				body_bytes_reserved_ = n;
				// The body has been admitted, so the flat initial-request deadline
				// is now the wrong bound: it was sized for a client that has not
				// yet produced a complete request at all, and a large legitimate
				// upload cannot finish inside it (see min_request_body_rate).
				// Give this request time proportional to the length it committed
				// to, so the connection still cannot be held open indefinitely.
				extend_initial_request_timeout_for_body(n);
				return true;
			});
			websocket_parser.SetLimits(settings.ws_max_frame_size, settings.ws_max_message_size);
			setup_body_files(settings);
			// Close frames go through WS_Close so the frame is written and the closing
			// state entered in one strand task. Like the writers above, these capture
			// `this` and are only invoked from handle_read on a live connection.
			websocket_parser.SetCloseWriter([this](const std::string &payload) { WS_ClosePayload(payload); });
			websocket_parser.SetPongCallback([this]() { OnWebsocketPong(); });
			socket_ = nullptr;
			sslsocket_ = std::make_unique<ssl_socket>(io_context, context);
			// The settings of a TLS listener are an ssl_server_settings; anything
			// else leaves the redirect off.
			const auto *ssl_settings = dynamic_cast<const ssl_server_settings *>(&settings);
			if (ssl_settings && ssl_settings->redirect_plain_http)
				redirect_plain_http_ = true;
		}
#endif

#ifdef WWW_ENABLE_SSL
		// get the attached client socket of this connection
		ssl_socket::lowest_layer_type& connection::socket()
		{
			if (secure_) {
				return sslsocket_->lowest_layer();
			}
			return socket_->lowest_layer();
		}
#else
		// alternative: get the attached client socket of this connection if ssl is not compiled in
		boost::asio::ip::tcp::socket& connection::socket()
		{
			return *socket_;
		}
#endif

		void connection::install_body_authorization_check(size_t max_unauthenticated_body_size)
		{
			if (max_unauthenticated_body_size == 0)
				return;
			request_parser_.set_body_authorization_check([this, max_unauthenticated_body_size](const request &req, long content_length) {
				if (static_cast<size_t>(content_length) <= max_unauthenticated_body_size)
					return true;
				set_request_addresses(request_);
				return request_handler_.may_send_large_body(req);
			});
		}

		connection::~connection()
		{
			// stop() hands the websocket or SSE handler to cWebem for its Stop()
			// and leaves nothing behind, so normally there is nothing left here.
			// A handler still attached means this connection was never stopped (an io_context torn
			// down with work pending, for one); give it its Stop() anyway, so a
			// handler that registered itself somewhere is never destroyed without
			// it. Inline, on whichever thread drops the last reference: cWebem may
			// already be gone at this point, so its cleanup thread is not used.
			auto handler = websocket_parser.DetachHandler();
			if (handler) {
				try { handler->Stop(); } catch (...) {}
			}
			if (sse_handler_) {
				try { sse_handler_->Stop(); } catch (...) {}
			}
		}

		void connection::start()
		{
			boost::system::error_code ec;
			boost::asio::ip::tcp::endpoint remote_endpoint = socket().remote_endpoint(ec);
			if (ec) {
				// Prevent the exception to be thrown to run to avoid the server to be locked (still listening but no more connection or stop).
				// If the exception returns to WebServer to also create a exception loop.
				if (m_logger) m_logger->Log(LogLevel::Error, "Getting error '%s' while getting remote_endpoint in connection::start", ec.message().c_str());
				connection_manager_.stop(shared_from_this());
				return;
			}
			host_remote_endpoint_address_ = remote_endpoint.address().to_string();
			host_remote_endpoint_port_ = std::to_string(remote_endpoint.port());

			boost::asio::ip::tcp::endpoint local_endpoint = socket().local_endpoint(ec);
			if (ec) {
				// Prevent the exception to be thrown to run to avoid the server to be locked (still listening but no more connection or stop).
				// If the exception returns to WebServer to also create a exception loop.
				if (m_logger) m_logger->Log(LogLevel::Error, "Getting error '%s' while getting local_endpoint in connection::start", ec.message().c_str());
				connection_manager_.stop(shared_from_this());
				return;
			}
			host_local_endpoint_address_ = local_endpoint.address().to_string();
			host_local_endpoint_port_ = std::to_string(local_endpoint.port());

			set_abandoned_timeout();

			if (secure_) {
#ifdef WWW_ENABLE_SSL
				status_ = WAITING_HANDSHAKE;
				// A client that connects and then stays silent would otherwise hold this
				// connection (socket + ssl_socket + timers) for the full 20-minute
				// abandoned timeout, so bound the handshake separately.
				set_handshake_timeout();
				if (redirect_plain_http_) {
					// Look at the first byte before choosing TLS or a plain redirect.
					// The handshake timer above already bounds the wait for it.
					start_tls_probe();
					return;
				}
				// with ssl, we first need to complete the handshake before reading
				sslsocket_->async_handshake(boost::asio::ssl::stream_base::server, [self = shared_from_this()](auto &&err) { self->handle_handshake(err); });
#endif
			}
			else {
				// start reading data
				set_initial_request_timeout();
				read_more();
			}
		}

		// Precondition: must only be called from the io thread. Unlike WS_Write/
		// MyWrite, stop() reads connection_type directly instead of going through
		// strand_ -- safe today because every call site is either an async
		// completion handler or something already posted onto the io_context
		// (post_stop(), handle_timeout, ...), never an application thread. If that
		// ever changes, this read races the same connection_type writes strand_
		// exists to protect against; route the call through post_stop() rather
		// than calling stop() directly from outside the io thread.
		void connection::stop()
		{
			// A websocket handler is stopped whatever connection_type says. The
			// factory runs in handle_read while the connection is still
			// connection_http, and the switch to connection_websocket happens later,
			// in the strand task that writes the 101 response; a stop() in between
			// (server shutdown, for one) used to skip the handler, which was then
			// destroyed without Stop(). DetachHandler() leaves the parser empty, so
			// a second stop() finds nothing and Stop() runs exactly once; a
			// connection that never had a handler finds nothing either.
			{
				auto handler = websocket_parser.DetachHandler();
				if (handler) {
					auto* webem = request_handler_.Get_myWebem();
					if (webem) {
						// This hands the handler off to cWebem's own m_io_context, a
						// separate io_context from this connection's. Handler::Stop() may
						// synchronously call the writer callback it was constructed with
						// (WS_Write/WS_WriteBinary), which posts onto strand_ same as any
						// other call -- even though the socket here has already been shut
						// down and closed just below. That is expected and harmless: the
						// connection is kept alive by shared_from_this() in the posted
						// task, and asio reports the closed socket as a write error to
						// handle_write rather than crashing.
						webem->ScheduleHandlerCleanup(std::move(handler));
					} else {
						if (m_logger) m_logger->Log(LogLevel::Error, "WebSocket: webem unavailable, falling back to inline handler cleanup");
						try { handler->Stop(); } catch (...) {}
					}
				}
			}
			// Same for an SSE handler: it is set only on the SSE path, and the
			// switch to connection_sse happens in the strand task that writes the
			// headers, which a stop() can come before.
			if (sse_handler_)
			{
				auto* webem = request_handler_.Get_myWebem();
				if (webem)
				{
					webem->ScheduleSseHandlerCleanup(std::move(sse_handler_));
				}
				else
				{
					try { sse_handler_->Stop(); } catch (...) {}
				}
				sse_handler_.reset();
			}
			// Cancel timers
			cancel_ws_session_renewal();
			cancel_abandoned_timeout();
			cancel_read_timeout();
			cancel_handshake_timeout();
			cancel_initial_request_timeout();
			try {
				ws_close_timer_.cancel();
				ws_pong_timer_.cancel();
				linger_timer_.cancel();
			}
			catch (...) {
			}
			ws_pong_pending_ = false;
			// A close asked for after this point (a handler's close function, still
			// queued on strand_) has nothing left to close: without this it would
			// write to the closed socket and start ws_close_timer_ again.
			ws_close_requested_ = true;
			stopped_ = true;

			// Release any body-budget reservation still outstanding: the request
			// that reserved it never finished (the connection is being torn down
			// mid-body -- a timeout, a client disconnect, an error), so the normal
			// release point in handle_read was never reached. Without this, a
			// client that opens a connection, declares a large Content-Length and
			// then never sends the body would permanently remove that many bytes
			// from the server-wide budget for the life of the process.
			if (body_bytes_reserved_ > 0) {
				connection_manager_.release_body_bytes(body_bytes_reserved_);
				body_bytes_reserved_ = 0;
			}

			// Remove a half received upload now, not when the connection object
			// happens to be destroyed
			request_.body_file.reset();

			// Initiate graceful connection closure.
			boost::system::error_code ignored_ec;
			socket().shutdown(boost::asio::ip::tcp::socket::shutdown_both, ignored_ec); // @note For portable behaviour with respect to graceful closure of a
																						// connected socket, call shutdown() before closing the socket.
			// stop() is reached from every async handler (timeouts, errors, normal
			// completion, ...), so -- like handle_timeout below -- it must not use the
			// throwing close() overload: an already-broken socket (e.g. ECONNRESET
			// racing this call) would otherwise unwind out of the async completion
			// handler and take the whole server thread down.
			socket().close(ignored_ec);
		}

		void connection::handle_timeout(const boost::system::error_code& error)
		{
			if (error != boost::asio::error::operation_aborted) {
				switch (connection_type) {
				case ConnectionType::connection_http:
					// Timers should be cancelled before stopping to remove tasks from the io_context.
					// The io_context will stop naturally when every tasks are removed.
					// If timers are not cancelled, the exception ERROR_ABANDONED_WAIT_0 is thrown up to the io_context::run() caller.
					cancel_abandoned_timeout();
					cancel_read_timeout();

					try {
						// Initiate graceful connection closure.
						boost::system::error_code ignored_ec;
						socket().shutdown(boost::asio::ip::tcp::socket::shutdown_both, ignored_ec); // @note For portable behaviour with respect to graceful closure of a
																									// connected socket, call shutdown() before closing the socket.
						socket().close(ignored_ec);
					}
					catch (...) {
						if (m_logger) m_logger->Log(LogLevel::Error, "%s -> exception thrown while stopping connection", host_remote_endpoint_address_.c_str());
					}
					break;
				case ConnectionType::connection_websocket:
					websocket_parser.SendPing();
					break;
				}
			}
		}

#ifdef WWW_ENABLE_SSL
		void connection::handle_handshake(const boost::system::error_code& error)
		{
			status_ = ENDING_HANDSHAKE;
			// The handshake finished (successfully or not); stop the handshake watchdog
			// before it can fire and stop an already-progressing connection.
			cancel_handshake_timeout();
			if (secure_) { // assert
				if (!error)
				{
					// handshake completed, start reading
					set_initial_request_timeout();
					read_more();
				}
				else
				{
					if (m_logger) m_logger->Debug(DebugCategory::WebServer, "connection::handle_handshake Error: %s", error.message().c_str());
					connection_manager_.stop(shared_from_this());
				}
			}
		}

		void connection::start_tls_probe()
		{
			sslsocket_->next_layer().async_wait(boost::asio::ip::tcp::socket::wait_read,
				[self = shared_from_this()](const boost::system::error_code &err) { self->handle_tls_probe(err); });
		}

		void connection::handle_tls_probe(const boost::system::error_code& error)
		{
			if (stopped_)
				return; // the handshake timer or a shutdown closed the socket
			if (error) {
				connection_manager_.stop(shared_from_this());
				return;
			}
			// Peek, so a TLS ClientHello stays in the socket for the handshake.
			// Non-blocking for this one call: a readiness report that turns out
			// to be spurious must never block the io thread.
			unsigned char first = 0;
			boost::system::error_code ec;
			socket().non_blocking(true, ec);
			std::size_t n = 0;
			if (!ec)
				n = sslsocket_->next_layer().receive(boost::asio::buffer(&first, 1), boost::asio::socket_base::message_peek, ec);
			boost::system::error_code ignored_ec;
			socket().non_blocking(false, ignored_ec);
			if (ec == boost::asio::error::would_block || ec == boost::asio::error::try_again) {
				start_tls_probe();
				return;
			}
			if (ec || n == 0) {
				connection_manager_.stop(shared_from_this());
				return;
			}
			switch (https_redirect::ClassifyFirstByte(first)) {
			case https_redirect::FirstByteKind::Tls:
				sslsocket_->async_handshake(boost::asio::ssl::stream_base::server, [self = shared_from_this()](auto &&err) { self->handle_handshake(err); });
				return;
			case https_redirect::FirstByteKind::PlainHttp:
				plain_redirect_ = true;
				plain_chunk_.resize(2048);
				read_plain_head();
				return;
			case https_redirect::FirstByteKind::Other:
			default:
				if (m_logger) m_logger->Debug(DebugCategory::WebServer, "%s -> neither TLS nor HTTP on the TLS port (first byte 0x%02X), closing",
					host_remote_endpoint_address_.c_str(), static_cast<unsigned int>(first));
				connection_manager_.stop(shared_from_this());
				return;
			}
		}

		void connection::read_plain_head()
		{
			const std::size_t room = https_redirect::kMaxPlainRequestHead - plain_head_.size();
			const std::size_t want = room < plain_chunk_.size() ? room : plain_chunk_.size();
			sslsocket_->next_layer().async_read_some(boost::asio::buffer(plain_chunk_.data(), want),
				[self = shared_from_this()](const boost::system::error_code &err, std::size_t bytes) { self->handle_plain_head_read(err, bytes); });
		}

		void connection::handle_plain_head_read(const boost::system::error_code& error, std::size_t bytes_transferred)
		{
			if (stopped_)
				return;
			// Search only the new bytes (and the 3 before them), so a head sent
			// in tiny segments is not rescanned from the start on every read.
			const std::size_t scan_from = https_redirect::HeadScanStart(plain_head_.size());
			if (bytes_transferred > 0)
				plain_head_.append(plain_chunk_.data(), bytes_transferred);
			if (error && error != boost::asio::error::eof) {
				connection_manager_.stop(shared_from_this());
				return;
			}
			// Answer once the head is complete, the cap is reached (a 400) or the
			// client stopped sending (eof: whatever arrived is judged as it is).
			if (error == boost::asio::error::eof
				|| plain_head_.size() >= https_redirect::kMaxPlainRequestHead
				|| https_redirect::FindRequestHeadEnd(plain_head_, scan_from) != std::string::npos) {
				write_plain_redirect();
				return;
			}
			read_plain_head();
		}

		void connection::write_plain_redirect()
		{
			const unsigned long port = std::strtoul(host_local_endpoint_port_.c_str(), nullptr, 10);
			static const std::vector<std::string> no_hosts;
			https_redirect::HttpsRedirectResult res = https_redirect::BuildHttpsRedirect(plain_head_,
				static_cast<unsigned short>(port), host_local_endpoint_address_,
				redirect_allowed_hosts_ ? *redirect_allowed_hosts_ : no_hosts);
			if (m_logger) {
				if (res.status == 400)
					m_logger->Debug(DebugCategory::WebServer, "%s -> malformed plain HTTP request on the TLS port, answered 400",
						host_remote_endpoint_address_.c_str());
				else
					m_logger->Debug(DebugCategory::WebServer, "%s -> plain HTTP request on the TLS port, answered %d with %s",
						host_remote_endpoint_address_.c_str(), res.status, utils::mask_query_secrets(res.location).c_str());
			}
			plain_head_.clear();
			plain_head_.shrink_to_fit();
			auto response = std::make_shared<std::string>(std::move(res.response));
			boost::asio::async_write(sslsocket_->next_layer(), boost::asio::buffer(*response),
				[self = shared_from_this(), response](const boost::system::error_code &err, std::size_t) { self->handle_plain_redirect_written(err); });
		}

		void connection::handle_plain_redirect_written(const boost::system::error_code& error)
		{
			if (stopped_)
				return;
			if (error) {
				connection_manager_.stop(shared_from_this());
				return;
			}
			// Send FIN, then wait for the client to close its end.
			boost::system::error_code ignored_ec;
			socket().shutdown(boost::asio::ip::tcp::socket::shutdown_send, ignored_ec);
			drain_after_redirect();
		}

		void connection::drain_after_redirect()
		{
			sslsocket_->next_layer().async_read_some(boost::asio::buffer(plain_chunk_.data(), plain_chunk_.size()),
				[self = shared_from_this()](const boost::system::error_code &err, std::size_t) {
					if (self->stopped_)
						return;
					if (err) {
						// eof (the client closed) or any error: done
						self->connection_manager_.stop(self);
						return;
					}
					self->drain_after_redirect();
				});
		}
#endif

		void connection::read_more()
		{
			status_ = WAITING_READ;

			// read chunks of max 4 KB
			// optional because mutable_buffers_type is mutable_buffers_1 in older
			// Boost, which has no default constructor
			std::optional<boost::asio::streambuf::mutable_buffers_type> buf;
			try
			{
				buf.emplace(_buf->prepare(kReadChunkBytes));
			}
			catch (const std::exception&)
			{
				// _buf hit the bound set in compute_buf_max_size(). request_parser_
				// checks settings.max_request_size on every byte of the header block,
				// so it should always reject a request that would grow this large
				// long before prepare() ever gets here; reaching this catch means
				// those limits were disabled (max_request_size == 0) or a legitimate
				// request plus its body genuinely exceeds the bound. Either way, drop
				// the connection instead of letting prepare()'s exception unwind into
				// io_context::run() and take the whole server down with it.
				if (m_logger) m_logger->Log(LogLevel::Status,
					"%s -> receive buffer exceeded its bound, dropping connection",
					host_remote_endpoint_address_.c_str());
				connection_manager_.stop(shared_from_this());
				return;
			}

			// set timeout timer
			reset_read_timeout();

			read_pending_ = true;
			if (secure_) {
#ifdef WWW_ENABLE_SSL
				// Perform secure read
				sslsocket_->async_read_some(*buf, [self = shared_from_this()](auto &&err, auto bytes) { self->handle_read(err, bytes); });
#endif
			}
			else {
				// Perform plain read
				socket_->async_read_some(*buf, [self = shared_from_this()](auto &&err, auto bytes) { self->handle_read(err, bytes); });
			}
		}

		void connection::SocketWrite(const std::string& buf)
		{
			// do not call directly, use MyWrite()
			if (write_in_progress) {
				// something went wrong, this shouldnt happen
			}
			write_in_progress = true;
			write_buffer = buf;
			if (secure_) {
#ifdef WWW_ENABLE_SSL
				boost::asio::async_write(*sslsocket_, boost::asio::buffer(write_buffer),
					[self = shared_from_this()](const boost::system::error_code& err, std::size_t bytes) { return self->note_write_progress(err, bytes); },
					[self = shared_from_this()](auto &&err, auto bytes) { self->handle_write(err, bytes); });
#endif
			}
			else {
				boost::asio::async_write(*socket_, boost::asio::buffer(write_buffer),
					[self = shared_from_this()](const boost::system::error_code& err, std::size_t bytes) { return self->note_write_progress(err, bytes); },
					[self = shared_from_this()](auto &&err, auto bytes) { self->handle_write(err, bytes); });
			}

		}

		std::size_t connection::note_write_progress(const boost::system::error_code& error, std::size_t bytes_written)
		{
			if (!error && (bytes_written > 0))
				write_progress_ = true;
			return boost::asio::transfer_all()(error, bytes_written);
		}

		/// Queue a frame that was produced before the HTTP 101 response went out.
		///
		/// The handler's Start() may call WS_Write/WS_WriteBinary immediately, while
		/// connection_type is still connection_http, so those frames have to wait here
		/// until the handshake response has been written. This path bypasses MyWrite,
		/// so it must maintain writeQ_bytes_ itself - otherwise handle_write would
		/// decrement for bytes that were never counted and the bound would drift.
		void connection::QueuePreUpgradeFrame(const std::string& frame)
		{
			bool queue_overflow = false;
			{
				std::unique_lock<std::mutex> lock(writeMutex);
				// Same overflow-safe comparison as MyWrite: never form the sum.
				const size_t sz = frame.size();
				if ((max_write_queue_bytes_ > 0)
				    && ((sz > max_write_queue_bytes_) || (writeQ_bytes_ > (max_write_queue_bytes_ - sz)))) {
					queue_overflow = true;
				}
				else {
					writeQ.push_back(frame);
					writeQ_bytes_ += sz;
				}
			}
			if (queue_overflow) {
				if (m_logger) m_logger->Log(LogLevel::Status,
					"%s -> pre-upgrade write queue exceeded %zu bytes; dropping connection",
					host_remote_endpoint_address_.c_str(), max_write_queue_bytes_);
				post_stop();
			}
		}

		void connection::WS_Write(const std::string& resp)
		{
			// Called, by design, from arbitrary application threads (the writer
			// callback handed to WebSocket handlers -- see examples/03_websocket).
			// Post the whole decision, including the connection_type read, onto
			// strand_ instead of making it here: asio sockets are not safe for
			// concurrent use, and reading connection_type off the io thread would
			// itself be a race.
			boost::asio::post(strand_, [self = shared_from_this(), resp]() {
				if (self->connection_type == ConnectionType::connection_websocket) {
					self->MyWriteOnStrand(CWebsocketFrame::Create(opcode_text, resp, false));
				}
				else if ((self->connection_type == ConnectionType::connection_http) && !self->ws_close_requested_) {
					// socket connection not set up yet, add to queue
					self->QueuePreUpgradeFrame(CWebsocketFrame::Create(opcode_text, resp, false));
				}
				// else: the websocket is closing, or a close was asked for before
				// the 101 went out (the close frame is already queued, nothing may
				// follow it), or the connection is stopped: the frame is dropped
			});
		}

		void connection::WS_WriteBinary(const std::string& data)
		{
			// See WS_Write above -- same reasoning, same strand.
			boost::asio::post(strand_, [self = shared_from_this(), data]() {
				if (self->connection_type == ConnectionType::connection_websocket) {
					self->MyWriteOnStrand(CWebsocketFrame::Create(opcode_binary, data, false));
				}
				else if ((self->connection_type == ConnectionType::connection_http) && !self->ws_close_requested_) {
					// socket connection not set up yet, add to queue
					self->QueuePreUpgradeFrame(CWebsocketFrame::Create(opcode_binary, data, false));
				}
				// else: the websocket is closing, or a close was asked for before
				// the 101 went out (the close frame is already queued, nothing may
				// follow it), or the connection is stopped: the frame is dropped
			});
		}

		void connection::WS_Close(uint16_t code, const std::string& reason)
		{
			WS_ClosePayload(CWebsocket::MakeClosePayload(code, reason));
		}

		void connection::WS_ClosePayload(const std::string& payload)
		{
			// Same strand as WS_Write, so the close frame lands after every frame
			// written before this call and before none written after it.
			boost::asio::post(strand_, [self = shared_from_this(), payload]() {
				self->CloseWebsocketOnStrand(payload, false);
			});
		}

		void connection::CloseWebsocketOnStrand(const std::string& payload, bool discard_queued)
		{
			if (ws_close_requested_)
				return; // only the first close counts
			const std::string frame = CWebsocketFrame::Create(opcode_close, payload, false);
			if (connection_type == ConnectionType::connection_http) {
				// Asked for between the handler's creation and the 101 response
				// (OnUpgrade or Start): the 101 task, already behind us on strand_,
				// writes the response, and this frame waits in the pre-upgrade queue
				// behind any frame the handler wrote first. WriteThenSetConnectionType
				// then enters the closing state instead of the open one.
				ws_close_requested_ = true;
				QueuePreUpgradeFrame(frame);
				return;
			}
			if (connection_type != ConnectionType::connection_websocket)
				return; // already closing, or not a websocket at all
			ws_close_requested_ = true;
			{
				std::unique_lock<std::mutex> lock(writeMutex);
				if (discard_queued) {
					// The client is not reading: drop what still waits so the close
					// frame is next after the write in flight, instead of last behind
					// a queue that will never drain.
					writeQ.clear();
					writeQ_bytes_ = 0;
				}
				if (write_in_progress) {
					// Exempt from max_write_queue_bytes on purpose: at most 125 bytes,
					// and the close must not be lost to the bound it may be closing for.
					writeQ.push_back(frame);
					writeQ_bytes_ += frame.size();
				}
				else {
					SocketWrite(frame);
				}
			}
			EnterWebsocketClosing();
		}

		void connection::EnterWebsocketClosing()
		{
			// Runs on strand_ (from CloseWebsocketOnStrand or the 101 task). strand_
			// runs on the single io thread, so keepalive_ and the timers are not
			// raced by handle_read/handle_write.
			connection_type = ConnectionType::connection_websocket_closing;
			keepalive_ = false;
			ws_pong_pending_ = false;
			try {
				ws_pong_timer_.cancel();
			}
			catch (...) {
			}
			ws_close_timer_.expires_after(std::chrono::seconds(kWsCloseGraceSeconds));
			ws_close_timer_.async_wait([self = shared_from_this()](const boost::system::error_code& err) {
				self->handle_ws_close_timeout(err);
			});
		}

		void connection::FinishWebsocketClose()
		{
			if (ws_close_written_)
				return;
			ws_close_written_ = true;
			status_ = ENDING_WRITE;
			// RFC 6455 section 7.1.1: the server closes the TCP connection first.
			// Half-close rather than close: closing a socket with unread input
			// (a client still sending, or its own close frame on the way) makes
			// the stack answer with a reset, and a client that sees the reset
			// before it has read our close frame loses the status code. The
			// client closes its end on the FIN; handle_read then reads EOF and
			// stops the connection, or ws_close_timer_ does.
			boost::system::error_code ignored_ec;
			socket().shutdown(boost::asio::ip::tcp::socket::shutdown_send, ignored_ec);
			if (!read_pending_)
				read_more();
		}

		void connection::handle_ws_close_timeout(const boost::system::error_code& error)
		{
			if (error)
				return; // cancelled by stop()
			if (m_logger) m_logger->Debug(DebugCategory::WebServer, "%s -> websocket close not completed within %d seconds, dropping connection",
				host_remote_endpoint_address_.c_str(), kWsCloseGraceSeconds);
			connection_manager_.stop(shared_from_this());
		}

		void connection::OnWebsocketPong()
		{
			if (!ws_pong_pending_)
				return;
			ws_pong_pending_ = false;
			try {
				ws_pong_timer_.cancel();
			}
			catch (...) {
			}
		}

		void connection::handle_ws_pong_timeout(const boost::system::error_code& error)
		{
			if (error || !ws_pong_pending_ || (connection_type != ConnectionType::connection_websocket))
				return;
			if (m_logger) m_logger->Log(LogLevel::Status, "%s -> websocket client answered no ping within %d seconds, dropping connection",
				host_remote_endpoint_address_.c_str(), ws_pong_timeout_);
			connection_manager_.stop(shared_from_this());
		}

		void connection::MyWrite(const std::string& buf)
		{
			// Also called from arbitrary application threads (the SSE writer
			// callback, and internally the same WebSocket writer WS_Write posts
			// through). Defer the actual work to MyWriteOnStrand so it always runs
			// on the io thread, whether this call came from there already (e.g.
			// handle_read building an HTTP response) or from a handler's own
			// thread. Posting unconditionally -- rather than only when the caller
			// is off the io thread -- keeps this in the same relative order as any
			// WS_Write call already queued ahead of it, and the connection_type
			// flips in handle_read, which go through the same strand for exactly
			// that reason (see WriteThenSetConnectionType below).
			boost::asio::post(strand_, [self = shared_from_this(), buf]() { self->MyWriteOnStrand(buf); });
		}

		void connection::MyWriteOnStrand(const std::string& buf)
		{
			switch (connection_type) {
			case ConnectionType::connection_http:
			case ConnectionType::connection_websocket:
			case ConnectionType::connection_sse:
				// we dont send data anymore in websocket closing state
				{
					bool queue_overflow = false;
					size_t queued_bytes = 0;
					{
						std::unique_lock<std::mutex> lock(writeMutex);
						// For SSE (HTTP/1.1 streaming), wrap payload in HTTP chunked encoding.
						const std::string* sendPtr = &buf;
						std::string chunked;
						if (connection_type == ConnectionType::connection_sse) {
							char hex[24];
							snprintf(hex, sizeof(hex), "%zx", buf.size());
							chunked = std::string(hex) + "\r\n" + buf + "\r\n";
							sendPtr = &chunked;
						}
						if (write_in_progress) {
							// A write is already in flight. async_write only completes once the
							// whole buffer has gone out, so a client that has stopped reading
							// (zero TCP window) leaves write_in_progress set indefinitely while
							// everything we push piles up here. Bound it: a client that cannot
							// keep up with the feed must be dropped, not buffered forever.
							// Compare without ever forming writeQ_bytes_ + size, which could wrap.
							const size_t sz = sendPtr->size();
							if ((max_write_queue_bytes_ > 0)
							    && ((sz > max_write_queue_bytes_) || (writeQ_bytes_ > (max_write_queue_bytes_ - sz)))) {
								queue_overflow = true;
								queued_bytes = writeQ_bytes_;
							}
							else {
								writeQ.push_back(*sendPtr);
								writeQ_bytes_ += sendPtr->size();
							}
						}
						else {
							SocketWrite(*sendPtr);
						}
					}
					// Stop outside the lock. post_stop() defers to the io thread, so this is
					// safe even when MyWrite was called from an application thread.
					if (queue_overflow) {
						if (m_logger) m_logger->Log(LogLevel::Status,
							"%s -> write queue exceeded %zu bytes (%zu queued), client is not reading; dropping connection",
							host_remote_endpoint_address_.c_str(), max_write_queue_bytes_, queued_bytes);
						if (connection_type == ConnectionType::connection_websocket) {
							// Tell a websocket client why (1013, try again later) when it
							// still reads at all: the frames still waiting are dropped,
							// the close frame follows the write in flight, and the close
							// grace timer drops the client if even that never drains.
							// We are on strand_ here, as CloseWebsocketOnStrand needs.
							CloseWebsocketOnStrand(CWebsocket::MakeClosePayload(1013, ""), true);
						}
						else {
							post_stop();
						}
					}
				}
				break;
			}
		}

		void connection::WriteThenSetConnectionType(const std::string& buf, ConnectionType new_type)
		{
			boost::asio::post(strand_, [self = shared_from_this(), buf, new_type]() {
				if (self->stopped_)
					return; // stopped before the response went out: nothing to write to
				self->MyWriteOnStrand(buf);
				if ((new_type == ConnectionType::connection_websocket) && self->ws_close_requested_) {
					// The handler closed the connection before the 101 went out; its
					// close frame is already in the pre-upgrade queue behind this
					// response, so go straight to the closing state.
					self->EnterWebsocketClosing();
				}
				else {
					self->connection_type = new_type;
				}
			});
		}

		void connection::handle_write_file(const boost::system::error_code& error, size_t /*bytes_transferred*/)
		{
			if (error || !sendfile_.is_open() || (sendfile_remaining_ == 0))
			{
				// Either every byte is out, or the write failed: the client went
				// away, or stop() closed the socket under the write (the abandoned
				// timeout, a server shutdown).
				finish_send_file();
				return;
			}

			// The previous write completed, so the transfer is progressing. Push the
			// abandoned-connection deadline out again: it then ends a transfer that
			// has stalled for that long, never one that is merely long.
			reset_abandoned_timeout();

			if (!send_buffer_)
				send_buffer_.reset(new uint8_t[file_send_chunk_size]);
			const size_t want = static_cast<size_t>(std::min<uint64_t>(sendfile_remaining_, file_send_chunk_size));
			sendfile_.read(reinterpret_cast<char *>(send_buffer_.get()), static_cast<std::streamsize>(want));
			const size_t got = static_cast<size_t>(sendfile_.gcount());
			if (got != want)
			{
				// The file was truncated or became unreadable. The Content-Length
				// already sent can no longer be met, and closing the connection
				// short of it is how the client learns the body is incomplete.
				if (m_logger) m_logger->Log(LogLevel::Error, "%s -> file transfer ended early: read %zu of %zu bytes with %llu bytes still to send",
							    host_remote_endpoint_address_.c_str(), got, want,
							    static_cast<unsigned long long>(sendfile_remaining_));
				finish_send_file();
				return;
			}
			sendfile_remaining_ -= got;

			// Every write callback captures shared_from_this(), so the connection,
			// the file and send_buffer_ stay alive until the write has completed.
			if (secure_) {
#ifdef WWW_ENABLE_SSL
				boost::asio::async_write(*sslsocket_, boost::asio::buffer(send_buffer_.get(), got),
							 [self = shared_from_this()](auto &&err, auto bytes) { self->handle_write_file(err, bytes); });
#endif
			}
			else {
				boost::asio::async_write(*socket_, boost::asio::buffer(send_buffer_.get(), got),
							 [self = shared_from_this()](auto &&err, auto bytes) { self->handle_write_file(err, bytes); });
			}
		}

		void connection::remove_download_file()
		{
			if (download_remover_ && !download_remover_->remove())
			{
				if (m_logger) m_logger->Log(LogLevel::Error, "%s -> unable to delete '%s' after its download",
							    host_remote_endpoint_address_.c_str(), download_remover_->file_path().c_str());
			}
			download_remover_.reset();
		}

		void connection::finish_send_file()
		{
			// Only called with no file write in flight, so nothing still refers to
			// the file or send_buffer_. After a stop() the write of an earlier answer
			// can still be in flight: write_buffer has to stay as it is.
			if (sendfile_.is_open())
				sendfile_.close();
			sendfile_.clear();
			sendfile_remaining_ = 0;
			send_buffer_.reset();
			remove_download_file();
			connection_manager_.stop(shared_from_this());
		}

		bool connection::send_file(const std::string& filename, const std::string& attachment_name,
			const std::string& content_type, bool head_only, reply& rep)
		{
			sendfile_.open(filename.c_str(), std::ios::in | std::ios::binary);
			if (!sendfile_.is_open())
			{
				rep = reply::stock_reply(reply::not_found);
				return false;
			}

			// The size now is the size sent: a file that is still being written
			// is sent up to this point, so the body always matches Content-Length.
			sendfile_.seekg(0, std::ios::end);
			const std::streamoff total_size = sendfile_.tellg();
			sendfile_.seekg(0, std::ios::beg);
			if ((total_size < 0) || !sendfile_)
			{
				// Opened but not a seekable regular file (a directory or a device on
				// some platforms).
				sendfile_.close();
				sendfile_.clear();
				rep = reply::stock_reply(reply::not_found);
				return false;
			}
			time_t ftime = last_write_time(filename, m_logger);

			rep = reply::stock_reply(reply::ok, true, secure_);
			reply::add_header(&rep, "Cache-Control", "max-age=0, private");
			// Range requests are not supported; say so rather than have a client
			// try to resume and be sent the whole file again.
			reply::add_header(&rep, "Accept-Ranges", "none");
			reply::add_header(&rep, "Date", utils::make_web_time(time(nullptr)));
			reply::add_header(&rep, "Last-Modified", utils::make_web_time(ftime));
			// Use the configured server name if set, otherwise omit the Server header.
			{
				auto* webem = request_handler_.Get_myWebem();
				if (webem && !webem->m_settings.server_name.empty())
					reply::add_header(&rep, "Server", webem->m_settings.server_name);
			}

			if (!content_type.empty())
				reply::add_header_content_type(&rep, content_type);
			else
			{
				const std::size_t last_dot_pos = filename.find_last_of('.');
				const std::size_t last_sep_pos = filename.find_last_of("/\\");
				if ((last_dot_pos != std::string::npos)
					&& ((last_sep_pos == std::string::npos) || (last_dot_pos > last_sep_pos))) {
					std::string file_extension = filename.substr(last_dot_pos + 1);
					std::string mime_type = mime_types::extension_to_type(file_extension);
					reply::add_header_content_type(&rep, mime_type);
				}
			}
			if (!reply::add_header_attachment(&rep, attachment_name))
			{
				// attachment_name failed control-character validation (most likely an
				// embedded CR/LF, which would otherwise split the response into forged
				// headers). It is application-supplied, not something the client sent,
				// so this is a server-side fault, not a client error -- 500, matching
				// the other internal-invariant violation this function's caller maps
				// to internal_server_error (the malformed download_file sentinel in
				// handle_read()). Bail out here rather than falling through to stream
				// the file with no Content-Disposition header at all.
				sendfile_.close();
				sendfile_.clear();
				rep = reply::stock_reply(reply::internal_server_error);
				return false;
			}
			reply::add_header(&rep, "Content-Length", std::to_string(total_size));
			// The connection is closed once the body is out (finish_send_file).
			reply::add_header(&rep, "Connection", "close");

			sendfile_remaining_ = head_only ? 0 : static_cast<uint64_t>(total_size);
			status_ = WAITING_WRITE;

			// The header goes out first; its completion sends the first chunk. The
			// answers to earlier requests can still be queued on strand_ or be on
			// their way out: the file comes after them.
			file_header_ = rep.header_to_string();
			answer_pending_ = true;
			boost::asio::post(strand_, [self = shared_from_this()]() {
				self->answer_pending_ = false;
				if (self->stopped_) {
					self->finish_send_file();
					return;
				}
				bool wait;
				{
					std::unique_lock<std::mutex> lock(self->writeMutex);
					wait = self->write_in_progress;
					self->file_write_waiting_ = wait;
				}
				if (!wait)
					self->start_file_write();
			});
			return true;
		}

		void connection::start_file_write()
		{
			if (secure_) {
#ifdef WWW_ENABLE_SSL
				boost::asio::async_write(*sslsocket_, boost::asio::buffer(file_header_), [self = shared_from_this()](auto &&err, auto bytes) { self->handle_write_file(err, bytes); });
#endif
			}
			else {
				boost::asio::async_write(*socket_, boost::asio::buffer(file_header_), [self = shared_from_this()](auto &&err, auto bytes) { self->handle_write_file(err, bytes); });
			}
		}

		void connection::handle_read(const boost::system::error_code& error, std::size_t bytes_transferred)
		{
			read_pending_ = false;
			// Called by handle_write for the bytes of the next request that came
			// together with the previous one, no read was done
			const bool buffered = request_buffered_;
			request_buffered_ = false;
			status_ = READING;

			// data read, no need for timeouts (RK, note: race condition)
			cancel_read_timeout();

			// The connection ended while this was on its way: a request is not
			// handled any more, and no timer may be started
			if (stopped_)
				return;

			if (!error && (bytes_transferred > 0 || buffered))
			{
				// ensure written bytes in the buffer
				_buf->commit(bytes_transferred);
				boost::tribool result;

				// http variables
				/// our response
				reply reply_;
				const char* begin;
				// websocket variables
				size_t bytes_consumed;

				switch (connection_type)
				{
				case ConnectionType::connection_http:
					begin = static_cast<const char*>(_buf->data().data());
					{
						// Resume from wherever the previous callback left off instead of
						// re-parsing everything buffered so far: request_parser_ and
						// request_ are connection members precisely so this can pick up
						// mid-request, rather than restarting from byte 0 (and re-running
						// every state-machine transition already done) on every read --
						// which is what made a large request's total parsing cost
						// quadratic in the number of read callbacks it arrived over.
						const char* parse_pos = begin + buf_parsed_offset_;
						const char* parse_end = begin + _buf->size();
						try
						{
							boost::tie(result, boost::tuples::ignore) = request_parser_.parse(
								request_, parse_pos, parse_end);
						}
						catch (...)
						{
							if (m_logger) m_logger->Log(LogLevel::Error, "Exception parsing HTTP. Address: %s", host_remote_endpoint_address_.c_str());
							// A parse exception is treated as a rejected request, same as
							// the parser returning false. Set that outcome explicitly
							// instead of relying on boost::tribool's default-false state,
							// and rewind parse_pos to where this call started rather than
							// leaving it wherever parse() had advanced to when it threw:
							// the rejection branch below zeroes buf_parsed_offset_ anyway,
							// but neither of those facts should be what keeps a
							// partially-advanced pointer from being stored as the resume
							// offset.
							result = false;
							parse_pos = begin + buf_parsed_offset_;
						}
						// How far into _buf's unconsumed region parsing has now
						// progressed, whether or not the request is complete yet.
						buf_parsed_offset_ = static_cast<size_t>(parse_pos - begin);
					}

					if (result) {
						// A request has now completed on this connection -- this is the
						// first one if none had before, and a no-op (cancelling an
						// already-inactive timer is harmless) on every one after that.
						// Real progress was made, so the slow-trickle exposure
						// initial_request_timeout exists to bound is over; read_timeout_ /
						// max_requests_per_connection / the abandoned timeout govern the
						// connection from here.
						cancel_initial_request_timeout();

						struct timeval tv;
						std::time_t newt;

						if(m_logger && m_logger->IsAccessLogEnabled())
						{
							// Record timestamp (with milliseconds) before starting to process
						#ifdef CLOCK_REALTIME
							struct timespec ts;
							if (!clock_gettime(CLOCK_REALTIME, &ts))
							{
								tv.tv_sec = ts.tv_sec;
								tv.tv_usec = ts.tv_nsec / 1000;
							}
							else
						#endif
								utils::get_timeofday(&tv);
							newt = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
						}

						_buf->consume(buf_parsed_offset_);
						// Give the memory of a large body back. Not while a pipelined
						// request is waiting in the buffer.
						if ((request_.content_length > static_cast<int>(kReleaseBufferAbove)) && (_buf->size() == 0))
						{
							const std::size_t max_size = _buf->max_size();
							_buf.emplace(max_size);
						}
						// The parser's job for this request is done; reset it immediately
						// so it is ready for the next one. request_ (the parsed data) is
						// still needed below to build and log the response, so it is reset
						// separately at each point further down where this request's
						// processing actually finishes.
						request_parser_.reset();
						buf_parsed_offset_ = 0;
						// This request's body (if any) has been fully received, so release
						// its reservation back to connection_manager's server-wide budget.
						// Balances the reserve_body_bytes() call made from the body-admission
						// callback set up in the constructor -- see body_bytes_reserved_'s
						// doc comment in connection.h. A no-op when the request had no body
						// (body_bytes_reserved_ stays 0 in that case).
						if (body_bytes_reserved_ > 0) {
							connection_manager_.release_body_bytes(body_bytes_reserved_);
							body_bytes_reserved_ = 0;
						}
						reply_.reset();
						// Persistence follows the protocol version, not the mere presence of
						// a "Connection: Keep-Alive" header. HTTP/1.1 connections are
						// persistent by DEFAULT (RFC 9112 s9.3) and close only when the
						// client says "Connection: close"; HTTP/1.0 is the other way round.
						//
						// Requiring the header explicitly -- as this did -- meant any
						// HTTP/1.1 client that relies on the default (Python's http.client,
						// curl, most API clients and libraries) got its connection closed
						// after a single request, silently turning every call into a fresh
						// TCP handshake. Browsers send the header explicitly, which is why
						// this went unnoticed for so long: the web UI was never affected.
						//
						// The header is a comma-separated list of tokens ("keep-alive,
						// Upgrade"), so it is searched token-wise rather than compared whole;
						// an exact compare misses "close" in "TE, close" and would leave the
						// connection open against the client's wishes.
						const char* pConnection = request_.get_req_header(&request_, "Connection");
						const bool is_http_1_1 = (request_.http_version_major > 1)
							|| ((request_.http_version_major == 1) && (request_.http_version_minor >= 1));
						keepalive_ = is_http_1_1;
						if (pConnection != nullptr)
						{
							if (utils::header_has_token(pConnection, "close"))
								keepalive_ = false;
							else if (utils::header_has_token(pConnection, "keep-alive"))
								keepalive_ = true;
							// Any other token (e.g. "TE") leaves the version default standing.
						}
						request_.keep_alive = keepalive_;
						// Enforce the request budget that we advertise in "Keep-Alive: max=".
						// Without it, a client can hold a keep-alive connection open forever by
						// sending one request just inside the read timeout, and each completed
						// write pushes the 20-minute abandoned timer out again.
						//
						// This deliberately runs before the upgrade handling further down.
						// WebSocket and SSE connections are long-lived by design and do not use
						// HTTP keep-alive, so they must not be subject to the budget: the upgrade
						// branch below unconditionally sets keepalive_ = true again, which leaves
						// them exempt even when the budget is exhausted on the upgrade request.
						++request_count_;
						if ((max_requests_per_connection_ > 0) && (request_count_ >= max_requests_per_connection_)) {
							if (m_logger) m_logger->Debug(DebugCategory::WebServer,
								"%s -> request budget of %u reached, closing keep-alive connection",
								host_remote_endpoint_address_.c_str(), max_requests_per_connection_);
							keepalive_ = false;
							request_.keep_alive = false;
						}
						set_request_addresses(request_);
						host_last_request_uri_ = request_.uri;
						// Last line of defence: request_handler_ has its own guards (e.g. the
						// try/catch around the JWT branch in parse_auth_header), but this
						// catches anything those miss -- a page handler, an unexpected library
						// exception, whatever -- and turns it into a 500 instead of letting it
						// unwind out of this async completion handler and take the whole
						// server thread down. reply_ is fully overwritten here, so it does not
						// matter whether handle_request had partially filled it in before
						// throwing.
						try
						{
							request_handler_.handle_request(request_, reply_);
						}
						catch (const std::exception &e)
						{
							if (m_logger) m_logger->Log(LogLevel::Error, "%s -> exception handling request: %s",
								host_remote_endpoint_address_.c_str(), e.what());
							reply_ = reply::stock_reply(reply::internal_server_error);
						}
						catch (...)
						{
							if (m_logger) m_logger->Log(LogLevel::Error, "%s -> unknown exception handling request",
								host_remote_endpoint_address_.c_str());
							reply_ = reply::stock_reply(reply::internal_server_error);
						}
						// From here on the connection decides when the file of a download
						// goes; reply_ itself is overwritten below.
						download_remover_ = std::move(reply_.download_remover);

						if(m_logger && m_logger->IsAccessLogEnabled())	// Only do this if we are gonna use it, otherwise don't spend the compute power
						{
							// Generate webserver logentry
							std::string wlHost = (reply_.originHost.empty()) ? request_.host_remote_address : reply_.originHost;
							std::string wlUser = "-";	// Maybe we can fill this sometime? Or maybe not so we don't expose sensitive data?
							std::string wlReqUri = request_.method + " " + utils::mask_query_secrets(request_.uri) + " HTTP/" + std::to_string(request_.http_version_major) + (request_.http_version_minor ? "." + std::to_string(request_.http_version_minor): "");
							std::string wlReqRef = "-";
							if (request_.get_req_header(&request_, "Referer") != nullptr)
							{
								std::string shdr = request_.get_req_header(&request_, "Referer");
								wlReqRef = "\"" + utils::mask_query_secrets(shdr) + "\"";
							}
							std::string wlBrowser = "-";
							if (request_.get_req_header(&request_, "User-Agent") != nullptr)
							{
								std::string shdr = request_.get_req_header(&request_, "User-Agent");
								wlBrowser = "\"" + shdr + "\"";
							}
							int wlResCode = (int)reply_.status;
							int wlContentSize = (int)reply_.content.length();

							std::stringstream sstr;
							sstr << std::setw(3) << std::setfill('0') << ((int)tv.tv_usec / 1000);
							std::string wlReqTimeMs = sstr.str();

							char wlReqTime[32];
							struct tm ltm{};
							utils::safe_localtime(&newt, &ltm);
							std::strftime(wlReqTime, sizeof(wlReqTime), "%d/%b/%Y:%H:%M:%S", &ltm);
							wlReqTime[sizeof(wlReqTime) - 1] = '\0';

							char wlReqTimeZone[16];
							std::strftime(wlReqTimeZone, sizeof(wlReqTimeZone), "%z", &ltm);
							wlReqTimeZone[sizeof(wlReqTimeZone) - 1] = '\0';

							if (m_logger) m_logger->AccessLog("%s - %s [%s.%s %s] \"%s\" %d %d %s %s", wlHost.c_str(), wlUser.c_str(), wlReqTime, wlReqTimeMs.c_str(), wlReqTimeZone, wlReqUri.c_str(), wlResCode, wlContentSize, wlReqRef.c_str(), wlBrowser.c_str());
						}

						if (reply_.status == reply::switching_protocols) {
							// this was an upgrade request
							// Do NOT set connection_type = connection_websocket here.
							// The handler's Start() may call WS_Write/WS_WriteBinary to send data
							// immediately. Those writes must be queued (writeQ) and delivered only
							// after the HTTP 101 response below. Setting connection_type to
							// connection_websocket here causes WS_Write/WS_WriteBinary to write
							// directly to the socket before the 101, corrupting the handshake.
							// connection_type is set to connection_websocket by
							// WriteThenSetConnectionType, further down, only after the 101 write
							// has been posted to strand_ -- see the comment there.
							// from now on we are a persistant connection
							keepalive_ = true;
							// Create the handler via factory for this request path
							// This is application code: when it throws, only this connection
							// ends, with a close frame behind the 101 response.
							std::string error_text;
							try
							{
								auto* webem = request_handler_.Get_myWebem();
								if (webem)
								{
									std::string req_path = webem->ExtractRequestPath(request_.uri);
									auto factory = webem->GetWebsocketFactory(req_path);
									if (factory)
									{
										// Capture weak_ptr instead of raw this so the writer
										// lambdas safely no-op after the connection is destroyed.
										// This prevents use-after-free when async handler cleanup
										// runs after the connection has already been torn down.
										std::weak_ptr<connection> weak_self = shared_from_this();
										auto ws_handler = factory(
											webem,
											[weak_self](const std::string& data) {
												if (auto self = weak_self.lock())
													self->WS_Write(data);
											},
											[weak_self](const std::string& data) {
												if (auto self = weak_self.lock())
													self->WS_WriteBinary(data);
											},
											reply_.ws_session);
										websocket_parser.SetHandler(ws_handler);
										webem->RegisterWebsocketHandler(ws_handler);
										if (ws_handler)
										{
											// Optional hook: what the handler may want to know
											// about the upgrade request (nothing secret), and a
											// close function for any thread.
											WebsocketUpgradeInfo info;
											const char* hdr = request::get_req_header(&request_, "Origin");
											if (hdr)
												info.origin = hdr;
											hdr = request::get_req_header(&request_, "Host");
											if (hdr)
												info.host = hdr;
											info.path = req_path;
											info.remote_address = reply_.originHost.empty() ? request_.host_remote_address : reply_.originHost;
											info.close = [weak_self](uint16_t code, const std::string& reason) {
												if (auto self = weak_self.lock())
													self->WS_Close(code, reason);
											};
											ws_handler->OnUpgrade(info);
										}
									}
								}
								m_ws_session_id = reply_.ws_session.id;
								start_ws_session_renewal();
								websocket_parser.Start();
							}
							catch (const std::exception &e)
							{
								error_text = std::string("exception: ") + e.what();
							}
							catch (...)
							{
								error_text = "unknown exception";
							}
							if (!error_text.empty())
							{
								if (m_logger) m_logger->Log(LogLevel::Error, "%s -> %s while starting the websocket handler, closing the connection",
									host_remote_endpoint_address_.c_str(), error_text.c_str());
								WS_Close(1011, "");
							}
							// todo: check if multiple connection from the same client in CONNECTING state?
						}
						else if (reply_.status == reply::sse_stream) {
							// Send plain HTTP 200 SSE headers -- sse_stream is an internal sentinel
							// and must never be serialised as a real HTTP status code.
							// Build SSE headers, including any extra headers set on the reply (e.g. CORS).
							// Deduplicate against the fixed headers above, and guard against CRLF injection.
							std::string sse_headers =
								"HTTP/1.1 200 OK\r\n"
								"Content-Type: text/event-stream\r\n"
								"Transfer-Encoding: chunked\r\n"
								"Cache-Control: no-cache\r\n"
								"Connection: keep-alive\r\n"
								"X-Accel-Buffering: no\r\n";
							std::set<std::string> emitted_headers = {
								"content-type", "cache-control", "connection",
								"transfer-encoding", "x-accel-buffering",
								"content-length"  // SSE has no fixed body length; suppress any Content-Length added by page handlers
							};
							for (const auto& h : reply_.headers)
							{
								if (h.name.find_first_of("\r\n") != std::string::npos ||
									h.value.find_first_of("\r\n") != std::string::npos)
									continue;
								std::string lower_name = boost::to_lower_copy(h.name);
								if (emitted_headers.insert(lower_name).second)
									sse_headers += h.name + ": " + h.value + "\r\n";
							}
							sse_headers += "\r\n";
							// Write the header block and flip connection_type in one strand task
							// (WriteThenSetConnectionType) rather than assigning connection_type
							// here directly: MyWrite now defers, so an unguarded assignment right
							// here would let a later-executing header write observe
							// connection_sse too early and wrongly chunk-encode the header block
							// itself instead of only the body writes that follow it.
							WriteThenSetConnectionType(sse_headers, ConnectionType::connection_sse);
							keepalive_ = true;

							// Application code, as for a websocket above: a failure here ends
							// this stream only.
							std::string error_text;
							try
							{
								auto* webem = request_handler_.Get_myWebem();
								if (webem)
								{
									std::string req_path = webem->ExtractRequestPath(request_.uri);
									auto factory = webem->GetSseFactory(req_path);
									if (factory)
									{
										std::weak_ptr<connection> weak_self = shared_from_this();
										auto writer = [weak_self](const std::string& data) {
											if (auto self = weak_self.lock())
												self->MyWrite(data);
										};
										sse_handler_ = factory(writer, reply_.sse_session, reply_.sse_context);
										if (!sse_handler_)
											throw std::runtime_error("no handler created");
										webem->RegisterSseHandler(sse_handler_);
										sse_handler_->Start();
									}
								}
							}
							catch (const std::exception &e)
							{
								error_text = std::string("exception: ") + e.what();
							}
							catch (...)
							{
								error_text = "unknown exception";
							}
							if (!error_text.empty())
							{
								if (m_logger) m_logger->Log(LogLevel::Error, "%s -> %s while starting the SSE handler, closing the connection",
									host_remote_endpoint_address_.c_str(), error_text.c_str());
								post_stop();
							}
							// Do NOT call read_more() -- SSE is server-to-client only.
							// request_ is not needed again on this connection (the http
							// case above is never reached once connection_type has moved
							// to connection_sse), but clear it anyway so it does not sit
							// around holding the last request's headers.
							request_ = request();
							// Nothing is read, but this timer sends the keepalive comment,
							// which also finds out that the client is gone.
							if (!stopped_)
								reset_read_timeout();
							return;
						}
						else if (reply_.status == reply::download_file) {
							std::string filename = reply_.download_path;
							std::string attachment = reply_.download_name;
							const std::string content_type = reply_.download_content_type;
							if (filename.empty())
							{
								// A handler that sets status and content itself instead of
								// calling reply::set_download_file() passes
								// "<file path>\r\n<attachment name>" in content.
								const size_t npos = reply_.content.find("\r\n");
								if (npos != std::string::npos)
								{
									filename = reply_.content.substr(0, npos);
									attachment = reply_.content.substr(npos + 2);
								}
							}
							if (filename.empty())
							{
								reply_ = reply::stock_reply(reply::internal_server_error);
							}
							else if (send_file(filename, attachment, content_type, request_.method == "HEAD", reply_))
							{
								// send_file() takes over writing the response; request_ has
								// no further use here, and this bypasses the reset below.
								request_ = request();
								return;
							}
							// Otherwise send_file() has replaced reply_ with a stock error
							// reply, so reply_.status is no longer download_file (102, an
							// internal sentinel that must never reach the wire) and the
							// ordinary reply-writing path below sends that error.
						}
						remove_download_file();

						if (request_.keep_alive && ((reply_.status == reply::ok) || (reply_.status == reply::no_content) || (reply_.status == reply::not_modified))) {
							// Allows request handler to override the header (but it should not)
							reply::add_header_if_absent(&reply_, "Connection", "Keep-Alive");
							std::stringstream ss;
							ss << "max=" << default_max_requests_ << ", timeout=" << read_timeout_;
							reply::add_header_if_absent(&reply_, "Keep-Alive", ss.str());
						}
						else if (!keepalive_ && (reply_.status != reply::switching_protocols)) {
							// We really are going to close (keepalive_ is what read_more()
							// below tests), so say so. An HTTP/1.1 client is entitled to
							// assume the connection stays open unless told otherwise, and a
							// silent close leaves it to find out by having its next request
							// fail -- which, on a non-idempotent request it then retries, is
							// worse than a wasted round trip.
							//
							// Keyed on keepalive_ rather than on the status test above: a 404
							// or 500 on an otherwise healthy keep-alive connection is still
							// reused (read_more() is still called), and announcing "close"
							// there would throw away a perfectly good connection on every
							// missing favicon.
							//
							// Excluded for 101, where "Connection: Upgrade" is already set and
							// the connection very much continues.
							reply::add_header_if_absent(&reply_, "Connection", "close");
						}

						if (reply_.status == reply::switching_protocols) {
							// Write the 101 response and flip connection_type in one strand task
							// (WriteThenSetConnectionType), not a plain MyWrite() followed by an
							// unguarded assignment here: MyWrite now defers its work onto
							// strand_, so assigning connection_type here, synchronously, would
							// let it run before the queued 101 write and any pre-upgrade frames
							// already queued ahead of it (from the handler's Start(), above) --
							// exactly the ordering the comment there warns against.
							WriteThenSetConnectionType(reply_.to_string(request_.method), ConnectionType::connection_websocket);
						}
						else {
							WriteAnswer(reply_.to_string(request_.method));
						}

						if (keepalive_) {
							if ((_buf->size() > 0) && (reply_.status != reply::switching_protocols)) {
								// The next request (or a part of it) came along with
								// this one, and the client may wait for its answer
								// without sending anything more. It is handled when
								// this answer is out (handle_write), so many requests
								// in one packet do not put all their answers in memory.
								request_buffered_ = true;
								if (!stopped_)
									reset_read_timeout();
							}
							else
								read_more();
						}
						status_ = WAITING_WRITE;
						// This request's processing is finished; request_ has no further
						// use (the websocket-upgrade case above has already switched
						// connection_type, so the http case will not read it again either).
						// Clear it now rather than leaving it to be overwritten byte-by-byte
						// by the next request's parse, so a shorter next request cannot
						// inherit stale headers or a stale URI from this one.
						request_ = request();
					}
					else if (!result)
					{
						// A malformed first request still ends the slow-trickle exposure
						// initial_request_timeout guards against just as a well-formed one
						// does -- the connection is about to be dropped anyway (keepalive_
						// is forced false just below), so there is nothing left for that
						// timer to usefully bound. Harmless no-op on a later request.
						cancel_initial_request_timeout();

						// Transfer-Encoding is the one rejection that isn't just a malformed
						// request: chunked decoding is not implemented, so it is a 501 rather
						// than a 400. Each size limit maps to the status that names the part
						// actually breached -- a client told "431 Request Header Fields Too
						// Large" after uploading an oversized file would go looking at its
						// headers -- and the server-wide budget maps to 503 because it is
						// transient and worth retrying, unlike the per-request cap.
						// Everything else the parser refuses (bad framing, disagreeing
						// Content-Length headers, ...) is a plain bad request. This is a
						// switch rather than a ternary, and deliberately has no default
						// label, so that adding a new reject_reason without also adding a
						// case here is a compiler warning instead of a silent fall into
						// "everything maps to bad_request".
						reply::status_type reject_status = reply::bad_request;
						switch (request_parser_.last_reject_reason())
						{
						case request_parser::reject_reason::not_implemented:
							reject_status = reply::not_implemented;
							break;
						case request_parser::reject_reason::header_too_large:
							reject_status = reply::request_header_fields_too_large;
							break;
						case request_parser::reject_reason::uri_too_long:
							reject_status = reply::uri_too_long;
							break;
						case request_parser::reject_reason::body_too_large:
							reject_status = reply::payload_too_large;
							break;
						case request_parser::reject_reason::body_budget_exhausted:
						case request_parser::reject_reason::body_storage_failed:
							reject_status = reply::service_unavailable;
							break;
						case request_parser::reject_reason::body_not_authenticated:
							reject_status = reply::unauthorized;
							break;
						case request_parser::reject_reason::bad_request:
						case request_parser::reject_reason::none:
							reject_status = reply::bad_request;
							break;
						}

						// Every input that reaches here is chosen by the client, so a line
						// per malformed request would let anyone fill an operator's log by
						// sending junk. It is still logged at Status level once per address
						// per minute, so scanners stay visible (and bannable, for example
						// by fail2ban); the repeats go to Debug. Nothing has gone wrong on
						// this side; a bad request was correctly rejected.
						//
						// The previous wording ("Error parsing http request address")
						// also misread: the peer address parsed fine and is only context
						// here. What failed is the request, and the reason -- which is
						// what an operator chasing a limit that is set too low actually
						// needs -- was not reported at all.
						if (m_logger)
						{
							if (connection_manager_.should_log_client_error(host_remote_endpoint_address_))
								m_logger->Log(LogLevel::Status, "%s -> rejected malformed or oversized request, replying %d",
									host_remote_endpoint_address_.c_str(), static_cast<int>(reject_status));
							else
								m_logger->Debug(DebugCategory::WebServer, "%s -> rejected malformed or oversized request, replying %d",
									host_remote_endpoint_address_.c_str(), static_cast<int>(reject_status));
						}
						reply_ = reply::stock_reply(reject_status);
						if (reject_status == reply::unauthorized)
						{
							try
							{
								request_handler_.refuse_large_body(request_, reply_);
							}
							catch (...)
							{
								if (m_logger) m_logger->Log(LogLevel::Error, "%s -> exception refusing request",
									host_remote_endpoint_address_.c_str());
								reply_ = reply::stock_reply(reject_status);
							}
						}
						reply::add_header(&reply_, "Connection", "close");
						WriteThenLinger(reply_.to_string(request_.method));
						// The connection is being dropped, so nothing will parse another request on it, but
						// reset defensively rather than leave a rejected request's partial
						// state lying around on the connection object.
						request_parser_.reset();
						request_ = request();
						buf_parsed_offset_ = 0;
					}
					else
					{
						// Request is incomplete (indeterminate tribool), not rejected.
						// buf_parsed_offset_ is deliberately left as parsing just set it
						// above rather than reset to 0 here: that is exactly what lets
						// the next handle_read callback resume parsing where this one
						// left off instead of restarting from byte 0 of _buf.
						if (request_.body_file)
						{
							// What has been parsed is on disk now. Receiving it is
							// progress, however long the whole upload takes.
							_buf->consume(buf_parsed_offset_);
							buf_parsed_offset_ = 0;
							reset_abandoned_timeout();
						}
						read_more();
					}
					break;
				case ConnectionType::connection_websocket_closing:
					// Our close frame is queued or out: nothing more is parsed or
					// dispatched (after a protocol error the rest of the stream is not
					// even frames). Read and discard until the client closes its end
					// (EOF below) or ws_close_timer_ gives up on it.
					_buf->consume(_buf->size());
					read_more();
					break;
				case ConnectionType::connection_websocket:
					// Drain all complete frames from the buffer before yielding back to
					// the async read loop. Without this loop, bursts of frames that all
					// arrive in a single async_read_some callback leave frames 2..N stuck
					// in _buf until the next byte arrives from the network.
					do {
						begin = static_cast<const char*>(_buf->data().data());
						// parse() runs the application's message handler: an exception
						// from there ends this connection only, it must not unwind out
						// of this completion handler and stop the server thread.
						bytes_consumed = 0;
						std::string error_text;
						try
						{
							result = websocket_parser.parse((const unsigned char*)begin, _buf->size(), bytes_consumed, keepalive_);
						}
						catch (const std::exception &e)
						{
							error_text = std::string("exception: ") + e.what();
						}
						catch (...)
						{
							error_text = "unknown exception";
						}
						if (!error_text.empty())
						{
							if (m_logger) m_logger->Log(LogLevel::Error, "%s -> %s in websocket message handler, closing the connection",
								host_remote_endpoint_address_.c_str(), error_text.c_str());
							keepalive_ = false;
							WS_Close(1011, "");
						}
						_buf->consume(bytes_consumed);
					} while (keepalive_ && bytes_consumed > 0 && _buf->size() > 0);

					if (keepalive_) {
						read_more();
					}
					else {
						// The parser ended the connection (a close frame from the client,
						// a handler returning false, a protocol error or an oversized
						// frame) and asked for a close frame through WS_Close, which
						// writes it and enters the closing state in one strand task.
						// Once that frame is out handle_write half-closes the socket and
						// reading resumes, discarding, until the client closes too.
						// Every parser path that clears keep_alive asks for a close;
						// this one is a backstop and does nothing when that close is
						// already queued (only the first close counts).
						WS_Close(1002, "");
					}
					break;
				}
			}
			else if (error == boost::asio::error::eof)
			{
				connection_manager_.stop(shared_from_this());
			}
			else if (error != boost::asio::error::operation_aborted)
			{
				connection_manager_.stop(shared_from_this());
			}
		}

		void connection::handle_write(const boost::system::error_code& error, size_t bytes_transferred)
		{
			std::unique_lock<std::mutex> lock(writeMutex);
			write_buffer.clear();
			write_in_progress = false;
			bool stopConnection = false;
			if (!error && !writeQ.empty())
			{
				std::string buf = writeQ.front();
				writeQ.pop_front();
				// Keep the queued-byte accounting in step with the deque itself.
				// Under normal operation writeQ_bytes_ is exactly the sum of the element
				// sizes, so the guard below never trips. It exists so that a hypothetical
				// accounting drift degrades into a clamp rather than an unsigned wrap that
				// would instantly exceed the bound and kill healthy connections. Drift is
				// a bug, so say so loudly rather than hiding it.
				if (writeQ_bytes_ < buf.size()) {
					if (m_logger) m_logger->Log(LogLevel::Error,
						"%s -> write queue accounting drift (%zu < %zu); please report",
						host_remote_endpoint_address_.c_str(), writeQ_bytes_, buf.size());
					writeQ_bytes_ = 0;
				}
				else {
					writeQ_bytes_ -= buf.size();
				}
				SocketWrite(buf);
				if (keepalive_)
				{
					reset_abandoned_timeout();
				}
				return;
			}

			const bool start_file = file_write_waiting_;
			file_write_waiting_ = false;

			// Stop needs to be outside the lock to avoid potential deadlocks.
			lock.unlock();

			if (start_file)
			{
				if (error)
					finish_send_file(); // closes and removes the file, stops the connection
				else
					start_file_write();
			}
			else if (error == boost::asio::error::operation_aborted)
			{
				connection_manager_.stop(shared_from_this());
			}
			else if (error)
			{
					if (connection_type == ConnectionType::connection_sse && sse_handler_)
					{
						auto* webem = request_handler_.Get_myWebem();
						if (webem)
							webem->ScheduleSseHandlerCleanup(std::move(sse_handler_));
						else
							try { sse_handler_->Stop(); } catch (...) {}
						sse_handler_.reset();
					}
					connection_manager_.stop(shared_from_this());
			}
			else if (connection_type == ConnectionType::connection_websocket_closing)
			{
				// The close frame is the last thing ever queued on a closing
				// websocket, so an empty queue here means it is out.
				FinishWebsocketClose();
			}
			else if (stopped_)
			{
				// The client closed its side while this answer was written, and the
				// end of the write was handled after that. A timer started now would
				// keep this object in memory, outside every connection limit.
			}
			else if (keepalive_ || (connection_type == ConnectionType::connection_websocket))
			{
				// An open websocket with keepalive_ already cleared: the parser has
				// asked for a close (WS_Close) whose strand task has not run yet, so
				// the close frame is not even queued. Stopping here would lose it;
				// that task queues it and the closing branch above finishes the job.
				status_ = ENDING_WRITE;
				reset_abandoned_timeout();
				// The client has the full read timeout for its next request, however
				// long this answer took to write
				if ((connection_type == ConnectionType::connection_http) && read_pending_)
					reset_read_timeout();
				if (request_buffered_ && !answer_pending_)
					handle_read(boost::system::error_code(), 0);
			}
			else if (answer_pending_)
			{
				// This was the previous answer. The request after it, which asked
				// for the close, has its own answer waiting on strand_.
				reset_abandoned_timeout();
			}
			else
			{
				//Everything has been send. Closing connection.
				if (linger_after_write_)
					start_linger();
				else
					connection_manager_.stop(shared_from_this());
			}
		}

		void connection::WriteAnswer(const std::string& buf)
		{
			answer_pending_ = true;
			boost::asio::post(strand_, [self = shared_from_this(), buf]() {
				self->answer_pending_ = false;
				if (!self->stopped_)
					self->MyWriteOnStrand(buf);
			});
		}

		void connection::WriteThenLinger(const std::string& buf)
		{
			boost::asio::post(strand_, [self = shared_from_this(), buf]() {
				if (self->stopped_)
					return;
				// Together with the write: cleared any earlier, the end of a previous
				// response still being written would close the connection first.
				self->keepalive_ = false;
				self->linger_after_write_ = true;
				self->MyWriteOnStrand(buf);
			});
		}

		void connection::start_linger()
		{
			if (stopped_)
				return;
			status_ = ENDING_WRITE;
			boost::system::error_code ignored_ec;
			socket().shutdown(boost::asio::ip::tcp::socket::shutdown_send, ignored_ec);
			_buf->consume(_buf->size());
			linger_chunk_.resize(kLingerChunkBytes);
			linger_deadline_ = std::chrono::steady_clock::now() + std::chrono::seconds(kLingerTotalSeconds);
			arm_linger_timer();
			linger_read();
		}

		void connection::arm_linger_timer()
		{
			linger_timer_.expires_at(std::min(std::chrono::steady_clock::now() + std::chrono::seconds(kLingerIdleSeconds), linger_deadline_));
			linger_timer_.async_wait([self = shared_from_this()](const boost::system::error_code &err) {
				if (err || self->stopped_)
					return;
				// Already on its way when data arrived and moved the deadline
				if (self->linger_timer_.expiry() > std::chrono::steady_clock::now())
					return;
				self->connection_manager_.stop(self);
			});
		}

		void connection::linger_read()
		{
			auto on_read = [self = shared_from_this()](const boost::system::error_code &err, std::size_t bytes) {
				if (self->stopped_)
					return;
				self->linger_bytes_ += bytes;
				if (err || (self->linger_bytes_ > self->linger_max_bytes_)) {
					// eof (the client closed), any error, or enough
					self->connection_manager_.stop(self);
					return;
				}
				self->arm_linger_timer();
				self->linger_read();
			};
			if (secure_) {
#ifdef WWW_ENABLE_SSL
				// The TCP socket below TLS: the data is thrown away, so there is no
				// need to decrypt it
				sslsocket_->next_layer().async_read_some(boost::asio::buffer(linger_chunk_), std::move(on_read));
#endif
			}
			else {
				socket_->async_read_some(boost::asio::buffer(linger_chunk_), std::move(on_read));
			}
		}

		/// Close this connection from any thread.
		///
		/// MyWrite() may be called by application threads (the documented WebSocket/SSE
		/// writer-callback pattern), but connection_manager is only safe to touch from the
		/// io thread. Posting through the timer's executor guarantees the stop runs there.
		void connection::post_stop() {
			boost::asio::post(read_timer_.get_executor(), [self = shared_from_this()]() {
				self->connection_manager_.stop(self);
			});
		}

		/// schedule the TLS handshake timeout
		void connection::set_handshake_timeout() {
			if (tls_handshake_timeout_ <= 0)
				return; // disabled
			handshake_timer_.expires_after(std::chrono::seconds(tls_handshake_timeout_));
			handshake_timer_.async_wait([self = shared_from_this()](auto &&err) { self->handle_handshake_timeout(err); });
		}

		/// cancel the TLS handshake timeout
		void connection::cancel_handshake_timeout() {
			try {
				handshake_timer_.cancel();
			}
			catch (...) {
				if (m_logger) m_logger->Log(LogLevel::Error, "%s -> exception thrown while canceling handshake timeout", host_remote_endpoint_address_.c_str());
			}
		}

		/// drop a connection that never completed its TLS handshake
		void connection::handle_handshake_timeout(const boost::system::error_code& error) {
			if (error == boost::asio::error::operation_aborted)
				return; // handshake completed, timer cancelled
			if (error)
				return;
			if (status_ != WAITING_HANDSHAKE)
				return; // already progressed; nothing to do
#ifdef WWW_ENABLE_SSL
			if (plain_redirect_) {
				// A plain HTTP client that did not finish its request head, or did
				// not close after the redirect: debug only, like the redirect itself.
				if (m_logger) m_logger->Debug(DebugCategory::WebServer, "%s -> plain HTTP connection on the TLS port not finished within %d seconds, dropping connection",
					host_remote_endpoint_address_.c_str(), tls_handshake_timeout_);
				connection_manager_.stop(shared_from_this());
				return;
			}
#endif
			// Throttled per address like a rejected request: a client that never finishes
			// the handshake could otherwise add a line for every connection it opens
			if (m_logger)
			{
				if (connection_manager_.should_log_client_error(host_remote_endpoint_address_))
					m_logger->Log(LogLevel::Status, "%s -> TLS handshake not completed within %d seconds, dropping connection",
						host_remote_endpoint_address_.c_str(), tls_handshake_timeout_);
				else
					m_logger->Debug(DebugCategory::WebServer, "%s -> TLS handshake not completed within %d seconds, dropping connection",
						host_remote_endpoint_address_.c_str(), tls_handshake_timeout_);
			}
			connection_manager_.stop(shared_from_this());
		}

		/// schedule the initial-request timeout (see server_settings::initial_request_timeout)
		void connection::set_initial_request_timeout() {
			if (initial_request_timeout_ <= 0)
				return; // disabled
			initial_request_timer_.expires_after(std::chrono::seconds(initial_request_timeout_));
			initial_request_timer_.async_wait([self = shared_from_this()](auto &&err) { self->handle_initial_request_timeout(err); });
		}

		void connection::extend_initial_request_timeout_for_body(size_t content_length) {
			if (initial_request_timeout_ <= 0)
				return; // deadline disabled entirely; nothing to extend
			if (min_request_body_rate_ == 0)
			{
				// Rate floor disabled: the operator has opted out of bounding the
				// body phase by time, so the flat deadline must not apply to it
				// either -- leaving it armed would reintroduce exactly the failure
				// this function exists to prevent.
				cancel_initial_request_timeout();
				return;
			}

			// Seconds this body is allowed, at the configured floor throughput.
			// Computed in 64-bit and clamped: content_length is already bounded by
			// max_request_body_size / kMaxContentLength, but the clamp keeps the
			// arithmetic obviously safe if either is ever raised.
			const uint64_t allowance = static_cast<uint64_t>(content_length)
				/ static_cast<uint64_t>(min_request_body_rate_);
			constexpr uint64_t kMaxExtensionSeconds = 24ULL * 60 * 60;
			const uint64_t seconds = (std::min)(
				static_cast<uint64_t>(initial_request_timeout_) + allowance,
				kMaxExtensionSeconds);

			if (m_logger) m_logger->Debug(DebugCategory::WebServer,
				"%s -> body of %zu bytes admitted, initial-request deadline extended to %llu seconds",
				host_remote_endpoint_address_.c_str(), content_length,
				static_cast<unsigned long long>(seconds));

			// expires_after() on an already-pending timer cancels the outstanding
			// wait; handle_initial_request_timeout() returns early on
			// operation_aborted, so the superseded handler is a no-op.
			initial_request_timer_.expires_after(std::chrono::seconds(seconds));
			initial_request_timer_.async_wait([self = shared_from_this()](auto &&err) { self->handle_initial_request_timeout(err); });
		}

		/// cancel the initial-request timeout
		void connection::cancel_initial_request_timeout() {
			try {
				initial_request_timer_.cancel();
			}
			catch (...) {
				if (m_logger) m_logger->Log(LogLevel::Error, "%s -> exception thrown while canceling initial-request timeout", host_remote_endpoint_address_.c_str());
			}
		}

		/// Drop a connection that has not completed its first HTTP request within
		/// initial_request_timeout seconds of when reading began -- unlike
		/// read_timer_, this is never reset by individual bytes arriving, so a
		/// client trickling data slowly enough to keep dodging the per-read
		/// timeout cannot use that to hold a global connection slot (see
		/// max_connections) indefinitely without ever completing a request.
		void connection::handle_initial_request_timeout(const boost::system::error_code& error) {
			if (error == boost::asio::error::operation_aborted)
				return; // first request completed (or connection already stopping), timer cancelled
			if (error)
				return;
			// Throttled per address like the TLS handshake timeout: a client that never
			// completes a request could otherwise add a line for every connection it opens
			if (m_logger)
			{
				if (connection_manager_.should_log_client_error(host_remote_endpoint_address_))
					m_logger->Log(LogLevel::Status, "%s -> no complete request within %d seconds of connecting, dropping connection",
						host_remote_endpoint_address_.c_str(), initial_request_timeout_);
				else
					m_logger->Debug(DebugCategory::WebServer, "%s -> no complete request within %d seconds of connecting, dropping connection",
						host_remote_endpoint_address_.c_str(), initial_request_timeout_);
			}
			connection_manager_.stop(shared_from_this());
		}

		// schedule read timeout timer
		void connection::set_read_timeout() {
			write_progress_ = false;
			read_timer_.expires_after(std::chrono::seconds(read_timeout_));
			read_timer_.async_wait([self = shared_from_this()](auto &&err) { self->handle_read_timeout(err); });
		}

		/// simply cancel read timeout timer
		void connection::cancel_read_timeout() {
			try {
				read_timer_.cancel();
			}
			catch (...) {
				if (m_logger) m_logger->Log(LogLevel::Error, "%s -> exception thrown while canceling read timeout", host_remote_endpoint_address_.c_str());
			}
		}

		/// reschedule read timeout timer
		void connection::reset_read_timeout() {
			cancel_read_timeout();
			set_read_timeout();
		}

		/// stop connection on read timeout
		void connection::handle_read_timeout(const boost::system::error_code& error) {
			if (!error && keepalive_ && (connection_type == ConnectionType::connection_websocket)) {
				// For WebSockets that requested keep-alive, use a Server side Ping
				websocket_parser.SendPing();
				// With ws_pong_timeout set, the client must answer it in time. The
				// deadline is not moved by later pings while one is outstanding.
				if ((ws_pong_timeout_ > 0) && !ws_pong_pending_) {
					ws_pong_pending_ = true;
					ws_pong_timer_.expires_after(std::chrono::seconds(ws_pong_timeout_));
					ws_pong_timer_.async_wait([self = shared_from_this()](const boost::system::error_code& err) {
						self->handle_ws_pong_timeout(err);
					});
				}
			}
			else if (!error && keepalive_ && (connection_type == ConnectionType::connection_sse)) {
				// SSE clients never send data, so the read timer must not close the connection.
				// Send a comment line as a keepalive and reschedule the timer. This handler
				// only ever runs on the io thread, so reset_read_timeout() below is not racing
				// anything; MyWrite() itself now just posts the write onto strand_ and returns.
				MyWrite(": keepalive\n\n");
				reset_read_timeout();
			}
			else if (!error && write_progress_ && (connection_type == ConnectionType::connection_http)) {
				// Nothing was read because an answer is still being written, and the
				// client is taking it: a long answer over a slow line. One that takes
				// nothing for a whole period ends below.
				set_read_timeout();
			}
			else if (!error)
			{
				connection_manager_.stop(shared_from_this());
			}
			else if (error != boost::asio::error::operation_aborted)
			{
				if (m_logger) m_logger->Log(LogLevel::Error, "connection::handle_read_timeout Error: %s", error.message().c_str());
				connection_manager_.stop(shared_from_this());
			}
		}

		/// schedule abandoned timeout timer
		void connection::set_abandoned_timeout() {
			abandoned_timer_.expires_after(std::chrono::seconds(default_abandoned_timeout_));
			abandoned_timer_.async_wait([self = shared_from_this()](auto &&err) { self->handle_abandoned_timeout(err); });
		}

		/// simply cancel abandoned timeout timer
		void connection::cancel_abandoned_timeout() {
			try {
				abandoned_timer_.cancel();
			}
			catch (...) {
				if (m_logger) m_logger->Log(LogLevel::Error, "%s -> exception thrown while canceling abandoned timeout", host_remote_endpoint_address_.c_str());
			}
		}

		/// reschedule abandoned timeout timer
		void connection::set_request_addresses(request &req) const {
			req.host_remote_address = host_remote_endpoint_address_;
			req.host_local_address = host_local_endpoint_address_;
			if (req.host_remote_address.substr(0, 7) == "::ffff:")
				req.host_remote_address = req.host_remote_address.substr(7);
			if (req.host_local_address.substr(0, 7) == "::ffff:")
				req.host_local_address = req.host_local_address.substr(7);
			req.host_remote_port = host_remote_endpoint_port_;
			req.host_local_port = host_local_endpoint_port_;
		}

		void connection::setup_body_files(const server_settings &settings) {
			linger_max_bytes_ = kLingerMaxBytes;
			if (settings.body_spill_directory.empty())
				return;
			linger_max_bytes_ = (std::max)(kLingerMaxBytes, settings.max_spill_body_size + kLingerMaxBytes / 4);
			request_parser_.set_body_file_hook(settings.body_spill_threshold, settings.max_spill_body_size,
				[this, directory = settings.body_spill_directory](request &req) {
					set_request_addresses(req);
					try
					{
						if (!request_handler_.accept_body_file(req))
							return false;
						req.body_file = upload_file::create(directory, static_cast<size_t>(req.content_length));
					}
					catch (const std::exception &e)
					{
						if (m_logger) m_logger->Log(LogLevel::Error, "%s -> upload: %s", host_remote_endpoint_address_.c_str(), e.what());
						return false;
					}
					if (req.body_file)
						extend_initial_request_timeout_for_body(static_cast<size_t>(req.content_length));
					else if (m_logger)
						m_logger->Log(LogLevel::Error, "%s -> upload of %d bytes refused: cannot write it to '%s' (disk full?)",
							host_remote_endpoint_address_.c_str(), req.content_length, directory.c_str());
					return true;
				});
		}

		void connection::reset_abandoned_timeout() {
			cancel_abandoned_timeout();
			set_abandoned_timeout();
		}

		/// stop connection on abandoned timeout
		void connection::handle_abandoned_timeout(const boost::system::error_code& error) {
			if (error != boost::asio::error::operation_aborted) {
				// Debug, not Status: this fires routinely when a client (tablets/phones
				// dropping Wi-Fi, browsers discarding background tabs) leaves a
				// connection behind without a clean teardown. The timer reaping it is
				// normal housekeeping, not something an operator needs to see per event.
				if (m_logger) m_logger->Debug(DebugCategory::WebServer, "%s -> handle abandoned timeout (status=%d)", host_remote_endpoint_address_.c_str(), status_);
				connection_manager_.stop(shared_from_this());
			}
		}

		// Interval at which the WebSocket session renewal timer fires.
		// Must be shorter than SHORT_SESSION_TIMEOUT/2 (defined in cWebem.cpp) so that
		// RenewSessionIfNeeded() reliably catches the renewal window before expiry.
		static constexpr int kWsSessionRenewalInterval = 60; // seconds

		/// Start periodic session renewal timer for an authenticated WebSocket connection.
		/// Fires every kWsSessionRenewalInterval seconds so the session stays alive
		/// even when the client sends no HTTP requests (e.g. passive dashboard pages).
		void connection::start_ws_session_renewal() {
			if (m_ws_session_id.empty())
				return;
			ws_session_renewal_timer_.expires_after(std::chrono::seconds(kWsSessionRenewalInterval));
			ws_session_renewal_timer_.async_wait([self = shared_from_this()](const boost::system::error_code& err) {
				self->handle_ws_session_renewal(err);
			});
		}

		void connection::cancel_ws_session_renewal() {
			try {
				ws_session_renewal_timer_.cancel();
			}
			catch (...) {}
		}

		void connection::handle_ws_session_renewal(const boost::system::error_code& error) {
			if (error == boost::asio::error::operation_aborted)
				return;
			if (connection_type != ConnectionType::connection_websocket)
				return;
			auto* webem = request_handler_.Get_myWebem();
			if (webem && !m_ws_session_id.empty())
				webem->RenewSessionIfNeeded(m_ws_session_id);
			start_ws_session_renewal();
		}

	} // namespace server
} // namespace http
