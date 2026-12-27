//
// connection.h
// ~~~~~~~~~~~~~~
//
// Copyright (c) 2003-2008 Christopher M. Kohlhoff (chris at kohlhoff dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//
#pragma once
#ifndef HTTP_CONNECTION_H
#define HTTP_CONNECTION_H

#include <optional>
#include <boost/asio.hpp>
#include <cstdint>
#include <deque>
#include <fstream>
#include <memory>
#include <string>
#include <vector>
#include "reply.h"
#include "request.h"
#include "request_handler.h"
#include "request_parser.h"
#include "Websockets.h"
#include "IWebServerLogger.h"
#include "ISseHandler.h"
#include "server_settings.h"
#ifdef WWW_ENABLE_SSL
#include <boost/asio/ssl.hpp>
typedef boost::asio::ssl::stream<boost::asio::ip::tcp::socket> ssl_socket;
#endif

namespace http {
	namespace server {

		class connection_manager;
		class CWebsocket;

		/// Represents a single connection from a client.
		class connection
			: public std::enable_shared_from_this<connection>
		{
		public:
			connection(const connection&) = delete;
			connection& operator=(const connection&) = delete;

			struct _tRemoteClients
			{
				time_t last_seen = 0;
				std::string host_remote_endpoint_address_;
				std::string host_local_endpoint_port_;
				std::string host_last_request_uri_;
			};
			/// Construct a connection with the given io_context.
			/// The resource limits are copied out of `settings` by value; no reference
			/// to the settings object is retained, so its lifetime does not matter here.
			explicit connection(boost::asio::io_context& io_context,
				connection_manager& manager, request_handler& handler, int timeout,
				const server_settings& settings,
				WebServerLogger logger = nullptr);
#ifdef WWW_ENABLE_SSL
			explicit connection(boost::asio::io_context& io_context,
				connection_manager& manager, request_handler& handler, int timeout, boost::asio::ssl::context& context,
				const server_settings& settings,
				WebServerLogger logger = nullptr);
#endif
			/// Last-resort cleanup: a websocket handler that stop() never reached
			/// (the connection was never stopped) gets its Stop() here.
			~connection();

			/// Get the socket associated with the connection.
#ifdef WWW_ENABLE_SSL
			ssl_socket::lowest_layer_type& socket();
#else
			boost::asio::ip::tcp::socket& socket();
#endif

			/// Start the first asynchronous operation for the connection.
			void start();

#ifdef WWW_ENABLE_SSL
			/// The allowed_hosts list a plain HTTP redirect checks the Host
			/// against (ssl_server_settings::redirect_plain_http). Set by
			/// ssl_server before start(); one list shared by all connections.
			void set_redirect_allowed_hosts(std::shared_ptr<const std::vector<std::string>> hosts)
			{
				redirect_allowed_hosts_ = std::move(hosts);
			}
#endif

			/// Stop all asynchronous operations associated with the connection.
			void stop();

			// send packet over websocket
			void WS_Write(const std::string& packet_data);
			// send binary packet over websocket
			void WS_WriteBinary(const std::string& data);
			/// Close the websocket with a status code and reason (see
			/// WebsocketUpgradeInfo::close). Callable from any thread; the work runs
			/// on strand_. Only the first close of a connection counts.
			void WS_Close(uint16_t code, const std::string& reason);
			/// The same with a ready-made close payload, which may be empty (no
			/// status code): the parser's answer to a client close without one.
			void WS_ClosePayload(const std::string& payload);
			/// Add content to write buffer
			void MyWrite(const std::string& buf);
			/// Timer handlers
			void handle_timeout(const boost::system::error_code& error);

			/// Timer handlers
			void handle_read_timeout(const boost::system::error_code& error);
			void handle_abandoned_timeout(const boost::system::error_code& error);
			void handle_ws_session_renewal(const boost::system::error_code& error);

		private:
			/// Handle completion of a read operation.
			void handle_read(const boost::system::error_code& e, std::size_t bytes_transferred);
			void read_more();

			/// Handle completion of a write operation.
			void handle_write(const boost::system::error_code& e, size_t bytes_transferred);
			/// Protect the write queue
			std::mutex writeMutex;
			/// Is protected by writeMutex
			std::deque<std::string> writeQ;
			/// Total bytes currently sitting in writeQ (excludes the in-flight write).
			/// Is protected by writeMutex.
			size_t writeQ_bytes_;
			/// Upper bound for writeQ_bytes_; 0 disables the check.
			size_t max_write_queue_bytes_;
			/// indicates if we are currently writing
			bool write_in_progress;
			void SocketWrite(const std::string& buf);
			/// The body of MyWrite(), run only on strand_ (see below). Split out so
			/// WS_Write/WS_WriteBinary can reach it without bouncing through a second
			/// post() of their own -- they post once, and from inside that single
			/// posted task decide whether to call this or QueuePreUpgradeFrame.
			void MyWriteOnStrand(const std::string& buf);
			/// Queue a WebSocket frame produced before the HTTP 101 response was written.
			/// Keeps writeQ_bytes_ in step, which the raw writeQ.push_back it replaces did not.
			void QueuePreUpgradeFrame(const std::string& frame);
			/// Runs only on strand_. Queue a close frame behind what is already
			/// queued (or, with discard_queued, behind the write in flight only,
			/// dropping the frames still waiting) and enter the closing state in the
			/// same step, so nothing written afterwards can follow the close frame.
			/// Before the 101 response is out the frame joins the pre-upgrade queue
			/// and the closing state is entered by WriteThenSetConnectionType.
			void CloseWebsocketOnStrand(const std::string& payload, bool discard_queued);
			/// Switch to connection_websocket_closing: stop treating the connection
			/// as keep-alive, stop waiting for a pong and start the close grace timer.
			void EnterWebsocketClosing();
			/// Called from handle_write once the close frame (and everything before
			/// it) has been written: half-close the socket so the client sees the end
			/// of the stream, and read (discarding) until the client closes too.
			void FinishWebsocketClose();
			void handle_ws_close_timeout(const boost::system::error_code& error);
			void handle_ws_pong_timeout(const boost::system::error_code& error);
			/// A pong arrived: the client is alive, stop the pong deadline.
			void OnWebsocketPong();
			/// Close this connection from whichever thread noticed the problem.
			/// Posts to the io_context so connection_manager is only ever touched
			/// from the io thread, even when MyWrite is called by an application thread.
			void post_stop();

			/// Start answering with a file on disk (a reply::download_file reply):
			/// open it, write the response header and let handle_write_file() send
			/// the body. Returns false, with rep replaced by the error reply to send
			/// instead, when the transfer cannot start.
			bool send_file(const std::string& filename, const std::string& attachment_name,
				const std::string& content_type, bool head_only, reply& rep);
			/// Completion of one write of a file transfer: sends the next chunk, or
			/// ends the transfer once every byte is out or anything failed (a read
			/// error, a write error, the client going away).
			void handle_write_file(const boost::system::error_code& e, size_t bytes_transferred);
			/// Write the header of the file transfer (file_header_), which starts
			/// it. Only when no other write is in flight. Strand/io thread only.
			void start_file_write();
			/// Close the file, free the chunk buffer and stop the connection.
			void finish_send_file();
			/// Delete the file of a download reply that asked for it. The file has
			/// to be closed: Windows does not delete an open one.
			void remove_download_file();
			/// The file to delete when the transfer is over. Declared before
			/// sendfile_, so that a connection destroyed halfway closes the file
			/// before it is deleted.
			std::shared_ptr<download_file_remover> download_remover_;
			std::ifstream sendfile_;
			/// Bytes of the file still to send. Fixed at the file size when it was
			/// opened, so a file that is still growing is sent up to that size.
			uint64_t sendfile_remaining_{ 0 };
			/// Size of one read from the file and one write to the socket.
			static constexpr size_t file_send_chunk_size = 256 * 1024;
			/// Chunk buffer, allocated with the first chunk and freed when the
			/// transfer ends.
			std::unique_ptr<uint8_t[]> send_buffer_;

			/// Initialize read timeout timer
			void set_read_timeout();
			/// Stop read timeout timer
			void cancel_read_timeout();
			/// Reset read timeout timer
			void reset_read_timeout();

			/// Schedule abandoned timeout timer
			void set_abandoned_timeout();
			/// Stop abandoned timeout timer
			void cancel_abandoned_timeout();
			/// Reschedule abandoned timeout timer
			void reset_abandoned_timeout();

			/// Let large bodies the request handler accepts go to disk.
			void setup_body_files(const server_settings &settings);
			/// Fill in the addresses of both ends of the connection.
			void set_request_addresses(request &req) const;

			/// Start/cancel the TLS handshake timeout. Without it a client that opens a
			/// TCP connection to the HTTPS port and then says nothing holds a socket,
			/// an ssl_socket and three timers for the full abandoned timeout (20 min).
			void set_handshake_timeout();
			void cancel_handshake_timeout();
			void handle_handshake_timeout(const boost::system::error_code& error);

			/// Start/cancel the initial-request timeout (see
			/// server_settings::initial_request_timeout). Started once reading
			/// begins (after the TLS handshake, for a secure listener) and
			/// cancelled the moment the first request on the connection completes
			/// -- successfully or as a rejection, either way real progress was
			/// made. Unlike read_timer_ below, this is never reset by individual
			/// bytes arriving, which is exactly the point: it bounds the total time
			/// a connection may hold its global slot without completing any
			/// request at all, closing the slow-trickle path around the ordinary
			/// per-read timeout.
			void set_initial_request_timeout();
			void cancel_initial_request_timeout();
			void handle_initial_request_timeout(const boost::system::error_code& error);

			/// Re-arm the initial-request deadline once a request body has been
			/// admitted, giving it time proportional to the length the client
			/// declared instead of the flat initial_request_timeout.
			///
			/// Without this, the one-shot deadline that makes slow-trickle attacks
			/// unprofitable also kills a large legitimate upload: a 75 MB database
			/// restore cannot finish inside 30 seconds unless the client sustains
			/// 2.5 MB/s. The extension is finite and derived from a Content-Length
			/// the client committed to up front (and which has already been capped
			/// by max_request_body_size and charged to the server-wide budget), so
			/// the connection still cannot be held open indefinitely.
			/// See server_settings::min_request_body_rate.
			void extend_initial_request_timeout_for_body(size_t content_length);

			/// Start/cancel the periodic session-renewal timer used by WebSocket connections.
			/// Fires every kWsSessionRenewalInterval seconds; delegates threshold logic
			/// to cWebem::RenewSessionIfNeeded so no session constants leak into this file.
			void start_ws_session_renewal();
			void cancel_ws_session_renewal();

			/// Serializes every socket write that can originate off the io thread.
			/// WS_Write/WS_WriteBinary/MyWrite are, by design, called from arbitrary
			/// application threads (the writer-callback pattern demonstrated in
			/// examples/03_websocket) -- asio sockets are not safe for concurrent use,
			/// so the actual write (SocketWrite -> async_write) must not run on the
			/// caller's thread. Those three entry points post their work onto this
			/// strand instead of executing it inline; everything that already only
			/// ever runs on the io thread (reads, the TLS handshake, timers, stop())
			/// needs no such wrapping, because connection_manager's contract already
			/// confines it to that one thread (see connection_manager.h) -- this
			/// strand exists purely to bring the application-thread callers into that
			/// same single-thread world instead of letting them touch the socket
			/// directly. It also makes reading connection_type inside MyWrite/WS_Write
			/// race-free, since that read now happens on the strand too.
			boost::asio::strand<boost::asio::io_context::executor_type> strand_;

			/// Socket for the (PLAIN) connection.
			std::unique_ptr<boost::asio::ip::tcp::socket> socket_;
			//Host EndPoints
			std::string host_remote_endpoint_address_;
			std::string host_remote_endpoint_port_;
			std::string host_local_endpoint_address_;
			std::string host_local_endpoint_port_;
			std::string host_last_request_uri_;

			/// If this is a keep-alive connection or not
			bool keepalive_;

			/// Read timeout in seconds
			int read_timeout_;

			/// Read timeout timer
			boost::asio::steady_timer read_timer_;

			/// Abandoned connection timeout (in seconds)
			long default_abandoned_timeout_;
			/// Abandoned timeout timer
			boost::asio::steady_timer abandoned_timer_;

			/// TLS handshake timeout (in seconds); 0 disables it
			int tls_handshake_timeout_;
			/// TLS handshake timeout timer
			boost::asio::steady_timer handshake_timer_;

			/// Initial-request timeout (in seconds); 0 disables it. See
			/// server_settings::initial_request_timeout and
			/// set_initial_request_timeout()'s doc comment above.
			int initial_request_timeout_;
			/// Initial-request timeout timer
			boost::asio::steady_timer initial_request_timer_;
			/// Throughput floor used to size the body extension above; 0 disables
			/// it. See server_settings::min_request_body_rate.
			size_t min_request_body_rate_;

			/// Session ID for WebSocket connections (used for periodic session renewal)
			std::string m_ws_session_id;
			/// Periodic session renewal timer for WebSocket connections
			boost::asio::steady_timer ws_session_renewal_timer_;

			/// Bounds how long a websocket may stay in the closing state: a client
			/// that neither reads the close frame nor closes its end is dropped when
			/// this fires. Started by EnterWebsocketClosing().
			boost::asio::steady_timer ws_close_timer_;
			/// Seconds a client has to answer a server ping; 0 disables the check.
			/// See server_settings::ws_pong_timeout.
			int ws_pong_timeout_;
			/// Deadline for the pong to the last ping; armed only when
			/// ws_pong_timeout_ > 0.
			boost::asio::steady_timer ws_pong_timer_;

			/// A request was refused, maybe with its body still on the way: once the
			/// answer is out, linger instead of closing. io thread only.
			bool linger_after_write_{ false };
			/// Next moment to give up on a lingering client: a short time after the
			/// last data, never later than linger_deadline_.
			boost::asio::steady_timer linger_timer_;
			std::chrono::steady_clock::time_point linger_deadline_;
			size_t linger_bytes_{ 0 };
			size_t linger_max_bytes_{ 0 };	///< set by setup_body_files()
			std::vector<char> linger_chunk_;
			/// Write the answer to a refused request and end the connection.
			void WriteThenLinger(const std::string& buf);
			/// Closing a socket with unread data resets it, which destroys an answer
			/// the client has not read yet. So shut down only the sending side, then
			/// read and discard until the client closes, for a limited time and size.
			void start_linger();
			void linger_read();
			void arm_linger_timer();
			/// A ping is out and no pong has come back yet. io thread only.
			bool ws_pong_pending_{ false };
			/// A close was asked for (only the first counts), or the connection was
			/// stopped. Read and written on strand_ and in stop(), all on the io thread.
			bool ws_close_requested_{ false };
			/// The close frame has been written and the socket half-closed. io thread only.
			bool ws_close_written_{ false };
			/// An async read is outstanding (set by read_more, cleared at the start
			/// of handle_read), so FinishWebsocketClose never starts a second one.
			bool read_pending_{ false };
			/// stop() has run. io thread only (stop() and strand_ tasks).
			bool stopped_{ false };

			/// The manager for this connection.
			connection_manager& connection_manager_;

			/// The handler used to process the incoming request.
			request_handler& request_handler_;

			/// The parser for the incoming request.
			request_parser request_parser_;

			/// Bytes currently reserved, on behalf of the request presently being
			/// read, from connection_manager's server-wide in-flight-request-body
			/// budget (see server_settings::max_body_bytes_in_flight). 0 when no
			/// reservation is outstanding. Set by the body-admission callback
			/// wired into request_parser_ (see the constructor in connection.cpp)
			/// the moment it is granted, and cleared -- releasing the same amount
			/// back to connection_manager_ -- either when the request completes
			/// normally (handle_read) or when this connection is torn down before
			/// that happens (stop()), so a client that disconnects mid-body cannot
			/// leak its reservation for the life of the process.
			size_t body_bytes_reserved_{ 0 };
			/// Have the parser refuse a body above max_unauthenticated_body_size
			/// from a client that is not signed in.
			void install_body_authorization_check(size_t max_unauthenticated_body_size);

			/// The request currently being parsed (or most recently completed) on
			/// this connection. A member rather than a handle_read local so that a
			/// request split across several read callbacks resumes parsing into
			/// the same object instead of starting over; reset once a request
			/// completes or is rejected, so it must never be read across that
			/// boundary.
			request request_;

			/// our write buffer
			std::string write_buffer;

			/// Header of a file transfer. Not write_buffer: that one can still be
			/// in use by the answer to the previous request.
			std::string file_header_;
			/// A file transfer waits for the answers before it to be written.
			bool file_write_waiting_{ false };
			/// The answer to a request is made, but its strand task has not queued
			/// it yet: handle_write must not close the connection. io thread only.
			bool answer_pending_{ false };
			/// _buf holds (a part of) the next request, which is handled when the
			/// answer to this one is out. No read is pending then. io thread only.
			bool request_buffered_{ false };
			/// The socket took data of an answer since the read timer was started.
			/// io thread only.
			bool write_progress_{ false };
			/// Completion condition of the writes of an answer: writes everything and
			/// notes the progress, so the read timeout can tell a slow client from
			/// one that does not read.
			std::size_t note_write_progress(const boost::system::error_code& error, std::size_t bytes_written);
			/// Write the answer to a request; sets and clears answer_pending_.
			void WriteAnswer(const std::string& buf);

			/// The buffer that we receive data in. Constructed with an explicit
			/// maximum size (see connection.cpp) so a client that ignores every
			/// configured request-size limit hits a clean streambuf allocation
			/// failure -- handled in read_more() -- instead of growing this
			/// without bound.
			/// Optional only so it can be rebuilt: a streambuf never gives memory
			/// back, so after a large request it is replaced by a fresh one.
			std::optional<boost::asio::streambuf> _buf;

			/// How many bytes at the front of _buf's current unconsumed region
			/// have already been fed to request_parser_. Lets handle_read resume
			/// parsing where the previous callback left off instead of
			/// re-parsing from byte 0 every time, which is what made a large
			/// request quadratic in the number of read callbacks it took to
			/// arrive. Reset to 0 whenever _buf is consumed (a request
			/// completed) or parsing is abandoned (a request was rejected).
			size_t buf_parsed_offset_;

			/// The status of the connection (can be initializing, handshaking, waiting, reading, writing)
			enum connection_status {
				INITIALIZING,
				WAITING_HANDSHAKE,
				ENDING_HANDSHAKE,
				WAITING_READ,
				READING,
				WAITING_WRITE,
				ENDING_WRITE
			} status_;

			/// The default number of request to handle with the connection when keep-alive is enabled.
			/// This is the value advertised in the "Keep-Alive: max=" response header.
			unsigned int default_max_requests_;
			/// Hard limit on HTTP requests served by this connection; 0 disables it.
			/// Not applied once the connection has been upgraded to WebSocket or SSE.
			unsigned int max_requests_per_connection_;
			/// Number of complete HTTP requests served so far on this connection
			unsigned int request_count_;

			// secure connection members below
			// secure connection yes/no
			bool secure_;
#ifdef WWW_ENABLE_SSL
			// the SSL socket
			std::unique_ptr<ssl_socket> sslsocket_;
			void handle_handshake(const boost::system::error_code& error);

			/// Plain HTTP on the TLS port (ssl_server_settings::redirect_plain_http).
			/// Everything below runs on the io thread, between start() and the TLS
			/// handshake, and is bounded by handshake_timer_ as a whole.
			/// Copied from ssl_server_settings::redirect_plain_http.
			bool redirect_plain_http_{ false };
			/// server_settings::allowed_hosts, shared by every connection of the
			/// listener (see set_redirect_allowed_hosts); null means none.
			std::shared_ptr<const std::vector<std::string>> redirect_allowed_hosts_;
			/// The first byte was a letter: this connection gets a redirect, not TLS.
			bool plain_redirect_{ false };
			/// The plain request head read so far (at most kMaxPlainRequestHead bytes).
			std::string plain_head_;
			/// Read buffer for the plain request and for draining after the answer.
			std::vector<char> plain_chunk_;
			/// Wait until the client has sent something, then peek at its first byte.
			void start_tls_probe();
			void handle_tls_probe(const boost::system::error_code& error);
			void read_plain_head();
			void handle_plain_head_read(const boost::system::error_code& error, std::size_t bytes_transferred);
			void write_plain_redirect();
			void handle_plain_redirect_written(const boost::system::error_code& error);
			/// After the answer: read and discard until the client closes, so a
			/// request body still in flight cannot turn the close into a reset that
			/// destroys the answer before the client reads it.
			void drain_after_redirect();
#endif

			/// Logger
			WebServerLogger m_logger;

			/// websocket stuff
			CWebsocket websocket_parser;
			enum class ConnectionType {
				connection_http,
				connection_websocket,
				connection_websocket_closing,
				connection_sse
			};
			ConnectionType connection_type;

			/// Write `buf` and flip connection_type to new_type in a single strand
			/// task. Used by handle_read for the two upgrade responses (WebSocket
			/// 101, SSE headers): the flip has to land strictly after this write has
			/// been initiated, not before, or a WS_Write/MyWrite call already queued
			/// on strand_ ahead of it (e.g. from a handler's Start()) would see the
			/// new connection_type too early and be handled as post-upgrade traffic
			/// before the upgrade response itself has gone out.
			void WriteThenSetConnectionType(const std::string& buf, ConnectionType new_type);

			/// Active SSE handler for this connection (set when connection_type == connection_sse).
			std::shared_ptr<ISseHandler> sse_handler_;
		};

		typedef std::shared_ptr<connection> connection_ptr;

	} // namespace server
} // namespace http

#endif // HTTP_CONNECTION_H
