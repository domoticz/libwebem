#pragma once
#include <cstdint>
#include <string>
#include <functional>
#include <memory>
#include "session.h"

namespace http {
namespace server {

	class cWebem;

	/// WebSocket close status codes (RFC 6455 section 7.4) for use with
	/// IWebsocketHandler::GetCloseStatus and WebsocketUpgradeInfo::close.
	/// Any code in 3000-4999 may be used as well (application defined).
	namespace ws_close_code {
		constexpr uint16_t normal = 1000;          ///< normal closure
		constexpr uint16_t going_away = 1001;      ///< server shutting down, page left
		constexpr uint16_t protocol_error = 1002;  ///< the peer broke the protocol
		constexpr uint16_t unsupported_data = 1003;
		constexpr uint16_t invalid_payload = 1007; ///< e.g. a text message that is not UTF-8
		constexpr uint16_t policy_violation = 1008;
		constexpr uint16_t message_too_big = 1009;
		constexpr uint16_t internal_error = 1011;
		constexpr uint16_t try_again_later = 1013; ///< overloaded or slow client
	}

	/// Facts about the HTTP upgrade request that created a WebSocket connection,
	/// handed to IWebsocketHandler::OnUpgrade. Holds nothing secret: no cookie,
	/// no session id, no credentials.
	struct WebsocketUpgradeInfo {
		/// The Origin header of the upgrade request, exactly as sent ("" if absent).
		std::string origin;
		/// The Host header of the upgrade request, exactly as sent.
		std::string host;
		/// The request path the endpoint was matched on (without the query string).
		std::string path;
		/// The client address as the access log shows it (the forwarded address
		/// when the request came through a trusted proxy).
		std::string remote_address;
		/// Close this connection with a status code and a reason. Safe to call from
		/// any thread, at any time (also from OnUpgrade and Start, before the 101
		/// response has gone out), any number of times: only the first call
		/// counts. The close frame goes out after the frames already written,
		/// nothing written after it is sent, and the connection is closed once the
		/// frame is out (or after a short grace time if the client does not read).
		/// The reason is cut to 123 bytes. A code that may not be sent (below 1000,
		/// 1004-1006, 1015-2999, over 4999) is replaced by 1000; the reason is
		/// still sent.
		/// Does nothing once the connection is gone.
		std::function<void(uint16_t code, const std::string& reason)> close;
	};

	class IWebsocketHandler {
	public:
		virtual ~IWebsocketHandler() = default;

		// Called when a complete WebSocket message is received.
		// Returning false closes the connection: a close frame is sent with the
		// status from GetCloseStatus (1000 unless overridden) and the connection
		// is closed once that frame has been written.
		virtual bool Handle(const std::string& packet_data, bool outbound) = 0;

		// Lifecycle. Start() is called once on the io thread, right after the
		// factory (and OnUpgrade). Every handler the factory created gets Stop()
		// exactly once when its connection ends, also when the connection dies
		// before the 101 response is out. Stop() runs on one of:
		//   - cWebem's cleanup thread, when a connection ends while the server
		//     runs;
		//   - the server io thread, inline, for connections closed by
		//     cWebem::Stop();
		//   - the thread calling cWebem::Stop() or ~cWebem, for a cleanup that
		//     was queued just before the shutdown and had not run yet;
		//   - the thread that drops the last reference to the connection, as a
		//     last resort for a connection that was never stopped.
		// So Stop() must not block on anything the io thread has to do (a write
		// completing, a handler running on it), must not take a lock its own
		// writer callers hold, and must not need a lock held by whoever calls
		// cWebem::Stop() (cWebem::Stop() waits for these Stop() calls). Stop()
		// may itself call cWebem::Stop(); that shuts the server down without
		// waiting for the cleanup thread, or returns at once when a shutdown is
		// already under way. Stop() must not destroy the cWebem (not
		// supported). Do not rely on Start() having run
		// when Stop() comes: Start() follows the factory at once, but if
		// anything between the two throws, Stop() comes without it.
		virtual void Start() = 0;
		virtual void Stop() = 0;

		// Optional. Called on the server io thread right after the factory has
		// created the handler and before Start(), with facts about the upgrade
		// request (its Origin header, for one) and a close function that works
		// from any thread. The default ignores it.
		virtual void OnUpgrade(const WebsocketUpgradeInfo& /*info*/) {}

		// Optional. Asked on the server io thread right after Handle() returned
		// false, for the status code and reason of the close frame that is sent.
		// code is 1000 and reason empty on entry; leave them as they are to keep
		// that. The same code rules as WebsocketUpgradeInfo::close apply.
		virtual void GetCloseStatus(uint16_t& /*code*/, std::string& /*reason*/) {}
	};

	// Factory: given a webem pointer, two writer functions (text and binary), and the
	// authenticated session from the HTTP upgrade handshake, create a handler.
	// The session is fully resolved by CheckAuthentication() before the upgrade completes,
	// so no cookie parsing is required inside the handler.
	// The upgrade request's Origin header and a close function reach the handler
	// through IWebsocketHandler::OnUpgrade, called right after this factory.
	using WebsocketHandlerFactory = std::function<
		std::shared_ptr<IWebsocketHandler>(
			cWebem*                                   webem,
			std::function<void(const std::string&)>   text_writer,
			std::function<void(const std::string&)>   binary_writer,
			const WebEmSession&                       session
		)
	>;

} // namespace server
} // namespace http
