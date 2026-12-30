//
// reply.h
// ~~~~~~~~~
//
// Copyright (c) 2003-2008 Christopher M. Kohlhoff (chris at kohlhoff dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//
#pragma once
#ifndef HTTP_REPLY_H
#define HTTP_REPLY_H

#include <memory>
#include <string>
#include <vector>
#include <iterator>
#include <boost/asio.hpp>
#include "header.h"
#include "session.h"

namespace http {
namespace server {

/// Deletes a file from disk when it is destroyed. A download reply that has to
/// remove its file afterwards carries one, see reply::set_download_file().
class download_file_remover
{
public:
  explicit download_file_remover(const std::string &file_path) : file_path_(file_path) {}
  ~download_file_remover() { remove(); }
  download_file_remover(const download_file_remover&) = delete;
  download_file_remover& operator=(const download_file_remover&) = delete;

  /// Deletes the file now instead. Returns false when it is there but could not
  /// be deleted; it is not tried again.
  bool remove();

  const std::string &file_path() const { return file_path_; }

private:
  std::string file_path_;
  bool done_{ false };
};

/// A reply to be sent to a client.
struct reply
{
  /// The status of the reply.
  enum status_type
  {
	switching_protocols = 101,
	download_file = 102,
	sse_stream = 103,      // Internal sentinel: connection handed off to SSE handler.
	                       // This value is NEVER sent over the wire — the connection layer
	                       // detects it and emits a plain HTTP 200 with SSE headers instead.

    ok = 200,
    created = 201,
    accepted = 202,
    no_content = 204,
    multiple_choices = 300,
    moved_permanently = 301,
    moved_temporarily = 302,
    not_modified = 304,
    bad_request = 400,
    unauthorized = 401,
    forbidden = 403,
    not_found = 404,
    method_not_allowed = 405,
    payload_too_large = 413,
    uri_too_long = 414,
    request_header_fields_too_large = 431,
    internal_server_error = 500,
    not_implemented = 501,
    bad_gateway = 502,
    service_unavailable = 503,
    locked = 423
  } status = bad_request;

  /// The headers to be included in the reply.
  std::vector<header> headers;

  /// The content to be sent in the reply.
  std::string content;
  bool bIsGZIP;

  /// The origin of the web request when behind proxies, etc.
  std::string originHost;

  /// Populated by set_download_file() for a download_file reply. The connection
  /// opens download_path itself and streams it in fixed-size chunks, so the file
  /// is never held in memory and may be any size. Bytes appended to the file
  /// after the transfer has started are not sent: the body is the size the file
  /// had when it was opened.
  std::string download_path;
  /// Name the client should save the file under (Content-Disposition).
  std::string download_name;
  /// Content-Type for the body. When empty it is derived from the extension of
  /// download_path, and no Content-Type is sent for an unknown extension.
  std::string download_content_type;
  /// Set when the file has to be deleted once the connection is done with it.
  /// Shared by the copies of a reply: the last one that goes deletes the file.
  std::shared_ptr<download_file_remover> download_remover;

  /// Populated by cWebemRequestHandler when the reply is a WebSocket upgrade (status==switching_protocols).
  /// Carries the fully-authenticated session so connection.cpp can pass it directly to the
  /// WebsocketHandlerFactory without re-parsing cookies.
  WebEmSession ws_session;

  /// Populated by the page handler when the reply is an SSE stream (status==sse_stream).
  /// Carries the authenticated session so connection.cpp can pass it to the SseHandlerFactory.
  WebEmSession sse_session;

  /// Carries auxiliary context (e.g., the MCP session ID) through to the SseHandlerFactory.
  /// The page handler sets this string; connection.cpp forwards it verbatim.
  std::string sse_context;

  /// Convert the reply into a vector of buffers. The buffers do not own the
  /// underlying memory blocks, therefore the reply object must remain valid and
  /// not be changed until the write operation has completed.
  std::vector<boost::asio::const_buffer> header_to_buffers();
  std::vector<boost::asio::const_buffer> to_buffers(const std::string &method);
  static void add_header(reply *rep, const std::string &name, const std::string &value, bool replace = true);
  static void add_header_if_absent(reply *rep, const std::string &name, const std::string &value);
  static void set_content(reply *rep, const std::string & content);
  static void set_content(reply *rep, const std::wstring & content_w);
  static bool set_content_from_file(reply *rep, const std::string & file_path);
  static bool set_content_from_file(reply *rep, const std::string & file_path, const std::string & attachment, bool set_content_type = false);
  /// Answers the request with the file at file_path, sent as a download named
  /// attachment. The connection streams the file from disk in chunks with a
  /// Content-Length taken from the file size when it is opened, over HTTP and
  /// HTTPS alike, uncompressed, and closes the connection afterwards; a missing
  /// or unreadable file becomes a 404. content_type overrides the Content-Type
  /// otherwise derived from the extension of file_path.
  /// Returns false (and leaves rep untouched) if file_path or attachment is
  /// empty, or if any argument contains a control character.
  static bool set_download_file(reply* rep, const std::string& file_path, const std::string& attachment);
  static bool set_download_file(reply* rep, const std::string& file_path, const std::string& attachment, const std::string& content_type);
  /// As above, and with delete_after true the file at file_path is deleted from
  /// disk when the connection is done with it, however that ends: after the last
  /// byte, when the client goes away halfway, for a HEAD request, when the file
  /// cannot be opened, when the reply is replaced by another one, and at the
  /// latest when the server is destroyed. Each request needs a file (name) of its
  /// own: one that is shared would be deleted under the other download.
  /// content_type may be empty. When this returns false the file is not deleted
  /// and stays the caller's.
  static bool set_download_file(reply* rep, const std::string& file_path, const std::string& attachment, const std::string& content_type, bool delete_after);
  /// Builds the Content-Disposition value for a download named attachment:
  /// attachment; filename="<name>", with '"' and '\' and every non-ASCII byte
  /// replaced by '_' inside the quotes. When the name contains non-ASCII bytes
  /// (taken as UTF-8) the exact name is added as an RFC 8187 filename*
  /// parameter, which user agents prefer over the plain one.
  static std::string make_content_disposition(const std::string & attachment);
  /// Sets Content-Disposition to make_content_disposition(attachment).
  /// Returns false (and adds no header) if attachment contains a control character --
  /// most importantly CR/LF, which would otherwise split the response. attachment is
  /// application-supplied (e.g. a report/backup filename derived from a request
  /// parameter), so this is the point where a bad value should be caught, not deep in
  /// the write path.
  static bool add_header_attachment(reply *rep, const std::string & attachment);
  static void add_header_content_type(reply *rep, const std::string & content_type);
  static void add_security_headers(reply *rep, bool is_tls = false);
  /// As above, with the given Content-Security-Policy. A Content-Security-Policy
  /// header that is already present (set by a page handler) is kept.
  static void add_security_headers(reply *rep, bool is_tls, const std::string &content_security_policy);
  /// Adds Access-Control-Allow-Origin (with Vary: Origin) only when origin is
  /// non-empty and present verbatim in allowed_origins -- an unvalidated Origin is
  /// never echoed. Does nothing otherwise, which is the correct default for an API:
  /// same-origin requests (everything the bundled web UI itself makes) never consult
  /// this header, so omitting it cannot break them; it only stops a cross-origin page
  /// from reading the response. Deliberately does not offer a "*" mode -- callers
  /// that need that (genuinely public static assets) add the header directly.
  static void add_cors_headers(reply *rep, const std::string &origin, const std::vector<std::string> &allowed_origins);

  template <class InputIterator>
  static void set_content(reply *rep, InputIterator first, InputIterator last) {
    rep->content.assign(first, last);
  }

  // we use this as an alternative for to_buffers()
  std::string header_to_string();
  std::string to_string(const std::string &method);

  // reset the reply, so we can re-use it during long-lived connections
  void reset();

  /// Get a stock reply.
  static reply stock_reply(status_type status, bool addsecheaders = false, bool is_tls = false);
};

} // namespace server
} // namespace http

#endif // HTTP_REPLY_H
