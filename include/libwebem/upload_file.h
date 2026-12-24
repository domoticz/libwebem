//
// upload_file.h
// ~~~~~~~~~~~~~
//
// A request body that is streamed to disk instead of being held in memory. See
// server_settings::body_spill_directory and cWebem::AllowFileUpload.
//
#pragma once
#ifndef HTTP_UPLOAD_FILE_H
#define HTTP_UPLOAD_FILE_H

#include <cstddef>
#include <cstdio>
#include <memory>
#include <string>

namespace http {
namespace server {

/// Where a file part of a multipart upload lies within its upload_file.
struct upload_range
{
	size_t offset;
	size_t size;
};

/// A temporary file holding one request body. Removed again when the last
/// request referring to it is gone.
class upload_file
{
public:
	/// Create a new, empty file with an unpredictable name in \a directory,
	/// which is created if needed. Returns nullptr when that fails or the disk
	/// has no room for \a expected_size bytes.
	static std::shared_ptr<upload_file> create(const std::string &directory, size_t expected_size);
	/// Remove files left behind by a process that did not get to do so itself.
	/// Does so only on the first call for a directory.
	static void remove_stale(const std::string &directory);

	~upload_file();
	upload_file(const upload_file &) = delete;
	upload_file &operator=(const upload_file &) = delete;

	/// Append to the file. False when it could not be written.
	bool write(const char *data, size_t length);
	/// All of the body has been written. False when it did not reach the disk.
	bool finish();
	/// Bytes written so far.
	size_t size() const { return size_; }
	const std::string &path() const { return path_; }

	/// Position of the first \a needle at or after \a from, or std::string::npos.
	/// Only after finish(), as are substr() and copy_to().
	size_t find(const std::string &needle, size_t from = 0) const;
	/// Up to \a length bytes starting at \a offset.
	std::string substr(size_t offset, size_t length) const;
	/// Write a part of the file to \a destination.
	bool copy_to(const upload_range &range, const std::string &destination) const;

private:
	upload_file() = default;
	size_t read(size_t offset, char *buffer, size_t length) const;

	std::string path_;
	size_t size_{ 0 };
	std::FILE *out_{ nullptr };
	mutable std::FILE *in_{ nullptr };
};

} // namespace server
} // namespace http

#endif // HTTP_UPLOAD_FILE_H
