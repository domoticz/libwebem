//
// upload_file.cpp
// ~~~~~~~~~~~~~~~
//
#include "webem_stdafx.h"
#include <libwebem/upload_file.h>
#include <libwebem/request.h>

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <random>
#include <set>
#include <system_error>
#include <vector>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <share.h>
#include <sys/stat.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

namespace http {
namespace server {

namespace {
	constexpr const char *kPrefix = "webem-upload-";
	constexpr size_t kChunk = 64 * 1024;
	/// Room left on the disk besides the upload itself
	constexpr uintmax_t kDiskMargin = 64 * 1024 * 1024;

	std::string random_name()
	{
		static const char hex[] = "0123456789abcdef";
		std::random_device rd;
		std::string name = kPrefix;
		for (int i = 0; i < 8; ++i)
		{
			unsigned int value = rd();
			for (int j = 0; j < 4; ++j, value >>= 4)
				name += hex[value & 0x0F];
		}
		return name;
	}

	/// Open for writing, failing when the name already exists, so a file or link
	/// planted under it is never written through.
	std::FILE *create_exclusive(const std::string &path)
	{
#ifdef _WIN32
		int fd = -1;
		if (_sopen_s(&fd, path.c_str(), _O_CREAT | _O_EXCL | _O_WRONLY | _O_BINARY, _SH_DENYWR, _S_IREAD | _S_IWRITE) != 0)
			return nullptr;
		std::FILE *f = _fdopen(fd, "wb");
		if (f == nullptr)
			_close(fd);
#else
		const int fd = ::open(path.c_str(), O_CREAT | O_EXCL | O_WRONLY, 0600);
		if (fd < 0)
			return nullptr;
		std::FILE *f = ::fdopen(fd, "wb");
		if (f == nullptr)
			::close(fd);
#endif
		return f;
	}
} // namespace

std::shared_ptr<upload_file> upload_file::create(const std::string &directory, size_t expected_size)
{
	std::error_code ec;
	std::filesystem::create_directories(directory, ec);
	const auto space = std::filesystem::space(directory, ec);
	if (ec || (space.available < static_cast<uintmax_t>(expected_size) + kDiskMargin))
		return nullptr;

	std::shared_ptr<upload_file> file(new upload_file());
	file->path_ = (std::filesystem::path(directory) / random_name()).string();
	file->out_ = create_exclusive(file->path_);
	if (file->out_ == nullptr)
	{
		file->path_.clear(); // not ours, so not ours to remove
		return nullptr;
	}
	return file;
}

void upload_file::remove_stale(const std::string &directory)
{
	// Only once per process: a server started later (HTTP next to HTTPS, or a
	// restart) must not remove what another one is receiving
	static std::mutex mutex;
	static std::set<std::string> cleaned;
	std::lock_guard<std::mutex> lock(mutex);
	if (!cleaned.insert(directory).second)
		return;

	std::error_code ec;
	std::filesystem::directory_iterator it(directory, ec), end;
	std::vector<std::filesystem::path> stale;
	for (; !ec && (it != end); it.increment(ec))
	{
		if (it->path().filename().string().rfind(kPrefix, 0) == 0)
			stale.push_back(it->path());
	}
	for (const auto &path : stale)
		std::filesystem::remove(path, ec);
}

upload_file::~upload_file()
{
	if (out_ != nullptr)
		std::fclose(out_);
	if (in_ != nullptr)
		std::fclose(in_);
	if (!path_.empty())
		std::remove(path_.c_str());
}

bool upload_file::write(const char *data, size_t length)
{
	if ((out_ == nullptr) || (std::fwrite(data, 1, length, out_) != length))
		return false;
	size_ += length;
	return true;
}

bool upload_file::finish()
{
	if (out_ == nullptr)
		return false;
	const bool ok = (std::fclose(out_) == 0);
	out_ = nullptr;
	return ok;
}

size_t upload_file::read(size_t offset, char *buffer, size_t length) const
{
	if (offset >= size_)
		return 0;
	if (in_ == nullptr)
	{
#ifdef _WIN32
		if (fopen_s(&in_, path_.c_str(), "rb") != 0)
			in_ = nullptr;
#else
		in_ = std::fopen(path_.c_str(), "rb");
#endif
		if (in_ == nullptr)
			return 0;
	}
	// The body is limited to INT_MAX, so the offset fits in a long everywhere
	if (std::fseek(in_, static_cast<long>(offset), SEEK_SET) != 0)
		return 0;
	return std::fread(buffer, 1, (std::min)(length, size_ - offset), in_);
}

size_t upload_file::find(const std::string &needle, size_t from) const
{
	if (needle.empty())
		return (from <= size_) ? from : std::string::npos;

	// Most searches end close to where they start (the next line), so begin
	// small and only grow while scanning over the content of a file
	size_t chunk = (std::max<size_t>)(512, needle.size() * 2);
	std::string buffer;
	while (from + needle.size() <= size_)
	{
		buffer.resize(chunk);
		buffer.resize(read(from, &buffer[0], chunk));
		if (buffer.size() < needle.size())
			break;
		const size_t found = buffer.find(needle);
		if (found != std::string::npos)
			return from + found;
		// Keep the tail: the needle may start in it
		from += buffer.size() - needle.size() + 1;
		chunk = (std::max)(chunk, (std::min)(chunk * 8, kChunk));
	}
	return std::string::npos;
}

std::string upload_file::substr(size_t offset, size_t length) const
{
	std::string result;
	if (offset < size_)
	{
		result.resize((std::min)(length, size_ - offset));
		result.resize(read(offset, &result[0], result.size()));
	}
	return result;
}

bool upload_file::copy_to(const upload_range &range, const std::string &destination) const
{
	std::ofstream out(destination, std::ios::binary | std::ios::trunc);
	if (!out.is_open())
		return false;
	std::vector<char> buffer(kChunk);
	size_t offset = range.offset;
	size_t left = range.size;
	while (left > 0)
	{
		const size_t got = read(offset, buffer.data(), (std::min)(left, buffer.size()));
		if (got == 0)
			return false;
		out.write(buffer.data(), static_cast<std::streamsize>(got));
		offset += got;
		left -= got;
	}
	out.close();
	return out.good();
}

bool request::save_upload(const char *name, const std::string &destination) const
{
	if (body_file)
	{
		const auto it = uploads.find(name);
		return (it != uploads.end()) && (it->second.size > 0) && body_file->copy_to(it->second, destination);
	}
	const auto it = parameters.find(name);
	if ((it == parameters.end()) || it->second.empty())
		return false;
	std::ofstream out(destination, std::ios::binary | std::ios::trunc);
	if (!out.is_open())
		return false;
	out.write(it->second.data(), static_cast<std::streamsize>(it->second.size()));
	out.close();
	return out.good();
}

} // namespace server
} // namespace http
