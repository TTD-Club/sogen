#include "ttd_index_writer.hpp"

#include <array>
#include <fstream>
#include <stdexcept>
#include <vector>

#ifdef _WIN32
#include <share.h>
#else
#include <sys/file.h>
#endif

namespace sogen::ttd
{
    namespace
    {
        // Null when another writer has the file open.
        FILE* open_exclusively(const std::filesystem::path& path)
        {
#ifdef _WIN32
            // Does not empty the file, unlike opening it for writing.
            std::ofstream(path, std::ios::binary | std::ios::app).close();
            return _wfsopen(path.c_str(), L"r+b", _SH_DENYWR);
#else
            std::ofstream(path, std::ios::binary | std::ios::app).close();
            auto* file = fopen(path.c_str(), "r+be");
            if (file && flock(fileno(file), LOCK_EX | LOCK_NB) != 0)
            {
                (void)fclose(file);
                return nullptr;
            }
            return file;
#endif
        }

        bool seek_to(FILE* file, const uint64_t offset)
        {
#ifdef _WIN32
            return _fseeki64(file, static_cast<int64_t>(offset), SEEK_SET) == 0;
#else
            return fseeko(file, static_cast<off_t>(offset), SEEK_SET) == 0;
#endif
        }

        constexpr index_record no_record{};
    }

    index_writer::index_writer(const trace& recorded)
    {
        const auto path = index_path(recorded.path());
        file_.reset(open_exclusively(path));
        if (!file_)
        {
            throw std::runtime_error("Cannot write the TTD index, or another process is writing it: " + path.string());
        }
        trace_index existing(path, recorded.id(), recorded.checkpoints().size());
        existing.update();
        end_ = existing.end();
        if (!end_)
        {
            const index_header header(recorded.id());
            write(sizeof(header), std::as_bytes(std::span(&no_record, 1)));
            write(0, std::as_bytes(std::span(&header, 1)));
            end_ = sizeof(header);
        }
    }

    void index_writer::write(const uint64_t offset, const std::span<const std::byte> bytes)
    {
        if (!seek_to(file_.get(), offset) || fwrite(bytes.data(), 1, bytes.size(), file_.get()) != bytes.size() || fflush(file_.get()) != 0)
        {
            throw std::runtime_error("Writing the TTD index failed");
        }
    }

    void index_writer::add(const uint64_t interval, const std::filesystem::path& segment_path)
    {
        const std::scoped_lock lock{mutex_};
        write(end_, std::as_bytes(std::span(&no_record, 1)));

        std::ifstream segment(segment_path, std::ios::binary);
        std::vector<std::byte> buffer(size_t{1} << 20);
        index_record record{.interval = interval};
        const auto begin = end_ + sizeof(record);
        while (segment)
        {
            segment.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(buffer.size()));
            const auto size = static_cast<size_t>(segment.gcount());
            write(begin + record.size, std::span(buffer).first(size));
            record.size += size;
        }
        if (!segment.eof() || !record.size)
        {
            throw std::runtime_error("Cannot read a TTD index segment");
        }
        // What an earlier index left behind here must not look like the next record.
        write(begin + record.size, std::as_bytes(std::span(&no_record, 1)));
        record.checksum = index_record_checksum(record, end_);
        write(end_, std::as_bytes(std::span(&record, 1)));
        end_ = begin + record.size;
    }
}
