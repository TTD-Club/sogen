#include "ttd_index.hpp"

#include <utils/compression.hpp>

#include <algorithm>
#include <fstream>
#include <optional>
#include <stdexcept>

#define XXH_INLINE_ALL
#include <common/xxhash.h>

namespace sogen::ttd
{
    namespace
    {
        // The part of a file that a segment takes up.
        class segment_reader
        {
          public:
            segment_reader(std::istream& file, const uint64_t offset, const uint64_t size)
                : file_(file),
                  offset_(offset),
                  size_(size)
            {
            }

            void check(const uint64_t offset, const uint64_t size) const
            {
                if (offset > this->size_ || size > this->size_ - offset)
                {
                    throw std::runtime_error("Invalid TTD index segment");
                }
            }

            template <typename T>
            std::vector<T> read(const uint64_t offset, const uint64_t count) const
            {
                if (count > this->size_ / sizeof(T))
                {
                    throw std::runtime_error("Invalid TTD index segment");
                }
                this->check(offset, count * sizeof(T));
                std::vector<T> values(static_cast<size_t>(count));
                this->file_.clear();
                this->file_.seekg(static_cast<std::streamoff>(this->offset_ + offset));
                this->file_.read(reinterpret_cast<char*>(values.data()), static_cast<std::streamsize>(count * sizeof(T)));
                if (!this->file_)
                {
                    throw std::runtime_error("Truncated TTD index");
                }
                return values;
            }

            // For entries that name a part of the segment: turns their offsets into offsets in the file.
            template <typename T>
            void place(T& entry) const
            {
                this->check(entry.offset, entry.size);
                entry.offset += this->offset_;
            }

          private:
            std::istream& file_;
            uint64_t offset_{};
            uint64_t size_{};
        };
    }

    std::filesystem::path index_path(const std::filesystem::path& trace_path)
    {
        auto path = trace_path;
        path += ".idx";
        return path;
    }

    index_header::index_header(const std::string_view id)
    {
        if (id.size() > this->trace_id.size())
        {
            throw std::runtime_error("The TTD trace id is too long for an index");
        }
        std::ranges::copy(id, this->trace_id.begin());
    }

    uint64_t index_record_checksum(const index_record& record, const uint64_t offset)
    {
        const std::array values{record.interval, record.size, offset};
        return XXH64(values.data(), sizeof(values), 0);
    }

    index_segment read_index_segment(std::istream& file, const uint64_t offset, const uint64_t size)
    {
        const segment_reader reader(file, offset, size);
        const auto header = reader.read<file_header>(0, 1).front();
        index_segment segment{.event_count = header.event_count};
        std::vector<bulk_entry> bulk{};
        std::vector<checkpoint_state_boundary> boundaries{};
        for (const auto& section : reader.read<section_entry>(header.section_table_offset, header.section_count))
        {
            const auto bytes = [&] { return reader.read<std::byte>(section.offset, section.size); };
            switch (section.type)
            {
            case section_type::chunk_table:
                segment.chunks = reader.read<chunk_entry>(section.offset, section.size);
                break;
            case section_type::page_index:
                segment.page_blocks = reader.read<page_block>(section.offset, section.size);
                break;
            case section_type::bulk_table:
                bulk = reader.read<bulk_entry>(section.offset, section.size);
                break;
            case section_type::checkpoint_state_boundaries:
                boundaries = reader.read<checkpoint_state_boundary>(section.offset, section.size);
                break;
            case section_type::code_table: {
                const auto code = utils::compression::zstd::decompress(bytes());
                if (code.size() % sizeof(code_entry))
                {
                    throw std::runtime_error("Invalid TTD index segment");
                }
                segment.code.resize(code.size() / sizeof(code_entry));
                std::ranges::copy(code, reinterpret_cast<std::byte*>(segment.code.data()));
                break;
            }
            case section_type::register_snapshots:
                segment.register_snapshots = decode_register_snapshots(bytes());
                break;
            case section_type::syscalls:
                segment.syscalls = decode_syscalls(bytes()).entries;
                break;
            case section_type::mapping_changes:
                segment.mapping_changes = decode_mapping_changes(bytes());
                break;
            case section_type::memory_regions:
                segment.memory_regions = decode_memory_regions(bytes()).regions;
                break;
            case section_type::threads:
                segment.thread_switches = decode_threads(bytes()).switches;
                break;
            case section_type::thread_stacks:
                segment.thread_stacks = decode_thread_stacks(bytes());
                break;
            case section_type::section_views:
                segment.section_views = decode_section_views(bytes());
                break;
            case section_type::modules:
                segment.modules = decode_modules(bytes());
                break;
            default:
                break;
            }
        }

        uint64_t next_event = 0;
        for (auto& chunk : segment.chunks)
        {
            if (chunk.first_event != next_event || !chunk.event_count)
            {
                throw std::runtime_error("Invalid TTD index segment");
            }
            next_event += chunk.event_count;
            reader.place(chunk);
        }
        if (next_event != segment.event_count || bulk.size() != 1 || boundaries.size() != 1 ||
            boundaries.front().memory_region_count > segment.memory_regions.size())
        {
            throw std::runtime_error("Invalid TTD index segment");
        }
        reader.place(bulk.front());
        segment.bulk = bulk.front();
        std::ranges::for_each(segment.page_blocks, [&](page_block& block) { reader.place(block); });
        for (auto& snapshot : segment.register_snapshots)
        {
            reader.place(snapshot);
        }
        segment.memory_regions.erase(segment.memory_regions.begin(),
                                     segment.memory_regions.begin() + static_cast<ptrdiff_t>(boundaries.front().memory_region_count));
        return segment;
    }

    trace_index::trace_index(std::filesystem::path path, const std::string_view trace_id, const size_t interval_count)
        : path_(std::move(path)),
          header_(trace_id),
          segments_(interval_count)
    {
    }

    bool trace_index::update()
    {
        std::ifstream file(path_, std::ios::binary);
        if (!file)
        {
            return false;
        }
        file.seekg(0, std::ios::end);
        const auto length = static_cast<uint64_t>(file.tellg());
        const auto read_header = [&](auto& header, const uint64_t offset) {
            if (offset > length || sizeof(header) > length - offset)
            {
                return false;
            }
            file.seekg(static_cast<std::streamoff>(offset));
            file.read(reinterpret_cast<char*>(&header), sizeof(header));
            return static_cast<bool>(file);
        };
        if (!end_)
        {
            index_header header{};
            if (!read_header(header, 0) || header != header_)
            {
                return false;
            }
            end_ = sizeof(header);
        }

        auto added = false;
        index_record record{};
        while (read_header(record, end_) && record.checksum == index_record_checksum(record, end_) && record.interval < segments_.size() &&
               record.size <= length - end_ - sizeof(record))
        {
            auto& segment = segments_[static_cast<size_t>(record.interval)];
            if (!segment)
            {
                segment = std::make_shared<const index_segment>(read_index_segment(file, end_ + sizeof(record), record.size));
                added = true;
            }
            end_ += sizeof(record) + record.size;
        }
        return added;
    }
}
