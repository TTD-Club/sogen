#pragma once

#include "ttd_chunk.hpp"

#include <array>
#include <cstdint>
#include <filesystem>
#include <istream>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace sogen::ttd
{
    // The index of a light trace (see trace::light) is a file beside it: a header, then a record per checkpoint interval
    // that was indexed, in any order. A record is its header and a segment, what a recorder wrote while it ran beside a
    // replay of the interval: a file_header and sections as in a trace, with offsets from the segment's start, event
    // numbers from the interval's start, and the sections read_index_segment needs. Bulk block `checkpoint count +
    // interval` holds its large guest accesses; large host writes refer to the trace's own block `interval`.
    //
    // A record's header is written after its segment, so the records end at the first invalid header.
    std::filesystem::path index_path(const std::filesystem::path& trace_path);

    struct index_header
    {
        std::array<char, 8> magic{'S', 'O', 'G', 'T', 'T', 'D', 'I', '1'};
        // Of the trace, padded with zeros.
        std::array<char, 40> trace_id{};

        explicit index_header(std::string_view id = {});
        bool operator==(const index_header&) const = default;
    };

    struct index_record
    {
        uint64_t interval{};
        uint64_t size{};
        // Of the values above and the record's offset in the file.
        uint64_t checksum{};
    };

    static_assert(sizeof(index_header) == 48);
    static_assert(sizeof(index_record) == 24);

    uint64_t index_record_checksum(const index_record& record, uint64_t offset);

    struct index_segment
    {
        uint64_t event_count{};
        // The offsets of these are from the start of the file the segment is in.
        std::vector<chunk_entry> chunks{};
        std::vector<page_block> page_blocks{};
        std::vector<register_snapshot_entry> register_snapshots{};
        bulk_entry bulk{};

        std::vector<code_entry> code{};
        // What the light trace has too, here with the numbers among all events.
        std::vector<syscall_entry> syscalls{};
        std::vector<mapping_change> mapping_changes{};
        // Without the memory that existed at the start of the interval.
        std::vector<memory_region> memory_regions{};
        std::vector<thread_switch> thread_switches{};
        std::vector<thread_stack> thread_stacks{};
        std::vector<section_view> section_views{};
        std::vector<module_entry> modules{};
    };

    index_segment read_index_segment(std::istream& file, uint64_t offset, uint64_t size);

    // The segments of an index file, which may not exist, or belong to another trace and then counts as empty.
    class trace_index
    {
      public:
        trace_index(std::filesystem::path path, std::string_view trace_id, size_t interval_count);

        // Reads the segments added to the file since the last call; returns whether there were any.
        bool update();

        const std::filesystem::path& path() const
        {
            return path_;
        }

        // Null for an interval that is not indexed.
        const std::shared_ptr<const index_segment>& segment(const size_t interval) const
        {
            return segments_.at(interval);
        }

        size_t interval_count() const
        {
            return segments_.size();
        }

        void set_segment(const size_t interval, std::shared_ptr<const index_segment> segment)
        {
            segments_.at(interval) = std::move(segment);
        }

        // Where the next record goes; zero when the file needs a new header.
        uint64_t end() const
        {
            return end_;
        }

      private:
        std::filesystem::path path_{};
        index_header header_{};
        std::vector<std::shared_ptr<const index_segment>> segments_{};
        uint64_t end_{};
    };
}
