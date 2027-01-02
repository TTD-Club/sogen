#include "ttd_trace.hpp"
#include "ttd_index.hpp"
#include "snapshot_format.hpp"

#include <utils/background_task.hpp>
#include <utils/compression.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <cctype>
#include <cstring>
#include <deque>
#include <iomanip>
#include <map>
#include <mutex>
#include <numeric>
#include <ranges>
#include <set>
#include <sstream>
#include <stdexcept>
#include <thread>
#include <unordered_map>
#include <unordered_set>

#define XXH_INLINE_ALL
#include <common/xxhash.h>

namespace sogen::ttd
{
    static_assert(std::endian::native == std::endian::little, "TTD trace requires a little-endian host");

    namespace
    {
        constexpr uint64_t page_size = 4096;
        // The cache keeps this many decoded chunks whatever their size, and more while they fit in the byte limit (a chunk
        // of 65,536 events takes 3.5 MiB).
        constexpr size_t min_cached_chunks = 4;
        constexpr size_t max_chunk_cache_bytes = size_t{56} * 1024 * 1024;
        // Scans decode up to this many chunks at once; they must fit in the cache together with the current one.
        constexpr size_t max_read_ahead = 8;
        constexpr size_t cached_page_blocks = 32;
        constexpr size_t cached_bulk_blocks = bulk_reference_span + 1;

        // "SOGTTD" and the format version at the start of every trace file: one digit and a zero byte, or two digits.
        std::optional<uint32_t> version_from_magic(const std::array<char, 8>& magic)
        {
            const std::string_view name(magic.data(), magic.size());
            const auto is_digit = [](const char c) { return c >= '0' && c <= '9'; };
            if (!name.starts_with("SOGTTD") || magic[6] < '1' || magic[6] > '9' || (magic[7] != '\0' && !is_digit(magic[7])))
            {
                return std::nullopt;
            }
            const auto first = static_cast<uint32_t>(magic[6] - '0');
            return magic[7] == '\0' ? first : (first * 10) + static_cast<uint32_t>(magic[7] - '0');
        }

        std::shared_ptr<const page_chain> start_page_chain(std::shared_ptr<const std::vector<std::byte>> state, size_t memory_offset);
        std::shared_ptr<const page_chain> apply_page_checkpoint(const page_chain& before, std::span<const std::byte> encoded,
                                                                size_t memory_offset, checkpoint_page_contents contents);
        // The chain's whole state, into `state`, whose allocation it reuses.
        void build_state(const page_chain& chain, std::vector<std::byte>& state);
        std::vector<std::byte> joined(std::span<const bulk_block> blocks);

        // What an instruction does to control flow, from its bytes alone.
        struct branch_info
        {
            bool is_call{};
            bool is_jump{};
            bool is_return{};
            // Through a register or memory operand.
            bool indirect{};
        };

        branch_info classify_branch(const std::span<const uint8_t> bytes)
        {
            size_t i = 0;
            // Legacy prefixes (operand/address size, lock, rep/bnd, segments).
            while (i < bytes.size() &&
                   (bytes[i] == 0x66 || bytes[i] == 0x67 || bytes[i] == 0xF0 || bytes[i] == 0xF2 || bytes[i] == 0xF3 || bytes[i] == 0x2E ||
                    bytes[i] == 0x36 || bytes[i] == 0x3E || bytes[i] == 0x26 || bytes[i] == 0x64 || bytes[i] == 0x65))
            {
                ++i;
            }
            // A REX prefix. In 32-bit code 0x40-0x4F are INC/DEC, which are whole one-byte instructions, so a byte that
            // more of the instruction follows is a prefix in either mode.
            if (i + 1 < bytes.size() && (bytes[i] & 0xF0) == 0x40)
            {
                ++i;
            }
            if (i >= bytes.size())
            {
                return {};
            }
            switch (bytes[i])
            {
            case 0xE8:
            case 0x9A:
                return {.is_call = true};
            case 0xE9:
            case 0xEB:
            case 0xEA:
                return {.is_jump = true};
            case 0xC2:
            case 0xC3:
            case 0xCA:
            case 0xCB:
                return {.is_return = true};
            case 0xFF: {
                if (i + 1 >= bytes.size())
                {
                    return {};
                }
                const auto operation = (bytes[i + 1] >> 3) & 7;
                if (operation == 2 || operation == 3)
                {
                    return {.is_call = true, .indirect = true};
                }
                if (operation == 4 || operation == 5)
                {
                    return {.is_jump = true, .indirect = true};
                }
                return {};
            }
            default:
                return {};
            }
        }

        branch_info classify_branch(const access_event& execute)
        {
            const auto size = std::min<size_t>(static_cast<size_t>(execute.size), execute.payload.size());
            return classify_branch(std::span(execute.payload).first(size));
        }

        // Versions 1-4 stored every event as a fixed-size record, followed by full checkpoint snapshots and a
        // per-event page index. They remain readable.
        struct v1_header
        {
            std::array<char, 8> magic{};
            uint64_t snapshot_size{};
            uint64_t instruction_count{};
            uint64_t write_count{};
            uint64_t index_offset{};
            uint64_t index_count{};
        };

        struct v4_header
        {
            std::array<char, 8> magic{};
            uint64_t snapshot_size{};
            uint64_t instruction_count{};
            uint64_t event_count{};
            uint64_t checkpoint_count{};
            uint64_t checkpoint_table_offset{};
            uint64_t index_offset{};
            uint64_t index_count{};
        };

        struct v1_index_entry
        {
            uint64_t page;
            uint64_t event_number;
        };

        struct v3_index_entry
        {
            uint64_t page;
            uint64_t event_number;
            access_kind kind;
        };

        struct v1_event
        {
            uint64_t step;
            uint64_t ip;
            uint64_t address;
            uint64_t size;
        };

        struct v3_event
        {
            uint64_t step;
            uint64_t ip;
            uint64_t address;
            uint64_t size;
            access_kind kind;
        };

        struct v4_checkpoint_entry
        {
            uint64_t step;
            uint64_t offset;
            uint64_t size;
        };

        static_assert(sizeof(v1_header) == 48);
        static_assert(sizeof(v4_header) == 64);
        static_assert(sizeof(v1_event) == 32);
        static_assert(sizeof(v3_event) == 40);
        static_assert(sizeof(v3_index_entry) == 24);
        static_assert(sizeof(v4_checkpoint_entry) == 24);

        template <typename T>
        void write_object(std::ostream& stream, const T& object)
        {
            stream.write(reinterpret_cast<const char*>(&object), sizeof(object));
            if (!stream)
            {
                throw std::runtime_error("TTD trace write failed");
            }
        }

        template <typename T>
        T read_object(std::istream& stream)
        {
            // NOLINTNEXTLINE(bugprone-invalid-enum-default-initialization)
            T object{};
            stream.read(reinterpret_cast<char*>(&object), sizeof(object));
            if (!stream)
            {
                throw std::runtime_error("Truncated TTD trace");
            }
            return object;
        }

        template <typename T>
        std::span<const std::byte> bytes_of(const std::vector<T>& values)
        {
            return std::as_bytes(std::span(values));
        }

        bool overlaps(uint64_t a, uint64_t as, uint64_t b, uint64_t bs)
        {
            return as && bs && a <= b + std::min(bs - 1, UINT64_MAX - b) && b <= a + std::min(as - 1, UINT64_MAX - a);
        }

        uint64_t last_byte(const uint64_t address, const uint64_t size)
        {
            return address + std::min<uint64_t>(size - 1, UINT64_MAX - address);
        }

        constexpr uint64_t max_manifest_size = 1024 * 1024;

        manifest_entries decode_manifest(const std::span<const std::byte> encoded)
        {
            manifest_entries manifest{};
            size_t offset = 0;
            const auto take = [&](const size_t size) {
                if (size > encoded.size() - offset)
                {
                    throw std::runtime_error("Invalid TTD manifest");
                }
                const auto bytes = encoded.subspan(offset, size);
                offset += size;
                return bytes;
            };
            const auto text = [](const std::span<const std::byte> bytes) {
                return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
            };
            while (offset < encoded.size())
            {
                uint32_t key_size{};
                uint32_t value_size{};
                memcpy(&key_size, take(sizeof(key_size)).data(), sizeof(key_size));
                memcpy(&value_size, take(sizeof(value_size)).data(), sizeof(value_size));
                auto key = text(take(key_size));
                manifest.emplace_back(std::move(key), text(take(value_size)));
            }
            return manifest;
        }
    }

    trace::trace(const std::filesystem::path& path)
        : file_(path, std::ios::binary),
          read_ahead_file_(path, std::ios::binary),
          path_(path)
    {
        if (!file_ || !read_ahead_file_)
        {
            throw std::runtime_error("Cannot open TTD trace: " + path.string());
        }
        std::array<char, 8> magic{};
        file_.read(magic.data(), magic.size());
        if (!file_)
        {
            throw std::runtime_error("Truncated TTD trace");
        }
        const auto version = version_from_magic(magic);
        if (!version)
        {
            throw std::runtime_error("Not a Sogen TTD trace: " + path.string());
        }
        if (!is_supported_trace_version(*version))
        {
            throw std::runtime_error("Unsupported TTD trace format version " + std::to_string(*version) + " (this build reads " +
                                     std::to_string(oldest_trace_version) + "-4 and 7-" + std::to_string(newest_trace_version) + ")");
        }
        version_ = *version;
        file_.seekg(0, std::ios::end);
        const auto length = static_cast<uint64_t>(file_.tellg());
        file_.seekg(0);
        if (this->chunked())
        {
            read_chunked_layout(length);
        }
        else
        {
            read_legacy_layout(length);
        }
        compute_id();
    }

    namespace
    {
        [[noreturn]] void throw_segment_mismatch(const std::string_view what)
        {
            throw divergence_error("The index of this TTD trace has other " + std::string(what) +
                                   " than the trace; delete it to build it again");
        }

        // The entry of `segment` that `is_same` picks.
        template <std::ranges::forward_range Entries, typename Same>
        const std::ranges::range_value_t<Entries>& matching_entry(const Entries& segment, const Same& is_same, const std::string_view what)
        {
            const auto found = std::ranges::find_if(segment, is_same);
            if (found == segment.end())
            {
                throw_segment_mismatch(what);
            }
            return *found;
        }
    }

    trace::trace(const trace& light, const trace_index& index)
        : file_(light.path_, std::ios::binary),
          metadata_(light.metadata_),
          version_(light_trace_version - 1),
          access_mask_(all_access_kinds),
          written_pages_(light.written_pages_),
          index_file_(index.path(), std::ios::binary),
          checkpoints_(light.checkpoints_),
          checkpoint_state_boundaries_(light.checkpoint_state_boundaries_),
          manifest_(light.manifest_),
          syscalls_(light.syscalls_),
          modules_(light.modules_),
          threads_(light.threads_),
          mapping_changes_(light.mapping_changes_),
          has_mapping_changes_(light.has_mapping_changes_),
          thread_stacks_(light.thread_stacks_),
          has_thread_stacks_(light.has_thread_stacks_),
          memory_regions_(light.memory_regions_),
          has_memory_regions_(light.has_memory_regions_),
          section_views_(light.section_views_),
          has_section_views_(light.has_section_views_),
          checkpoint_memory_offsets_(light.checkpoint_memory_offsets_),
          checkpoint_section_sizes_(light.checkpoint_section_sizes_),
          page_checkpoints_(light.page_checkpoints_),
          page_blocks_(light.page_blocks_),
          bulk_table_(light.bulk_table_),
          path_(light.path_),
          id_(light.id_)
    {
        if (!file_)
        {
            throw std::runtime_error("Cannot open TTD trace: " + path_.string());
        }
        const auto checkpoint_count = checkpoints_.size();
        indexed_intervals_.resize(index.interval_count());
        bulk_table_.resize(checkpoint_count * 2);
        event_sources_.push_back(
            {.end_block = page_blocks_.size(), .end_event = UINT64_MAX, .chunks = std::vector<uint32_t>(light.chunks_.size(), UINT32_MAX)});

        // The interval after the last checkpoint has no instructions, so the trace holds all its events.
        const auto segment_of = [&](const size_t interval) {
            return interval < index.interval_count() ? index.segment(interval).get() : nullptr;
        };
        const auto light_events_begin = [&](const size_t interval) {
            return interval < checkpoint_count ? light.checkpoint_state_boundaries_[interval].event_number : light.metadata_.event_count;
        };
        std::vector<uint64_t> first_numbers{};
        uint64_t next_number = 0;
        for (size_t interval = 0, light_chunk = 0; interval < checkpoint_count; ++interval)
        {
            first_numbers.push_back(next_number);
            const auto* segment = segment_of(interval);
            const auto interval_end = light_events_begin(interval + 1);
            for (; light_chunk < light.chunks_.size() && light.chunks_[light_chunk].first_event < interval_end; ++light_chunk)
            {
                auto chunk = light.chunks_[light_chunk];
                if (chunk.first_event + chunk.event_count > interval_end)
                {
                    throw std::runtime_error("Invalid light TTD trace: an event chunk crosses a checkpoint");
                }
                if (!segment)
                {
                    event_sources_.front().chunks[light_chunk] = static_cast<uint32_t>(chunks_.size());
                    chunk.first_event = next_number;
                    next_number += chunk.event_count;
                    chunks_.push_back(chunk);
                    chunk_segments_.emplace_back();
                }
            }
            if (!segment)
            {
                continue;
            }

            const auto& shared_segment = index.segment(interval);
            indexed_intervals_[interval] = true;
            bulk_table_[checkpoint_count + interval] = segment->bulk;
            event_source source{.segment = shared_segment,
                                .first_block = page_blocks_.size(),
                                .end_block = page_blocks_.size() + segment->page_blocks.size(),
                                .first_event = next_number,
                                .end_event = next_number + segment->event_count};
            page_blocks_.insert(page_blocks_.end(), segment->page_blocks.begin(), segment->page_blocks.end());
            for (auto chunk : segment->chunks)
            {
                source.chunks.push_back(static_cast<uint32_t>(chunks_.size()));
                chunk.first_event += next_number;
                chunks_.push_back(chunk);
                chunk_segments_.push_back(shared_segment);
            }
            event_sources_.push_back(std::move(source));
            const auto first_snapshot = register_snapshots_.size();
            for (auto snapshot : segment->register_snapshots)
            {
                snapshot.event_number += next_number;
                snapshot.base += snapshot.base == UINT64_MAX ? 0 : first_snapshot;
                register_snapshots_.push_back(snapshot);
            }
            next_number += segment->event_count;
        }
        metadata_.event_count = next_number;

        // The interval of what came at position `step` after `number` events of the light trace.
        const auto interval_at = [&](const uint64_t step, const uint64_t number) {
            auto interval = interval_of(step);
            while (interval + 1 < checkpoint_count && checkpoints_[interval + 1].step == step && number > light_events_begin(interval + 1))
            {
                ++interval;
            }
            return interval;
        };
        // `number_in(segment)` gives the number of the same thing in the segment of its interval.
        const auto renumber = [&](uint64_t& number, const uint64_t step, const auto& number_in) {
            if (step == start_position() && !number)
            {
                return;
            }
            const auto interval = interval_at(step, number);
            const auto* segment = segment_of(interval);
            number = first_numbers[interval] + (segment ? number_in(*segment) : number - light_events_begin(interval));
        };
        for (auto& change : threads_.switches)
        {
            renumber(change.event_number, change.step, [&](const index_segment& segment) {
                return matching_entry(
                           std::ranges::equal_range(segment.thread_switches, change.step, {}, &thread_switch::step),
                           [&](const thread_switch& entry) { return entry.thread_id == change.thread_id; }, "thread switches")
                    .event_number;
            });
        }
        for (auto& stack : thread_stacks_)
        {
            renumber(stack.event_number, stack.step, [&](const index_segment& segment) {
                return matching_entry(
                           segment.thread_stacks,
                           [&](const thread_stack& entry) { return entry.step == stack.step && entry.thread_id == stack.thread_id; },
                           "threads")
                    .event_number;
            });
        }
        for (auto& view : section_views_)
        {
            const auto light_view = view;
            renumber(view.event_number, view.step, [&](const index_segment& segment) {
                return matching_entry(
                           segment.section_views,
                           [&](const section_view& entry) { return entry.step == view.step && entry.address == view.address; },
                           "section views")
                    .event_number;
            });
            if (view.unmap_step != UINT64_MAX)
            {
                renumber(view.unmap_event_number, view.unmap_step, [&](const index_segment& segment) {
                    return matching_entry(
                               segment.section_views,
                               [&](const section_view& entry) {
                                   return entry.unmap_step == light_view.unmap_step && entry.address == light_view.address;
                               },
                               "section views")
                        .unmap_event_number;
                });
            }
        }
        for (auto& mod : modules_)
        {
            renumber(mod.load_event_number, mod.load_step, [&](const index_segment& segment) {
                return matching_entry(
                           segment.modules,
                           [&](const module_entry& entry) { return entry.load_step == mod.load_step && entry.base == mod.base; }, "modules")
                    .load_event_number;
            });
            if (mod.unload_step)
            {
                renumber(*mod.unload_event_number, *mod.unload_step, [&](const index_segment& segment) {
                    return matching_entry(
                               segment.modules,
                               [&](const module_entry& entry) { return entry.unload_step == mod.unload_step && entry.base == mod.base; },
                               "modules")
                        .unload_event_number.value_or(0);
                });
            }
        }

        // A replay can change the memory map in other steps than the recording did, such as where another process changed it,
        // so an indexed interval takes its changes from the segment.
        const auto& first_boundary = light.checkpoint_state_boundaries_.front();
        mapping_changes_.resize(static_cast<size_t>(first_boundary.mapping_change_count));
        memory_regions_.regions.resize(static_cast<size_t>(first_boundary.memory_region_count));
        auto syscall = syscalls_ ? syscalls_->entries.begin() : std::vector<syscall_entry>::iterator{};
        for (size_t interval = 0; interval < checkpoint_count; ++interval)
        {
            const auto* segment = segment_of(interval);
            const auto& begin = light.checkpoint_state_boundaries_[interval];
            const auto last = interval + 1 == checkpoint_count;
            const auto end = last ? checkpoint_state_boundary{.mapping_change_count = light.mapping_changes_.size(),
                                                              .memory_region_count = light.memory_regions_.regions.size()}
                                  : light.checkpoint_state_boundaries_[interval + 1];
            checkpoint_state_boundaries_[interval] = {.event_number = first_numbers[interval],
                                                      .mapping_change_count = mapping_changes_.size(),
                                                      .memory_region_count = memory_regions_.regions.size()};
            const auto add_entries = [&](auto& entries, const auto& light_entries, const uint64_t from, const uint64_t to,
                                         const auto* indexed) {
                const auto source = indexed ? std::span(*indexed)
                                            : std::span(light_entries).subspan(static_cast<size_t>(from), static_cast<size_t>(to - from));
                for (auto entry : source)
                {
                    entry.event_number += first_numbers[interval] - (indexed ? 0 : begin.event_number);
                    entries.push_back(entry);
                }
            };
            add_entries(mapping_changes_, light.mapping_changes_, begin.mapping_change_count, end.mapping_change_count,
                        segment ? &segment->mapping_changes : nullptr);
            add_entries(memory_regions_.regions, light.memory_regions_.regions, begin.memory_region_count, end.memory_region_count,
                        segment ? &segment->memory_regions : nullptr);
            if (!syscalls_)
            {
                continue;
            }
            const auto next = last ? syscalls_->entries.end()
                                   : std::ranges::partition_point(syscall, syscalls_->entries.end(), [&](const syscall_entry& entry) {
                                         return entry.step <= checkpoints_[interval + 1].step;
                                     });
            const auto calls = std::span(syscall, next);
            syscall = next;
            if (segment && !std::ranges::equal(calls, segment->syscalls, {}, &syscall_entry::step, &syscall_entry::step))
            {
                throw_segment_mismatch("syscalls");
            }
            for (size_t i = 0; i < calls.size(); ++i)
            {
                calls[i].event_number =
                    first_numbers[interval] + (segment ? segment->syscalls[i].event_number : calls[i].event_number - begin.event_number);
                calls[i].event_count = segment ? segment->syscalls[i].event_count : calls[i].event_count;
            }
        }
    }

    void trace::compute_id()
    {
        if (const auto stored = manifest_value(trace_id_key))
        {
            id_ = *stored;
            return;
        }
        // Older recordings: a hash of what identifies the file's contents without reading all of it: the header, the
        // checkpoint table (offsets and sizes differ between any two recordings), and the chunk table.
        std::vector<std::byte> identity(64);
        file_.clear();
        file_.seekg(0);
        file_.read(reinterpret_cast<char*>(identity.data()), static_cast<std::streamsize>(identity.size()));
        identity.resize(static_cast<size_t>(file_.gcount()));
        const auto append = [&](const auto& values) {
            const auto bytes = std::as_bytes(std::span(values));
            identity.insert(identity.end(), bytes.begin(), bytes.end());
        };
        append(checkpoints_);
        append(chunks_);
        std::ostringstream id{};
        id << 'h' << std::hex << std::setfill('0') << std::setw(16) << XXH64(identity.data(), identity.size(), 0) << std::setw(16)
           << XXH64(identity.data(), identity.size(), 1);
        id_ = id.str();
    }

    void trace::read_chunked_layout(const uint64_t length)
    {
        const auto header = read_object<file_header>(file_);
        if (!header.section_table_offset)
        {
            throw std::runtime_error("TTD trace was not finalized; the recording was interrupted");
        }
        if (!header.access_mask || (header.access_mask & ~all_access_kinds))
        {
            throw std::runtime_error("Invalid TTD trace access mask");
        }
        metadata_ = {.instruction_count = header.instruction_count, .event_count = header.event_count};
        access_mask_ = header.access_mask;

        const auto fits = [&](const uint64_t offset, const uint64_t count, const uint64_t size) {
            return offset <= length && count <= (length - offset) / size;
        };
        if (header.section_count > 64 || !fits(header.section_table_offset, header.section_count, sizeof(section_entry)))
        {
            throw std::runtime_error("Invalid TTD trace offsets");
        }
        file_.seekg(static_cast<std::streamoff>(header.section_table_offset));
        std::vector<section_entry> sections(static_cast<size_t>(header.section_count));
        for (auto& section : sections)
        {
            section = read_object<section_entry>(file_);
        }
        // Decoded once the modules they belong to are.
        std::optional<std::vector<std::byte>> exports{};
        std::optional<std::vector<std::byte>> forwarders{};
        std::optional<std::vector<std::byte>> machines{};
        std::optional<std::vector<std::byte>> syscall_register_bytes{};
        std::vector<uint64_t> page_checkpoint_indices{};
        for (const auto& section : sections)
        {
            if (section.type == section_type::chunk_table)
            {
                if (!fits(section.offset, section.size, sizeof(chunk_entry)))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                file_.seekg(static_cast<std::streamoff>(section.offset));
                chunks_.resize(static_cast<size_t>(section.size));
                for (auto& chunk : chunks_)
                {
                    chunk = read_object<chunk_entry>(file_);
                }
            }
            else if (section.type == section_type::checkpoint_table)
            {
                if (!fits(section.offset, section.size, sizeof(checkpoint_entry)))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                file_.seekg(static_cast<std::streamoff>(section.offset));
                checkpoints_.resize(static_cast<size_t>(section.size));
                for (auto& checkpoint : checkpoints_)
                {
                    checkpoint = read_object<checkpoint_entry>(file_);
                }
            }
            else if (section.type == section_type::checkpoint_state_boundaries)
            {
                if (!fits(section.offset, section.size, sizeof(checkpoint_state_boundary)))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                file_.seekg(static_cast<std::streamoff>(section.offset));
                checkpoint_state_boundaries_.resize(static_cast<size_t>(section.size));
                for (auto& boundary : checkpoint_state_boundaries_)
                {
                    boundary = read_object<checkpoint_state_boundary>(file_);
                }
            }
            else if (section.type == section_type::page_index)
            {
                if (!fits(section.offset, section.size, sizeof(page_block)))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                file_.seekg(static_cast<std::streamoff>(section.offset));
                page_blocks_.resize(static_cast<size_t>(section.size));
                for (auto& block : page_blocks_)
                {
                    block = read_object<page_block>(file_);
                    if (!block.entry_count || block.entry_count > page_block_entries || !fits(block.offset, block.size, 1) ||
                        (&block != page_blocks_.data() && block.first_page < (&block - 1)->first_page))
                    {
                        throw std::runtime_error("Invalid TTD page index block");
                    }
                }
            }
            else if (section.type == section_type::code_table)
            {
                if (!fits(section.offset, section.size, 1))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                const auto code = utils::compression::zstd::decompress(read_bytes(section.offset, section.size));
                if (code.size() % sizeof(code_entry))
                {
                    throw std::runtime_error("Invalid TTD code table");
                }
                code_.resize(code.size() / sizeof(code_entry));
                std::ranges::copy(code, reinterpret_cast<std::byte*>(code_.data()));
            }
            else if (section.type == section_type::bulk_table)
            {
                if (!fits(section.offset, section.size, sizeof(bulk_entry)))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                file_.seekg(static_cast<std::streamoff>(section.offset));
                bulk_table_.resize(static_cast<size_t>(section.size));
                for (auto& entry : bulk_table_)
                {
                    entry = read_object<bulk_entry>(file_);
                    if (!fits(entry.offset, entry.size, 1))
                    {
                        throw std::runtime_error("Invalid TTD bulk block entry");
                    }
                }
            }
            else if (section.type == section_type::manifest)
            {
                if (section.size > max_manifest_size || !fits(section.offset, section.size, 1))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                manifest_ = decode_manifest(read_bytes(section.offset, section.size));
            }
            else if (section.type == section_type::ui_inputs)
            {
                if (!fits(section.offset, section.size, sizeof(ui_input_entry)))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                file_.seekg(static_cast<std::streamoff>(section.offset));
                ui_inputs_.resize(static_cast<size_t>(section.size));
                for (auto& input : ui_inputs_)
                {
                    input = read_object<ui_input_entry>(file_);
                }
            }
            else if (section.type == section_type::syscalls)
            {
                if (!fits(section.offset, section.size, 1))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                syscalls_ = decode_syscalls(read_bytes(section.offset, section.size));
            }
            else if (section.type == section_type::syscall_registers)
            {
                if (!fits(section.offset, section.size, 1))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                syscall_register_bytes = read_bytes(section.offset, section.size);
            }
            else if (section.type == section_type::process_images)
            {
                if (!fits(section.offset, section.size, 1))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                process_images_ = decode_process_images(read_bytes(section.offset, section.size));
            }
            else if (section.type == section_type::register_snapshots)
            {
                if (!fits(section.offset, section.size, 1))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                register_snapshots_ = decode_register_snapshots(read_bytes(section.offset, section.size));
                for (const auto& entry : register_snapshots_)
                {
                    if (!fits(entry.offset, entry.size, 1) ||
                        (entry.base != UINT64_MAX && register_snapshots_[static_cast<size_t>(entry.base)].base != UINT64_MAX))
                    {
                        throw std::runtime_error("Invalid TTD register snapshot entry");
                    }
                }
            }
            else if (section.type == section_type::mapping_changes)
            {
                if (!fits(section.offset, section.size, 1))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                mapping_changes_ = decode_mapping_changes(read_bytes(section.offset, section.size));
                has_mapping_changes_ = true;
            }
            else if (section.type == section_type::thread_stacks)
            {
                if (!fits(section.offset, section.size, 1))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                thread_stacks_ = decode_thread_stacks(read_bytes(section.offset, section.size));
                has_thread_stacks_ = true;
            }
            else if (section.type == section_type::memory_regions)
            {
                if (!fits(section.offset, section.size, 1))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                memory_regions_ = decode_memory_regions(read_bytes(section.offset, section.size));
                has_memory_regions_ = true;
            }
            else if (section.type == section_type::section_views)
            {
                if (!fits(section.offset, section.size, 1))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                section_views_ = decode_section_views(read_bytes(section.offset, section.size));
                has_section_views_ = true;
            }
            else if (section.type == section_type::checkpoint_memory)
            {
                if (!fits(section.offset, section.size, 1))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                checkpoint_memory_offsets_ = decode_checkpoint_memory_offsets(read_bytes(section.offset, section.size));
            }
            else if (section.type == section_type::checkpoint_section_memory)
            {
                if (!fits(section.offset, section.size, 1))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                checkpoint_section_sizes_ = decode_checkpoint_memory_offsets(read_bytes(section.offset, section.size));
            }
            else if (section.type == section_type::page_checkpoints)
            {
                if (!fits(section.offset, section.size, 1))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                page_checkpoint_indices = decode_page_checkpoint_indices(read_bytes(section.offset, section.size));
            }
            else if (section.type == section_type::written_pages)
            {
                if (!fits(section.offset, section.size, 1))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                written_pages_ = decode_written_pages(read_bytes(section.offset, section.size));
            }
            else if (section.type == section_type::clock)
            {
                if (!fits(section.offset, section.size, 1))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                clock_ = decode_clock(read_bytes(section.offset, section.size));
            }
            else if (section.type == section_type::registry_hives)
            {
                if (!fits(section.offset, section.size, 1))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                registry_hives_ = read_bytes(section.offset, section.size);
            }
            else if (section.type == section_type::network_inputs)
            {
                if (!fits(section.offset, section.size, 1))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                network_inputs_ = std::make_shared<const network_inputs>(decode_network_inputs(read_bytes(section.offset, section.size)));
            }
            else if (section.type == section_type::process_inputs)
            {
                if (!fits(section.offset, section.size, 1))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                process_inputs_ = std::make_shared<const process_inputs>(decode_process_inputs(read_bytes(section.offset, section.size)));
            }
            else if (section.type == section_type::native_replay_inputs)
            {
                if (!fits(section.offset, section.size, 1))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                native_replay_inputs_ = decode_native_replay_inputs(read_bytes(section.offset, section.size));
            }
            else if (section.type == section_type::native_replay_delta_inputs)
            {
                if (!fits(section.offset, section.size, 1) || !native_replay_inputs_.inputs.empty())
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                native_replay_inputs_ = decode_native_replay_delta_inputs(read_bytes(section.offset, section.size));
            }
            else if (section.type == section_type::external_states)
            {
                if (!fits(section.offset, section.size, 1))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                external_states_ = decode_external_states(read_bytes(section.offset, section.size));
            }
            else if (section.type == section_type::external_write_events)
            {
                if (!fits(section.offset, section.size, 1))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                external_write_events_ = decode_external_write_events(read_bytes(section.offset, section.size));
            }
            else if (section.type == section_type::windows_replay_inputs)
            {
                if (!fits(section.offset, section.size, 1) || windows_replay_inputs_)
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                windows_replay_inputs_ = decode_windows_replay_inputs(read_bytes(section.offset, section.size));
            }
            else if (section.type == section_type::native_network_events)
            {
                if (!fits(section.offset, section.size, 1))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                native_network_events_ = decode_native_network_records(read_bytes(section.offset, section.size));
            }
            else if (section.type == section_type::modules || section.type == section_type::threads ||
                     section.type == section_type::exports || section.type == section_type::export_forwarders ||
                     section.type == section_type::module_machines)
            {
                if (!fits(section.offset, section.size, 1))
                {
                    throw std::runtime_error("Invalid TTD trace offsets");
                }
                auto bytes = read_bytes(section.offset, section.size);
                if (section.type == section_type::modules)
                {
                    modules_ = decode_modules(bytes);
                }
                else if (section.type == section_type::threads)
                {
                    threads_ = decode_threads(bytes);
                }
                else if (section.type == section_type::exports)
                {
                    exports = std::move(bytes);
                }
                else if (section.type == section_type::module_machines)
                {
                    machines = std::move(bytes);
                }
                else
                {
                    forwarders = std::move(bytes);
                }
            }
        }
        if (exports)
        {
            decode_exports(*exports, modules_);
            if (forwarders)
            {
                decode_export_forwarders(*forwarders, modules_);
            }
        }
        if (machines)
        {
            decode_module_machines(*machines, modules_);
        }
        if (syscall_register_bytes)
        {
            if (!syscalls_)
            {
                throw std::runtime_error("TTD syscall registers need the syscalls section");
            }
            syscalls_->registers = decode_syscall_registers(*syscall_register_bytes, syscalls_->entries);
        }
        if (!checkpoint_memory_offsets_.empty() && checkpoint_memory_offsets_.size() != checkpoints_.size())
        {
            throw std::runtime_error("Invalid TTD checkpoint memory offsets");
        }
        if (!checkpoint_state_boundaries_.empty())
        {
            if (checkpoint_state_boundaries_.size() != checkpoints_.size() ||
                std::ranges::any_of(checkpoint_state_boundaries_, [&](const checkpoint_state_boundary& boundary) {
                    return boundary.event_number > metadata_.event_count || boundary.mapping_change_count > mapping_changes_.size() ||
                           boundary.memory_region_count > memory_regions_.regions.size();
                }))
            {
                throw std::runtime_error("Invalid TTD checkpoint state boundaries");
            }
        }
        if (std::ranges::any_of(external_states_.entries, [&](const external_state_entry& entry) {
                return entry.step > metadata_.instruction_count || entry.event_number > metadata_.event_count || entry.state.empty();
            }))
        {
            throw std::runtime_error("Invalid TTD external states");
        }
        if (!std::ranges::is_sorted(external_write_events_.events) ||
            std::ranges::adjacent_find(external_write_events_.events) != external_write_events_.events.end() ||
            std::ranges::any_of(external_write_events_.events, [&](const uint64_t event) { return event >= metadata_.event_count; }))
        {
            throw std::runtime_error("Invalid TTD external write events");
        }
        if (windows_replay_inputs_)
        {
            const auto& inputs = *windows_replay_inputs_;
            const auto invalid_checkpoint = [&](const windows_checkpoint_input_boundary& boundary) {
                return boundary.external_state_count > external_states_.entries.size() ||
                       boundary.thread_id_count > inputs.thread_ids.size();
            };
            const auto invalid_external_state = [&](const external_state_boundary& boundary) {
                return boundary.mapping_change_count > mapping_changes_.size() ||
                       boundary.memory_region_count > memory_regions_.regions.size();
            };
            const auto invalid_thread_id = [&](const thread_id_input& input) {
                return !input.id || input.step > metadata_.instruction_count || input.event_number > metadata_.event_count;
            };
            if (inputs.checkpoints.size() != checkpoints_.size() || inputs.external_states.size() != external_states_.entries.size() ||
                std::ranges::any_of(inputs.checkpoints, invalid_checkpoint) ||
                std::ranges::any_of(inputs.external_states, invalid_external_state) ||
                std::ranges::any_of(inputs.thread_ids, invalid_thread_id) ||
                !std::ranges::is_sorted(inputs.checkpoints, {}, &windows_checkpoint_input_boundary::external_state_count) ||
                !std::ranges::is_sorted(inputs.checkpoints, {}, &windows_checkpoint_input_boundary::thread_id_count) ||
                !std::ranges::is_sorted(inputs.external_states, {}, &external_state_boundary::mapping_change_count) ||
                !std::ranges::is_sorted(inputs.external_states, {}, &external_state_boundary::memory_region_count) ||
                !std::ranges::is_sorted(inputs.thread_ids, {},
                                        [](const thread_id_input& input) { return std::pair(input.step, input.event_number); }))
            {
                throw std::runtime_error("Invalid TTD Windows replay inputs");
            }
        }
        if (!page_checkpoint_indices.empty())
        {
            if (checkpoint_memory_offsets_.empty())
            {
                throw std::runtime_error("TTD page checkpoints need the checkpoint memory section");
            }
            page_checkpoints_.resize(checkpoints_.size());
            for (const auto index : page_checkpoint_indices)
            {
                if (index >= checkpoints_.size() || checkpoints_[static_cast<size_t>(index)].base == no_base_checkpoint)
                {
                    throw std::runtime_error("Invalid TTD page checkpoint index");
                }
                page_checkpoints_[static_cast<size_t>(index)] = true;
            }
        }

        uint64_t next_event = 0;
        uint64_t previous_step = 0;
        for (const auto& chunk : chunks_)
        {
            if (chunk.first_event != next_event || !chunk.event_count || chunk.first_step > chunk.last_step ||
                chunk.first_step < previous_step || !fits(chunk.offset, chunk.size, 1))
            {
                throw std::runtime_error("Invalid TTD event chunk entry");
            }
            next_event += chunk.event_count;
            previous_step = chunk.last_step;
        }
        if (next_event != metadata_.event_count)
        {
            throw std::runtime_error("Invalid TTD event chunk entry");
        }
        if (checkpoints_.empty())
        {
            throw std::runtime_error("TTD trace has no initial state");
        }
        if (!chunks_.empty() && chunks_.front().first_step < checkpoints_.front().step)
        {
            throw std::runtime_error("TTD trace has events before its initial state");
        }
        if (bulk_table_.size() != checkpoints_.size())
        {
            throw std::runtime_error("TTD trace needs one bulk block per checkpoint interval");
        }
        for (size_t i = 0; i < checkpoints_.size(); ++i)
        {
            const auto& checkpoint = checkpoints_[i];
            if ((i && checkpoint.step <= checkpoints_[i - 1].step) || checkpoint.step > metadata_.instruction_count ||
                !fits(checkpoint.offset, checkpoint.size, 1) || (checkpoint.base != no_base_checkpoint && checkpoint.base >= i))
            {
                throw std::runtime_error("Invalid TTD checkpoint entry");
            }
        }
        for (size_t i = 0; i < ui_inputs_.size(); ++i)
        {
            const auto& input = ui_inputs_[i];
            const auto ordered = !i || std::pair(ui_inputs_[i - 1].checkpoint, ui_inputs_[i - 1].event_number) <=
                                           std::pair(input.checkpoint, input.event_number);
            if (input.checkpoint >= checkpoints_.size() || input.event_number > metadata_.event_count || !ordered)
            {
                throw std::runtime_error("Invalid TTD UI input entry");
            }
        }
        for (const auto& entry : this->syscalls())
        {
            // decode_syscalls keeps the entries ordered and their event ranges apart.
            if (entry.step <= checkpoints_.front().step || entry.step > metadata_.instruction_count ||
                entry.event_number + entry.event_count > metadata_.event_count)
            {
                throw std::runtime_error("Invalid TTD syscall entry");
            }
        }
        for (const auto& mod : modules_)
        {
            if (mod.load_step > metadata_.instruction_count || mod.load_event_number > metadata_.event_count ||
                (mod.unload_step && (*mod.unload_step < mod.load_step || *mod.unload_step > metadata_.instruction_count ||
                                     *mod.unload_event_number < mod.load_event_number || *mod.unload_event_number > metadata_.event_count)))
            {
                throw std::runtime_error("Invalid TTD module entry");
            }
        }
        for (const auto& entry : threads_.switches)
        {
            // In a light trace, no event may follow.
            if (entry.step > metadata_.instruction_count || entry.event_number > metadata_.event_count ||
                (entry.event_number == metadata_.event_count && !this->light()))
            {
                throw std::runtime_error("Invalid TTD thread switch");
            }
        }
        if (this->light() &&
            (access_mask_ != static_cast<uint64_t>(access_kind::host_write) || checkpoints_.back().step != metadata_.instruction_count ||
             written_pages_.size() + 1 != checkpoints_.size() || checkpoint_section_sizes_.empty()))
        {
            throw std::runtime_error("Invalid light TTD trace");
        }
        if (!checkpoint_section_sizes_.empty() && checkpoint_section_sizes_.size() != checkpoints_.size())
        {
            throw std::runtime_error("Invalid TTD checkpoint section memory");
        }
    }

    void trace::read_legacy_layout(const uint64_t length)
    {
        uint64_t snapshot_size{};
        uint64_t checkpoint_count{};
        uint64_t checkpoint_table_offset{};
        uint64_t header_size{};
        if (version_ == 1)
        {
            const auto header = read_object<v1_header>(file_);
            header_size = sizeof(v1_header);
            snapshot_size = header.snapshot_size;
            metadata_ = {.instruction_count = header.instruction_count, .event_count = header.write_count};
            checkpoint_table_offset = header.index_offset;
            legacy_index_offset_ = header.index_offset;
            legacy_index_count_ = header.index_count;
        }
        else
        {
            const auto header = read_object<v4_header>(file_);
            header_size = sizeof(v4_header);
            snapshot_size = header.snapshot_size;
            metadata_ = {.instruction_count = header.instruction_count, .event_count = header.event_count};
            checkpoint_count = header.checkpoint_count;
            checkpoint_table_offset = header.checkpoint_table_offset;
            legacy_index_offset_ = header.index_offset;
            legacy_index_count_ = header.index_count;
        }
        if (!legacy_index_offset_)
        {
            throw std::runtime_error("TTD trace was not finalized; the recording was interrupted");
        }
        if (version_ <= 2)
        {
            access_mask_ = static_cast<uint64_t>(access_kind::write);
        }
        legacy_event_size_ = sizeof(access_event);
        if (version_ <= 2)
        {
            legacy_event_size_ = sizeof(v1_event);
        }
        else if (version_ == 3)
        {
            legacy_event_size_ = sizeof(v3_event);
        }
        legacy_event_offset_ = header_size + snapshot_size;
        const auto index_entry_size = version_ <= 2 ? sizeof(v1_index_entry) : sizeof(v3_index_entry);
        if (length < header_size || snapshot_size > length - header_size)
        {
            throw std::runtime_error("Invalid TTD trace snapshot size");
        }
        const auto event_end = legacy_event_offset_ + metadata_.event_count * legacy_event_size_;
        if (metadata_.event_count > (UINT64_MAX - legacy_event_offset_) / legacy_event_size_ || checkpoint_table_offset < event_end ||
            checkpoint_table_offset > legacy_index_offset_ ||
            checkpoint_count > (legacy_index_offset_ - checkpoint_table_offset) / sizeof(v4_checkpoint_entry) ||
            legacy_index_offset_ > length || legacy_index_count_ > (length - legacy_index_offset_) / index_entry_size)
        {
            throw std::runtime_error("Invalid TTD trace offsets");
        }

        checkpoints_.push_back({.step = 0, .offset = header_size, .size = snapshot_size});
        file_.seekg(static_cast<std::streamoff>(checkpoint_table_offset));
        for (uint64_t i = 0; i < checkpoint_count; ++i)
        {
            const auto entry = read_object<v4_checkpoint_entry>(file_);
            if (!entry.step || entry.step <= checkpoints_.back().step || entry.step > metadata_.instruction_count ||
                entry.offset < event_end || entry.offset > checkpoint_table_offset || entry.size > checkpoint_table_offset - entry.offset)
            {
                throw std::runtime_error("Invalid TTD checkpoint entry");
            }
            checkpoints_.push_back({.step = entry.step, .offset = entry.offset, .size = entry.size});
        }
    }

    namespace
    {
        std::vector<std::byte> read_file_bytes(std::ifstream& file, const uint64_t offset, const uint64_t size)
        {
            std::vector<std::byte> bytes(static_cast<size_t>(size));
            file.clear();
            file.seekg(static_cast<std::streamoff>(offset));
            file.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
            if (!file)
            {
                throw std::runtime_error("Truncated TTD trace");
            }
            return bytes;
        }
    }

    std::vector<std::byte> trace::read_bytes(const uint64_t offset, const uint64_t size)
    {
        return read_file_bytes(file_, offset, size);
    }

    // Reads the file through a stream of its own, as its threads run while the trace uses its stream.
    class chunk_read_ahead
    {
      public:
        chunk_read_ahead(std::ifstream file, const std::span<const chunk_entry> chunks, const std::span<const code_entry> code,
                         const std::span<const bulk_entry> bulk_table, const bool filtered_bulk)
            : file_(std::move(file)),
              chunks_(chunks),
              code_(code),
              bulk_table_(bulk_table),
              filtered_bulk_(filtered_bulk)
        {
        }

        void stop()
        {
            decoding_.clear();
            end_ = 0;
        }

        // Reads ahead up to `end`, exclusive, whenever advance is called.
        void start(const uint32_t end)
        {
            stop();
            end_ = end;
        }

        // Starts decoding the chunks from `next` on that are neither being decoded nor `cached`.
        void advance(const uint32_t next, const std::function<bool(uint32_t)>& cached)
        {
            constexpr uint32_t distance = 3;
            for (auto index = next; index < end_ && index - next < distance; ++index)
            {
                if (!decoding_.contains(index) && !cached(index))
                {
                    decoding_.emplace(index, utils::background_task([this, index] { return decode(index); }));
                }
            }
        }

        std::optional<decoded_chunk> take(const uint32_t index)
        {
            auto entry = decoding_.extract(index);
            return entry ? std::optional(entry.mapped().get()) : std::nullopt;
        }

      private:
        std::mutex mutex_{};
        std::ifstream file_;
        std::span<const chunk_entry> chunks_{};
        std::span<const code_entry> code_{};
        std::span<const bulk_entry> bulk_table_{};
        bool filtered_bulk_{};
        // The last block used: neighbouring chunks often share it.
        std::pair<uint64_t, bulk_block> bulk_{};
        uint32_t end_{};
        // Last, so that its threads end before what they use does.
        std::map<uint32_t, utils::background_task<decoded_chunk>> decoding_{};

        std::vector<std::byte> read(const uint64_t offset, const uint64_t size)
        {
            return read_file_bytes(file_, offset, size);
        }

        bulk_block bulk(const uint64_t index)
        {
            const std::scoped_lock lock{mutex_};
            if (!bulk_.second || bulk_.first != index)
            {
                if (index >= bulk_table_.size())
                {
                    throw std::runtime_error("Invalid TTD bulk block reference");
                }
                const auto& entry = bulk_table_[static_cast<size_t>(index)];
                auto block = std::make_shared<std::vector<std::byte>>();
                if (entry.size)
                {
                    *block = decode_bulk_block(read(entry.offset, entry.size), filtered_bulk_);
                    if (block->empty())
                    {
                        throw std::runtime_error("Cannot decompress TTD bulk block");
                    }
                }
                bulk_ = {index, std::move(block)};
            }
            return bulk_.second;
        }

        decoded_chunk decode(const uint32_t index)
        {
            const auto& entry = chunks_[index];
            const auto compressed = [&] {
                const std::scoped_lock lock{mutex_};
                return read(entry.offset, entry.size);
            }();
            return decode_chunk(compressed, code_, [this](const uint64_t block) { return bulk(block); });
        }
    };

    void trace::read_ahead(const uint64_t first, const uint64_t last)
    {
        if (!this->chunked() || chunks_.empty())
        {
            return;
        }
        const auto chunk_after = [this](const uint64_t step) {
            return static_cast<uint32_t>(
                std::ranges::partition_point(chunks_, [&](const chunk_entry& entry) { return entry.last_step <= step; }) - chunks_.begin());
        };
        if (!chunk_read_ahead_)
        {
            chunk_read_ahead_ = std::make_shared<chunk_read_ahead>(std::move(read_ahead_file_), chunks_, code_, bulk_table_, version_ >= 8);
        }
        chunk_read_ahead_->start(std::min(chunk_after(last) + 1, static_cast<uint32_t>(chunks_.size())));
        advance_read_ahead(chunk_after(first));
    }

    void trace::advance_read_ahead(const uint32_t next)
    {
        chunk_read_ahead_->advance(next, [this](const uint32_t index) {
            return std::ranges::find(chunk_cache_, index, &cached_chunk::index) != chunk_cache_.end();
        });
    }

    void trace::stop_reading_ahead()
    {
        if (chunk_read_ahead_)
        {
            chunk_read_ahead_->stop();
        }
    }

    std::shared_ptr<const decoded_chunk> trace::cached_chunk_at(const uint32_t index)
    {
        const auto cached = std::ranges::find(std::views::reverse(chunk_cache_), index, &cached_chunk::index);
        if (cached == std::views::reverse(chunk_cache_).end())
        {
            return nullptr;
        }
        std::rotate(std::prev(cached.base()), cached.base(), chunk_cache_.end());
        return chunk_cache_.back().chunk;
    }

    decoded_chunk trace::make_chunk_room(const uint64_t event_count)
    {
        decoded_chunk reusable{};
        auto bytes = event_count * sizeof(access_event);
        for (const auto& cached : chunk_cache_)
        {
            bytes += cached.chunk->events.size() * sizeof(access_event);
        }
        while (chunk_cache_.size() >= min_cached_chunks && bytes > max_chunk_cache_bytes)
        {
            auto& oldest = chunk_cache_.front().chunk;
            bytes -= oldest->events.size() * sizeof(access_event);
            if (oldest.use_count() == 1)
            {
                reusable = std::move(*oldest);
            }
            chunk_cache_.erase(chunk_cache_.begin());
        }
        return reusable;
    }

    std::span<const code_entry> trace::chunk_code(const uint32_t index) const
    {
        const auto* segment = chunk_segments_.empty() ? nullptr : chunk_segments_[index].get();
        return segment ? segment->code : code_;
    }

    std::vector<std::byte> trace::read_chunk(const uint32_t index)
    {
        const auto& entry = chunks_[index];
        const auto indexed = !chunk_segments_.empty() && chunk_segments_[index];
        return read_file_bytes(indexed ? index_file_ : file_, entry.offset, entry.size);
    }

    std::shared_ptr<const decoded_chunk> trace::chunk(const uint32_t index)
    {
        if (auto cached = cached_chunk_at(index))
        {
            return cached;
        }
        const auto& entry = chunks_.at(index);
        auto ahead = chunk_read_ahead_ ? chunk_read_ahead_->take(index) : std::nullopt;
        if (chunk_read_ahead_)
        {
            advance_read_ahead(index + 1);
        }
        auto reuse = make_chunk_room(entry.event_count);
        auto decoded =
            std::make_shared<decoded_chunk>(ahead ? std::move(*ahead)
                                                  : decode_chunk(
                                                        read_chunk(index), chunk_code(index),
                                                        [this](const uint64_t block) { return bulk(block); }, true, std::move(reuse)));
        if (decoded->events.size() != entry.event_count)
        {
            throw std::runtime_error("Invalid TTD event chunk");
        }
        chunk_cache_.push_back({.index = index, .chunk = decoded});
        return decoded;
    }

    void trace::read_chunks_ahead(const std::span<const uint32_t> indexes)
    {
        struct pending_chunk
        {
            uint32_t index{};
            std::vector<std::byte> compressed{};
            decoded_chunk reuse{};
            utils::background_task<decoded_chunk> decoded{};
        };

        std::mutex bulk_mutex{};
        const bulk_resolver shared_bulk = [&](const uint64_t block) {
            const std::scoped_lock lock(bulk_mutex);
            return bulk(block);
        };
        std::vector<pending_chunk> pending{};
        // Whatever fails here fails again, and is reported, when a scan gets to the chunk; it may stop before.
        try
        {
            for (const auto index : indexes)
            {
                if (!cached_chunk_at(index))
                {
                    pending.push_back({.index = index, .compressed = read_chunk(index)});
                }
            }
            if (pending.size() < 2)
            {
                return;
            }
            uint64_t new_events = 0;
            for (auto& chunk : pending)
            {
                new_events += chunks_[chunk.index].event_count;
                chunk.reuse = make_chunk_room(new_events);
            }
            for (auto& chunk : pending)
            {
                chunk.decoded = utils::background_task(
                    [&] { return decode_chunk(chunk.compressed, chunk_code(chunk.index), shared_bulk, true, std::move(chunk.reuse)); });
            }
        }
        catch (const std::exception&)
        {
            return;
        }
        for (auto& chunk : pending)
        {
            try
            {
                auto decoded = std::make_shared<decoded_chunk>(chunk.decoded.get());
                if (decoded->events.size() == chunks_[chunk.index].event_count)
                {
                    chunk_cache_.push_back({.index = chunk.index, .chunk = std::move(decoded)});
                }
            }
            catch (const std::exception&)
            {
                continue;
            }
        }
    }

    trace::range_scan::range_scan(trace& recorded, std::vector<number_range> ranges, const bool backward)
        : trace_(recorded),
          ranges_(std::move(ranges))
    {
        if (backward)
        {
            std::ranges::reverse(ranges_);
        }
    }

    std::span<const access_event> trace::range_scan::events(const size_t position)
    {
        const auto& range = ranges_.at(position);
        const auto count = static_cast<size_t>(range.end - range.begin);
        if (!trace_.chunked())
        {
            buffer_.resize(count);
            trace_.read_events(range.begin, buffer_);
            return buffer_;
        }
        const auto index = trace_.chunk_of(range.begin);
        if (range.end > trace_.chunks_[index].first_event + trace_.chunks_[index].event_count)
        {
            throw std::runtime_error("TTD event range crosses a chunk");
        }
        chunk_ = trace_.cached_chunk_at(index);
        if (!chunk_)
        {
            if (read_ahead_ > 1)
            {
                std::vector<uint32_t> indexes{};
                for (const auto& next : std::span(ranges_).subspan(position, std::min(read_ahead_, ranges_.size() - position)))
                {
                    if (const auto next_index = trace_.chunk_of(next.begin); indexes.empty() || indexes.back() != next_index)
                    {
                        indexes.push_back(next_index);
                    }
                }
                trace_.read_chunks_ahead(indexes);
            }
            read_ahead_ = std::min(read_ahead_ * 2, max_read_ahead);
            chunk_ = trace_.chunk(index);
        }
        return std::span(chunk_->events).subspan(static_cast<size_t>(range.begin - trace_.chunks_[index].first_event), count);
    }

    bulk_block trace::bulk(const uint64_t index)
    {
        const auto cached = std::ranges::find(bulk_cache_, index, &cached_bulk::index);
        if (cached != bulk_cache_.end())
        {
            std::rotate(cached, cached + 1, bulk_cache_.end());
            return bulk_cache_.back().block;
        }
        if (index >= bulk_table_.size())
        {
            if (indexed_)
            {
                return indexed_->bulk(index);
            }
            throw std::runtime_error("Invalid TTD bulk block reference");
        }
        const auto& entry = bulk_table_[static_cast<size_t>(index)];
        auto block = std::make_shared<std::vector<std::byte>>();
        if (entry.size)
        {
            auto& file = indexed_intervals_.empty() || index < checkpoints_.size() ? file_ : index_file_;
            *block = decode_bulk_block(read_file_bytes(file, entry.offset, entry.size), version_ >= 8);
            if (block->empty())
            {
                throw std::runtime_error("Cannot decompress TTD bulk block");
            }
        }
        remember_bulk(index, block);
        return block;
    }

    std::unordered_map<uint64_t, bulk_block> trace::bulk_blocks(const std::span<const uint64_t> indexes)
    {
        std::unordered_map<uint64_t, bulk_block> blocks{};
        std::vector<std::pair<uint64_t, utils::background_task<std::vector<std::byte>>>> decoding{};
        for (const auto index : indexes)
        {
            if (index >= bulk_table_.size())
            {
                throw std::runtime_error("Invalid TTD bulk block reference");
            }
            if (blocks.contains(index) || std::ranges::find(decoding, index, &decltype(decoding)::value_type::first) != decoding.end())
            {
                continue;
            }
            const auto& entry = bulk_table_[static_cast<size_t>(index)];
            if (!entry.size || std::ranges::find(bulk_cache_, index, &cached_bulk::index) != bulk_cache_.end())
            {
                blocks[index] = bulk(index);
                continue;
            }
            decoding.emplace_back(index,
                                  utils::background_task([compressed = read_bytes(entry.offset, entry.size), filtered = version_ >= 8] {
                                      return decode_bulk_block(compressed, filtered);
                                  }));
        }
        for (auto& [index, decoded] : decoding)
        {
            auto block = std::make_shared<const std::vector<std::byte>>(decoded.get());
            if (block->empty())
            {
                throw std::runtime_error("Cannot decompress TTD bulk block");
            }
            remember_bulk(index, block);
            blocks[index] = std::move(block);
        }
        return blocks;
    }

    void trace::remember_bulk(const uint64_t index, bulk_block block)
    {
        if (bulk_cache_.size() == cached_bulk_blocks)
        {
            bulk_cache_.erase(bulk_cache_.begin());
        }
        bulk_cache_.push_back({.index = index, .block = std::move(block)});
    }

    uint32_t trace::chunk_of(const uint64_t number) const
    {
        const auto next = std::ranges::upper_bound(chunks_, number, {}, &chunk_entry::first_event);
        return static_cast<uint32_t>(next - chunks_.begin() - 1);
    }

    namespace
    {
        // A least recently used cache of decoded checkpoints, by index, least recent first.
        template <typename Value>
        using checkpoint_cache = std::vector<std::pair<uint64_t, std::shared_ptr<const Value>>>;

        // The cached value of checkpoint `index`, made the most recent; null when it is not cached.
        template <typename Value>
        std::shared_ptr<const Value> cached_checkpoint(checkpoint_cache<Value>& cache, const uint64_t index)
        {
            const auto found = std::ranges::find(cache, index, &std::pair<uint64_t, std::shared_ptr<const Value>>::first);
            if (found == cache.end())
            {
                return nullptr;
            }
            std::rotate(found, std::next(found), cache.end());
            return cache.back().second;
        }

        // Drops the least recent entries beyond `size`.
        template <typename Value>
        void trim_checkpoints(checkpoint_cache<Value>& cache, const size_t size)
        {
            if (cache.size() > size)
            {
                cache.erase(cache.begin(), cache.begin() + static_cast<ptrdiff_t>(cache.size() - size));
            }
        }

        template <typename Value>
        void cache_checkpoint(checkpoint_cache<Value>& cache, const uint64_t index, std::shared_ptr<const Value> value, const size_t size)
        {
            cache.emplace_back(index, std::move(value));
            trim_checkpoints(cache, size);
        }
    }

    void trace::set_checkpoint_cache_size(const size_t count)
    {
        checkpoint_cache_size_ = std::max<size_t>(count, 1);
        trim_checkpoints(state_cache_, checkpoint_cache_size_);
        trim_checkpoints(checkpoint_memory_cache_, checkpoint_cache_size_);
        trim_page_chains();
    }

    std::shared_ptr<const std::vector<std::byte>> trace::checkpoint_state_at(const uint64_t index)
    {
        if (!this->chunked())
        {
            const auto& entry = checkpoints_.at(static_cast<size_t>(index));
            return std::make_shared<const std::vector<std::byte>>(snapshot::get_emulator_state(read_bytes(entry.offset, entry.size)));
        }
        if (auto cached = cached_checkpoint(state_cache_, index))
        {
            return cached;
        }
        if (is_page_checkpoint(index))
        {
            if (const auto pages = checkpoint_pages_at(index))
            {
                std::vector<std::byte> state{};
                build_state(*pages, state);
                auto built = std::make_shared<const std::vector<std::byte>>(std::move(state));
                cache_checkpoint(state_cache_, index, built, checkpoint_cache_size_);
                return built;
            }
        }

        // The chain of deltas back to a full state, or to the nearest state in the cache.
        std::vector<uint64_t> chain{index};
        std::shared_ptr<const std::vector<std::byte>> cached_base{};
        while (checkpoints_.at(static_cast<size_t>(chain.back())).base != no_base_checkpoint)
        {
            chain.push_back(checkpoints_.at(static_cast<size_t>(chain.back())).base);
            cached_base = cached_checkpoint(state_cache_, chain.back());
            if (cached_base)
            {
                break;
            }
        }
        const auto from_cache = static_cast<bool>(cached_base);

        // A delta's reference is its base state followed by the bulk blocks in between. Each restored state is
        // decompressed with room for the next delta's blocks, so they can be appended in place instead of copying the
        // state into a new reference buffer.
        // All deltas' blocks are decoded in parallel up front; decoding them one delta at a time took about half of a
        // restore.
        std::vector<uint64_t> needed{};
        for (const auto current : std::span(chain).first(chain.size() - (from_cache ? 1 : 0)))
        {
            std::ranges::copy(checkpoint_bulk_blocks(current), std::back_inserter(needed));
        }
        const auto decoded = bulk_blocks(needed);
        const auto blocks_between = [&](const uint64_t current) {
            std::vector<bulk_block> blocks{};
            for (const auto block : checkpoint_bulk_blocks(current))
            {
                blocks.push_back(decoded.at(block));
            }
            return blocks;
        };
        // A page checkpoint takes its blocks as a reference of their own.
        const auto appended_blocks = [&](const uint64_t current) {
            return is_page_checkpoint(current) ? std::vector<bulk_block>{} : blocks_between(current);
        };
        const auto total_size = [](const std::span<const bulk_block> blocks) {
            size_t size = 0;
            for (const auto& block : blocks)
            {
                size += block->size();
            }
            return size;
        };

        // Reserving discards a buffer's stale contents instead of copying them, with slack so slowly growing states
        // keep their allocation.
        const auto reserve = [](std::vector<std::byte>& buffer, const size_t size) {
            if (buffer.capacity() < size)
            {
                buffer = {};
                buffer.reserve(size + size / 16);
            }
        };

        std::vector<std::byte> state{};
        std::vector<std::byte> next{};
        std::vector<bulk_block> between{};
        // Consecutive page checkpoints build the state once, after the last.
        std::shared_ptr<const page_chain> pages{};
        if (from_cache)
        {
            chain.pop_back();
            const auto& cached = *cached_base;
            if (!chain.empty())
            {
                between = appended_blocks(chain.back());
            }
            reserve(state, cached.size() + total_size(between));
            state.assign(cached.begin(), cached.end());
        }
        while (!chain.empty())
        {
            const auto current = chain.back();
            const auto& entry = checkpoints_.at(static_cast<size_t>(current));
            const auto compressed = read_bytes(entry.offset, entry.size);
            chain.pop_back();
            if (is_page_checkpoint(current))
            {
                if (!pages)
                {
                    pages = start_page_chain(std::make_shared<const std::vector<std::byte>>(std::exchange(state, {})),
                                             static_cast<size_t>(checkpoint_memory_offsets_.at(static_cast<size_t>(entry.base))));
                }
                pages = apply_page_checkpoint(*pages, compressed,
                                              static_cast<size_t>(checkpoint_memory_offsets_.at(static_cast<size_t>(current))),
                                              decode_page_checkpoint_contents(compressed, joined(blocks_between(current))));
                if (chain.empty() || !is_page_checkpoint(chain.back()))
                {
                    build_state(*pages, state);
                    pages.reset();
                }
                between = chain.empty() ? std::vector<bulk_block>{} : appended_blocks(chain.back());
                continue;
            }
            const auto size = utils::compression::zstd::decompressed_size(compressed);
            if (!size)
            {
                throw std::runtime_error("Cannot decompress TTD checkpoint");
            }
            if (entry.base == no_base_checkpoint)
            {
                state.clear();
            }
            for (const auto& block : between)
            {
                state.insert(state.end(), block->begin(), block->end());
            }
            between = chain.empty() ? std::vector<bulk_block>{} : appended_blocks(chain.back());
            reserve(next, *size + total_size(between));
            if (!utils::compression::zstd::decompress_with_reference(compressed, state, next))
            {
                throw std::runtime_error("Cannot decompress TTD checkpoint");
            }
            std::swap(state, next);
        }
        auto restored = std::make_shared<const std::vector<std::byte>>(std::move(state));
        cache_checkpoint(state_cache_, index, restored, checkpoint_cache_size_);
        return restored;
    }

    std::optional<std::string_view> trace::manifest_value(const std::string_view key) const
    {
        const auto entry = std::ranges::find(manifest_, key, &manifest_entries::value_type::first);
        if (entry == manifest_.end())
        {
            return std::nullopt;
        }
        return entry->second;
    }

    std::vector<recorded_hive_file> trace::registry_hives() const
    {
        return registry_hives_.empty() ? std::vector<recorded_hive_file>{} : decode_registry_hives(registry_hives_);
    }

    std::optional<std::string_view> trace::syscall_name(const uint32_t id) const
    {
        if (!syscalls_)
        {
            return std::nullopt;
        }
        const auto entry = syscalls_->names.find(id);
        return entry == syscalls_->names.end() ? std::nullopt : std::optional<std::string_view>(entry->second);
    }

    const module_entry* trace::module_at(const uint64_t address, const uint64_t step) const
    {
        // The latest load wins: an image base can be reused after an unload.
        for (const auto& mod : std::views::reverse(modules_))
        {
            if (address - mod.base < mod.size && mod.load_step <= step && (!mod.unload_step || step < *mod.unload_step))
            {
                return &mod;
            }
        }
        return nullptr;
    }

    std::optional<symbol_location> trace::symbol_at(const uint64_t address, const uint64_t step) const
    {
        const auto* mod = module_at(address, step);
        if (!mod)
        {
            return std::nullopt;
        }
        const auto rva = address - mod->base;
        if (!mod->exports)
        {
            return symbol_location{.module = mod, .offset = rva};
        }
        const auto& exports = *mod->exports;
        // Forwarded exports point at their forwarder strings, not at code.
        const auto below = std::ranges::find_if(
            std::ranges::subrange(exports.begin(), std::ranges::upper_bound(exports, rva, {}, &module_export::rva)) | std::views::reverse,
            [](const module_export& symbol) { return symbol.forwarder.empty(); });
        if (below.base() == exports.begin())
        {
            return symbol_location{.module = mod, .offset = rva};
        }
        // Of several names for one address, the first by name, preferring a real name over "#<ordinal>".
        const auto aliases = std::ranges::equal_range(exports, below->rva, {}, &module_export::rva);
        const auto named = std::ranges::find_if(aliases, [](const module_export& symbol) { return !symbol.name.starts_with('#'); });
        const auto& symbol = named == aliases.end() ? aliases.front() : *named;
        return symbol_location{.module = mod, .symbol = &symbol, .offset = rva - symbol.rva};
    }

    std::vector<module_symbol> trace::find_exports(const std::string_view name) const
    {
        const auto separator = name.find('!');
        const auto module_name = separator == std::string_view::npos ? std::string_view{} : name.substr(0, separator);
        const auto symbol_name = separator == std::string_view::npos ? name : name.substr(separator + 1);
        const auto equal_ignoring_case = [](const std::string_view a, const std::string_view b) {
            return std::ranges::equal(a, b, [](const char x, const char y) {
                return std::tolower(static_cast<unsigned char>(x)) == std::tolower(static_cast<unsigned char>(y));
            });
        };
        const auto module_matches = [&](const module_entry& mod) {
            if (module_name.empty() || equal_ignoring_case(mod.name, module_name))
            {
                return true;
            }
            constexpr std::string_view extension = ".dll";
            return mod.name.size() == module_name.size() + extension.size() &&
                   equal_ignoring_case(std::string_view(mod.name).substr(0, module_name.size()), module_name) &&
                   equal_ignoring_case(std::string_view(mod.name).substr(module_name.size()), extension);
        };

        std::vector<module_symbol> found{};
        for (const auto& mod : modules_)
        {
            if (!mod.exports || !module_matches(mod))
            {
                continue;
            }
            for (const auto& symbol : *mod.exports)
            {
                // A forwarder can name a function by ordinal that also has a name.
                if (symbol.name == symbol_name || (symbol_name.starts_with('#') && symbol_name.substr(1) == std::to_string(symbol.ordinal)))
                {
                    found.push_back({.module = &mod, .symbol = &symbol});
                }
            }
        }
        return found;
    }

    std::vector<access_event> trace::find_calls(const std::string_view name, const uint64_t start, const uint64_t end,
                                                const operation_control& control)
    {
        struct target
        {
            uint64_t address{};
            uint64_t first{};
            uint64_t last{};
        };

        require_events(static_cast<uint64_t>(access_kind::execute), start, end);
        std::vector<target> targets{};
        // A forwarded export runs as its target, in the window where both modules are loaded; forwarders can chain.
        constexpr size_t max_forwarder_depth = 8;
        const auto add = [&](const auto& self, const module_symbol& found, uint64_t first, uint64_t last, const size_t depth) -> void {
            first = std::max(first, found.module->load_step);
            last = found.module->unload_step ? std::min(last, *found.module->unload_step) : last;
            if (first > last)
            {
                return;
            }
            if (found.symbol->forwarder.empty())
            {
                targets.push_back({.address = found.module->base + found.symbol->rva, .first = first, .last = last});
                return;
            }
            if (depth < max_forwarder_depth)
            {
                for (const auto& forwarded : find_exports(found.symbol->forwarder))
                {
                    self(self, forwarded, first, last, depth + 1);
                }
            }
        };
        for (const auto& symbol : find_exports(name))
        {
            add(add, symbol, start, end, 0);
        }

        std::vector<access_event> found{};
        // Progress counts targets; each query only checks for interruption.
        const operation_control check_only{.interrupted = control.interrupted};
        for (size_t done = 0; done < targets.size(); ++done)
        {
            control.report(done, targets.size());
            const auto& [address, first, last] = targets[done];
            for (const auto& event : accesses(address, 1, first, last, static_cast<uint64_t>(access_kind::execute), check_only))
            {
                if (event.address == address)
                {
                    found.push_back(event);
                }
            }
        }
        // Several names (an export and the forwarders to it) can lead to the same function.
        std::ranges::sort(found, {}, [](const access_event& event) { return std::tie(event.step, event.address); });
        const auto duplicates =
            std::ranges::unique(found, {}, [](const access_event& event) { return std::tie(event.step, event.address); });
        found.erase(duplicates.begin(), duplicates.end());
        return found;
    }

    std::optional<uint32_t> trace::thread_at(const uint64_t step) const
    {
        const auto& switches = threads_.switches;
        const auto next = std::ranges::upper_bound(switches, step, {}, &thread_switch::step);
        if (next == switches.begin())
        {
            return std::nullopt;
        }
        return std::prev(next)->thread_id;
    }

    std::vector<std::byte> trace::snapshot_registers(const size_t index)
    {
        auto& file = indexed_intervals_.empty() ? file_ : index_file_;
        const auto& entry = register_snapshots_.at(index);
        const auto base = entry.base == UINT64_MAX ? index : entry.base;
        if (!register_base_cache_ || register_base_cache_->first != base)
        {
            const auto& base_entry = register_snapshots_[static_cast<size_t>(base)];
            register_base_cache_.emplace(base,
                                         utils::compression::zstd::decompress(read_file_bytes(file, base_entry.offset, base_entry.size)));
        }
        if (base == index)
        {
            return register_base_cache_->second;
        }
        return utils::compression::zstd::decompress_with_reference(read_file_bytes(file, entry.offset, entry.size),
                                                                   register_base_cache_->second);
    }

    uint64_t trace::checkpoint_index(const uint64_t step) const
    {
        const auto entry = std::ranges::lower_bound(checkpoints_, step, {}, &checkpoint_entry::step);
        if (entry == checkpoints_.end() || entry->step != step)
        {
            throw std::out_of_range("No TTD checkpoint at this position");
        }
        return static_cast<uint64_t>(entry - checkpoints_.begin());
    }

    uint64_t trace::checkpoint_step_for(const uint64_t step) const
    {
        if (step > metadata_.instruction_count)
        {
            throw std::out_of_range("TTD position is beyond end of trace");
        }
        if (step < this->start_position())
        {
            throw std::out_of_range("TTD position is before the start of the trace");
        }
        return std::prev(std::ranges::upper_bound(checkpoints_, step, {}, &checkpoint_entry::step))->step;
    }

    checkpoint_state trace::checkpoint_for_step(const uint64_t step)
    {
        const auto index = this->checkpoint_index(this->checkpoint_step_for(step));
        return {.step = checkpoints_[static_cast<size_t>(index)].step, .state = checkpoint_state_at(index)};
    }

    access_event trace::event_at(const uint64_t number)
    {
        if (number >= metadata_.event_count)
        {
            throw std::out_of_range("TTD event is beyond end of trace");
        }
        if (this->chunked())
        {
            const auto index = chunk_of(number);
            return chunk(index)->events.at(static_cast<size_t>(number - chunks_[index].first_event));
        }
        access_event event{};
        read_events(number, std::span(&event, 1));
        return event;
    }

    size_t trace::read_events(const uint64_t first_number, const std::span<access_event> output)
    {
        if (first_number >= metadata_.event_count || output.empty())
        {
            return 0;
        }
        const auto count = static_cast<size_t>(std::min<uint64_t>(output.size(), metadata_.event_count - first_number));
        if (this->chunked())
        {
            size_t copied = 0;
            while (copied < count)
            {
                const auto number = first_number + copied;
                const auto index = chunk_of(number);
                const auto decoded = chunk(index);
                const auto& events = decoded->events;
                const auto start = static_cast<size_t>(number - chunks_[index].first_event);
                const auto available = std::min(count - copied, events.size() - start);
                std::copy_n(events.begin() + static_cast<ptrdiff_t>(start), available, output.begin() + static_cast<ptrdiff_t>(copied));
                copied += available;
            }
            return count;
        }

        const auto raw = read_bytes(legacy_event_offset_ + first_number * legacy_event_size_, count * legacy_event_size_);
        for (size_t i = 0; i < count; ++i)
        {
            const auto* entry = raw.data() + i * legacy_event_size_;
            if (version_ <= 2)
            {
                v1_event old{};
                memcpy(&old, entry, sizeof(old));
                output[i] = {.step = old.step, .ip = old.ip, .address = old.address, .size = old.size, .kind = access_kind::write};
            }
            else if (version_ == 3)
            {
                // NOLINTNEXTLINE(bugprone-invalid-enum-default-initialization)
                v3_event old{};
                memcpy(&old, entry, sizeof(old));
                output[i] = {.step = old.step, .ip = old.ip, .address = old.address, .size = old.size, .kind = old.kind};
            }
            else
            {
                memcpy(&output[i], entry, sizeof(access_event));
            }
        }
        return count;
    }

    uint64_t trace::first_event_after(const uint64_t step)
    {
        if (this->chunked())
        {
            const auto first = std::ranges::partition_point(chunks_, [&](const chunk_entry& entry) { return entry.last_step <= step; });
            if (first == chunks_.end())
            {
                return metadata_.event_count;
            }
            const auto index = static_cast<uint32_t>(first - chunks_.begin());
            const auto decoded = chunk(index);
            const auto& events = decoded->events;
            const auto after = std::ranges::upper_bound(events, step, {}, &access_event::step);
            return chunks_[index].first_event + static_cast<uint64_t>(after - events.begin());
        }
        uint64_t low = 0;
        uint64_t high = metadata_.event_count;
        while (low < high)
        {
            const auto middle = low + (high - low) / 2;
            if (event_at(middle).step <= step)
            {
                low = middle + 1;
            }
            else
            {
                high = middle;
            }
        }
        return low;
    }

    std::optional<checkpoint_state_boundary> trace::checkpoint_boundary(const uint64_t step) const
    {
        if (checkpoint_state_boundaries_.empty())
        {
            return std::nullopt;
        }
        const auto checkpoint = std::ranges::lower_bound(checkpoints_, step, {}, &checkpoint_entry::step);
        if (checkpoint == checkpoints_.end() || checkpoint->step != step)
        {
            return std::nullopt;
        }
        return checkpoint_state_boundaries_.at(static_cast<size_t>(checkpoint - checkpoints_.begin()));
    }

    std::optional<windows_checkpoint_input_boundary> trace::checkpoint_windows_input_boundary(const uint64_t step) const
    {
        if (!windows_replay_inputs_)
        {
            return std::nullopt;
        }
        const auto checkpoint = std::ranges::lower_bound(checkpoints_, step, {}, &checkpoint_entry::step);
        if (checkpoint == checkpoints_.end() || checkpoint->step != step)
        {
            return std::nullopt;
        }
        return windows_replay_inputs_->checkpoints.at(static_cast<size_t>(checkpoint - checkpoints_.begin()));
    }

    uint64_t trace::first_event_after_state(const uint64_t step)
    {
        if (const auto boundary = checkpoint_boundary(step))
        {
            return boundary->event_number;
        }
        const auto after = first_event_after(step);
        const auto checkpoint = std::ranges::lower_bound(checkpoints_, step, {}, &checkpoint_entry::step);
        if (checkpoint == checkpoints_.end() || checkpoint->step != step)
        {
            return after;
        }
        const auto index = static_cast<uint64_t>(checkpoint - checkpoints_.begin());
        const auto input = std::ranges::lower_bound(ui_inputs_, index, {}, &ui_input_entry::checkpoint);
        if (input == ui_inputs_.end() || input->checkpoint != index)
        {
            return after;
        }
        return std::min(after, input->event_number);
    }

    uint64_t trace::first_event_at_or_after(const uint64_t step)
    {
        return step ? first_event_after(step - 1) : 0;
    }

    not_indexed_error::not_indexed_error(std::vector<std::pair<uint64_t, uint64_t>> missing)
        : std::runtime_error([&] {
              std::ostringstream message{};
              message << "This light TTD trace and its index do not hold the guest's accesses at positions";
              for (const auto& [first, last] : missing)
              {
                  message << " " << first << "-" << last;
              }
              return message.str();
          }()),
          missing_(std::make_shared<const std::vector<std::pair<uint64_t, uint64_t>>>(std::move(missing)))
    {
    }

    size_t trace::interval_of(const uint64_t step) const
    {
        const auto next = std::ranges::lower_bound(checkpoints_, step, {}, &checkpoint_entry::step);
        return static_cast<size_t>(std::max<ptrdiff_t>(next - checkpoints_.begin() - 1, 0));
    }

    bool trace::lacks_events(const size_t interval, const uint64_t kinds, const uint64_t first_page, const uint64_t last_page) const
    {
        constexpr auto writes = static_cast<uint64_t>(access_kind::write) | static_cast<uint64_t>(access_kind::host_write);
        const auto other_than = [kinds](const uint64_t held) { return (kinds & ~held) != 0; };
        if (!this->partial() || interval >= written_pages_.size() || !other_than(static_cast<uint64_t>(access_kind::host_write)) ||
            (!indexed_intervals_.empty() && indexed_intervals_[interval]))
        {
            return false;
        }
        const auto& pages = written_pages_[interval];
        const auto page = std::ranges::lower_bound(pages, first_page);
        return other_than(writes) || (page != pages.end() && *page <= last_page);
    }

    void trace::require_events(const uint64_t kinds, const uint64_t first_step, const uint64_t last_step) const
    {
        if (kinds & ~static_cast<uint64_t>(access_kind::host_write))
        {
            require_accesses(all_access_kinds, 0, UINT64_MAX, first_step, last_step);
        }
    }

    void trace::require_accesses(const uint64_t kinds, const uint64_t first_page, const uint64_t last_page, const uint64_t first_step,
                                 const uint64_t last_step) const
    {
        const auto first = std::max(first_step, start_position() + 1);
        const auto last = std::min(last_step, metadata_.instruction_count);
        if (!this->partial() || first > last)
        {
            return;
        }
        std::vector<std::pair<uint64_t, uint64_t>> missing{};
        for (auto interval = interval_of(first); interval <= interval_of(last); ++interval)
        {
            if (!lacks_events(interval, kinds, first_page, last_page))
            {
                continue;
            }
            const auto begin = std::max(first, checkpoints_[interval].step + 1);
            const auto end = std::min(last, checkpoints_[interval + 1].step);
            if (!missing.empty() && missing.back().second + 1 == begin)
            {
                missing.back().second = end;
            }
            else
            {
                missing.emplace_back(begin, end);
            }
        }
        if (!missing.empty())
        {
            throw not_indexed_error(std::move(missing));
        }
    }

    void trace::require_registers(const std::span<const uint64_t> positions) const
    {
        std::set<uint64_t> missing{};
        for (const auto position : positions)
        {
            const auto interval = interval_of(position);
            // The registers at a checkpoint are those at the end of one interval and the start of the next.
            const auto starts_next = interval + 1 < checkpoints_.size() && checkpoints_[interval + 1].step == position;
            if (lacks_events(interval, all_access_kinds, 0, UINT64_MAX) &&
                (!starts_next || interval + 1 >= written_pages_.size() || lacks_events(interval + 1, all_access_kinds, 0, UINT64_MAX)))
            {
                missing.insert(std::max(position, start_position() + 1));
            }
        }
        if (!missing.empty())
        {
            std::vector<std::pair<uint64_t, uint64_t>> ranges{};
            for (const auto position : missing)
            {
                if (!ranges.empty() && interval_of(ranges.back().first) == interval_of(position))
                {
                    ranges.back().second = position;
                }
                else
                {
                    ranges.emplace_back(position, position);
                }
            }
            throw not_indexed_error(std::move(ranges));
        }
    }

    trace_index& trace::index()
    {
        if (!this->light())
        {
            throw std::invalid_argument("Only light TTD traces have an index");
        }
        if (!index_)
        {
            index_ = std::make_shared<trace_index>(index_path(path_), id_, written_pages_.size());
        }
        return *index_;
    }

    bool trace::refresh_indexed_trace()
    {
        this->index().update();
        const auto is_current = [this](const size_t interval) {
            return !index_->segment(interval) || indexed_->indexed_intervals_[interval];
        };
        if (indexed_ && std::ranges::all_of(std::views::iota(size_t{0}, index_->interval_count()), is_current))
        {
            return false;
        }
        auto& source = indexed_ ? *indexed_ : *this;
        // NOLINTNEXTLINE(cppcoreguidelines-owning-memory)
        const std::shared_ptr<trace> indexed(new trace(*this, *index_));
        indexed->checkpoint_cache_size_ = checkpoint_cache_size_;
        indexed->state_cache_ = source.state_cache_;
        indexed->page_chain_cache_ = source.page_chain_cache_;
        indexed->page_chain_base_ = source.page_chain_base_;
        indexed->checkpoint_memory_cache_ = source.checkpoint_memory_cache_;
        indexed->view_engine_ = source.view_engine_;
        indexed_ = indexed;
        return true;
    }

    std::shared_ptr<trace> trace::indexed_trace(const uint64_t kinds, const uint64_t first_step, const uint64_t last_step)
    {
        refresh_indexed_trace();
        while (true)
        {
            try
            {
                indexed_->require_events(kinds, first_step, last_step);
                return indexed_;
            }
            catch (const not_indexed_error& error)
            {
                extend_index(error);
            }
        }
    }

    void trace::extend_index(const not_indexed_error& error)
    {
        if (refresh_indexed_trace())
        {
            return;
        }
        if (!indexer_)
        {
            throw not_indexed_error(error);
        }
        std::set<size_t> missing{};
        for (const auto& [first, last] : error.missing())
        {
            const auto intervals = unindexed_intervals(first, last);
            missing.insert(intervals.begin(), intervals.end());
        }
        const std::vector intervals(missing.begin(), missing.end());
        indexer_(intervals);
        if (!refresh_indexed_trace() ||
            std::ranges::any_of(intervals, [this](const size_t interval) { return !index_->segment(interval); }))
        {
            throw std::runtime_error("The TTD indexer did not add what a query needs");
        }
    }

    std::vector<std::pair<uint64_t, uint64_t>> trace::indexed_ranges()
    {
        std::vector<std::pair<uint64_t, uint64_t>> ranges{};
        this->index().update();
        for (size_t interval = 0; interval < written_pages_.size(); ++interval)
        {
            if (!index_->segment(interval))
            {
                continue;
            }
            const auto first = checkpoints_[interval].step + 1;
            const auto last = checkpoints_[interval + 1].step;
            if (!ranges.empty() && ranges.back().second + 1 == first)
            {
                ranges.back().second = last;
            }
            else
            {
                ranges.emplace_back(first, last);
            }
        }
        return ranges;
    }

    std::vector<size_t> trace::unindexed_intervals(const uint64_t first_step, const uint64_t last_step)
    {
        std::vector<size_t> intervals{};
        this->index().update();
        for (size_t interval = 0; interval < written_pages_.size(); ++interval)
        {
            if (!index_->segment(interval) && first_step <= checkpoints_[interval + 1].step && last_step > checkpoints_[interval].step)
            {
                intervals.push_back(interval);
            }
        }
        return intervals;
    }

    void trace::check_segment(const size_t interval, std::shared_ptr<const index_segment> segment) const
    {
        trace_index single(index_path(path_), id_, written_pages_.size());
        single.set_segment(interval, std::move(segment));
        const trace checked(*this, single);
    }

    std::span<const uint64_t> trace::written_pages(const size_t interval) const
    {
        return written_pages_.at(interval);
    }

    uint64_t trace::access_mask()
    {
        if (!access_mask_)
        {
            uint64_t mask = 0;
            event_reader reader(*this);
            while (mask != all_access_kinds)
            {
                const auto event = reader.next();
                if (!event)
                {
                    break;
                }
                mask |= static_cast<uint64_t>(event->kind);
            }
            access_mask_ = mask;
        }
        return *access_mask_;
    }

    std::vector<std::byte> trace::access_data(const access_event& event)
    {
        if (!this->has_access_data() || event.kind == access_kind::execute)
        {
            return {};
        }
        if (event.size <= inline_data_limit)
        {
            const auto bytes = std::as_bytes(std::span(event.payload)).first(static_cast<size_t>(event.size));
            return {bytes.begin(), bytes.end()};
        }
        uint64_t offset{};
        uint64_t index{};
        memcpy(&offset, event.payload.data(), sizeof(offset));
        memcpy(&index, event.payload.data() + sizeof(offset), sizeof(index));
        const auto block = bulk(index);
        if (offset > block->size() || event.size > block->size() - offset)
        {
            throw std::runtime_error("Invalid TTD access data reference");
        }
        const auto begin = block->begin() + static_cast<ptrdiff_t>(offset);
        return {begin, begin + static_cast<ptrdiff_t>(event.size)};
    }

    std::vector<trace::number_range> trace::candidates(const uint64_t first_page, const uint64_t last_page, const uint64_t kind_mask,
                                                       const uint64_t first_number, const uint64_t end_number)
    {
        if (first_number >= end_number)
        {
            return {};
        }
        if (!this->chunked())
        {
            return legacy_candidates(first_page, last_page, kind_mask, first_number, end_number);
        }
        std::vector<number_range> ranges{};
        for (const auto& range : chunked_candidates(first_page, last_page, kind_mask, first_number, end_number))
        {
            const auto begin = std::max(range.begin, first_number);
            const auto end = std::min(range.end, end_number);
            if (begin < end)
            {
                ranges.push_back({.begin = begin, .end = end});
            }
        }
        return ranges;
    }

    const std::vector<page_entry>& trace::page_entries(const size_t block, const bool indexed)
    {
        const auto cached = std::ranges::find(page_block_cache_, block, &cached_page_block::index);
        if (cached != page_block_cache_.end())
        {
            std::rotate(cached, std::next(cached), page_block_cache_.end());
            return page_block_cache_.back().entries;
        }
        const auto& entry = page_blocks_[block];
        auto entries = decode_page_block(read_file_bytes(indexed ? index_file_ : file_, entry.offset, entry.size), entry);
        if (page_block_cache_.size() == cached_page_blocks)
        {
            page_block_cache_.erase(page_block_cache_.begin());
        }
        return page_block_cache_.emplace_back(cached_page_block{.index = block, .entries = std::move(entries)}).entries;
    }

    std::vector<trace::number_range> trace::chunked_candidates(const uint64_t first_page, const uint64_t last_page,
                                                               const uint64_t kind_mask, const uint64_t first_number,
                                                               const uint64_t end_number)
    {
        std::vector<uint32_t> matches{};
        const auto add_matches = [&](const size_t first_block, const size_t end_block, const event_source* source) {
            const auto blocks = std::span(page_blocks_).subspan(first_block, end_block - first_block);
            // Entries of one page can continue from the block before the first block starting at or after it.
            auto block = std::ranges::lower_bound(blocks, first_page, {}, &page_block::first_page);
            if (block != blocks.begin())
            {
                --block;
            }
            for (; block != blocks.end() && block->first_page <= last_page; ++block)
            {
                const auto& entries = page_entries(first_block + static_cast<size_t>(block - blocks.begin()), source && source->segment);
                for (auto position = std::ranges::lower_bound(entries, first_page, {}, &page_entry::page);
                     position != entries.end() && position->page <= last_page; ++position)
                {
                    const auto& entry = *position;
                    if (!(entry.kinds & kind_mask))
                    {
                        continue;
                    }
                    if (entry.chunk >= (source ? source->chunks.size() : chunks_.size()))
                    {
                        throw std::runtime_error("Invalid TTD page index entry");
                    }
                    if (const auto chunk = source ? source->chunks[entry.chunk] : entry.chunk; chunk != UINT32_MAX)
                    {
                        matches.push_back(chunk);
                    }
                }
            }
        };
        if (event_sources_.empty())
        {
            add_matches(0, page_blocks_.size(), nullptr);
        }
        for (const auto& source : event_sources_)
        {
            if (source.first_event < end_number && first_number < source.end_event)
            {
                add_matches(source.first_block, source.end_block, &source);
            }
        }
        std::ranges::sort(matches);
        const auto duplicates = std::ranges::unique(matches);
        matches.erase(duplicates.begin(), duplicates.end());

        std::vector<number_range> ranges{};
        ranges.reserve(matches.size());
        for (const auto index : matches)
        {
            ranges.push_back({.begin = chunks_[index].first_event, .end = chunks_[index].first_event + chunks_[index].event_count});
        }
        return ranges;
    }

    std::vector<access_event> trace::matching_events(const std::span<const number_range> ranges, const event_filter& filter,
                                                     const bool with_data, const operation_control& control)
    {
        std::vector<access_event> result{};
        // Workers resolve bulk blocks through the trace's cache and file, one at a time. The main thread reads chunks from
        // the same file while workers run, so it takes the lock for that too: seeks and reads from two threads interleaved.
        std::mutex file_mutex{};
        const bulk_resolver shared_bulk = [&](const uint64_t block) {
            const std::scoped_lock lock(file_mutex);
            return bulk(block);
        };
        const auto read_locked_chunk = [&](const uint32_t index) {
            const std::scoped_lock lock(file_mutex);
            return read_chunk(index);
        };

        struct pending_range
        {
            std::shared_ptr<const decoded_chunk> cached{};
            utils::background_task<std::vector<access_event>> decoding{};
        };

        const auto start = [&](const number_range& range) -> pending_range {
            const auto index = chunk_of(range.begin);
            const auto entry = chunks_[index];
            if (range.end > entry.first_event + entry.event_count)
            {
                throw std::runtime_error("TTD event range crosses a chunk");
            }
            if (auto cached = cached_chunk_at(index))
            {
                return {.cached = std::move(cached)};
            }
            return {.decoding = utils::background_task([&, entry, compressed = read_locked_chunk(index), code = chunk_code(index), range] {
                        return decode_matching_events(compressed, code, shared_bulk, with_data, entry.event_count,
                                                      range.begin - entry.first_event, range.end - entry.first_event, filter);
                    })};
        };

        const auto workers = static_cast<size_t>(std::max(1U, std::thread::hardware_concurrency()));
        std::deque<pending_range> pending{};
        size_t started = 0;
        for (size_t done = 0; done < ranges.size();)
        {
            for (; started < ranges.size() && pending.size() < workers; ++started)
            {
                pending.push_back(start(ranges[started]));
            }
            if (const auto& cached = pending.front().cached)
            {
                const auto& range = ranges[done];
                const auto first = static_cast<size_t>(range.begin - chunks_[chunk_of(range.begin)].first_event);
                const auto events = std::span(cached->events).subspan(first, static_cast<size_t>(range.end - range.begin));
                std::ranges::copy_if(events, std::back_inserter(result), [&](const access_event& event) { return filter.matches(event); });
            }
            else
            {
                const auto found = pending.front().decoding.get();
                result.insert(result.end(), found.begin(), found.end());
            }
            pending.pop_front();
            ++done;
            if (done % workers == 0 || done == ranges.size())
            {
                control.report(done, ranges.size());
            }
        }
        return result;
    }

    std::vector<trace::number_range> trace::legacy_candidates(const uint64_t first_page, const uint64_t last_page, const uint64_t kind_mask,
                                                              const uint64_t first_number, const uint64_t end_number)
    {
        const auto entry_size = version_ <= 2 ? sizeof(v1_index_entry) : sizeof(v3_index_entry);
        const auto entry_at = [&](const uint64_t position) {
            file_.clear();
            file_.seekg(static_cast<std::streamoff>(legacy_index_offset_ + position * entry_size));
            auto entry = version_ <= 2 ? [&] {
                const auto old = read_object<v1_index_entry>(file_);
                return v3_index_entry{.page = old.page, .event_number = old.event_number, .kind = access_kind::write};
            }()
                                       : read_object<v3_index_entry>(file_);
            if (entry.event_number >= metadata_.event_count)
            {
                throw std::runtime_error("Invalid TTD index entry");
            }
            return entry;
        };
        const auto lower_bound = [&](const uint64_t page, const access_kind kind, const uint64_t number) {
            uint64_t low = 0;
            uint64_t high = legacy_index_count_;
            while (low < high)
            {
                const auto middle = low + (high - low) / 2;
                const auto entry = entry_at(middle);
                if (entry.page < page || (entry.page == page && (entry.kind < kind || (entry.kind == kind && entry.event_number < number))))
                {
                    low = middle + 1;
                }
                else
                {
                    high = middle;
                }
            }
            return low;
        };

        std::vector<uint64_t> numbers{};
        auto position = lower_bound(first_page, access_kind::read, 0);
        while (position < legacy_index_count_)
        {
            const auto entry = entry_at(position);
            if (entry.page > last_page)
            {
                break;
            }
            const auto group_end = lower_bound(entry.page, entry.kind, UINT64_MAX);
            if (kind_mask & static_cast<uint64_t>(entry.kind))
            {
                const auto end = lower_bound(entry.page, entry.kind, end_number);
                for (auto member = lower_bound(entry.page, entry.kind, first_number); member < end; ++member)
                {
                    numbers.push_back(entry_at(member).event_number);
                }
            }
            position = group_end;
        }
        std::ranges::sort(numbers);
        const auto duplicates = std::ranges::unique(numbers);
        numbers.erase(duplicates.begin(), duplicates.end());

        std::vector<number_range> ranges{};
        for (const auto number : numbers)
        {
            if (!ranges.empty() && ranges.back().end == number)
            {
                ++ranges.back().end;
            }
            else
            {
                ranges.push_back({.begin = number, .end = number + 1});
            }
        }
        return ranges;
    }

    std::optional<uint64_t> trace::latest_write_to_byte(const uint64_t page, const uint64_t address, const uint64_t first_number,
                                                        const uint64_t last_number)
    {
        if (first_number > last_number)
        {
            return std::nullopt;
        }
        const auto end_number = last_number == UINT64_MAX ? metadata_.event_count : last_number + 1;
        range_scan scan(*this, candidates(page, page, static_cast<uint64_t>(access_kind::write), first_number, end_number), true);
        for (size_t position = 0; position < scan.ranges().size(); ++position)
        {
            const auto events = scan.events(position);
            for (auto index = events.size(); index-- > 0;)
            {
                const auto& event = events[index];
                if (event.kind == access_kind::write && event.address <= address && address - event.address < event.size)
                {
                    return scan.ranges()[position].begin + index;
                }
            }
        }
        return std::nullopt;
    }

    std::vector<access_event> trace::find_accesses(uint64_t address, uint64_t size, uint64_t first_step, uint64_t last_step,
                                                   uint64_t kind_mask, const operation_control& control)
    {
        std::vector<access_event> result{};
        if (!size || first_step > last_step)
        {
            return result;
        }
        require_accesses(kind_mask, address / page_size, last_byte(address, size) / page_size, first_step, last_step);
        const auto first_number = first_event_at_or_after(first_step);
        const auto end_number = last_step == UINT64_MAX ? metadata_.event_count : first_event_after(last_step);
        const auto last = last_byte(address, size);
        auto ranges = candidates(address / page_size, last / page_size, kind_mask, first_number, end_number);
        const event_filter filter{.kind_mask = kind_mask, .first_address = address, .last_address = last};
        if (this->chunked())
        {
            // Execute events carry their bytes from the code table; only data accesses need the chunk's values.
            return matching_events(ranges, filter, (kind_mask & ~static_cast<uint64_t>(access_kind::execute)) != 0, control);
        }
        range_scan scan(*this, std::move(ranges), false);
        for (size_t done = 0; done < scan.ranges().size(); ++done)
        {
            control.report(done, scan.ranges().size());
            std::ranges::copy_if(scan.events(done), std::back_inserter(result),
                                 [&](const access_event& event) { return filter.matches(event); });
        }
        return result;
    }

    std::optional<access_event> trace::find_next_access(uint64_t address, uint64_t size, uint64_t step, uint64_t kind_mask)
    {
        if (!size || step == UINT64_MAX)
        {
            return std::nullopt;
        }
        const auto last = last_byte(address, size);
        const event_filter filter{.kind_mask = kind_mask, .first_address = address, .last_address = last};
        const auto find = [&](const uint64_t first_number, const uint64_t end_number) -> std::optional<access_event> {
            range_scan scan(*this, candidates(address / page_size, last / page_size, kind_mask, first_number, end_number), false);
            for (size_t position = 0; position < scan.ranges().size(); ++position)
            {
                for (const auto& event : scan.events(position))
                {
                    if (filter.matches(event))
                    {
                        return event;
                    }
                }
            }
            return std::nullopt;
        };
        auto first_number = first_event_after(step);
        if (this->partial())
        {
            // The nearest intervals first: the later ones may lack events.
            for (auto interval = interval_of(step + 1); interval < written_pages_.size(); ++interval)
            {
                require_accesses(kind_mask, address / page_size, last / page_size, std::max(step, checkpoints_[interval].step) + 1,
                                 checkpoints_[interval + 1].step);
                const auto end_number = checkpoint_state_boundaries_[interval + 1].event_number;
                if (auto event = find(first_number, end_number))
                {
                    return event;
                }
                first_number = std::max(first_number, end_number);
            }
        }
        return find(first_number, metadata_.event_count);
    }

    std::optional<access_event> trace::find_previous_access(uint64_t address, uint64_t size, uint64_t step, uint64_t kind_mask)
    {
        if (!size || !step)
        {
            return std::nullopt;
        }
        const auto last = last_byte(address, size);
        const event_filter filter{.kind_mask = kind_mask, .first_address = address, .last_address = last};
        const auto find = [&](const uint64_t first_number, const uint64_t end_number) -> std::optional<access_event> {
            range_scan scan(*this, candidates(address / page_size, last / page_size, kind_mask, first_number, end_number), true);
            for (size_t position = 0; position < scan.ranges().size(); ++position)
            {
                for (const auto& event : std::views::reverse(scan.events(position)))
                {
                    if (filter.matches(event))
                    {
                        return event;
                    }
                }
            }
            return std::nullopt;
        };
        auto end_number = first_event_after(step - 1);
        if (this->partial() && !written_pages_.empty())
        {
            for (auto interval = std::min(interval_of(step - 1), written_pages_.size() - 1) + 1; interval-- > 0;)
            {
                const auto first_number = checkpoint_state_boundaries_[interval].event_number;
                if (const auto after = checkpoint_state_boundaries_[interval + 1].event_number; after < end_number)
                {
                    if (auto event = find(after, end_number))
                    {
                        return event;
                    }
                    end_number = after;
                }
                require_accesses(kind_mask, address / page_size, last / page_size, checkpoints_[interval].step + 1,
                                 std::min(step - 1, checkpoints_[interval + 1].step));
                if (auto event = find(first_number, end_number))
                {
                    return event;
                }
                end_number = std::min(end_number, first_number);
            }
        }
        return find(0, end_number);
    }

    std::vector<std::optional<uint8_t>> trace::find_memory(const uint64_t position, const uint64_t address, const uint64_t size,
                                                           const operation_control& control)
    {
        if (position > metadata_.instruction_count)
        {
            throw std::out_of_range("TTD position is beyond end of trace");
        }
        if (!size)
        {
            return {};
        }
        require_events(all_access_kinds, checkpoint_step_for(position) + 1, position);

        std::vector<const section_view*> views{};
        for (const auto& view : section_views_)
        {
            if (view.step <= position && position < view.unmap_step && overlaps(view.address, view.size, address, size))
            {
                views.push_back(&view);
            }
        }
        if (views.empty())
        {
            return memory_outside_sections(position, address, size, control);
        }
        std::ranges::sort(views, {}, &section_view::address);

        struct memory_part
        {
            uint64_t index{};
            uint64_t size{};
            const section_view* view{};
        };

        std::vector<memory_part> parts{};
        uint64_t covered = 0;
        for (const auto* view : views)
        {
            const auto begin = view->address > address ? view->address - address : 0;
            const auto end = std::min(size, view->address + view->size - address);
            if (begin < covered)
            {
                throw std::runtime_error("TTD section views overlap");
            }
            if (begin > covered)
            {
                parts.push_back({.index = covered, .size = begin - covered});
            }
            parts.push_back({.index = begin, .size = end - begin, .view = view});
            covered = end;
        }
        if (covered < size)
        {
            parts.push_back({.index = covered, .size = size - covered});
        }

        const auto read_part = [&](const memory_part& part, const operation_control& part_control) {
            return part.view ? memory_from_section(position, *part.view, address + part.index, part.size, part_control)
                             : memory_outside_sections(position, address + part.index, part.size, part_control);
        };
        if (parts.size() == 1)
        {
            return read_part(parts.front(), control);
        }
        const operation_control part_control{.interrupted = control.interrupted};
        std::vector<std::optional<uint8_t>> value{};
        value.reserve(static_cast<size_t>(size));
        for (size_t done = 0; done < parts.size(); ++done)
        {
            control.report(done, parts.size());
            const auto bytes = read_part(parts[done], part_control);
            value.insert(value.end(), bytes.begin(), bytes.end());
        }
        return value;
    }

    std::vector<std::optional<uint8_t>> trace::memory_outside_sections(const uint64_t position, const uint64_t address, const uint64_t size,
                                                                       const operation_control& control)
    {
        return checkpoint_memory_offsets_.empty() ? memory_from_accesses(position, address, size, control)
                                                  : memory_from_checkpoint(position, address, size, control);
    }

    std::vector<std::optional<uint8_t>> trace::memory_from_section(const uint64_t position, const section_view& view,
                                                                   const uint64_t address, const uint64_t size,
                                                                   const operation_control& control)
    {
        const auto first = view.offset + (address - view.address);
        std::vector<memory_alias> aliases{};
        for (const auto& other : section_views_)
        {
            if (other.storage != view.storage || !overlaps(other.offset, other.size, first, size))
            {
                continue;
            }
            const auto begin = std::max(other.offset, first);
            const auto end = std::min(other.offset + other.size, first + size);
            aliases.push_back({.address = other.address + (begin - other.offset),
                               .size = end - begin,
                               .index = begin - first,
                               .first_event = other.event_number,
                               .end_event = other.unmap_event_number});
        }
        // An execute event has the bytes the backend ran, which it may have translated before a write through another view.
        constexpr auto shown_by = all_access_kinds & ~static_cast<uint64_t>(access_kind::execute);
        if (this->has_checkpoint_section_memory())
        {
            const auto checkpoint_step = checkpoint_step_for(position);
            if (auto value = section_memory_at(checkpoint_step, view.storage, first, size))
            {
                const auto after_checkpoint = first_event_after_state(checkpoint_step);
                const auto boundary = first_event_after(position);
                for (auto& alias : aliases)
                {
                    alias.first_event = std::max(alias.first_event, after_checkpoint);
                    alias.end_event = std::min(alias.end_event, boundary);
                }
                const auto accessed = memory_from_aliases(position, aliases, size, shown_by, false, control);
                for (size_t index = 0; index < accessed.size(); ++index)
                {
                    if (accessed[index])
                    {
                        (*value)[index] = accessed[index];
                    }
                }
                return *std::move(value);
            }
        }
        require_events(all_access_kinds);
        return memory_from_aliases(position, aliases, size, shown_by, false, control);
    }

    std::vector<std::optional<uint8_t>> trace::memory_from_checkpoint(const uint64_t position, const uint64_t address, const uint64_t size,
                                                                      const operation_control& control)
    {
        std::vector<std::optional<uint8_t>> value(static_cast<size_t>(size));
        const auto last = last_byte(address, size);
        const auto checkpoint_step = checkpoint_step_for(position);
        // The checkpoint's own events came before it, and a mapping change numbered like an event came before that event.
        const auto after = first_event_after_state(checkpoint_step);
        const auto boundary = first_event_after(position);

        // Per byte: whether it is settled, whether it was remapped since the checkpoint and not written after, whether
        // it needs the accesses (MMIO), and the last mapping change since the checkpoint that covers it.
        std::vector<bool> settled(value.size());
        std::vector<bool> fresh(value.size());
        std::vector<bool> from_accesses(value.size());
        std::vector<std::optional<uint64_t>> remapped_at(value.size());
        auto unsettled = value.size();

        for (const auto& change : mapping_changes_since(checkpoint_step, position))
        {
            if (!overlaps(change.address, change.size, address, size))
            {
                continue;
            }
            const auto change_last = change.address + (change.size - 1);
            for (auto byte = std::max(change.address, address); byte <= std::min(change_last, last); ++byte)
            {
                remapped_at[static_cast<size_t>(byte - address)] = change.event_number;
            }
        }

        // The latest write since the checkpoint settles a byte, walking back from the position, so a busy page stops
        // after a few writes; a byte whose latest write came before a later mapping change of it was lost to that.
        const event_filter writes{.kind_mask = static_cast<uint64_t>(access_kind::write) | static_cast<uint64_t>(access_kind::host_write),
                                  .first_address = address,
                                  .last_address = last};
        range_scan scan(*this, candidates(address / page_size, last / page_size, writes.kind_mask, after, boundary), true);
        for (size_t done = 0; unsettled && done < scan.ranges().size(); ++done)
        {
            control.report(done, scan.ranges().size());
            const auto events = scan.events(done);
            for (auto event_index = events.size(); unsettled && event_index-- > 0;)
            {
                const auto& event = events[event_index];
                if (!writes.matches(event))
                {
                    continue;
                }
                const auto number = scan.ranges()[done].begin + event_index;
                std::vector<std::byte> data{};
                for (auto byte = std::max(event.address, address); byte < std::min(event.address + event.size, address + size); ++byte)
                {
                    const auto index = static_cast<size_t>(byte - address);
                    if (settled[index])
                    {
                        continue;
                    }
                    settled[index] = true;
                    --unsettled;
                    if (remapped_at[index] && number < *remapped_at[index])
                    {
                        fresh[index] = true;
                        continue;
                    }
                    if (data.empty())
                    {
                        data = access_data(event);
                    }
                    value[index] = static_cast<uint8_t>(data.at(static_cast<size_t>(byte - event.address)));
                }
            }
        }

        // Bytes remapped since the checkpoint and not written after hold what the mapping left: the emulator's own
        // writes into new memory (file views, images) are recorded as host writes, so committed memory is zero and the
        // rest has no contents. Traces without the memory map read them from the accesses.
        for (size_t index = 0; index < value.size(); ++index)
        {
            if (!settled[index] && remapped_at[index])
            {
                settled[index] = true;
                fresh[index] = true;
                --unsettled;
            }
        }
        if (std::ranges::find(fresh, true) != fresh.end())
        {
            if (has_memory_regions_)
            {
                constexpr uint32_t mem_commit = 0x1000;
                constexpr uint32_t mmio_region_kind = 5;
                std::vector<const memory_region*> covering{};
                for (const auto& region : memory_regions_.regions)
                {
                    if (region.step > position)
                    {
                        break;
                    }
                    if (overlaps(region.address, region.size, address, size))
                    {
                        covering.push_back(&region);
                    }
                }
                for (size_t index = 0; index < value.size(); ++index)
                {
                    if (!fresh[index])
                    {
                        continue;
                    }
                    const auto byte = address + index;
                    // The latest entry covering a byte describes it (memory_regions_at).
                    const auto latest = std::ranges::find_if(std::views::reverse(covering), [byte](const memory_region* region) {
                        return byte - region->address < region->size;
                    });
                    if (latest == std::views::reverse(covering).end() || (*latest)->state != mem_commit)
                    {
                        continue;
                    }
                    if ((*latest)->kind == mmio_region_kind)
                    {
                        from_accesses[index] = true;
                    }
                    else
                    {
                        value[index] = uint8_t{0};
                    }
                }
            }
            else
            {
                for (size_t index = 0; index < value.size(); ++index)
                {
                    from_accesses[index] = from_accesses[index] || fresh[index];
                }
            }
        }
        if (unsettled)
        {
            const auto memory = checkpoint_memory_at(checkpoint_index(checkpoint_step));
            auto range = memory->ranges.upper_bound(address);
            if (range != memory->ranges.begin())
            {
                --range;
            }
            for (; range != memory->ranges.end() && range->first <= last; ++range)
            {
                const auto& [length, offset] = range->second;
                if (!length)
                {
                    continue;
                }
                const auto range_last = range->first + (length - 1);
                for (auto byte = std::max(range->first, address); byte <= std::min(range_last, last); ++byte)
                {
                    const auto index = static_cast<size_t>(byte - address);
                    if (settled[index])
                    {
                        continue;
                    }
                    if (offset == checkpoint_memory::no_contents)
                    {
                        from_accesses[index] = true;
                    }
                    else
                    {
                        value[index] = static_cast<uint8_t>((*memory->state)[offset + static_cast<size_t>(byte - range->first)]);
                    }
                }
            }
        }

        // Bytes the checkpoint and the writes don't settle come from the accesses, over the span that holds them.
        std::optional<size_t> first_unsettled{};
        size_t last_unsettled{};
        for (size_t index = 0; index < value.size(); ++index)
        {
            if (from_accesses[index])
            {
                first_unsettled = first_unsettled.value_or(index);
                last_unsettled = index;
            }
        }
        if (first_unsettled)
        {
            const auto shown = memory_from_accesses(position, address + *first_unsettled, last_unsettled - *first_unsettled + 1, {});
            for (auto index = *first_unsettled; index <= last_unsettled; ++index)
            {
                if (from_accesses[index])
                {
                    value[index] = shown[index - *first_unsettled];
                }
            }
        }
        return value;
    }

    std::vector<std::optional<uint8_t>> trace::memory_from_accesses(const uint64_t position, const uint64_t address, const uint64_t size,
                                                                    const operation_control& control)
    {
        require_events(all_access_kinds);
        const memory_alias alias{.address = address, .size = size, .end_event = metadata_.event_count};
        auto value = memory_from_aliases(position, std::span(&alias, 1), size, all_access_kinds, true, control);
        // What no access shows is what the checkpoint the position replays from holds, unless remapped since.
        if (!checkpoint_memory_offsets_.empty() && std::ranges::any_of(value, [](const auto& byte) { return !byte; }))
        {
            fill_from_checkpoint(position, address, value);
        }
        return value;
    }

    std::vector<trace::number_range> trace::alias_candidates(const std::span<const memory_alias> aliases, const uint64_t kind_mask,
                                                             const uint64_t first_number, const uint64_t end_number)
    {
        // Views that come and go tend to reuse the same addresses.
        std::map<std::pair<uint64_t, uint64_t>, std::vector<number_range>> by_pages{};
        std::vector<number_range> clipped{};
        for (const auto& alias : aliases)
        {
            const auto first_event = std::max(first_number, alias.first_event);
            const auto end_event = std::min(end_number, alias.end_event);
            if (first_event >= end_event)
            {
                continue;
            }
            const std::pair pages{alias.address / page_size, last_byte(alias.address, alias.size) / page_size};
            const auto [found, added] = by_pages.try_emplace(pages);
            if (added)
            {
                found->second = candidates(pages.first, pages.second, kind_mask, first_number, end_number);
            }
            for (const auto& range : found->second)
            {
                const auto begin = std::max(range.begin, first_event);
                const auto end = std::min(range.end, end_event);
                if (begin < end)
                {
                    clipped.push_back({.begin = begin, .end = end});
                }
            }
        }
        std::ranges::sort(clipped, {}, &number_range::begin);

        std::vector<number_range> ranges{};
        for (const auto& range : clipped)
        {
            if (!ranges.empty() && range.begin < ranges.back().end)
            {
                ranges.back().end = std::max(ranges.back().end, range.end);
            }
            else
            {
                ranges.push_back(range);
            }
        }
        return ranges;
    }

    std::vector<std::optional<uint8_t>> trace::memory_from_aliases(const uint64_t position, const std::span<const memory_alias> aliases,
                                                                   const uint64_t size, const uint64_t kind_mask, const bool remappable,
                                                                   const operation_control& control)
    {
        std::vector<std::optional<uint8_t>> value(static_cast<size_t>(size));
        // Per byte: whether an access settled it, and whether the latest access up to the position was found (an older
        // one says less).
        std::vector<bool> settled(value.size());
        std::vector<bool> seen_before(value.size());
        auto unsettled = value.size();
        auto unseen_before = value.size();
        const auto boundary = first_event_after(position);
        const auto event_bytes = [&](const access_event& event) {
            if (event.kind != access_kind::execute)
            {
                return access_data(event);
            }
            const auto* bytes = reinterpret_cast<const std::byte*>(event.payload.data());
            return std::vector<std::byte>(bytes, bytes + event.size);
        };
        range_scan before(*this, alias_candidates(aliases, kind_mask, 0, boundary), true);
        range_scan after(*this, alias_candidates(aliases, kind_mask, boundary, metadata_.event_count), false);
        const auto total = before.ranges().size() + after.ranges().size();
        uint64_t done = 0;

        const auto aliases_during = [&](const number_range& range) {
            std::vector<const memory_alias*> live{};
            for (const auto& alias : aliases)
            {
                if (alias.first_event < range.end && range.begin < alias.end_event)
                {
                    live.push_back(&alias);
                }
            }
            return live;
        };
        // Calls visit(index, address, offset in the access) for each queried byte that event `number` accesses.
        const auto visit_bytes = [kind_mask](const std::span<const memory_alias* const> live, const access_event& event,
                                             const uint64_t number, const auto& visit) {
            if (!(kind_mask & static_cast<uint64_t>(event.kind)))
            {
                return;
            }
            for (const auto* alias : live)
            {
                if (number < alias->first_event || number >= alias->end_event ||
                    !overlaps(event.address, event.size, alias->address, alias->size))
                {
                    continue;
                }
                for (auto byte = std::max(event.address, alias->address);
                     byte < std::min(event.address + event.size, alias->address + alias->size); ++byte)
                {
                    visit(static_cast<size_t>(alias->index + (byte - alias->address)), byte, static_cast<size_t>(byte - event.address));
                }
            }
        };

        // The latest access up to the position shows a byte, unless its memory was mapped or unmapped since.
        for (size_t range_index = 0; range_index < before.ranges().size(); ++range_index)
        {
            control.report(done++, total);
            if (!unseen_before)
            {
                continue;
            }
            const auto& range = before.ranges()[range_index];
            const auto live = aliases_during(range);
            const auto events = before.events(range_index);
            for (auto event_index = events.size(); unseen_before && event_index-- > 0;)
            {
                const auto& event = events[event_index];
                const auto number = range.begin + event_index;
                std::vector<std::byte> data{};
                visit_bytes(live, event, number, [&](const size_t index, const uint64_t byte, const size_t offset) {
                    if (seen_before[index])
                    {
                        return;
                    }
                    seen_before[index] = true;
                    --unseen_before;
                    if (remappable && remapped(byte, number, boundary))
                    {
                        return;
                    }
                    if (data.empty())
                    {
                        data = event_bytes(event);
                    }
                    value[index] = static_cast<uint8_t>(data.at(offset));
                    settled[index] = true;
                    --unsettled;
                });
            }
        }

        // Other bytes still hold what the first later access reads or executes, unless something changed them before.
        for (size_t range_index = 0; unsettled && range_index < after.ranges().size(); ++range_index)
        {
            control.report(done++, total);
            const auto& range = after.ranges()[range_index];
            const auto live = aliases_during(range);
            const auto events = after.events(range_index);
            for (size_t event_index = 0; unsettled && event_index < events.size(); ++event_index)
            {
                const auto& event = events[event_index];
                const auto number = range.begin + event_index;
                const auto shows = event.kind == access_kind::read || event.kind == access_kind::execute;
                std::vector<std::byte> data{};
                visit_bytes(live, event, number, [&](const size_t index, const uint64_t byte, const size_t offset) {
                    if (settled[index])
                    {
                        return;
                    }
                    settled[index] = true;
                    --unsettled;
                    if (!shows || (remappable && remapped(byte, boundary, number)))
                    {
                        return;
                    }
                    if (data.empty())
                    {
                        data = event_bytes(event);
                    }
                    value[index] = static_cast<uint8_t>(data.at(offset));
                });
            }
        }
        return value;
    }

    namespace
    {
        // The fields of a serialized emulator state: each is a check byte (the low byte of its length), then its bytes.
        struct state_fields
        {
            std::span<const std::byte> data{};
            size_t offset{};

            std::span<const std::byte> field(const uint64_t length)
            {
                if (offset >= data.size() || length > data.size() - offset - 1 ||
                    static_cast<uint8_t>(data[offset]) != static_cast<uint8_t>(length))
                {
                    throw std::runtime_error("Invalid TTD checkpoint memory");
                }
                const auto bytes = data.subspan(offset + 1, static_cast<size_t>(length));
                offset += 1 + static_cast<size_t>(length);
                return bytes;
            }

            uint64_t u64()
            {
                uint64_t value{};
                memcpy(&value, field(sizeof(value)).data(), sizeof(value));
                return value;
            }

            uint8_t u8()
            {
                return static_cast<uint8_t>(field(1).front());
            }
        };

        // The memory manager's part of a checkpoint state (memory_manager::serialize_memory_state): its layout version,
        // default allocation address and DEP flag, the reservations (base, kind, mapped file name, initial protection,
        // length, and committed ranges with their protection), then, unless the state was serialized without memory
        // contents, the contents of the committed ranges of every reservation but MMIO, in that order. Before version 9,
        // each character of a mapped file name is a field of its own; since then the name is one field.
        struct memory_layout
        {
            struct committed_range
            {
                uint64_t address{};
                uint64_t length{};
                bool mmio{};
            };

            // In the order of their contents.
            std::vector<committed_range> committed{};
            // Where the contents begin.
            size_t end{};

            // The size of the contents, each range's a field.
            size_t contents_size() const
            {
                size_t size = 0;
                for (const auto& range : committed)
                {
                    size += range.mmio ? 0 : 1 + static_cast<size_t>(range.length);
                }
                return size;
            }
        };

        memory_layout parse_memory_layout(const std::span<const std::byte> data, const size_t offset, const bool whole_strings)
        {
            constexpr uint8_t mmio_kind = 5;
            constexpr uint64_t nt_permission_size = 2;
            constexpr uint64_t name_char_size = 2;

            state_fields fields{.data = data, .offset = offset};
            (void)fields.u64();
            (void)fields.u64();
            (void)fields.u8();

            memory_layout layout{};
            for (auto reservations = std::min<uint64_t>(fields.u64(), data.size()); reservations; --reservations)
            {
                (void)fields.u64();
                const auto mmio = fields.u8() == mmio_kind;
                const auto name_length = fields.u64();
                if (whole_strings)
                {
                    if (name_length > data.size() / name_char_size)
                    {
                        throw std::runtime_error("Invalid TTD checkpoint memory");
                    }
                    (void)fields.field(name_length * name_char_size);
                }
                else
                {
                    for (auto remaining = name_length; remaining; --remaining)
                    {
                        (void)fields.field(name_char_size);
                    }
                }
                (void)fields.u8();
                (void)fields.u64();
                for (auto count = fields.u64(); count; --count)
                {
                    const auto address = fields.u64();
                    const auto length = fields.u64();
                    (void)fields.field(nt_permission_size);
                    layout.committed.push_back({.address = address, .length = length, .mmio = mmio});
                }
            }
            layout.end = fields.offset;
            return layout;
        }

        // The committed memory of a checkpoint state, by address: each range's length and its offset in `data`, SIZE_MAX
        // (trace::checkpoint_memory::no_contents) for MMIO.
        std::map<uint64_t, std::pair<uint64_t, size_t>> parse_checkpoint_memory(const std::span<const std::byte> data, const size_t offset,
                                                                                const bool whole_strings)
        {
            constexpr size_t no_contents = SIZE_MAX;
            const auto layout = parse_memory_layout(data, offset, whole_strings);
            state_fields fields{.data = data, .offset = layout.end};
            std::map<uint64_t, std::pair<uint64_t, size_t>> ranges{};
            for (const auto& range : layout.committed)
            {
                if (range.mmio)
                {
                    ranges.emplace(range.address, std::pair{range.length, no_contents});
                    continue;
                }
                const auto contents = fields.field(range.length);
                ranges.emplace(range.address, std::pair{range.length, static_cast<size_t>(contents.data() - data.data())});
            }
            return ranges;
        }

        // The bytes [offset, offset + size) of section memory `storage`, from the section view manager's part of a state
        // (section_view_manager::serialize): the next storage id, then each storage's id, reference count, file identity if
        // it has one, file name, stamp, size, and its blocks that are not zero.
        std::optional<std::vector<std::optional<uint8_t>>> read_section_memory(const std::span<const std::byte> data,
                                                                               const uint64_t storage, const uint64_t offset,
                                                                               const uint64_t size)
        {
            constexpr uint64_t block_size = 0x10000;
            constexpr uint64_t name_char_size = 2;
            constexpr uint64_t file_number_size = 16;
            state_fields fields{.data = data};
            const auto skip_name = [&] {
                const auto length = fields.u64();
                if (length > data.size() / name_char_size)
                {
                    throw std::runtime_error("Invalid TTD checkpoint section memory");
                }
                (void)fields.field(length * name_char_size);
            };
            (void)fields.u64();
            for (auto count = fields.u64(); count; --count)
            {
                const auto id = fields.u64();
                (void)fields.field(sizeof(uint32_t));
                if (fields.u8())
                {
                    skip_name();
                    (void)fields.field(file_number_size);
                }
                skip_name();
                (void)fields.u64();
                (void)fields.u64();
                const auto storage_size = fields.u64();
                const auto block_count = fields.u64();
                if (block_count > data.size() / sizeof(uint64_t))
                {
                    throw std::runtime_error("Invalid TTD checkpoint section memory");
                }
                const auto blocks = fields.field(block_count * sizeof(uint64_t));

                std::vector<std::optional<uint8_t>> value{};
                if (id == storage)
                {
                    value.resize(static_cast<size_t>(size));
                    const auto known = offset < storage_size ? std::min(size, storage_size - offset) : 0;
                    std::fill_n(value.begin(), static_cast<size_t>(known), uint8_t{0});
                }
                for (size_t i = 0; i < block_count; ++i)
                {
                    uint64_t block{};
                    memcpy(&block, blocks.data() + (i * sizeof(block)), sizeof(block));
                    if (block >= storage_size)
                    {
                        throw std::runtime_error("Invalid TTD checkpoint section memory");
                    }
                    const auto contents = fields.field(std::min(block_size, storage_size - block));
                    if (id != storage)
                    {
                        continue;
                    }
                    for (auto byte = std::max(block, offset); byte < std::min(block + contents.size(), offset + size); ++byte)
                    {
                        value[static_cast<size_t>(byte - offset)] = static_cast<uint8_t>(contents[static_cast<size_t>(byte - block)]);
                    }
                }
                if (id == storage)
                {
                    return value;
                }
            }
            return std::nullopt;
        }

        // Where a page's contents are, null for a page of zeros.
        struct page_source
        {
            uint64_t address{};
            const std::byte* contents{};
        };

        // The committed memory with contents (not MMIO) in `after` but not in `before`, as sorted [start, end) ranges.
        std::vector<std::pair<uint64_t, uint64_t>> newly_committed(const memory_layout& before, const memory_layout& after)
        {
            const auto ranges = [](const memory_layout& layout) {
                std::vector<std::pair<uint64_t, uint64_t>> result{};
                for (const auto& range : layout.committed)
                {
                    if (!range.mmio && range.length)
                    {
                        result.emplace_back(range.address, range.address + range.length);
                    }
                }
                std::ranges::sort(result);
                return result;
            };
            const auto old_ranges = ranges(before);
            std::vector<std::pair<uint64_t, uint64_t>> result{};
            size_t first_old = 0;
            for (const auto& [start, end] : ranges(after))
            {
                while (first_old < old_ranges.size() && old_ranges[first_old].second <= start)
                {
                    ++first_old;
                }
                auto cursor = start;
                for (auto old = first_old; old < old_ranges.size() && old_ranges[old].first < end; ++old)
                {
                    if (old_ranges[old].first > cursor)
                    {
                        result.emplace_back(cursor, old_ranges[old].first);
                    }
                    cursor = std::max(cursor, old_ranges[old].second);
                }
                if (cursor < end)
                {
                    result.emplace_back(cursor, end);
                }
            }
            return result;
        }

        // The pages of `pages`, sorted by address, over those of `before`; the later of two entries for one page counts.
        std::vector<page_source> merge_pages(const std::vector<page_source>& before, std::vector<page_source> pages)
        {
            std::ranges::stable_sort(pages, {}, &page_source::address);
            std::vector<page_source> merged{};
            merged.reserve(before.size() + pages.size());
            auto old = before.begin();
            for (const auto& page : pages)
            {
                while (old != before.end() && old->address < page.address)
                {
                    merged.push_back(*old++);
                }
                if (old != before.end() && old->address == page.address)
                {
                    ++old;
                }
                if (!merged.empty() && merged.back().address == page.address)
                {
                    merged.back() = page;
                }
                else
                {
                    merged.push_back(page);
                }
            }
            merged.insert(merged.end(), old, before.end());
            return merged;
        }

    }

    // A full state, or page checkpoints applied to one. Each one adds only its objects and pages; the state is built on
    // demand (build_state).
    struct page_chain final : checkpoint_pages
    {
        std::shared_ptr<const std::vector<std::byte>> base{};
        std::shared_ptr<const std::map<uint64_t, std::pair<uint64_t, size_t>>> base_ranges{};
        // The state without memory contents, and its memory layout.
        std::vector<std::byte> state_objects{};
        // The memory manager's state follows the CPU's.
        size_t registers_end{};
        memory_layout layout{};
        // The layout's ranges with contents, by address.
        std::vector<std::pair<uint64_t, uint64_t>> committed{};
        // Keeps the contents of `pages` alive.
        std::vector<std::shared_ptr<const checkpoint_page_contents>> contents{};
        // The pages that differ from the base, by address.
        std::vector<page_source> pages{};

        std::span<const std::byte> objects() const override
        {
            return state_objects;
        }

        std::span<const std::byte> objects_through_registers() const override
        {
            return std::span(state_objects).first(registers_end);
        }

        std::span<const std::pair<uint64_t, uint64_t>> committed_ranges() const override
        {
            return committed;
        }

        std::optional<const std::byte*> page(const uint64_t address) const override
        {
            const auto next = std::ranges::upper_bound(committed, address, {}, &std::pair<uint64_t, uint64_t>::first);
            if (next == committed.begin() || address % page_size)
            {
                return std::nullopt;
            }
            const auto& [start, length] = *std::prev(next);
            if (address - start >= length || length - (address - start) < page_size)
            {
                return std::nullopt;
            }
            return source(address, page_size);
        }

        // The `size` bytes (at most a page) at a committed page, null for zeros.
        const std::byte* source(const uint64_t address, const size_t size) const
        {
            const auto changed = std::ranges::lower_bound(pages, address, {}, &page_source::address);
            if (changed != pages.end() && changed->address == address)
            {
                return changed->contents;
            }
            // Committed ranges are page-aligned, so a page lies in a single range of the base. A page that never
            // differed from the base stayed committed throughout, so the base has it.
            constexpr size_t no_contents = SIZE_MAX;
            auto range = base_ranges->upper_bound(address);
            if (range == base_ranges->begin())
            {
                return nullptr;
            }
            --range;
            const auto& [length, offset] = range->second;
            const auto distance = address - range->first;
            if (offset == no_contents || distance >= length)
            {
                return nullptr;
            }
            if (length - distance < size)
            {
                throw std::runtime_error("Invalid TTD page checkpoint");
            }
            return base->data() + offset + static_cast<size_t>(distance);
        }

        void set_objects(std::vector<std::byte> state, const size_t memory_offset)
        {
            state_objects = std::move(state);
            registers_end = memory_offset;
            layout = parse_memory_layout(state_objects, memory_offset, true);
            committed.clear();
            for (const auto& range : layout.committed)
            {
                if (!range.mmio && range.length)
                {
                    committed.emplace_back(range.address, range.length);
                }
            }
            std::ranges::sort(committed);
        }

        size_t state_size() const
        {
            return state_objects.size() + layout.contents_size();
        }

        void build_state(std::vector<std::byte>& state) const
        {
            static constexpr std::array<std::byte, page_size> zeros{};
            const auto size_needed = state_size();
            state.clear();
            if (state.capacity() < size_needed)
            {
                state = {};
                // With slack for slowly growing states.
                state.reserve(size_needed + size_needed / 16);
            }
            const auto contents_position = state_objects.begin() + static_cast<ptrdiff_t>(layout.end);
            state.insert(state.end(), state_objects.begin(), contents_position);
            for (const auto& range : layout.committed)
            {
                if (range.mmio)
                {
                    continue;
                }
                state.push_back(static_cast<std::byte>(static_cast<uint8_t>(range.length)));
                for (uint64_t offset = 0; offset < range.length; offset += page_size)
                {
                    const auto size = static_cast<size_t>(std::min(page_size, range.length - offset));
                    const auto* bytes = source(range.address + offset, size);
                    bytes = bytes ? bytes : zeros.data();
                    state.insert(state.end(), bytes, bytes + size);
                }
            }
            state.insert(state.end(), contents_position, state_objects.end());
        }
    };

    namespace
    {
        // `state` is a full state with the memory manager's part at `memory_offset`.
        std::shared_ptr<const page_chain> start_page_chain(std::shared_ptr<const std::vector<std::byte>> state, const size_t memory_offset)
        {
            auto chain = std::make_shared<page_chain>();
            const auto layout = parse_memory_layout(*state, memory_offset, true);
            chain->base_ranges = std::make_shared<const std::map<uint64_t, std::pair<uint64_t, size_t>>>(
                parse_checkpoint_memory(*state, memory_offset, true));
            const auto contents_begin = state->begin() + static_cast<ptrdiff_t>(layout.end);
            const auto contents_end = contents_begin + static_cast<ptrdiff_t>(layout.contents_size());
            std::vector<std::byte> objects(state->begin(), contents_begin);
            objects.insert(objects.end(), contents_end, state->end());
            chain->set_objects(std::move(objects), memory_offset);
            chain->base = std::move(state);
            return chain;
        }

        // The page checkpoint after `before`, whose objects hold the memory manager's state at `memory_offset`.
        std::shared_ptr<const page_chain> apply_page_checkpoint(const page_chain& before, const std::span<const std::byte> encoded,
                                                                const size_t memory_offset, checkpoint_page_contents contents)
        {
            auto chain = std::make_shared<page_chain>();
            chain->base = before.base;
            chain->base_ranges = before.base_ranges;
            chain->contents = before.contents;
            chain->set_objects(decode_page_checkpoint_objects(encoded, before.state_objects), memory_offset);

            const auto& stored = *chain->contents.emplace_back(std::make_shared<const checkpoint_page_contents>(std::move(contents)));
            std::vector<page_source> pages{};
            pages.reserve(stored.pages.size());
            // A page committed since the previous checkpoint holds zeros unless the checkpoint stores it.
            for (const auto& [start, end] : newly_committed(before.layout, chain->layout))
            {
                for (auto page = start; page < end; page += page_size)
                {
                    pages.push_back({.address = page});
                }
            }
            for (size_t index = 0; index < stored.pages.size(); ++index)
            {
                pages.push_back({.address = stored.pages[index], .contents = stored.contents(index)});
            }
            chain->pages = merge_pages(before.pages, std::move(pages));
            return chain;
        }

        void build_state(const page_chain& chain, std::vector<std::byte>& state)
        {
            chain.build_state(state);
        }

        std::vector<std::byte> joined(const std::span<const bulk_block> blocks)
        {
            std::vector<std::byte> bytes{};
            for (const auto& block : blocks)
            {
                bytes.insert(bytes.end(), block->begin(), block->end());
            }
            return bytes;
        }
    }

    bool trace::is_page_checkpoint(const uint64_t index) const
    {
        return !page_checkpoints_.empty() && page_checkpoints_[static_cast<size_t>(index)];
    }

    std::ranges::iota_view<uint64_t, uint64_t> trace::checkpoint_bulk_blocks(const uint64_t index) const
    {
        const auto base = checkpoints_.at(static_cast<size_t>(index)).base;
        if (base == no_base_checkpoint || index - base > bulk_reference_span)
        {
            return std::views::iota(uint64_t{0}, uint64_t{0});
        }
        return std::views::iota(base, index);
    }

    std::shared_ptr<const page_chain> trace::checkpoint_pages_at(const uint64_t index)
    {
        // A trace whose only checkpoint is its initial state has no list of page checkpoints.
        if (version_ < 9 || checkpoint_memory_offsets_.empty() || (page_checkpoints_.empty() && checkpoints_.size() > 1))
        {
            return nullptr;
        }

        std::vector<uint64_t> missing{};
        std::shared_ptr<const page_chain> pages{};
        auto current = index;
        while (is_page_checkpoint(current))
        {
            pages = cached_checkpoint(page_chain_cache_, current);
            if (pages)
            {
                break;
            }
            missing.push_back(current);
            current = checkpoints_[static_cast<size_t>(current)].base;
        }
        if (!pages)
        {
            if (checkpoints_[static_cast<size_t>(current)].base != no_base_checkpoint)
            {
                return nullptr;
            }
            if (!page_chain_base_.second || page_chain_base_.first != current)
            {
                page_chain_base_ = {current,
                                    start_page_chain(checkpoint_state_at(current),
                                                     static_cast<size_t>(checkpoint_memory_offsets_[static_cast<size_t>(current)]))};
            }
            pages = page_chain_base_.second;
        }

        std::vector<uint64_t> needed{};
        for (const auto checkpoint : missing)
        {
            std::ranges::copy(checkpoint_bulk_blocks(checkpoint), std::back_inserter(needed));
        }
        const auto blocks = bulk_blocks(needed);

        // Objects are deltas against the previous checkpoint's, but every checkpoint's pages decode on their own.
        struct pending_checkpoint
        {
            uint64_t index{};
            std::shared_ptr<const std::vector<std::byte>> encoded{};
            utils::background_task<checkpoint_page_contents> contents{};
        };

        std::vector<pending_checkpoint> pending{};
        for (const auto checkpoint : std::views::reverse(missing))
        {
            const auto& entry = checkpoints_[static_cast<size_t>(checkpoint)];
            std::vector<bulk_block> references{};
            for (const auto block : checkpoint_bulk_blocks(checkpoint))
            {
                references.push_back(blocks.at(block));
            }
            auto encoded = std::make_shared<const std::vector<std::byte>>(read_bytes(entry.offset, entry.size));
            auto contents = utils::background_task(
                [encoded, references = std::move(references)] { return decode_page_checkpoint_contents(*encoded, joined(references)); });
            pending.push_back({.index = checkpoint, .encoded = std::move(encoded), .contents = std::move(contents)});
        }
        for (auto& checkpoint : pending)
        {
            pages = apply_page_checkpoint(*pages, *checkpoint.encoded,
                                          static_cast<size_t>(checkpoint_memory_offsets_[static_cast<size_t>(checkpoint.index)]),
                                          checkpoint.contents.get());
            page_chain_cache_.emplace_back(checkpoint.index, pages);
        }
        trim_page_chains();
        return pages;
    }

    void trace::trim_page_chains()
    {
        if (page_chain_cache_.empty())
        {
            return;
        }
        const auto largest_state =
            std::ranges::max(page_chain_cache_ | std::views::transform([](const auto& entry) { return entry.second->state_size(); }));
        const auto budget = checkpoint_cache_size_ * largest_state;
        std::unordered_set<const checkpoint_page_contents*> counted{};
        size_t used = 0;
        // From the most recent on; the contents of a dropped checkpoint live on in later ones that use them.
        const auto kept = std::ranges::find_if(std::views::reverse(page_chain_cache_), [&](const auto& entry) {
            const auto& chain = *entry.second;
            used += chain.state_objects.size() + (chain.pages.size() * sizeof(page_source));
            for (const auto& contents : chain.contents)
            {
                used += counted.insert(contents.get()).second ? contents->frame.size() : 0;
            }
            return used > budget;
        });
        page_chain_cache_.erase(page_chain_cache_.begin(), kept.base());
    }

    std::shared_ptr<const checkpoint_pages> trace::checkpoint_pages_for_step(const uint64_t step)
    {
        return checkpoint_pages_at(checkpoint_index(checkpoint_step_for(step)));
    }

    std::shared_ptr<const trace::checkpoint_memory> trace::checkpoint_memory_at(const uint64_t index)
    {
        if (auto cached = cached_checkpoint(checkpoint_memory_cache_, index))
        {
            return cached;
        }
        auto memory = std::make_shared<checkpoint_memory>();
        memory->state = checkpoint_state_at(index);
        memory->ranges = parse_checkpoint_memory(
            *memory->state, static_cast<size_t>(checkpoint_memory_offsets_.at(static_cast<size_t>(index))), version_ >= 9);
        cache_checkpoint<checkpoint_memory>(checkpoint_memory_cache_, index, memory, checkpoint_cache_size_);
        return memory;
    }

    std::optional<std::vector<std::optional<uint8_t>>> trace::section_memory_at(const uint64_t checkpoint_step, const uint64_t storage,
                                                                                const uint64_t offset, const uint64_t size)
    {
        const auto index = checkpoint_index(checkpoint_step);
        const auto state = checkpoint_state_at(index);
        const auto section_size = checkpoint_section_sizes_.at(static_cast<size_t>(index));
        if (section_size > state->size())
        {
            throw std::runtime_error("Invalid TTD checkpoint section memory");
        }
        return read_section_memory(std::span(*state).last(static_cast<size_t>(section_size)), storage, offset, size);
    }

    void trace::fill_from_checkpoint(const uint64_t position, const uint64_t address, std::vector<std::optional<uint8_t>>& value)
    {
        const auto checkpoint_step = checkpoint_step_for(position);
        const auto memory = checkpoint_memory_at(checkpoint_index(checkpoint_step));
        std::vector<std::pair<uint64_t, uint64_t>> remapped_ranges{};
        for (const auto& change : mapping_changes_since(checkpoint_step, position))
        {
            if (overlaps(change.address, change.size, address, value.size()))
            {
                remapped_ranges.emplace_back(change.address, change.size);
            }
        }
        for (size_t index = 0; index < value.size(); ++index)
        {
            if (value[index])
            {
                continue;
            }
            const auto byte = address + index;
            auto range = memory->ranges.upper_bound(byte);
            if (range == memory->ranges.begin() || byte - std::prev(range)->first >= std::prev(range)->second.first ||
                std::prev(range)->second.second == checkpoint_memory::no_contents)
            {
                continue;
            }
            --range;
            const auto remapped_since = std::ranges::any_of(
                remapped_ranges, [byte](const std::pair<uint64_t, uint64_t>& changed) { return byte - changed.first < changed.second; });
            if (!remapped_since)
            {
                value[index] = static_cast<uint8_t>((*memory->state)[range->second.second + static_cast<size_t>(byte - range->first)]);
            }
        }
    }

    std::vector<memory_region> trace::memory_regions_at(const uint64_t position) const
    {
        constexpr uint32_t mem_free = 0x10000;
        // The ranges as each entry left them, by address; an entry replaces whatever it overlaps.
        std::map<uint64_t, memory_region> current{};
        for (const auto& region : memory_regions_.regions)
        {
            if (region.step > position)
            {
                break;
            }
            if (!region.size)
            {
                continue;
            }

            const auto end = region.address + region.size;
            auto overlap = current.upper_bound(region.address);
            if (overlap != current.begin() && std::prev(overlap)->first + std::prev(overlap)->second.size > region.address)
            {
                --overlap;
            }
            while (overlap != current.end() && overlap->first < end)
            {
                auto existing = overlap->second;
                overlap = current.erase(overlap);
                const auto existing_end = existing.address + existing.size;
                if (existing.address < region.address)
                {
                    auto left = existing;
                    left.size = region.address - existing.address;
                    current.emplace(left.address, left);
                }
                if (existing_end > end)
                {
                    auto right = existing;
                    right.address = end;
                    right.size = existing_end - end;
                    overlap = current.emplace(right.address, right).first;
                    ++overlap;
                }
            }
            if (region.state != mem_free)
            {
                current.emplace(region.address, region);
            }
        }

        std::vector<memory_region> regions{};
        regions.reserve(current.size());
        for (auto& region : current | std::views::values)
        {
            regions.push_back(region);
        }
        return regions;
    }

    bool trace::remapped(const uint64_t address, const uint64_t after_number, const uint64_t through_number) const
    {
        const auto first = std::ranges::upper_bound(mapping_changes_, after_number, {}, &mapping_change::event_number);
        for (auto change = first; change != mapping_changes_.end() && change->event_number <= through_number; ++change)
        {
            if (address - change->address < change->size)
            {
                return true;
            }
        }
        return false;
    }

    std::span<const mapping_change> trace::mapping_changes_since(const uint64_t checkpoint_step, const uint64_t position)
    {
        const auto state = checkpoint_boundary(checkpoint_step);
        // Without the count at the checkpoint, a change numbered like the first event after it counts as after it.
        const auto first =
            state ? mapping_changes_.begin() + static_cast<ptrdiff_t>(state->mapping_change_count)
                  : std::ranges::lower_bound(mapping_changes_, first_event_after_state(checkpoint_step), {}, &mapping_change::event_number);
        const auto boundary = first_event_after(position);
        // Events can be far apart, so the number alone does not tell that a change came by the position.
        const auto last = std::partition_point(first, mapping_changes_.end(), [&](const mapping_change& change) {
            return change.event_number <= boundary && change.step <= position;
        });
        return {first, last};
    }

    event_read_ahead::event_read_ahead(trace& recorded, const uint64_t first, const uint64_t last)
        : trace_(recorded)
    {
        trace_.read_ahead(first, last);
    }

    event_read_ahead::~event_read_ahead()
    {
        trace_.stop_reading_ahead();
    }

    event_reader::event_reader(trace& recorded, const uint64_t first_number)
        : trace_(recorded),
          events_first_(first_number),
          last_number_(first_number ? first_number - 1 : 0)
    {
    }

    std::optional<access_event> event_reader::next(const uint64_t kind_mask)
    {
        while (true)
        {
            while (position_ < events_.size())
            {
                const auto& event = events_[position_++];
                if (kind_mask & static_cast<uint64_t>(event.kind))
                {
                    last_number_ = events_first_ + position_ - 1;
                    return event;
                }
            }
            if (!events_.empty())
            {
                last_number_ = events_first_ + events_.size() - 1;
            }
            events_first_ += events_.size();
            events_ = {};
            position_ = 0;
            if (events_first_ >= trace_.metadata().event_count)
            {
                return std::nullopt;
            }
            events_ = trace_.following_events(events_first_, *this);
        }
    }

    std::vector<access_event> trace::accesses(uint64_t address, uint64_t size, uint64_t first_step, uint64_t last_step, uint64_t kind_mask,
                                              const operation_control& control)
    {
        return with_events([&](trace& events) { return events.find_accesses(address, size, first_step, last_step, kind_mask, control); });
    }

    std::optional<access_event> trace::next_access(uint64_t address, uint64_t size, uint64_t step, uint64_t kind_mask)
    {
        return with_events([&](trace& events) { return events.find_next_access(address, size, step, kind_mask); });
    }

    std::optional<access_event> trace::previous_access(uint64_t address, uint64_t size, uint64_t step, uint64_t kind_mask)
    {
        return with_events([&](trace& events) { return events.find_previous_access(address, size, step, kind_mask); });
    }

    std::vector<std::optional<uint8_t>> trace::memory_at(const uint64_t position, const uint64_t address, const uint64_t size,
                                                         const operation_control& control)
    {
        return with_events([&](trace& events) { return events.find_memory(position, address, size, control); });
    }

    std::vector<self_modifying_hit> trace::self_modifying_code(const operation_control& control)
    {
        return with_events([&](trace& events) { return events.find_self_modifying_code(control); });
    }

    std::vector<access_event> trace::calls(const std::string_view name, const uint64_t start, const uint64_t end,
                                           const operation_control& control)
    {
        return with_events([&](trace& events) { return events.find_calls(name, start, end, control); });
    }

    std::vector<call_event> trace::calls_to(const uint64_t address, const uint64_t start, const uint64_t end,
                                            const operation_control& control)
    {
        return with_events([&](trace& events) { return events.find_calls_to(address, start, end, control); });
    }

    std::vector<indirect_branch> trace::indirect_branches(const std::span<const std::pair<uint64_t, uint64_t>> ranges, const bool jumps,
                                                          const operation_control& control)
    {
        return with_events([&](trace& events) { return events.find_indirect_branches(ranges, jumps, control); });
    }

    std::vector<exception_event> trace::exceptions(const operation_control& control)
    {
        return with_events([&](trace& events) { return events.find_exceptions(control); });
    }

    std::optional<access_event> trace::previous_instruction(const uint64_t step, const uint32_t thread_id)
    {
        return with_events([&](trace& events) { return events.find_previous_instruction(step, thread_id); });
    }

    std::optional<access_event> trace::next_instruction(const uint64_t step, const uint32_t thread_id)
    {
        return with_events([&](trace& events) { return events.find_next_instruction(step, thread_id); });
    }

    std::optional<trace_difference> first_difference(trace& first, trace& second)
    {
        if (first.light())
        {
            return first_difference(*first.indexed_trace(all_access_kinds), second);
        }
        if (second.light())
        {
            return first_difference(first, *second.indexed_trace(all_access_kinds));
        }
        const auto kinds = first.access_mask() & second.access_mask();
        if (!kinds)
        {
            throw std::runtime_error("The TTD traces record no common access kind");
        }
        const auto start = std::max(first.start_position(), second.start_position());
        const auto end = std::min(first.metadata().instruction_count, second.metadata().instruction_count);
        const auto instruction_bytes = first.has_instruction_bytes() && second.has_instruction_bytes();
        const auto access_data = first.has_access_data() && second.has_access_data();
        event_reader first_reader(first, first.first_event_after_state(start));
        event_reader second_reader(second, second.first_event_after_state(start));
        const auto next = [&](event_reader& reader) {
            auto event = reader.next(kinds);
            return event && event->step <= end ? event : std::nullopt;
        };
        while (true)
        {
            const auto a = next(first_reader);
            const auto b = next(second_reader);
            if (!a && !b)
            {
                return std::nullopt;
            }
            auto same =
                a && b && a->kind == b->kind && a->step == b->step && a->ip == b->ip && a->address == b->address && a->size == b->size;
            const auto compare_payload = a && (a->kind == access_kind::execute ? instruction_bytes && a->size < inline_data_limit
                                                                               : access_data && a->size <= inline_data_limit);
            if (same && compare_payload)
            {
                same = std::ranges::equal(std::span(a->payload).first(static_cast<size_t>(a->size)),
                                          std::span(b->payload).first(static_cast<size_t>(b->size)));
            }
            else if (same && access_data && a->kind != access_kind::execute)
            {
                same = first.access_data(*a) == second.access_data(*b);
            }
            if (!same)
            {
                return trace_difference{
                    .first_number = first_reader.last_number(), .first = a, .second_number = second_reader.last_number(), .second = b};
            }
        }
    }

    std::span<const access_event> trace::following_events(const uint64_t first_number, event_reader& reader)
    {
        constexpr size_t buffer_events = 16384;
        if (!this->chunked())
        {
            reader.buffer_.resize(buffer_events);
            return std::span(reader.buffer_).first(read_events(first_number, reader.buffer_));
        }
        const auto index = chunk_of(first_number);
        reader.chunk_ = cached_chunk_at(index);
        if (!reader.chunk_)
        {
            if (reader.read_ahead_ > 1)
            {
                std::vector<uint32_t> indexes(std::min(reader.read_ahead_, chunks_.size() - index));
                std::iota(indexes.begin(), indexes.end(), index);
                read_chunks_ahead(indexes);
            }
            reader.read_ahead_ = std::min(reader.read_ahead_ * 2, max_read_ahead);
            reader.chunk_ = chunk(index);
        }
        return std::span(reader.chunk_->events).subspan(static_cast<size_t>(first_number - chunks_[index].first_event));
    }

    namespace
    {
        // Which bytes of memory were written, a bit each.
        class written_memory
        {
          public:
            void add(const uint64_t address, const uint64_t last)
            {
                visit_words(address, last, [&](const uint64_t page, const size_t word, const uint64_t mask) {
                    const auto* index = this->page_index_.find(page);
                    if (!index)
                    {
                        this->page_index_.set(page, this->pages_.size());
                        this->pages_.emplace_back();
                    }
                    this->pages_[index ? static_cast<size_t>(*index) : this->pages_.size() - 1][word] |= mask;
                    return false;
                });
            }

            // The first written byte from `address` through `last`.
            std::optional<uint64_t> find(const uint64_t address, const uint64_t last) const
            {
                std::optional<uint64_t> found{};
                visit_words(address, last, [&](const uint64_t page, const size_t word, const uint64_t mask) {
                    const auto* index = this->page_index_.find(page);
                    const auto written = index ? this->pages_[static_cast<size_t>(*index)][word] & mask : 0;
                    if (written)
                    {
                        found = page * page_size + word * 64 + static_cast<uint64_t>(std::countr_zero(written));
                    }
                    return written != 0;
                });
                return found;
            }

          private:
            // Few pages, but each is found for many events.
            std::vector<std::array<uint64_t, page_size / 64>> pages_{};
            flat_map page_index_{};

            // Calls visit(page number, word in the page, mask of the bytes) in address order until it returns true.
            template <typename Visit>
            static void visit_words(const uint64_t address, const uint64_t last, const Visit& visit)
            {
                for (auto word = address / 64;; ++word)
                {
                    const auto first_bit = word == address / 64 ? address % 64 : 0;
                    const auto last_bit = word == last / 64 ? last % 64 : 63;
                    const auto mask = (~uint64_t{0} << first_bit) & (~uint64_t{0} >> (63 - last_bit));
                    if (visit(word / (page_size / 64), static_cast<size_t>(word % (page_size / 64)), mask) || word == last / 64)
                    {
                        return;
                    }
                }
            }
        };
    }

    std::vector<self_modifying_hit> trace::find_self_modifying_code(const operation_control& control)
    {
        struct pending_hit
        {
            access_event execution;
            uint64_t writer_number;
            uint64_t count;
        };

        require_events(all_access_kinds);
        written_memory written{};
        std::map<uint64_t, pending_hit> hits{};
        event_reader reader(*this);
        const auto kinds = static_cast<uint64_t>(access_kind::write) | static_cast<uint64_t>(access_kind::execute);
        constexpr uint64_t report_interval = 1 << 20;
        uint64_t next_report = 0;
        while (const auto event = reader.next(kinds))
        {
            if (reader.last_number() >= next_report)
            {
                control.report(reader.last_number(), metadata_.event_count);
                next_report = reader.last_number() + report_interval;
            }
            if (!event->size)
            {
                continue;
            }
            const auto last = last_byte(event->address, event->size);
            if (event->kind == access_kind::write)
            {
                written.add(event->address, last);
                continue;
            }
            const auto address = written.find(event->address, last);
            if (!address)
            {
                continue;
            }
            auto [it, inserted] = hits.try_emplace(event->address, pending_hit{.execution = *event, .writer_number = 0, .count = 0});
            if (inserted)
            {
                const auto writer = latest_write_to_byte(*address / page_size, *address, 0, reader.last_number());
                if (!writer)
                {
                    throw std::runtime_error("TTD index is missing a recorded write");
                }
                it->second.writer_number = *writer;
            }
            ++it->second.count;
        }
        std::vector<self_modifying_hit> result{};
        result.reserve(hits.size());
        for (const auto& [address, hit] : hits)
        {
            const auto write = event_at(hit.writer_number);
            result.push_back({.address = address,
                              .size = hit.execution.size,
                              .write_step = write.step,
                              .write_ip = write.ip,
                              .execute_step = hit.execution.step,
                              .execute_ip = hit.execution.ip,
                              .executions = hit.count});
        }
        return result;
    }

    std::optional<uint32_t> trace_file_version(const std::filesystem::path& path)
    {
        std::ifstream file(path, std::ios::binary);
        std::array<char, 8> magic{};
        if (!file.read(magic.data(), magic.size()))
        {
            return std::nullopt;
        }
        return version_from_magic(magic);
    }

    bool is_trace_file(const std::filesystem::path& path)
    {
        return trace_file_version(path).has_value();
    }

    bool is_supported_trace_version(const uint32_t version)
    {
        // Versions 5 and 6 were development formats that were never kept.
        return version >= oldest_trace_version && version <= newest_trace_version && version != 5 && version != 6;
    }

    std::optional<access_event> trace::execute_at(const uint64_t position)
    {
        if (!position || position > metadata_.instruction_count)
        {
            return std::nullopt;
        }
        require_events(static_cast<uint64_t>(access_kind::execute), position, position);
        // The execute event comes first among an instruction's events.
        for (auto number = first_event_at_or_after(position); number < metadata_.event_count; ++number)
        {
            const auto event = event_at(number);
            if (event.step != position)
            {
                break;
            }
            if (event.kind == access_kind::execute)
            {
                return event;
            }
        }
        return std::nullopt;
    }

    std::optional<access_event> trace::find_previous_instruction(const uint64_t step, const uint32_t thread_id)
    {
        if (step <= start_position() + 1)
        {
            return std::nullopt;
        }
        const auto& switches = threads_.switches;
        if (switches.empty())
        {
            return execute_at(step - 1);
        }
        // The run of the thread that holds position step - 1 or ends before it: a run starts at a switch and lasts until
        // the next one.
        auto next = std::ranges::upper_bound(switches, step - 1, {}, &thread_switch::step);
        while (next != switches.begin())
        {
            const auto run = std::prev(next);
            if (run->thread_id == thread_id)
            {
                const auto last = next == switches.end() ? step - 1 : std::min(step - 1, next->step - 1);
                return last > start_position() ? execute_at(last) : std::nullopt;
            }
            next = run;
        }
        return std::nullopt;
    }

    std::optional<access_event> trace::find_next_instruction(const uint64_t step, const uint32_t thread_id)
    {
        const auto& switches = threads_.switches;
        if (switches.empty())
        {
            return execute_at(step + 1);
        }
        auto next = std::ranges::upper_bound(switches, step, {}, &thread_switch::step);
        const auto running = next == switches.begin() ? std::nullopt : std::optional(std::prev(next)->thread_id);
        if (running == thread_id && (next == switches.end() || next->step > step + 1))
        {
            return execute_at(step + 1);
        }
        for (; next != switches.end(); ++next)
        {
            if (next->thread_id == thread_id)
            {
                return execute_at(next->step);
            }
        }
        return std::nullopt;
    }

    std::optional<uint64_t> trace::return_of_call(const access_event& call, const uint64_t entry_step, const uint32_t thread_id)
    {
        constexpr auto reads_and_writes = static_cast<uint64_t>(access_kind::read) | static_cast<uint64_t>(access_kind::write);
        if ((access_mask() & reads_and_writes) != reads_and_writes || !has_access_data())
        {
            return std::nullopt;
        }
        // The call pushed its return address: that stack slot identifies the invocation, also under recursion.
        const auto return_address = call.ip + call.size;
        std::optional<access_event> push{};
        for (auto number = first_event_at_or_after(call.step); number < metadata_.event_count; ++number)
        {
            const auto event = event_at(number);
            if (event.step != call.step)
            {
                break;
            }
            if (event.kind != access_kind::write || (event.size != 8 && event.size != 4))
            {
                continue;
            }
            uint64_t pushed{};
            memcpy(&pushed, event.payload.data(), static_cast<size_t>(event.size));
            const auto expected = event.size == 8 ? return_address : (return_address & 0xFFFFFFFF);
            if (pushed == expected)
            {
                push = event;
                break;
            }
        }
        if (!push)
        {
            return std::nullopt;
        }
        // The invocation returns at the first return instruction that reads the slot. A write to the slot first means the
        // frame is gone (unwound, or the thread left it another way); reads by other instructions (_ReturnAddress, stack
        // walks) do not end it.
        constexpr auto slot_accesses = reads_and_writes | static_cast<uint64_t>(access_kind::host_write);
        for (auto from = entry_step - 1;;)
        {
            const auto access = next_access(push->address, push->size, from, slot_accesses);
            if (!access || access->kind != access_kind::read)
            {
                return std::nullopt;
            }
            from = access->step;
            if (access->address != push->address || access->size != push->size || thread_at(access->step).value_or(thread_id) != thread_id)
            {
                continue;
            }
            if (const auto instruction = execute_at(access->step); instruction && classify_branch(*instruction).is_return)
            {
                return access->step;
            }
        }
    }

    std::vector<call_event> trace::find_calls_to(const uint64_t address, const uint64_t start, const uint64_t end,
                                                 const operation_control& control)
    {
        require_events(all_access_kinds, start, end);
        if (!this->light() && !(access_mask() & static_cast<uint64_t>(access_kind::execute)))
        {
            throw std::runtime_error("TTD call queries need a trace recorded with execute events");
        }
        std::vector<access_event> entries{};
        for (const auto& event : accesses(address, 1, start, end, static_cast<uint64_t>(access_kind::execute), control))
        {
            if (event.address == address)
            {
                entries.push_back(event);
            }
        }

        std::vector<call_event> result{};
        result.reserve(entries.size());
        for (size_t done = 0; done < entries.size(); ++done)
        {
            control.report(done, entries.size());
            const auto& entry = entries[done];
            const auto thread_id = thread_at(entry.step).value_or(0);
            call_event call{.entry_step = entry.step, .target = address, .thread_id = thread_id};
            if (const auto previous = previous_instruction(entry.step, thread_id))
            {
                call.step = previous->step;
                call.site = previous->ip;
                call.is_call = classify_branch(*previous).is_call;
                if (call.is_call)
                {
                    call.return_step = return_of_call(*previous, entry.step, thread_id).value_or(UINT64_MAX);
                }
            }
            result.push_back(call);
        }
        return result;
    }

    std::vector<indirect_branch> trace::find_indirect_branches(const std::span<const std::pair<uint64_t, uint64_t>> ranges,
                                                               const bool jumps, const operation_control& control)
    {
        require_events(static_cast<uint64_t>(access_kind::execute));
        if (!this->light() && (!(access_mask() & static_cast<uint64_t>(access_kind::execute)) || !has_instruction_bytes()))
        {
            throw std::runtime_error("TTD branch queries need a trace recorded with execute events and their bytes");
        }
        const auto in_ranges = [&](const uint64_t ip) {
            return std::ranges::any_of(ranges, [&](const auto& range) { return range.second && ip - range.first < range.second; });
        };
        const auto wanted = [&](const access_event& event) {
            if (event.kind != access_kind::execute || !in_ranges(event.ip))
            {
                return false;
            }
            const auto branch = classify_branch(event);
            return branch.indirect && (branch.is_call || (jumps && branch.is_jump));
        };

        std::set<std::pair<uint64_t, uint64_t>> chunk_ranges{};
        for (const auto& [address, size] : ranges)
        {
            if (!size)
            {
                continue;
            }
            for (const auto& range : candidates(address / page_size, last_byte(address, size) / page_size,
                                                static_cast<uint64_t>(access_kind::execute), 0, metadata_.event_count))
            {
                chunk_ranges.emplace(range.begin, range.end);
            }
        }
        // Overlapping candidate lists (legacy traces list single events) merge into disjoint ranges.
        std::vector<number_range> merged{};
        for (const auto& [begin, end] : chunk_ranges)
        {
            if (!merged.empty() && begin < merged.back().end)
            {
                merged.back().end = std::max(merged.back().end, end);
            }
            else
            {
                merged.push_back({.begin = begin, .end = end});
            }
        }

        std::vector<access_event> sites{};
        if (this->chunked())
        {
            sites =
                matching_events(merged, {.kind_mask = static_cast<uint64_t>(access_kind::execute), .condition = wanted}, false, control);
        }
        else
        {
            for (size_t done = 0; done < merged.size(); ++done)
            {
                control.report(done, merged.size());
                for (auto number = merged[done].begin; number < merged[done].end; ++number)
                {
                    if (const auto event = event_at(number); wanted(event))
                    {
                        sites.push_back(event);
                    }
                }
            }
        }

        // A branch that faults reaches the exception dispatcher instead of its target.
        std::set<uint64_t> dispatchers{};
        for (const auto& found : find_exports("ntdll.dll!KiUserExceptionDispatcher"))
        {
            if (found.symbol->forwarder.empty())
            {
                dispatchers.insert(found.module->base + found.symbol->rva);
            }
        }

        std::map<std::pair<uint64_t, uint64_t>, indirect_branch> found{};
        for (size_t i = 0; i < sites.size(); ++i)
        {
            if (i % 4096 == 0)
            {
                control.check();
            }
            const auto& site = sites[i];
            const auto next = next_instruction(site.step, thread_at(site.step).value_or(0));
            if (!next || dispatchers.contains(next->ip))
            {
                continue;
            }
            auto [entry, inserted] = found.try_emplace(
                {site.ip, next->ip},
                indirect_branch{.site = site.ip, .target = next->ip, .first_step = site.step, .is_call = classify_branch(site).is_call});
            ++entry->second.hits;
        }
        std::vector<indirect_branch> result{};
        result.reserve(found.size());
        for (const auto& branch : found | std::views::values)
        {
            result.push_back(branch);
        }
        return result;
    }

    std::vector<exception_event> trace::find_exceptions(const operation_control& control)
    {
        constexpr auto needed = static_cast<uint64_t>(access_kind::execute) | static_cast<uint64_t>(access_kind::host_write);
        require_events(needed);
        if (!this->light() && ((access_mask() & needed) != needed || !has_access_data()))
        {
            throw std::runtime_error("TTD exception queries need a trace recorded with execute and host write events");
        }
        // The 64-bit EXCEPTION_RECORD: code, flags, nested record, address, parameter count, then the parameters. The
        // dispatch writes it in one host write just before the dispatcher runs (also for exceptions in WoW64 code).
        constexpr uint64_t record_size = 0x98;
        constexpr uint64_t record_lookback = 64;

        std::vector<exception_event> result{};
        for (const auto& dispatcher : find_exports("ntdll.dll!KiUserExceptionDispatcher"))
        {
            if (!dispatcher.symbol->forwarder.empty())
            {
                continue;
            }
            const auto address = dispatcher.module->base + dispatcher.symbol->rva;
            const auto last = dispatcher.module->unload_step.value_or(UINT64_MAX);
            for (const auto& entry :
                 accesses(address, 1, dispatcher.module->load_step, last, static_cast<uint64_t>(access_kind::execute), control))
            {
                if (entry.address != address)
                {
                    continue;
                }
                const auto thread_id = thread_at(entry.step).value_or(0);
                exception_event exception{.step = entry.step, .thread_id = thread_id};
                const auto entry_number = first_event_at_or_after(entry.step);
                const auto first_number = entry_number > record_lookback ? entry_number - record_lookback : 0;
                for (auto number = entry_number; number > first_number;)
                {
                    --number;
                    const auto event = event_at(number);
                    if (event.kind != access_kind::host_write || event.size != record_size)
                    {
                        continue;
                    }
                    const auto record = access_data(event);
                    memcpy(&exception.code, record.data(), sizeof(exception.code));
                    memcpy(&exception.flags, record.data() + 0x4, sizeof(exception.flags));
                    memcpy(&exception.address, record.data() + 0x10, sizeof(exception.address));
                    memcpy(exception.information.data(), record.data() + 0x20, sizeof(exception.information));
                    // The dispatch happens between instructions: the raising instruction is the thread's last one.
                    if (const auto raised = previous_instruction(entry.step, thread_id))
                    {
                        exception.raise_step = raised->step;
                    }
                    break;
                }
                result.push_back(exception);
            }
        }
        std::ranges::sort(result, {}, &exception_event::step);
        return result;
    }
}
