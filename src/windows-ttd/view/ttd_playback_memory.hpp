#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <span>
#include <utility>
#include <vector>

#include <arch_emulator.hpp>
#include <utils/shared_host_buffer.hpp>

#include "ttd_trace.hpp"

namespace sogen::ttd
{
    // The guest's address space on a standalone CPU, kept as the tables of a trace describe it.
    class playback_memory
    {
      public:
        // `section_views` are all views of the trace, whose section memory lives as long as this.
        playback_memory(x86_64_emulator& cpu, std::span<const section_view> section_views);

        // These take effect with apply_changes, which needs all changes made at one point of the recording: the recorder
        // notes a mapping, the region it belongs to and its section view one after the other.
        void change_region(const memory_region& region);
        void discard_contents(const mapping_change& change);
        void map_view(const section_view& view);
        void unmap_view(const section_view& view);
        void apply_changes();

        struct committed_range
        {
            uint64_t address{};
            uint64_t size{};
            // Memory the host can change without an event, such as KUSER_SHARED_DATA and section views.
            bool shared_with_host{};
        };

        std::vector<committed_range> committed_ranges() const;
        bool is_shared_with_host(uint64_t address) const;
        bool is_section_view(uint64_t address) const;

        // The section memory by section_view::storage, mapped or not.
        std::map<uint64_t, utils::shared_host_buffer>& sections()
        {
            return sections_;
        }

      private:
        struct range
        {
            uint64_t size{};
            bool committed{};
            bool shared_with_host{};
            bool mapped{};
            memory_permission permissions{};
            memory_permission mapped_permissions{};
        };

        x86_64_emulator& cpu_;
        std::map<uint64_t, range> ranges_{};
        std::map<uint64_t, utils::shared_host_buffer> sections_{};
        std::map<uint64_t, section_view> views_{};
        // Address and end of what changed since apply_changes.
        std::vector<std::pair<uint64_t, uint64_t>> changed_{};

        void split_at(uint64_t address);
        const section_view* view_at(uint64_t address) const;
        void map(uint64_t address, range& target);
        void unmap(uint64_t address, range& target);
    };
}
