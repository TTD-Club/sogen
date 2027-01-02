#include "ttd_playback_memory.hpp"

#include <algorithm>
#include <ranges>
#include <stdexcept>
#include <string>

namespace sogen::ttd
{
    namespace
    {
        constexpr uint32_t mem_commit = 0x1000;
        constexpr uint32_t mmio_kind = 5;

        // What the recording CPU enforced. Every readable page is executable here: the guest's DEP setting is not in the
        // tables, and an instruction that could not be fetched is not in the events.
        memory_permission cpu_permissions(const uint32_t protection)
        {
            constexpr uint32_t page_readonly = 0x02;
            constexpr uint32_t page_execute_read = 0x20;
            constexpr uint32_t page_readwrite = 0x04;
            constexpr uint32_t page_execute_readwrite = 0x40;
            constexpr uint32_t page_guard = 0x100;
            if (protection & page_guard)
            {
                return memory_permission::none;
            }
            if (protection & (page_readwrite | page_execute_readwrite))
            {
                return memory_permission::all;
            }
            return protection & (page_readonly | page_execute_read) ? memory_permission::read_exec : memory_permission::none;
        }
    }

    playback_memory::playback_memory(x86_64_emulator& cpu, const std::span<const section_view> section_views)
        : cpu_(cpu)
    {
        std::map<uint64_t, uint64_t> sizes{};
        for (const auto& view : section_views)
        {
            auto& size = sizes[view.storage];
            size = std::max(size, view.offset + view.size);
        }
        for (const auto& [storage, size] : sizes)
        {
            sections_.emplace(storage, utils::shared_host_buffer(static_cast<size_t>(size)));
        }
    }

    void playback_memory::change_region(const memory_region& region)
    {
        if (!region.size)
        {
            return;
        }
        const auto end = region.address + region.size;
        this->split_at(region.address);
        this->split_at(end);
        auto cursor = region.address;
        const auto committed = region.state == mem_commit;
        const auto shared = region.kind == mmio_kind;
        const auto permissions = committed ? cpu_permissions(region.protection) : memory_permission::none;
        while (cursor < end)
        {
            const auto next = ranges_.lower_bound(cursor);
            if (next == ranges_.end() || next->first != cursor)
            {
                const auto gap_end = next == ranges_.end() ? end : std::min(end, next->first);
                ranges_.emplace(
                    cursor,
                    range{.size = gap_end - cursor, .committed = committed, .shared_with_host = shared, .permissions = permissions});
                cursor = gap_end;
                continue;
            }
            next->second.committed = committed;
            next->second.shared_with_host = shared;
            next->second.permissions = permissions;
            cursor += next->second.size;
        }
        changed_.emplace_back(region.address, end);
    }

    void playback_memory::discard_contents(const mapping_change& change)
    {
        const auto end = change.address + change.size;
        this->split_at(change.address);
        this->split_at(end);
        for (auto entry = ranges_.lower_bound(change.address); entry != ranges_.end() && entry->first < end; ++entry)
        {
            this->unmap(entry->first, entry->second);
        }
        changed_.emplace_back(change.address, end);
    }

    void playback_memory::map_view(const section_view& view)
    {
        const auto end = view.address + view.size;
        for (auto entry = ranges_.lower_bound(view.address); entry != ranges_.end() && entry->first < end; ++entry)
        {
            this->unmap(entry->first, entry->second);
        }
        views_[view.address] = view;
        changed_.emplace_back(view.address, end);
    }

    void playback_memory::unmap_view(const section_view& view)
    {
        const auto mapped = views_.find(view.address);
        if (mapped != views_.end() && mapped->second.event_number == view.event_number && mapped->second.storage == view.storage)
        {
            views_.erase(mapped);
        }
    }

    void playback_memory::apply_changes()
    {
        for (const auto& [address, end] : std::exchange(changed_, {}))
        {
            for (auto entry = ranges_.lower_bound(address); entry != ranges_.end() && entry->first < end;)
            {
                auto& [start, target] = *entry;
                if (!target.committed)
                {
                    this->unmap(start, target);
                    entry = ranges_.erase(entry);
                    continue;
                }
                if (!target.mapped)
                {
                    this->map(start, target);
                }
                else if (target.mapped_permissions != target.permissions)
                {
                    cpu_.apply_memory_protection(start, static_cast<size_t>(target.size), target.permissions);
                    target.mapped_permissions = target.permissions;
                }
                ++entry;
            }
        }
    }

    std::vector<playback_memory::committed_range> playback_memory::committed_ranges() const
    {
        std::vector<committed_range> result{};
        for (const auto& [address, entry] : ranges_)
        {
            if (entry.committed)
            {
                result.push_back({.address = address, .size = entry.size, .shared_with_host = entry.shared_with_host});
            }
        }
        return result;
    }

    bool playback_memory::is_shared_with_host(const uint64_t address) const
    {
        const auto next = ranges_.upper_bound(address);
        if (next == ranges_.begin())
        {
            return false;
        }
        const auto& [start, entry] = *std::prev(next);
        return address - start < entry.size && entry.shared_with_host;
    }

    bool playback_memory::is_section_view(const uint64_t address) const
    {
        return this->view_at(address) != nullptr;
    }

    void playback_memory::split_at(const uint64_t address)
    {
        const auto next = ranges_.lower_bound(address);
        if (next == ranges_.begin() || (next != ranges_.end() && next->first == address))
        {
            return;
        }
        auto& [start, before] = *std::prev(next);
        const auto distance = address - start;
        if (distance >= before.size)
        {
            return;
        }
        auto after = before;
        after.size -= distance;
        before.size = distance;
        ranges_.emplace_hint(next, address, after);
    }

    const section_view* playback_memory::view_at(const uint64_t address) const
    {
        const auto next = views_.upper_bound(address);
        if (next == views_.begin())
        {
            return nullptr;
        }
        const auto& view = std::prev(next)->second;
        return address - view.address < view.size ? &view : nullptr;
    }

    void playback_memory::map(const uint64_t address, range& target)
    {
        const auto size = static_cast<size_t>(target.size);
        if (const auto* view = this->view_at(address))
        {
            const auto distance = address - view->address;
            if (view->size - distance < target.size)
            {
                throw std::runtime_error("A TTD memory region reaches beyond its section view at " + std::to_string(address));
            }
            auto* const contents = sections_.at(view->storage).data() + view->offset + distance;
            cpu_.map_host_memory(address, size, contents, target.permissions);
        }
        else
        {
            cpu_.map_memory(address, size, target.permissions);
        }
        target.mapped = true;
        target.mapped_permissions = target.permissions;
    }

    void playback_memory::unmap(const uint64_t address, range& target)
    {
        if (target.mapped)
        {
            cpu_.unmap_memory(address, static_cast<size_t>(target.size));
            target.mapped = false;
        }
    }
}
