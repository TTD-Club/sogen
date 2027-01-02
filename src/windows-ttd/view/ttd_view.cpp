#include "ttd_view.hpp"
#include "ttd_instruction_replay.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <numeric>
#include <optional>
#include <ranges>
#include <stdexcept>
#include <string>
#include <vector>

namespace sogen::ttd
{
    namespace
    {
        constexpr size_t page_size = 0x1000;

        std::unique_ptr<x86_64_emulator> cpu_with_registers(const std::vector<std::byte>& registers)
        {
            auto cpu = create_replay_cpu();
            restore_snapshot_registers(*cpu, registers);
            return cpu;
        }
    }

    // The standalone CPU that replays a trace's snapshot intervals, kept with the trace. Its pages stay mapped from one
    // replay to the next and only bytes that differ are rewritten, so the code it translated once is reused (the backend
    // drops translations whose bytes change).
    class view_engine
    {
      public:
        view_engine()
            : cpu_(create_replay_cpu()),
              replayer_(*cpu_)
        {
        }

        // Whether the engine replayed before.
        bool used() const
        {
            return this->used_;
        }

        // Runs `events` (the instructions after a snapshot, up to a position, all without host writes) from
        // `registers` and returns the registers at the end. `following` is the instruction after them, if any.
        std::vector<std::byte> replay(const std::span<const access_event> events, const std::optional<access_event>& following,
                                      const std::vector<std::byte>& registers, const uint64_t position)
        {
            const auto executes = static_cast<uint64_t>(std::ranges::count(events, access_kind::execute, &access_event::kind));
            return std::move(this->replay(events, following, registers, std::span{&executes, 1}, position).front());
        }

        // Like the replay above, but returns the registers after each count of instructions in `stops` (ascending; none
        // beyond the events), running the events once. `position` is the last stop's, for messages.
        std::vector<std::vector<std::byte>> replay(const std::span<const access_event> events, const std::optional<access_event>& following,
                                                   const std::vector<std::byte>& registers, const std::span<const uint64_t> stops,
                                                   const uint64_t position)
        {
            this->used_ = true;
            auto inject = this->prepare_memory(events, following);
            restore_snapshot_registers(*this->cpu_, registers);
            this->replayer_.begin(events, std::move(inject), following, position);

            std::vector<std::vector<std::byte>> results{};
            results.reserve(stops.size());
            for (const auto stop : stops)
            {
                this->replayer_.run_to_instruction(static_cast<size_t>(stop));
                results.push_back(this->cpu_->save_registers());
            }
            return results;
        }

      private:
        std::unique_ptr<x86_64_emulator> cpu_{};
        instruction_replayer replayer_;
        // Sorted page numbers mapped so far.
        std::vector<uint64_t> mapped_{};

        bool used_{};

        // Maps the pages the events touch and gives each byte the first value an instruction executed or read there.
        // Guest writes in the interval change bytes later, as they did while recording. Returns, per event, whether a read must
        // be given its recorded bytes as it happens.
        std::vector<bool> prepare_memory(const std::span<const access_event> events, const std::optional<access_event>& following)
        {
            const auto touched = [&](const auto& visit) {
                for (const auto& event : events)
                {
                    visit(event);
                }
                if (following)
                {
                    visit(*following);
                }
            };

            std::vector<uint64_t> pages{};
            pages.reserve(events.size() + 1);
            touched([&](const access_event& event) {
                // The CPU decodes ahead of the instructions it runs, possibly into the next page.
                const auto ahead = event.kind == access_kind::execute ? page_size : 0;
                const auto last = event.address + std::max<uint64_t>(event.size, 1) - 1 + ahead;
                for (auto page = event.address / page_size; page <= last / page_size; ++page)
                {
                    pages.push_back(page);
                }
            });
            std::ranges::sort(pages);
            pages.erase(std::ranges::unique(pages).begin(), pages.end());
            this->map_pages(pages);

            // Walking backwards, earlier events overwrite later ones.
            std::vector<std::byte> contents(pages.size() * page_size);
            std::vector<bool> known(contents.size());
            size_t page_index = 0;
            const auto fill = [&](const access_event& event) {
                if (event.kind != access_kind::execute && event.kind != access_kind::read)
                {
                    return;
                }
                const auto* bytes = reinterpret_cast<const std::byte*>(event.payload.data());
                for (size_t i = 0; i < event.size; ++i)
                {
                    const auto address = event.address + i;
                    if (pages[page_index] != address / page_size)
                    {
                        page_index = static_cast<size_t>(std::ranges::lower_bound(pages, address / page_size) - pages.begin());
                    }
                    const auto offset = page_index * page_size + static_cast<size_t>(address % page_size);
                    contents[offset] = bytes[i];
                    known[offset] = true;
                }
            };
            if (following)
            {
                fill(*following);
            }
            for (const auto& event : std::views::reverse(events))
            {
                fill(event);
            }

            // Only bytes that differ are written, and translations of a page that changed are dropped (code translated in
            // an earlier replay can include bytes that were not known then); the rest stay translated.
            std::array<std::byte, page_size> current{};
            for (size_t index = 0; index < pages.size(); ++index)
            {
                const auto base = pages[index] * page_size;
                this->cpu_->read_memory(base, current.data(), current.size());
                bool changed = false;
                for (size_t offset = 0; offset < page_size;)
                {
                    const auto at = index * page_size + offset;
                    if (!known[at] || contents[at] == current[offset])
                    {
                        ++offset;
                        continue;
                    }
                    auto end = offset + 1;
                    while (end < page_size && known[index * page_size + end] && contents[index * page_size + end] != current[end])
                    {
                        ++end;
                    }
                    this->cpu_->write_memory(base + offset, contents.data() + at, end - offset);
                    changed = true;
                    offset = end;
                }
                if (changed)
                {
                    this->cpu_->flush_translations(base, page_size);
                }
            }

            // Following the recorded writes from there shows which reads find bytes memory would not hold by then
            // (memory that changed without a write, such as the shared user data); only those get their recorded bytes
            // written as they happen.
            std::vector<bool> inject(events.size());
            for (size_t i = 0; i < events.size(); ++i)
            {
                const auto& event = events[i];
                if (event.kind != access_kind::read && event.kind != access_kind::write)
                {
                    continue;
                }
                const auto* bytes = reinterpret_cast<const std::byte*>(event.payload.data());
                for (size_t k = 0; k < event.size; ++k)
                {
                    const auto address = event.address + k;
                    if (pages[page_index] != address / page_size)
                    {
                        page_index = static_cast<size_t>(std::ranges::lower_bound(pages, address / page_size) - pages.begin());
                    }
                    auto& value = contents[page_index * page_size + static_cast<size_t>(address % page_size)];
                    if (event.kind == access_kind::read && value != bytes[k])
                    {
                        inject[i] = true;
                    }
                    value = bytes[k];
                }
            }
            return inject;
        }

        void map_pages(const std::span<const uint64_t> pages)
        {
            std::vector<uint64_t> missing{};
            std::ranges::set_difference(pages, this->mapped_, std::back_inserter(missing));
            for (size_t first = 0; first < missing.size();)
            {
                auto count = size_t{1};
                while (first + count < missing.size() && missing[first + count] == missing[first] + count)
                {
                    ++count;
                }
                // mapped_ tracks every mapping, so the CPU maps these directly.
                this->cpu_->map_memory(missing[first] * page_size, count * page_size, memory_permission::all);
                first += count;
            }
            if (!missing.empty())
            {
                std::vector<uint64_t> merged{};
                merged.reserve(this->mapped_.size() + missing.size());
                std::ranges::merge(this->mapped_, missing, std::back_inserter(merged));
                this->mapped_ = std::move(merged);
            }
        }
    };

    namespace
    {
        // The index of the latest register snapshot at or before `position`.
        size_t snapshot_index_at(const trace& recorded, const std::span<const register_snapshot_entry> snapshots, const uint64_t position)
        {
            if (position > recorded.metadata().instruction_count)
            {
                throw std::out_of_range("TTD position is beyond end of trace");
            }
            if (snapshots.empty())
            {
                throw std::runtime_error("This TTD trace has no register snapshots");
            }
            const auto next = std::ranges::upper_bound(snapshots, position, {}, &register_snapshot_entry::step);
            if (next == snapshots.begin())
            {
                throw std::out_of_range("No TTD register snapshot at or before this position");
            }
            return static_cast<size_t>(next - snapshots.begin() - 1);
        }

        // The registers after each count of instructions in `stops` (ascending) after register snapshot `index`, running
        // that snapshot's interval once, to position `last`, the last stop.
        std::vector<std::vector<std::byte>> replay_snapshot_interval(trace& recorded, const size_t index,
                                                                     const std::span<const uint64_t> stops, const uint64_t last)
        {
            const auto& snapshot = recorded.register_snapshots()[index];
            const auto registers = recorded.snapshot_registers(index);
            if (last == snapshot.step)
            {
                return std::vector<std::vector<std::byte>>(stops.size(), registers);
            }

            // The events of the instructions after the snapshot, up to and including instruction `last`, and the
            // instruction after it, which the CPU decodes before it stops.
            std::vector<access_event> events{};
            std::optional<access_event> following{};
            event_reader reader(recorded, snapshot.event_number);
            while (const auto event = reader.next())
            {
                if (event->kind == access_kind::execute && event->step > last)
                {
                    following = event;
                    break;
                }
                if (event->kind == access_kind::host_write || event->size > inline_data_limit)
                {
                    throw std::runtime_error("TTD register snapshot interval contains a host write");
                }
                events.push_back(*event);
            }

            auto& engine = recorded.view_engine_slot();
            if (!engine)
            {
                engine = std::make_shared<view_engine>();
            }
            const auto reused = engine->used();
            try
            {
                return engine->replay(events, following, registers, stops, last);
            }
            catch (const divergence_error&)
            {
                // Code an engine translated in earlier replays can make the backend take a store for self-modifying code
                // and rerun the instruction without reporting its stores again. A fresh engine settles whether the replay
                // really diverges.
                if (!reused)
                {
                    throw;
                }
                engine = std::make_shared<view_engine>();
                return engine->replay(events, following, registers, stops, last);
            }
        }
    }

    namespace
    {
        uint64_t next_cpu_view_id()
        {
            static std::atomic<uint64_t> next_id{1};
            return next_id.fetch_add(1, std::memory_order_relaxed);
        }

        // The CPU of this thread that read_register decodes views on, holding the registers of view `id`.
        x86_64_emulator& decoding_cpu(const uint64_t id, const std::vector<std::byte>& registers)
        {
            thread_local std::unique_ptr<x86_64_emulator> cpu{};
            thread_local uint64_t loaded{};
            if (!cpu)
            {
                cpu = create_replay_cpu();
            }
            if (loaded != id)
            {
                loaded = 0;
                restore_snapshot_registers(*cpu, registers);
                loaded = id;
            }
            return *cpu;
        }
    }

    cpu_view::cpu_view(trace& recorded, const uint64_t position)
        : position_(position),
          id_(next_cpu_view_id())
    {
        *this = std::move(cpu_views_at(recorded, std::span{&position, 1}).front());
    }

    cpu_view::cpu_view(const uint64_t position, const uint64_t replayed_instructions, std::vector<std::byte> registers)
        : registers_(std::move(registers)),
          position_(position),
          replayed_instructions_(replayed_instructions),
          id_(next_cpu_view_id())
    {
    }

    uint64_t cpu_view::read_register(const x86_register reg) const
    {
        uint64_t value{};
        this->read_register(reg, &value, sizeof(value));
        return value;
    }

    size_t cpu_view::read_register(const x86_register reg, void* value, const size_t size) const
    {
        auto& cpu = this->cpu_ ? *this->cpu_ : decoding_cpu(this->id_, this->registers_);
        return cpu.read_register(reg, value, size);
    }

    x86_64_emulator& cpu_view::cpu()
    {
        if (!this->cpu_)
        {
            this->cpu_ = cpu_with_registers(this->registers_);
        }
        return *this->cpu_;
    }

    std::vector<cpu_view> cpu_views_at(trace& recorded, const std::span<const uint64_t> positions)
    {
        return recorded.with_events([&](trace& events) { return cpu_view::replay_cpu_views(events, positions); });
    }

    std::vector<cpu_view> cpu_view::replay_cpu_views(trace& recorded, const std::span<const uint64_t> positions)
    {
        recorded.require_registers(positions);
        const auto snapshots = recorded.register_snapshots();
        std::vector<size_t> order(positions.size());
        std::iota(order.begin(), order.end(), size_t{0});
        std::ranges::stable_sort(order, {}, [&](const size_t i) { return positions[i]; });

        std::vector<std::optional<cpu_view>> views(positions.size());
        for (size_t first = 0; first < order.size();)
        {
            const auto index = snapshot_index_at(recorded, snapshots, positions[order[first]]);
            const auto step = snapshots[index].step;
            auto last = first + 1;
            while (last < order.size() && snapshot_index_at(recorded, snapshots, positions[order[last]]) == index)
            {
                ++last;
            }

            std::vector<uint64_t> stops{};
            stops.reserve(last - first);
            for (auto k = first; k < last; ++k)
            {
                stops.push_back(positions[order[k]] - step);
            }
            auto registers = replay_snapshot_interval(recorded, index, stops, positions[order[last - 1]]);
            for (auto k = first; k < last; ++k)
            {
                views[order[k]].emplace(positions[order[k]], stops[k - first], std::move(registers[k - first]));
            }
            first = last;
        }

        std::vector<cpu_view> result{};
        result.reserve(views.size());
        for (auto& view : views)
        {
            result.push_back(std::move(*view));
        }
        return result;
    }
}
