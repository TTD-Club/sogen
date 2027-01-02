#include "ttd_playback.hpp"
#include "ttd_instruction_replay.hpp"
#include "ttd_playback_memory.hpp"
#include "ttd_view.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <ranges>
#include <span>
#include <sstream>
#include <stdexcept>
#include <utility>
#include <vector>

namespace sogen::ttd
{
    namespace
    {
        constexpr uint64_t page_size = 0x1000;
        // Address and size.
        using address_range = std::pair<uint64_t, uint64_t>;

        void append_range(std::vector<address_range>& ranges, const address_range& range)
        {
            if (!ranges.empty() && ranges.back().first + ranges.back().second == range.first)
            {
                ranges.back().second += range.second;
                return;
            }
            ranges.push_back(range);
        }

        std::string hex(const uint64_t value)
        {
            std::ostringstream text;
            text << std::hex << value;
            return text.str();
        }
    }

    class playback::engine
    {
      public:
        engine(trace& recorded, const uint64_t position)
            : trace_(recorded),
              cpu_(create_replay_cpu()),
              memory_(*cpu_, recorded.section_views()),
              replayer_(
                  *cpu_, [this](const access_event& event) { return this->accepts_mismatch(event); },
                  [this](const access_event& event, const size_t index) { this->report(event, index); })
        {
            this->install_trap_hooks();
            this->load_checkpoint(recorded.checkpoint_step_for(position));
        }

        uint64_t position() const
        {
            return position_;
        }

        x86_64_emulator& cpu()
        {
            return *cpu_;
        }

        uint64_t unexplained_section_reads() const
        {
            return unexplained_section_reads_;
        }

        uint64_t unexplained_section_bytes() const
        {
            return unexplained_section_bytes_;
        }

        void observe(replay_observer* const observer)
        {
            observer_ = observer;
        }

        std::vector<address_range> private_memory() const
        {
            std::vector<address_range> committed{};
            for (const auto& [address, size, shared_with_host] : memory_.committed_ranges())
            {
                if (!shared_with_host)
                {
                    append_range(committed, {address, size});
                }
            }
            return committed;
        }

        void run_to(const uint64_t position)
        {
            if (position > trace_.metadata().instruction_count)
            {
                throw std::out_of_range("TTD position is beyond end of trace");
            }
            this->run_to_event(trace_.first_event_after(position), position);
        }

        std::optional<std::string> run_to_checkpoint(const uint64_t step)
        {
            const auto boundary = trace_.checkpoint_boundary(step);
            if (!boundary)
            {
                throw std::invalid_argument("No TTD checkpoint at this position");
            }
            limit_ = boundary;
            this->run_to_event(boundary->event_number, step);
            limit_.reset();
            if (trace_.has_checkpoint_section_memory())
            {
                this->take_sections_of_checkpoint();
            }

            const auto checkpoint = trace_.checkpoint_pages_for_step(step);
            if (auto difference = this->memory_difference(*checkpoint))
            {
                return difference;
            }
            return this->has_registers_of(*checkpoint) ? std::nullopt : std::optional<std::string>("registers");
        }

      private:
        trace& trace_;
        std::unique_ptr<x86_64_emulator> cpu_;
        playback_memory memory_;
        instruction_replayer replayer_;
        replay_observer* observer_{};
        // The number of the first event the replayer runs.
        uint64_t replayed_from_{};
        uint64_t position_{};
        // The first event that has not happened yet.
        uint64_t next_event_{};
        size_t next_snapshot_{};
        size_t next_region_{};
        size_t next_mapping_change_{};
        size_t next_view_{};
        std::vector<const section_view*> mapped_views_{};
        // Whether the CPU holds the registers of the position.
        bool registers_known_{true};
        uint64_t unexplained_section_reads_{};
        uint64_t unexplained_section_bytes_{};
        // The checkpoint to stop at: the host can change more before the next event.
        std::optional<checkpoint_state_boundary> limit_{};
        std::unique_ptr<x86_64_emulator> comparison_cpu_{};

        void install_trap_hooks()
        {
            auto& cpu = *cpu_;
            const auto trap = [this](cpu_interface&, uint64_t) {
                replayer_.trap();
                return instruction_hook_continuation::skip_instruction;
            };
            cpu.hook_instruction(x86_hookable_instructions::syscall, trap);
            cpu.hook_instruction(x86_hookable_instructions::invalid, trap);
            cpu.hook_interrupt([this](cpu_interface&, int) { replayer_.trap(); });
            cpu.hook_memory_violation([this](cpu_interface&, uint64_t, size_t, memory_operation, memory_violation_type) {
                replayer_.trap();
                return memory_violation_continuation::restart;
            });
        }

        void load_checkpoint(const uint64_t step)
        {
            const auto pages = trace_.checkpoint_pages_for_step(step);
            const auto boundary = trace_.checkpoint_boundary(step);
            if (!pages || !boundary)
            {
                throw std::runtime_error("This TTD trace has no page checkpoints to play back from");
            }
            const auto& regions = trace_.memory_regions().regions;
            for (; next_region_ < boundary->memory_region_count; ++next_region_)
            {
                memory_.change_region(regions[next_region_]);
            }
            next_mapping_change_ = static_cast<size_t>(boundary->mapping_change_count);
            const auto views = trace_.section_views();
            for (; next_view_ < views.size() && views[next_view_].step <= step; ++next_view_)
            {
                if (views[next_view_].unmap_step > step)
                {
                    memory_.map_view(views[next_view_]);
                    mapped_views_.push_back(&views[next_view_]);
                }
            }
            memory_.apply_changes();

            if (trace_.has_checkpoint_section_memory())
            {
                this->load_sections(step);
            }
            for (const auto& [address, size, shared_with_host] : memory_.committed_ranges())
            {
                if (shared_with_host)
                {
                    if (trace_.has_checkpoint_section_memory() && memory_.is_section_view(address))
                    {
                        continue;
                    }
                    // The checkpoint does not have this memory. What no access shows stays zero.
                    std::vector<uint8_t> contents{};
                    contents.reserve(static_cast<size_t>(size));
                    for (const auto value : trace_.memory_at(step, address, size))
                    {
                        contents.push_back(value.value_or(0));
                    }
                    cpu_->write_memory(address, contents.data(), contents.size());
                    continue;
                }
                for (auto page = address; page < address + size; page += page_size)
                {
                    if (const auto contents = pages->page(page); contents && *contents)
                    {
                        cpu_->write_memory(page, *contents, page_size);
                    }
                }
            }

            restore_snapshot_registers(*cpu_, cpu_view(trace_, step).registers());
            position_ = step;
            next_event_ = boundary->event_number;
            const auto snapshots = trace_.register_snapshots();
            next_snapshot_ = static_cast<size_t>(
                std::ranges::lower_bound(snapshots, next_event_, {}, &register_snapshot_entry::event_number) - snapshots.begin());
        }

        void load_sections(const uint64_t step)
        {
            for (auto& [storage, memory] : memory_.sections())
            {
                if (const auto contents = trace_.section_memory_at(step, storage, 0, memory.size()))
                {
                    std::ranges::transform(*contents, memory.data(), [](const std::optional<uint8_t> value) { return value.value_or(0); });
                }
            }
        }

        void run_to_event(const uint64_t target, const uint64_t position)
        {
            if (position < position_ || target < next_event_)
            {
                throw std::invalid_argument("A TTD playback only runs forward");
            }
            const auto snapshots = trace_.register_snapshots();
            while (next_snapshot_ < snapshots.size() && snapshots[next_snapshot_].event_number <= target)
            {
                this->play(snapshots[next_snapshot_].event_number, next_snapshot_);
                ++next_snapshot_;
            }
            if (next_event_ < target)
            {
                this->play(target, std::nullopt);
            }
            position_ = position;
        }

        // Plays the events before `end`, where `snapshot` was taken.
        void play(const uint64_t end, const std::optional<size_t> snapshot)
        {
            std::vector<access_event> events{};
            std::optional<access_event> following{};
            event_reader reader(trace_, next_event_);
            while (auto event = reader.next())
            {
                if (reader.last_number() >= end)
                {
                    following = event;
                    break;
                }
                events.push_back(*event);
            }

            const auto first = next_event_;
            size_t applied = 0;
            const auto apply_until = [&](const size_t stop) {
                for (; applied < stop; ++applied)
                {
                    this->apply_changes(first + applied);
                    if (events[applied].kind == access_kind::host_write)
                    {
                        this->write(events[applied]);
                    }
                }
            };

            const auto first_instruction =
                static_cast<size_t>(std::ranges::find(events, access_kind::execute, &access_event::kind) - events.begin());
            apply_until(first_instruction);
            if (first_instruction < events.size())
            {
                this->apply_changes(first + first_instruction);
                const auto guest = std::span(events).subspan(first_instruction);
                const auto guest_size =
                    static_cast<size_t>(std::ranges::find(guest, access_kind::host_write, &access_event::kind) - guest.begin());
                const auto rest = guest.subspan(guest_size);
                if (std::ranges::find(rest, access_kind::execute, &access_event::kind) != rest.end())
                {
                    throw std::runtime_error("TTD trace has an instruction after host writes without a register snapshot at event " +
                                             std::to_string(first));
                }
                // Another thread's instruction says nothing about where this one leaves the CPU.
                const auto continues =
                    rest.empty() && following && trace_.thread_at(following->step) == trace_.thread_at(events.back().step);
                replayed_from_ = first + first_instruction;
                this->run(guest.first(guest_size), continues ? following : std::nullopt);
                applied = first_instruction + guest_size;
            }
            apply_until(events.size());
            this->apply_changes(end);

            if (snapshot)
            {
                restore_snapshot_registers(*cpu_, trace_.snapshot_registers(*snapshot));
                registers_known_ = true;
            }
            next_event_ = end;
        }

        void run(const std::span<const access_event> events, const std::optional<access_event>& following)
        {
            replayer_.begin(events, {}, following, events.back().step);
            replayer_.run_to_instruction(replayer_.instruction_count());
            registers_known_ = !replayer_.trapped();
        }

        void report(const access_event& event, const size_t index)
        {
            if (!observer_)
            {
                return;
            }
            if (event.kind == access_kind::execute)
            {
                observer_->on_execute(event);
                return;
            }
            observer_->on_write(event, replayed_from_ + index);
        }

        bool accepts_mismatch(const access_event& event)
        {
            if (!memory_.is_shared_with_host(event.address))
            {
                return false;
            }
            unexplained_section_reads_ += memory_.is_section_view(event.address) ? 1 : 0;
            return true;
        }

        void write(const access_event& event)
        {
            if (event.size <= inline_data_limit)
            {
                cpu_->write_memory(event.address, event.payload.data(), static_cast<size_t>(event.size));
                return;
            }
            const auto bytes = trace_.access_data(event);
            cpu_->write_memory(event.address, bytes.data(), bytes.size());
        }

        // The changes to the memory map made before event `number`.
        void apply_changes(const uint64_t number)
        {
            const auto changes = trace_.mapping_changes();
            const auto views = trace_.section_views();
            const auto& regions = trace_.memory_regions().regions;
            const auto change_end = limit_ ? static_cast<size_t>(limit_->mapping_change_count) : changes.size();
            const auto region_end = limit_ ? static_cast<size_t>(limit_->memory_region_count) : regions.size();
            bool changed = false;
            for (; next_mapping_change_ < change_end && changes[next_mapping_change_].event_number <= number; ++next_mapping_change_)
            {
                const auto& change = changes[next_mapping_change_];
                memory_.discard_contents(change);
                if (observer_)
                {
                    observer_->on_mapping_change(change.address, change.size);
                }
                changed = true;
            }
            for (; next_region_ < region_end && regions[next_region_].event_number <= number; ++next_region_)
            {
                memory_.change_region(regions[next_region_]);
                changed = true;
            }
            const auto unmapped =
                std::ranges::stable_partition(mapped_views_, [&](const section_view* view) { return view->unmap_event_number > number; });
            for (const auto* view : unmapped)
            {
                memory_.unmap_view(*view);
            }
            mapped_views_.erase(unmapped.begin(), unmapped.end());
            for (; next_view_ < views.size() && views[next_view_].event_number <= number; ++next_view_)
            {
                if (views[next_view_].unmap_event_number > number)
                {
                    memory_.map_view(views[next_view_]);
                    mapped_views_.push_back(&views[next_view_]);
                    changed = true;
                }
            }
            if (changed)
            {
                memory_.apply_changes();
            }
        }

        // The backend can keep the same flags inside or outside the flags register.
        std::vector<std::byte> with_flags_in_register(const std::vector<std::byte>& registers)
        {
            if (!comparison_cpu_)
            {
                comparison_cpu_ = create_replay_cpu();
            }
            restore_snapshot_registers(*comparison_cpu_, registers);
            return comparison_cpu_->save_registers();
        }

        std::optional<std::string> memory_difference(const checkpoint_pages& expected)
        {
            const auto committed = this->private_memory();
            std::vector<address_range> recorded_ranges{};
            for (const auto& range : expected.committed_ranges())
            {
                append_range(recorded_ranges, range);
            }
            if (const auto [played, recorded] = std::ranges::mismatch(committed, recorded_ranges);
                played != committed.end() || recorded != recorded_ranges.end())
            {
                return "committed memory at " + hex(played != committed.end() ? played->first : recorded->first);
            }

            static constexpr std::array<std::byte, page_size> zeros{};
            std::array<std::byte, page_size> observed{};
            for (const auto& [address, size] : committed)
            {
                for (auto page = address; page < address + size; page += page_size)
                {
                    const auto* const contents = expected.page(page).value();
                    const auto recorded = std::span<const std::byte, page_size>(contents ? contents : zeros.data(), page_size);
                    cpu_->read_memory(page, observed.data(), observed.size());
                    if (memcmp(observed.data(), recorded.data(), page_size) != 0)
                    {
                        const auto offset = std::ranges::mismatch(observed, recorded).in1 - observed.begin();
                        return "memory at " + hex(page + static_cast<uint64_t>(offset));
                    }
                }
            }
            return std::nullopt;
        }

        // Another process can change shared memory, which the trace has no events for.
        void take_sections_of_checkpoint()
        {
            for (auto& [storage, memory] : memory_.sections())
            {
                const auto recorded = trace_.section_memory_at(position_, storage, 0, memory.size());
                for (size_t offset = 0; recorded && offset < memory.size(); ++offset)
                {
                    if (const auto value = (*recorded)[offset]; value && *value != memory.data()[offset])
                    {
                        memory.data()[offset] = *value;
                        ++unexplained_section_bytes_;
                    }
                }
            }
        }

        bool has_registers_of(const checkpoint_pages& expected)
        {
            // The registers a system call left are only recorded once the host is done, and a thread switch right after the
            // checkpoint already gave the CPU the next thread's.
            if (!registers_known_ || trace_.thread_at(position_) != trace_.thread_at(position_ + 1))
            {
                return true;
            }
            const auto played = cpu_->save_registers();
            const auto state = expected.objects_through_registers();
            if (state.size() < played.size())
            {
                throw std::runtime_error("TTD checkpoint has no registers");
            }
            const auto recorded = state.last(played.size());
            return this->with_flags_in_register(played) == this->with_flags_in_register({recorded.begin(), recorded.end()});
        }
    };

    bool playback::supports(const trace& recorded)
    {
        return !recorded.light() && !recorded.register_snapshots().empty() && recorded.has_memory_regions() &&
               recorded.has_mapping_changes() && recorded.has_section_views();
    }

    playback::playback(trace& recorded, const uint64_t position)
    {
        if (!supports(recorded))
        {
            throw std::runtime_error("This TTD trace does not hold what a playback needs (a full recording does)");
        }
        engine_ = std::make_unique<engine>(recorded, position);
        engine_->run_to(position);
    }

    playback::~playback() = default;

    uint64_t playback::position() const
    {
        return engine_->position();
    }

    void playback::observe(replay_observer* const observer)
    {
        engine_->observe(observer);
    }

    std::vector<std::pair<uint64_t, uint64_t>> playback::private_memory() const
    {
        return engine_->private_memory();
    }

    uint64_t playback::unexplained_section_reads() const
    {
        return engine_->unexplained_section_reads();
    }

    uint64_t playback::unexplained_section_bytes() const
    {
        return engine_->unexplained_section_bytes();
    }

    void playback::run_to(const uint64_t position)
    {
        engine_->run_to(position);
    }

    std::optional<std::string> playback::run_to_checkpoint(const uint64_t step)
    {
        return engine_->run_to_checkpoint(step);
    }

    x86_64_emulator& playback::cpu()
    {
        return engine_->cpu();
    }
}
