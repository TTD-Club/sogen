#include "ttd_instruction_replay.hpp"

#if !defined(_M_ARM64)
#include <unicorn_x86_64_emulator.hpp>
#endif

#include <algorithm>
#include <array>
#include <cstring>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace sogen::ttd
{
    namespace
    {
        std::string describe(const std::string_view what, const access_kind kind, const uint64_t address, const size_t size)
        {
            std::ostringstream text;
            text << what << ' ' << access_kind_name(kind) << " address=0x" << std::hex << address << std::dec << " size=" << size;
            return text.str();
        }
    }

    std::unique_ptr<x86_64_emulator> create_replay_cpu()
    {
#if defined(_M_ARM64)
        throw std::runtime_error("Unicorn is not available in this Windows ARM64 build");
#else
        return unicorn::create_x86_64_emulator();
#endif
    }

    void restore_snapshot_registers(x86_64_emulator& cpu, const std::vector<std::byte>& registers)
    {
        cpu.restore_registers(registers);
        // Snapshots are taken while the recording CPU runs, where the backend keeps the arithmetic and direction flags
        // outside the flags register; starting the CPU would rebuild them from the flags register and lose them.
        cpu.reg<uint64_t>(x86_register::rflags, cpu.reg<uint64_t>(x86_register::rflags));
    }

    instruction_replayer::instruction_replayer(x86_64_emulator& cpu, read_mismatch_handler on_mismatch, event_handler on_event)
        : cpu_(cpu),
          on_mismatch_(std::move(on_mismatch)),
          on_event_(std::move(on_event))
    {
        cpu_.hook_memory_execution_metadata(
            [this](cpu_interface&, const uint64_t address, const size_t size) { this->on_execute(address, size); });
        cpu_.hook_memory_read_before(0, UINT64_MAX,
                                     [this](cpu_interface&, const uint64_t address, const size_t size) { this->on_read(address, size); });
        cpu_.hook_memory_write_data(0, UINT64_MAX, [this](cpu_interface&, const uint64_t address, const std::span<const std::byte> data) {
            this->on_write(address, data);
        });
    }

    void instruction_replayer::begin(const std::span<const access_event> events, std::vector<bool> inject,
                                     std::optional<access_event> following, const uint64_t position)
    {
        events_ = events;
        inject_ = std::move(inject);
        following_ = following;
        position_ = position;
        cursor_ = 0;
        furthest_ = 0;
        unreported_ = 0;
        restarts_ = 0;
        running_.reset();
        trapped_ = false;
        unrecorded_read_.reset();
        divergence_.reset();

        instructions_from_.assign(events.size() + 1, 0);
        execute_events_.clear();
        for (auto i = events.size(); i-- > 0;)
        {
            instructions_from_[i] = instructions_from_[i + 1] + (events[i].kind == access_kind::execute ? 1 : 0);
        }
        for (size_t i = 0; i < events.size(); ++i)
        {
            if (events[i].kind == access_kind::execute)
            {
                execute_events_.push_back(i);
            }
        }
    }

    void instruction_replayer::run_to_instruction(const size_t count)
    {
        // The stop comes before the events of instruction `count` + 1, which is `next`.
        const auto inside = count < execute_events_.size();
        const auto end = inside ? execute_events_[count] : events_.size();
        const access_event* next = following_ ? &*following_ : nullptr;
        if (inside)
        {
            next = &events_[end];
        }
        this->run(end, next);

        if (unrecorded_read_ && !trapped_ && !divergence_)
        {
            divergence_ = unrecorded_read_;
        }
        if (divergence_)
        {
            this->throw_divergence();
        }
        // The host can record accesses of its own for an instruction that ends there.
        if (trapped_)
        {
            for (auto index = std::max(cursor_, unreported_); index < end; ++index)
            {
                if (events_[index].kind == access_kind::write)
                {
                    this->report(index);
                }
            }
            return;
        }
        if (cursor_ != end)
        {
            throw divergence_error("TTD replay to position " + std::to_string(position_) + " stopped after " + std::to_string(cursor_) +
                                   " of " + std::to_string(end) + " recorded events");
        }
    }

    void instruction_replayer::run(const size_t end, const access_event* next)
    {
        // The backend's instruction count stops the CPU where its state is complete (a stop from a hook can leave the
        // flags uncomputed). A restarted instruction counts twice, so the rest runs again until every one ran.
        constexpr size_t max_restarts = 64;
        while (!divergence_ && !trapped_ && cursor_ <= end)
        {
            auto remaining = instructions_from_[cursor_] - instructions_from_[end];
            // An instruction abandoned just before the count ran out has to run again.
            if (!remaining && next && running_ && cpu_.read_instruction_pointer() != next->address &&
                cpu_.read_instruction_pointer() == events_[*running_].address)
            {
                cursor_ = *running_;
                remaining = instructions_from_[cursor_] - instructions_from_[end];
            }
            if (!remaining)
            {
                return;
            }
            const auto before = cursor_;
            cpu_.start(remaining);
            if (cursor_ == before)
            {
                return;
            }
            // Translations from earlier replays can make the backend abandon an instruction every time it runs
            // (it takes one of its stores for a change to translated code). That shows as a divergence, which a
            // fresh engine settles (see replay_snapshot_interval).
            if (cursor_ > furthest_)
            {
                furthest_ = cursor_;
                restarts_ = 0;
            }
            else if (++restarts_ > max_restarts)
            {
                divergence_ =
                    describe("TTD replay keeps restarting the instruction at", access_kind::execute, cpu_.read_instruction_pointer(), 0);
            }
        }
    }

    void instruction_replayer::trap()
    {
        if (!running_ || instructions_from_[*running_] != 1)
        {
            if (!divergence_)
            {
                divergence_ = describe("TTD replay left the guest in", access_kind::execute, running_ ? events_[*running_].address : 0, 0);
            }
        }
        trapped_ = true;
        cpu_.stop();
    }

    void instruction_replayer::on_execute(const uint64_t address, const size_t size)
    {
        if (trapped_)
        {
            cpu_.stop();
            return;
        }
        // The backend can abandon an instruction before its effects land and run it again (when a store looks
        // like it could change translated code). Its events then repeat; any difference still shows as a
        // divergence.
        const auto restarted =
            running_ && events_[*running_].address == address &&
            (cursor_ >= events_.size() || events_[cursor_].kind != access_kind::execute || events_[cursor_].address != address);
        if (restarted)
        {
            cursor_ = *running_;
        }
        if (this->expect(access_kind::execute, address, size))
        {
            running_ = cursor_++;
            this->report(*running_);
        }
    }

    void instruction_replayer::report(const size_t index)
    {
        if (index >= unreported_)
        {
            unreported_ = index + 1;
            if (on_event_)
            {
                on_event_(events_[index], index);
            }
        }
    }

    void instruction_replayer::on_read(const uint64_t address, const size_t size)
    {
        if (!divergence_ && !unrecorded_read_ && (cursor_ >= events_.size() || events_[cursor_].kind != access_kind::read))
        {
            unrecorded_read_ = describe("TTD replay produced an unrecorded", access_kind::read, address, size);
            return;
        }
        const auto* event = this->expect(access_kind::read, address, size);
        if (!event)
        {
            return;
        }
        // The read then returns exactly the recorded bytes, so it needs no check afterwards. Memory already holds
        // them unless marked otherwise; writing memory needlessly would make the CPU retranslate
        // code that shares the page.
        if (inject_.empty() ? !this->holds_recorded_bytes(*event) : inject_[cursor_])
        {
            if (inject_.empty() && !on_mismatch_(*event))
            {
                divergence_ = describe("TTD replay diverged from the recording:", event->kind, address, size) + " accessed different data";
                cpu_.stop();
                return;
            }
            cpu_.write_memory(address, event->payload.data(), size);
        }
        ++cursor_;
    }

    bool instruction_replayer::holds_recorded_bytes(const access_event& event) const
    {
        if (!on_mismatch_)
        {
            return true;
        }
        const auto size = static_cast<size_t>(event.size);
        std::array<uint8_t, inline_data_limit> held{};
        return !cpu_.try_read_memory(event.address, held.data(), size) || memcmp(held.data(), event.payload.data(), size) == 0;
    }

    void instruction_replayer::on_write(const uint64_t address, const std::span<const std::byte> data)
    {
        const auto* event = this->expect(access_kind::write, address, data.size());
        if (!event)
        {
            return;
        }
        if (memcmp(data.data(), event->payload.data(), data.size()) != 0)
        {
            divergence_ =
                describe("TTD replay diverged from the recording:", event->kind, event->address, data.size()) + " accessed different data";
            cpu_.stop();
            return;
        }
        this->report(cursor_++);
    }

    const access_event* instruction_replayer::expect(const access_kind kind, const uint64_t address, const size_t size)
    {
        if (divergence_)
        {
            return nullptr;
        }
        if (unrecorded_read_)
        {
            divergence_ = unrecorded_read_;
            cpu_.stop();
            return nullptr;
        }
        if (cursor_ >= events_.size())
        {
            divergence_ = describe("TTD replay produced an unrecorded", kind, address, size);
        }
        else if (const auto& event = events_[cursor_]; event.kind != kind || event.address != address || (size && event.size != size))
        {
            divergence_ = describe("TTD replay diverged from the recording:", kind, address, size) + " where the recording has " +
                          describe("", event.kind, event.address, static_cast<size_t>(event.size));
        }
        else
        {
            return &event;
        }
        cpu_.stop();
        return nullptr;
    }

    void instruction_replayer::throw_divergence() const
    {
        std::string context{};
        for (auto i = cursor_ > 8 ? cursor_ - 8 : 0; i < std::min(cursor_ + 2, events_.size()); ++i)
        {
            context += "\n  " + std::string(i == cursor_ ? "> " : "  ") +
                       describe("", events_[i].kind, events_[i].address, static_cast<size_t>(events_[i].size)) +
                       " step=" + std::to_string(events_[i].step);
        }
        throw divergence_error(*divergence_ + " replaying to position " + std::to_string(position_) + context);
    }
}
