#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include <arch_emulator.hpp>

#include "ttd_trace.hpp"

namespace sogen::ttd
{
    // The standalone CPU that recorded instructions run on.
    std::unique_ptr<x86_64_emulator> create_replay_cpu();
    // Gives the CPU the registers of a register snapshot.
    void restore_snapshot_registers(x86_64_emulator& cpu, const std::vector<std::byte>& registers);

    // Runs recorded instructions on a CPU and checks each access against its event. The CPU's memory is up to the caller.
    class instruction_replayer
    {
      public:
        // Called for a read where memory holds other bytes than recorded. Returning true gives the read the recorded ones.
        using read_mismatch_handler = std::function<bool(const access_event& event)>;

        // Called once per execute and write event as it happens, with its index in the events.
        using event_handler = std::function<void(const access_event& event, size_t index)>;

        // Without `on_mismatch`, reads are not compared.
        explicit instruction_replayer(x86_64_emulator& cpu, read_mismatch_handler on_mismatch = {}, event_handler on_event = {});

        instruction_replayer(const instruction_replayer&) = delete;
        instruction_replayer& operator=(const instruction_replayer&) = delete;
        instruction_replayer(instruction_replayer&&) = delete;
        instruction_replayer& operator=(instruction_replayer&&) = delete;
        ~instruction_replayer() = default;

        // The guest's events to run, which start with an instruction. The reads marked in `inject`, if given, get their
        // recorded bytes as they happen. `following` is the instruction that runs next, if known. `position` is for messages.
        void begin(std::span<const access_event> events, std::vector<bool> inject, std::optional<access_event> following,
                   uint64_t position);

        // Runs the next instructions, `count` of them since begin. Throws divergence_error if they do something else than
        // recorded.
        void run_to_instruction(size_t count);

        // For hooks: the running instruction ended in the host (a system call, a fault). Only the last one may.
        void trap();

        bool trapped() const
        {
            return trapped_;
        }

        size_t instruction_count() const
        {
            return execute_events_.size();
        }

      private:
        x86_64_emulator& cpu_;
        read_mismatch_handler on_mismatch_{};
        event_handler on_event_{};
        // The first event not reported yet: an instruction that runs again repeats its events.
        size_t unreported_{};
        std::span<const access_event> events_{};
        std::vector<bool> inject_{};
        std::optional<access_event> following_{};
        uint64_t position_{};
        // Per event, how many instructions begin at or after it.
        std::vector<size_t> instructions_from_{};
        std::vector<size_t> execute_events_{};
        size_t cursor_{};
        size_t furthest_{};
        size_t restarts_{};
        // The execute event of the instruction running now.
        std::optional<size_t> running_{};
        bool trapped_{};
        // A read without an event, which only an instruction that faults on it makes: the recording has reads that succeeded.
        std::optional<std::string> unrecorded_read_{};
        std::optional<std::string> divergence_{};

        const access_event* expect(access_kind kind, uint64_t address, size_t size);
        void on_execute(uint64_t address, size_t size);
        void on_read(uint64_t address, size_t size);
        bool holds_recorded_bytes(const access_event& event) const;
        void on_write(uint64_t address, std::span<const std::byte> data);
        void report(size_t index);
        void run(size_t end, const access_event* next);
        [[noreturn]] void throw_divergence() const;
    };
}
