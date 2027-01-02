#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <memory>

#include <arch_emulator.hpp>

namespace sogen::ttd
{
    // Runs the guest to positions of a trace that has no events of its instructions. The CPU's registers and memory are up to
    // the caller.
    class counted_guest
    {
      public:
        // Called before each instruction while watching, at the instruction's position.
        using instruction_handler = std::function<void(uint64_t address, size_t size)>;

        counted_guest(x86_64_emulator& cpu, instruction_handler on_instruction);

        counted_guest(const counted_guest&) = delete;
        counted_guest& operator=(const counted_guest&) = delete;
        counted_guest(counted_guest&&) = delete;
        counted_guest& operator=(counted_guest&&) = delete;
        ~counted_guest() = default;

        void set_position(uint64_t position);
        // Counts the instruction running now.
        uint64_t position() const;
        void watch_instructions(bool enabled);

        // Throws divergence_error if the guest enters the host (a system call, a fault) before the instruction at `position`.
        void run_to(uint64_t position);

        // For hooks: the running instruction ended in the host.
        void trap();

        // Whether the last instruction ended in the host.
        bool trapped() const
        {
            return trapped_;
        }

      private:
        x86_64_emulator& cpu_;
        instruction_handler on_instruction_{};
        std::unique_ptr<instruction_counter> counter_{};
        mutable uint64_t position_{};
        mutable uint64_t previous_ip_{};
        mutable uint64_t current_ip_{};
        uint64_t target_{std::numeric_limits<uint64_t>::max()};
        bool trapped_{};

        void count() const;
        void set_budget();
        void report(uint64_t address, size_t size);
    };
}
