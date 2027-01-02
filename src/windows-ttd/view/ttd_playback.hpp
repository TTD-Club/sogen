#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <arch_emulator.hpp>

#include "ttd_replay_observer.hpp"
#include "ttd_trace.hpp"

namespace sogen::ttd
{
    // Plays a recording back from the trace alone: the recorded instructions run on a standalone CPU, and everything the
    // host did between them (registers, memory, mappings) comes from the trace. Needs no emulation root, and no system call
    // runs again. Every access of a full recording is checked against it, and the system call arguments of a light one; a
    // difference throws divergence_error.
    class playback
    {
      public:
        // Whether the trace holds all a playback needs: register snapshots and memory tables, which older recordings may
        // lack, and for a light one the clock.
        static bool supports(const trace& recorded);

        // Starts at the last checkpoint at or before `position` and plays up to `position`.
        playback(trace& recorded, uint64_t position);
        ~playback();

        playback(const playback&) = delete;
        playback& operator=(const playback&) = delete;
        playback(playback&&) = delete;
        playback& operator=(playback&&) = delete;

        uint64_t position() const;

        // Shows `observer` what happens from here on, until another call replaces it; nullptr for none.
        void observe(replay_observer* observer);

        // Address and size of the committed memory, without what the host shares with the guest (KUSER_SHARED_DATA, sections).
        std::vector<std::pair<uint64_t, uint64_t>> private_memory() const;

        // How many reads found section memory that nothing in the trace changed, as another process can. They got the recorded
        // bytes.
        uint64_t unexplained_section_reads() const;

        // How many bytes of section memory run_to_checkpoint found changed the same way. It takes them from the checkpoint.
        uint64_t unexplained_section_bytes() const;

        // Plays forward to a later position. The guest then is as before its next instruction.
        void run_to(uint64_t position);

        // Plays forward to a checkpoint and compares registers and memory with it. Returns what differs, if
        // anything, except for section memory.
        std::optional<std::string> run_to_checkpoint(uint64_t step);

        // The guest at the position, for reading its registers and memory.
        x86_64_emulator& cpu();

      private:
        class engine;
        std::unique_ptr<engine> engine_;
    };
}
