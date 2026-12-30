#pragma once

#include <hook_interface.hpp>
#include <ttd_trace.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>

#include <vector>

namespace sogen::ttd
{
    struct native_replayer_settings
    {
        std::function<uint64_t()> position{};
        std::function<void(const native_replay_effect&)> apply_effect{};
        std::function<void(std::span<const std::byte>)> restore_state{};
    };

    // Consumes the portable POSIX host-input transcript in lockstep with re-executed guest instructions. Every syscall
    // and other host-input boundary must match its recorded kind, call, argument fingerprint, and instruction position.
    class native_replayer
    {
      public:
        native_replayer(const trace& recorded, native_replayer_settings settings);
        native_replayer(const native_replay_inputs& recorded, native_replayer_settings settings);

        instruction_hook_continuation consume(native_replay_input_kind kind, uint64_t call, uint64_t argument);
        void finish() const;

        size_t consumed() const
        {
            return next_;
        }

      private:
        const native_replay_inputs& recorded_;
        native_replayer_settings settings_{};
        size_t next_{};
        std::vector<std::byte> previous_state_{};
        std::vector<std::byte> state_buffer_{};
    };
}
