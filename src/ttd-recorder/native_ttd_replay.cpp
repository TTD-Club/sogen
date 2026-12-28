#include "native_ttd_replay.hpp"
#include <utils/compression.hpp>

#include <sstream>
#include <stdexcept>
#include <utility>

namespace sogen::ttd
{
    namespace
    {
        std::runtime_error divergence(const size_t index, const std::string& detail)
        {
            return std::runtime_error("Native TTD replay diverged at input " + std::to_string(index) + ": " + detail);
        }
    }

    native_replayer::native_replayer(const trace& recorded, native_replayer_settings settings)
        : native_replayer(recorded.recorded_native_inputs(), std::move(settings))
    {
    }

    native_replayer::native_replayer(const native_replay_inputs& recorded, native_replayer_settings settings)
        : recorded_(recorded), settings_(std::move(settings))
    {
        if (!settings_.position || !settings_.apply_effect || !settings_.restore_state)
        {
            throw std::invalid_argument("Native TTD replay needs position, effect, and state adapters");
        }
    }

    instruction_hook_continuation native_replayer::consume(const native_replay_input_kind kind, const uint64_t call,
                                                            const uint64_t argument)
    {
        if (next_ >= recorded_.inputs.size())
        {
            throw divergence(next_, "the guest requested an input after the recording ended");
        }
        const auto& input = recorded_.inputs[next_];
        const auto position = settings_.position();
        if (input.step != position)
        {
            throw divergence(next_, "recorded position " + std::to_string(input.step) + ", replay position " +
                                        std::to_string(position));
        }
        if (input.kind != kind || input.call != call || input.argument != argument)
        {
            std::ostringstream message{};
            message << "recorded kind/call/argument " << static_cast<unsigned>(input.kind) << "/" << input.call << "/0x"
                    << std::hex << input.argument << ", replay requested " << static_cast<unsigned>(kind) << "/" << std::dec << call
                    << "/0x" << std::hex << argument;
            throw divergence(next_, message.str());
        }
        for (size_t effect_index = 0; effect_index < input.effects.size(); ++effect_index)
        {
            try
            {
                settings_.apply_effect(input.effects[effect_index]);
            }
            catch (const std::exception& error)
            {
                throw divergence(next_, "effect " + std::to_string(effect_index) + " failed: " + error.what());
            }
        }
        if (recorded_.delta_states)
        {
            if (!utils::compression::zstd::decompress_with_reference(input.state, previous_state_, state_buffer_))
            {
                throw divergence(next_, "recorded state delta is invalid");
            }
            settings_.restore_state(state_buffer_);
            previous_state_.swap(state_buffer_);
        }
        else
        {
            settings_.restore_state(input.state);
        }
        ++next_;
        if (input.continuation > static_cast<uint8_t>(instruction_hook_continuation::finalized_instruction_pointer))
        {
            throw divergence(next_ - 1, "invalid instruction continuation");
        }
        return static_cast<instruction_hook_continuation>(input.continuation);
    }

    void native_replayer::finish() const
    {
        if (next_ != recorded_.inputs.size())
        {
            throw divergence(next_, std::to_string(recorded_.inputs.size() - next_) + " recorded inputs were not consumed");
        }
    }
}
