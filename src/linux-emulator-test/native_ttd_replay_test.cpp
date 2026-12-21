#include <gtest/gtest.h>

#include <native_ttd_replay.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace sogen::ttd::test
{
    namespace
    {
        native_replay_inputs one_input()
        {
            return {{native_replay_input{
                .step = 7,
                .kind = native_replay_input_kind::syscall,
                .call = 9,
                .argument = 11,
                .continuation = static_cast<uint8_t>(instruction_hook_continuation::skip_instruction),
                .effects = {{.kind = native_replay_effect_kind::host_write,
                             .address = 0x1000,
                             .size = 2,
                             .data = {std::byte{0x41}, std::byte{0x42}}}},
                .state = {std::byte{0x55}},
            }}};
        }
    }

    TEST(NativeTtdReplayTest, AppliesOrderedEffectsAndState)
    {
        const auto recorded = one_input();
        std::vector<native_replay_effect> effects{};
        std::vector<std::byte> state{};
        native_replayer replay{
            recorded,
            {.position = [] { return uint64_t{7}; },
             .apply_effect = [&effects](const native_replay_effect& effect) { effects.push_back(effect); },
             .restore_state = [&state](const std::span<const std::byte> bytes) { state.assign(bytes.begin(), bytes.end()); }},
        };

        EXPECT_EQ(replay.consume(native_replay_input_kind::syscall, 9, 11),
                  instruction_hook_continuation::skip_instruction);
        EXPECT_NO_THROW(replay.finish());
        ASSERT_EQ(effects.size(), 1);
        EXPECT_EQ(effects.front().address, 0x1000);
        EXPECT_EQ(state, std::vector<std::byte>{std::byte{0x55}});
    }

    TEST(NativeTtdReplayTest, RejectsDivergentInputFingerprint)
    {
        const auto recorded = one_input();
        native_replayer replay{
            recorded,
            {.position = [] { return uint64_t{7}; },
             .apply_effect = [](const native_replay_effect&) {},
             .restore_state = [](std::span<const std::byte>) {}},
        };

        EXPECT_THROW(replay.consume(native_replay_input_kind::syscall, 9, 12), std::runtime_error);
    }

    TEST(NativeTtdReplayTest, AcceptsTraceWithoutHostInputs)
    {
        const native_replay_inputs recorded{};
        native_replayer replay{
            recorded,
            {.position = [] { return uint64_t{0}; },
             .apply_effect = [](const native_replay_effect&) {},
             .restore_state = [](std::span<const std::byte>) {}},
        };

        EXPECT_NO_THROW(replay.finish());
    }
}
