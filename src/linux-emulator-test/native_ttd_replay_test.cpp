#include <gtest/gtest.h>

#include <native_ttd_replay.hpp>
#include <ttd_chunk.hpp>
#include <utils/compression.hpp>
#include <backend_selection.hpp>
#include <linux_emulator.hpp>
#include <native_ttd_input_hooks.hpp>

#include <algorithm>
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

        EXPECT_EQ(replay.consume(native_replay_input_kind::syscall, 9, 11), instruction_hook_continuation::skip_instruction);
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

    TEST(NativeTtdReplayTest, NetworkInputHasherIncludesPointedToMemory)
    {
        auto backend = create_x86_64_emulator();
        linux_emulator emu{std::move(backend), {}};
        ASSERT_TRUE(emu.memory.allocate_memory(0x1000, 0x1000, memory_permission::read_write));
        const std::array initial{std::byte{0x12}, std::byte{0x34}, std::byte{0x56}};
        emu.memory.write_memory(0x1100, initial.data(), initial.size());
        emu.emu().reg(x86_register::rip, uint64_t{0x2000});
        emu.emu().reg(x86_register::rsi, uint64_t{0x1100});
        emu.emu().reg(x86_register::rdx, static_cast<uint64_t>(initial.size()));

        native_input_hasher before{emu.emu(), 44};
        before.add_memory(0x1100, initial.size());
        const auto original = before.value();

        const std::byte mutation{0x78};
        emu.memory.write_memory(0x1101, &mutation, sizeof(mutation));
        native_input_hasher after{emu.emu(), 44};
        after.add_memory(0x1100, initial.size());

        EXPECT_NE(original, after.value());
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

    TEST(NativeTtdReplayTest, DeltaStatesRemainCompressedUntilReplay)
    {
        std::vector<std::byte> first(1U << 20U, std::byte{0x2A});
        auto second = first;
        second[0x80000] = std::byte{0x7B};
        const auto first_delta = utils::compression::zstd::compress_with_reference(first, {});
        const auto second_delta = utils::compression::zstd::compress_with_reference(second, first);
        ASSERT_FALSE(first_delta.empty());
        ASSERT_FALSE(second_delta.empty());

        native_replay_inputs recorded{
            .inputs =
                {
                    {.step = 3, .kind = native_replay_input_kind::syscall, .call = 1, .argument = 2, .state = first_delta},
                    {.step = 4, .kind = native_replay_input_kind::syscall, .call = 3, .argument = 4, .state = second_delta},
                },
            .delta_states = true,
        };
        const auto encoded = encode_native_replay_delta_inputs(recorded);
        EXPECT_LT(encoded.size(), first.size() / 4);
        const auto decoded = decode_native_replay_delta_inputs(encoded);
        ASSERT_TRUE(decoded.delta_states);
        ASSERT_EQ(2U, decoded.inputs.size());
        EXPECT_LT(decoded.inputs[0].state.size() + decoded.inputs[1].state.size(), first.size() / 4);

        uint64_t position{3};
        size_t restored{};
        native_replayer replay{
            decoded,
            {.position = [&position] { return position; },
             .apply_effect = [](const native_replay_effect&) {},
             .restore_state =
                 [&](const std::span<const std::byte> state) {
                     EXPECT_TRUE(std::ranges::equal(state, restored++ == 0 ? std::span<const std::byte>{first}
                                                                           : std::span<const std::byte>{second}));
                 }},
        };
        EXPECT_EQ(instruction_hook_continuation::run_instruction, replay.consume(native_replay_input_kind::syscall, 1, 2));
        position = 4;
        EXPECT_EQ(instruction_hook_continuation::run_instruction, replay.consume(native_replay_input_kind::syscall, 3, 4));
        EXPECT_NO_THROW(replay.finish());
        EXPECT_EQ(2U, restored);
    }

    TEST(NativeTtdReplayTest, ExternalWriteProvenanceKeepsExactEventNumbers)
    {
        const external_write_events expected{.events = {0, 7, 19, 20}};
        const auto encoded = encode_external_write_events(expected);
        const auto decoded = decode_external_write_events(encoded);
        EXPECT_EQ(expected.events, decoded.events);
    }

    TEST(NativeTtdReplayTest, WindowsReplayInputsKeepExactProcessManagerBoundaries)
    {
        const windows_replay_inputs expected{
            .checkpoints = {{.external_state_count = 0, .thread_id_count = 0}, {.external_state_count = 2, .thread_id_count = 1}},
            .external_states = {{.mapping_change_count = 3, .memory_region_count = 5},
                                {.mapping_change_count = 4, .memory_region_count = 7}},
            .thread_ids = {{.step = 11, .event_number = 19, .id = 0x200C}},
        };
        const auto decoded = decode_windows_replay_inputs(encode_windows_replay_inputs(expected));
        ASSERT_EQ(expected.checkpoints.size(), decoded.checkpoints.size());
        ASSERT_EQ(expected.external_states.size(), decoded.external_states.size());
        ASSERT_EQ(expected.thread_ids.size(), decoded.thread_ids.size());
        EXPECT_EQ(expected.checkpoints[1].external_state_count, decoded.checkpoints[1].external_state_count);
        EXPECT_EQ(expected.checkpoints[1].thread_id_count, decoded.checkpoints[1].thread_id_count);
        EXPECT_EQ(expected.external_states[1].mapping_change_count, decoded.external_states[1].mapping_change_count);
        EXPECT_EQ(expected.external_states[1].memory_region_count, decoded.external_states[1].memory_region_count);
        EXPECT_EQ(expected.thread_ids[0].step, decoded.thread_ids[0].step);
        EXPECT_EQ(expected.thread_ids[0].event_number, decoded.thread_ids[0].event_number);
        EXPECT_EQ(expected.thread_ids[0].id, decoded.thread_ids[0].id);
    }
}
