#pragma once

#include <windows_emulator.hpp>

namespace sogen
{

    namespace snapshot
    {
        // `expected_size` (e.g. the previous state's size) avoids regrowing the buffer while serializing; `storage` is an
        // allocation to reuse.
        std::vector<std::byte> create_emulator_state(const windows_emulator& win_emu, size_t expected_size = 0,
                                                     std::vector<std::byte> storage = {});
        // Also tells where in the state the memory manager's state begins.
        std::vector<std::byte> create_emulator_state(const windows_emulator& win_emu, size_t expected_size, std::vector<std::byte> storage,
                                                     size_t& memory_offset);
        // Also reports the half-open range containing committed-memory contents.
        std::vector<std::byte> create_emulator_state(const windows_emulator& win_emu, size_t expected_size,
                                                     std::vector<std::byte> storage, size_t& memory_offset,
                                                     std::pair<size_t, size_t>& memory_contents_range);
        // Complete emulator control state and memory layout, excluding committed-memory contents.
        std::vector<std::byte> create_emulator_state_without_memory_contents(const windows_emulator& win_emu,
                                                                             size_t expected_size = 0,
                                                                             std::vector<std::byte> storage = {});
        void load_emulator_state(windows_emulator& win_emu, std::span<const std::byte> state);
    }

} // namespace sogen
