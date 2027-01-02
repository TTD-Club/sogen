#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <unordered_map>
#include <vector>

#include <arch_emulator.hpp>

#include "ttd_replay_observer.hpp"

namespace sogen::ttd
{
    // Finds the first written-then-executed instruction of each wave of code writes, at most 256.
    class replay_selfmod_scanner final : public replay_observer
    {
      public:
        // Captures `capture_size` bytes at `capture_address` when wave `capture_wave` runs, if not zero.
        replay_selfmod_scanner(x86_64_emulator& cpu, trace& recorded, uint64_t capture_address = 0, size_t capture_size = 0,
                               size_t capture_wave = 1);

        void on_execute(const access_event& event) override;
        void on_write(const access_event& event, uint64_t number) override;
        void on_mapping_change(uint64_t address, uint64_t size) override;

        void on_end(uint64_t /*step*/) override
        {
        }

        const std::vector<self_modifying_hit>& hits() const
        {
            return hits_;
        }

        const std::vector<uint8_t>& captured_memory() const
        {
            return captured_memory_;
        }

        uint64_t missing_capture_pages() const
        {
            return missing_capture_pages_;
        }

        uint64_t verified_writes() const
        {
            return verified_writes_;
        }

      private:
        struct written_page
        {
            std::array<uint64_t, 64> bytes{};
            uint64_t first_number{};
        };

        x86_64_emulator& cpu_;
        trace& recorded_;
        std::unordered_map<uint64_t, written_page> writers_{};
        std::unordered_map<uint64_t, uint64_t> page_latest_write_{};
        std::vector<self_modifying_hit> hits_{};
        std::unordered_map<uint64_t, uint64_t> reported_page_writes_{};
        uint64_t verified_writes_{};
        uint64_t last_write_number_{};
        uint64_t capture_address_{};
        size_t capture_size_{};
        size_t capture_wave_{1};
        std::vector<uint8_t> captured_memory_{};
        uint64_t missing_capture_pages_{};

        void capture();
    };
}
