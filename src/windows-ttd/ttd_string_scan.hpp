#pragma once

#include <cstdint>
#include <filesystem>
#include <map>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include <arch_emulator.hpp>

#include "ttd_replay_observer.hpp"

namespace sogen::ttd
{
    struct recovered_string
    {
        uint64_t address{};
        uint64_t step{};
        std::string encoding{};
        std::string value{};
    };

    class string_scanner final : public replay_observer
    {
      public:
        explicit string_scanner(x86_64_emulator& cpu, size_t minimum_length = 6);
        // `committed` has the address and size of each committed range at position `step`.
        void scan_initial_memory(std::span<const std::pair<uint64_t, uint64_t>> committed, uint64_t step);
        void on_execute(const access_event& event) override;
        void on_write(const access_event& event, uint64_t number) override;

        void on_end(uint64_t step) override;

        void on_mapping_change(uint64_t /*address*/, uint64_t /*size*/) override
        {
        }

        void save(const std::filesystem::path& path) const;
        // Ordered by address.
        std::vector<recovered_string> results() const;
        size_t count() const;

      private:
        void scan_range(uint64_t address, uint64_t size, uint64_t step);
        void inspect(uint64_t address, const std::vector<uint8_t>& bytes, uint64_t step);
        void add(uint64_t address, uint64_t step, std::string encoding, std::string value);
        void flush_pending(uint64_t step);

        x86_64_emulator& cpu_;
        size_t minimum_length_{};
        std::vector<std::pair<uint64_t, uint64_t>> pending_{};
        std::map<uint64_t, std::vector<recovered_string>> strings_{};
    };
}
