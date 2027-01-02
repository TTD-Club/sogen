#pragma once

#include <arch_emulator.hpp>

#include "ttd_replay_observer.hpp"

#include <filesystem>
#include <map>
#include <span>
#include <string>
#include <vector>

namespace sogen::ttd
{
    struct recovered_buffer
    {
        uint64_t address{};
        uint64_t size{};
        uint64_t first_step{};
        uint64_t last_step{};
        uint64_t writer_ip{};
        uint64_t writes{};
        std::string kind{};
        std::string preview{};
        std::vector<uint8_t> data{};
    };

    class buffer_scanner final : public replay_observer
    {
      public:
        buffer_scanner(x86_64_emulator& cpu, trace& recorded);

        void on_execute(const access_event& event) override;
        void on_write(const access_event& event, uint64_t number) override;
        void on_mapping_change(uint64_t address, uint64_t size) override;
        void on_end(uint64_t step) override;
        void save(const std::filesystem::path& path) const;

        size_t count() const
        {
            return results_.size();
        }

        const std::vector<recovered_buffer>& results() const
        {
            return results_;
        }

        uint64_t verified_writes() const
        {
            return verified_writes_;
        }

        uint64_t skipped_bytes() const
        {
            return skipped_bytes_;
        }

      private:
        struct pending_write
        {
            uint64_t address{};
            size_t size{};
            uint64_t step{};
            uint64_t ip{};
        };

        struct region
        {
            uint64_t base{};
            std::vector<uint8_t> bytes{};
            std::vector<uint8_t> known{};
            std::vector<uint8_t> executed{};
            uint64_t first_step{};
            uint64_t last_step{};
            uint64_t writer_ip{};
            uint64_t writes{};
        };

        void flush_pending();
        void ingest(const pending_write& write, std::span<const uint8_t> bytes);
        void emit(region&& value);
        void evict_oldest();

        x86_64_emulator& cpu_;
        std::map<uint64_t, region> active_{};
        std::vector<pending_write> pending_{};
        std::vector<recovered_buffer> results_{};
        uint64_t verified_writes_{};
        uint64_t skipped_bytes_{};
        size_t retained_bytes_{};
    };
}
