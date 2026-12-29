#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace sogen
{
    struct native_memory_region
    {
        uint64_t address{};
        uint64_t size{};
        uint32_t protection{};
    };

    struct native_memory_artifact_options
    {
        std::filesystem::path output_directory{};
        std::string platform{};
        uint32_t process_id{};
        uint64_t max_dump_bytes{32ULL << 20};
        uint64_t max_process_bytes{256ULL << 20};
        uint64_t max_total_bytes{512ULL << 20};
    };

    class native_memory_artifact_writer
    {
      public:
        using read_callback = std::function<bool(uint64_t address, void* data, size_t size)>;

        native_memory_artifact_writer(native_memory_artifact_options options, read_callback read);

        bool capture_region(const native_memory_region& region, const std::string& trigger, uint64_t position,
                            uint64_t trigger_address, uint64_t trigger_size);
        bool capture_process(std::span<const native_memory_region> regions, const std::string& trigger, uint64_t position);

        uint64_t captured_bytes() const
        {
            return this->captured_bytes_;
        }

        size_t artifact_count() const
        {
            return this->artifact_count_;
        }

      private:
        struct budget_reservation
        {
            std::filesystem::path path{};
            uint64_t size{};
        };

        native_memory_artifact_options options_{};
        read_callback read_{};
        uint64_t captured_bytes_{};
        size_t artifact_count_{};
        size_t next_index_{};
        size_t next_reservation_{};
        std::map<std::pair<uint64_t, uint64_t>, std::filesystem::path> last_region_capture_{};

        uint64_t accounted_bytes_locked() const;
        std::optional<budget_reservation> reserve_bytes(uint64_t requested);
        bool commit_reservation(const budget_reservation& reservation, const std::filesystem::path& destination);
        static void release_reservation(const budget_reservation& reservation);

        static bool same_content(const std::filesystem::path& path, std::span<const std::byte> data);
        static bool write_reservation(const budget_reservation& reservation, std::span<const std::byte> data);
        static bool write_atomic(const std::filesystem::path& path, std::span<const std::byte> data);
        void write_region_metadata(const std::filesystem::path& binary, const native_memory_region& region,
                                   const std::string& trigger, uint64_t position, uint64_t trigger_address,
                                   uint64_t trigger_size, uint64_t original_size) const;
    };
} // namespace sogen
