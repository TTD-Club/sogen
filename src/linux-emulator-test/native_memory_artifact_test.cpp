#include <native_memory_artifact.hpp>

#include <gtest/gtest.h>

#include <array>
#include <barrier>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <future>
#include <string>

namespace sogen::test
{
    namespace
    {
        class temporary_directory
        {
          public:
            temporary_directory()
            {
                const auto nonce = std::chrono::steady_clock::now().time_since_epoch().count();
                path_ = std::filesystem::temp_directory_path() / ("sogen-memory-budget-" + std::to_string(nonce));
                std::filesystem::create_directories(path_);
            }

            ~temporary_directory()
            {
                std::error_code ignored{};
                std::filesystem::remove_all(path_, ignored);
            }

            const std::filesystem::path& path() const
            {
                return path_;
            }

          private:
            std::filesystem::path path_{};
        };
    } // namespace

    TEST(NativeMemoryArtifactTest, ConcurrentProcessesShareOneAtomicBudget)
    {
        temporary_directory output{};
        std::barrier readers_ready{2};
        const auto make_writer = [&](const uint32_t process_id) {
            return native_memory_artifact_writer(
                {
                    .output_directory = output.path(),
                    .platform = "test",
                    .process_id = process_id,
                    .max_dump_bytes = 8,
                    .max_process_bytes = 8,
                    .max_total_bytes = 12,
                },
                [&readers_ready, process_id](const uint64_t, void* data, const size_t size) {
                    readers_ready.arrive_and_wait();
                    std::memset(data, static_cast<int>(process_id), size);
                    return true;
                });
        };
        auto first = make_writer(10);
        auto second = make_writer(11);
        constexpr std::array regions{native_memory_region{.address = 0x1000, .size = 8, .protection = 5}};

        auto first_capture = std::async(std::launch::async, [&] { return first.capture_process(regions, "test", 1); });
        auto second_capture = std::async(std::launch::async, [&] { return second.capture_process(regions, "test", 1); });
        ASSERT_TRUE(first_capture.get());
        ASSERT_TRUE(second_capture.get());

        const auto first_size = std::filesystem::file_size(output.path() / "memdump_pid10.bin");
        const auto second_size = std::filesystem::file_size(output.path() / "memdump_pid11.bin");
        EXPECT_EQ(first_size + second_size, 12);
        EXPECT_TRUE((first_size == 8 && second_size == 4) || (first_size == 4 && second_size == 8));
        for (const auto& entry : std::filesystem::directory_iterator(output.path()))
        {
            EXPECT_NE(entry.path().extension(), ".reserve");
            EXPECT_NE(entry.path().extension(), ".part");
        }
    }
} // namespace sogen::test
