#include <gtest/gtest.h>

#include <utils/background_task.hpp>

#include <atomic>
#include <memory>
#include <stdexcept>
#include <vector>

namespace sogen::test
{
    TEST(BackgroundTaskTest, ReturnsTheResultsOfSeveralTasks)
    {
        std::vector<utils::background_task<int>> tasks{};
        for (int i = 0; i < 16; ++i)
        {
            tasks.emplace_back([i] { return i * i; });
        }
        for (int i = 0; i < 16; ++i)
        {
            EXPECT_EQ(tasks[static_cast<size_t>(i)].get(), i * i);
        }
    }

    TEST(BackgroundTaskTest, ThrowsTheExceptionOfTheTask)
    {
        utils::background_task task{[]() -> int { throw std::invalid_argument("task"); }};
        EXPECT_THROW((void)task.get(), std::invalid_argument);
    }

    TEST(BackgroundTaskTest, WaitsForTheTaskWhenDroppedOrReplaced)
    {
        std::atomic<int> finished{};
        const auto count = [&finished] { return ++finished; };
        {
            const utils::background_task dropped{count};
        }
        EXPECT_EQ(finished, 1);

        utils::background_task task{count};
        task = utils::background_task{[] { return 0; }};
        EXPECT_EQ(finished, 2);
        EXPECT_EQ(task.get(), 0);
    }

    TEST(BackgroundTaskTest, TakesTasksThatOnlyMove)
    {
        utils::background_task task{[value = std::make_unique<int>(7)] { return *value; }};
        EXPECT_EQ(task.get(), 7);
    }
} // namespace sogen::test
