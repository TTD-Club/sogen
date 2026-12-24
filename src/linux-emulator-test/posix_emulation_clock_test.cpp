#include <gtest/gtest.h>

#include <posix_emulation_clock.hpp>

#include <chrono>

namespace sogen
{
    TEST(PosixEmulationClockTest, InstructionsAndPatchedWaitsShareTheObservationBudget)
    {
        posix_emulation_clock clock{};
        clock.configure(10, 2);
        EXPECT_EQ(clock.realtime_nanoseconds(), 1'700'000'000'000'000'000ULL);

        for (size_t i = 0; i < 5; ++i)
        {
            clock.count_instruction();
        }
        EXPECT_EQ(clock.ticks(), 5);
        EXPECT_EQ(clock.elapsed_nanoseconds(), 500'000'000);
        EXPECT_FALSE(clock.expired());

        clock.wait_for(std::chrono::milliseconds(750));
        EXPECT_EQ(clock.ticks(), 13);
        EXPECT_EQ(clock.elapsed_nanoseconds(), 1'300'000'000);
        EXPECT_EQ(clock.realtime_nanoseconds(), 1'700'000'001'300'000'000ULL);

        clock.wait_for(std::chrono::seconds(10));
        EXPECT_EQ(clock.ticks(), 20);
        EXPECT_EQ(clock.elapsed_nanoseconds(), 2'000'000'000);
        EXPECT_TRUE(clock.expired());

        clock.count_instruction();
        EXPECT_EQ(clock.ticks(), 20);
    }
}
