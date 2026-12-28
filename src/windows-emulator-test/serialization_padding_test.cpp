#include <gtest/gtest.h>

#include <emulator_thread.hpp>
#include <memory_manager.hpp>

#include <cstddef>
#include <cstring>
#include <vector>

namespace sogen::test
{
    namespace
    {
        struct region_type
        {
            uint64_t start{};
            uint64_t length{};
            nt_memory_permission permissions{};
        };

        std::vector<region_type> make_regions(const int padding_fill)
        {
            std::vector<region_type> regions(2);
            for (auto& region : regions)
            {
                std::memset(static_cast<void*>(&region), padding_fill, sizeof(region));
            }

            regions[0].start = 0x10000;
            regions[0].length = 0x1000;
            regions[0].permissions = memory_permission::read_write;
            regions[1].start = 0x11000;
            regions[1].length = 0x3000;
            regions[1].permissions = nt_memory_permission{memory_permission::read, memory_permission_ext::guard};
            return regions;
        }
    }

    TEST(SerializationPaddingTest, QueuedMessagesKeepTheirHitTestState)
    {
        std::vector<emulator_thread::queued_message> messages(2);
        messages[0].message = 0x200;
        messages[0].time = 5;
        messages[0].hit_test = emulator_thread::hit_test_state::pending;
        messages[1].message = 0x201;
        messages[1].hit_test = emulator_thread::hit_test_state::active;

        utils::buffer_serializer serializer{};
        serializer.write_vector(messages);

        utils::buffer_deserializer deserializer{serializer.get_buffer()};
        const auto read = deserializer.read_vector<emulator_thread::queued_message>();
        ASSERT_EQ(messages.size(), read.size());
        for (size_t i = 0; i < messages.size(); ++i)
        {
            EXPECT_EQ(messages[i].message, read[i].message);
            EXPECT_EQ(messages[i].time, read[i].time);
            EXPECT_EQ(messages[i].hit_test, read[i].hit_test);
        }
    }

    TEST(SerializationPaddingTest, ZeroPaddedVectorsKeepTheVectorLayoutWithoutHostBytes)
    {
        const auto regions = make_regions(0xCC);

        utils::buffer_serializer serializer{};
        serializer.write_zero_padded_vector(regions, &region_type::start, &region_type::length, &region_type::permissions);

        const auto zeroed = make_regions(0);
        utils::buffer_serializer expected{};
        expected.write(static_cast<uint64_t>(zeroed.size()));
        expected.write(zeroed.data(), zeroed.size() * sizeof(region_type));

        EXPECT_EQ(expected.get_buffer(), serializer.get_buffer());

        utils::buffer_deserializer deserializer{serializer.get_buffer()};
        const auto read = deserializer.read_vector<region_type>();
        ASSERT_EQ(regions.size(), read.size());
        for (size_t i = 0; i < regions.size(); ++i)
        {
            EXPECT_EQ(regions[i].start, read[i].start);
            EXPECT_EQ(regions[i].length, read[i].length);
            EXPECT_EQ(regions[i].permissions, read[i].permissions);
        }
    }
}
