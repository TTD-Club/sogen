#include "emulation_test_utils.hpp"
#include <syscall_utils.hpp>

namespace sogen::syscalls
{
    NTSTATUS handle_NtQuerySystemInformation(const syscall_context& c, uint32_t info_class, uint64_t system_information,
                                             uint32_t system_information_length, emulator_object<uint32_t> return_length);
    NTSTATUS handle_NtQueryVolumeInformationFile(const syscall_context& c, handle file_handle,
                                                 emulator_object<IO_STATUS_BLOCK<EmulatorTraits<Emu64>>> io_status_block,
                                                 uint64_t fs_information, ULONG length,
                                                 FS_INFORMATION_CLASS fs_information_class);
}

namespace sogen::test
{
    namespace
    {
        constexpr fake_environment_config captured_environment{
            .number_of_processors = 4,
            .physical_page_count = 0x1fff00,
            .volume_bytes_per_sector = 512,
            .volume_sectors_per_allocation_unit = 8,
            .volume_total_allocation_units = 16776703,
            .volume_available_allocation_units = 13517083,
            .minimum_process_count = 60,
        };

        class FakeEnvironmentTest : public testing::Test
        {
          protected:
            void SetUp() override
            {
                this->emu.setup_process_if_necessary();
                this->buffer = this->emu.memory.allocate_memory(0x20000, memory_permission::read_write);
            }

            syscall_context context()
            {
                return {.win_emu = this->emu, .emu = this->emu.vcpu(0).cpu, .vcpu = this->emu.vcpu(0), .proc = this->emu.process};
            }

            windows_emulator emu = create_sample_emulator(
                emulator_settings{.use_relative_time = true, .fake_env = captured_environment});
            uint64_t buffer{};
        };
    }

    TEST(FakeEnvironmentDefaultsTest, PreservesHistoricalSystemGeometry)
    {
        constexpr fake_environment_config environment{};
        EXPECT_EQ(4u, environment.number_of_processors);
        EXPECT_EQ(0x00bf0958u, environment.physical_page_count);
        EXPECT_EQ(0x1000u, environment.volume_bytes_per_sector);
        EXPECT_EQ(0x1000u, environment.volume_sectors_per_allocation_unit);
        EXPECT_EQ(0x10000u, environment.volume_total_allocation_units);
        EXPECT_EQ(0x1000u, environment.volume_available_allocation_units);
        EXPECT_EQ(0u, environment.minimum_process_count);
    }

    TEST_F(FakeEnvironmentTest, ReportsCapturedProcessorAndMemoryGeometry)
    {
        using info_type = SYSTEM_BASIC_INFORMATION64;
        EXPECT_EQ(STATUS_SUCCESS,
                  syscalls::handle_NtQuerySystemInformation(this->context(), SystemBasicInformation, this->buffer,
                                                            sizeof(info_type), {this->emu.memory, this->buffer + 0x100}));
        const auto info = this->emu.memory.read_memory<info_type>(this->buffer);
        EXPECT_EQ(captured_environment.number_of_processors, info.NumberOfProcessors);
        EXPECT_EQ(captured_environment.physical_page_count, info.NumberOfPhysicalPages);
        EXPECT_EQ(captured_environment.physical_page_count,
                  this->emu.process.kusd.access([](const KUSER_SHARED_DATA64& kusd) { return kusd.NumberOfPhysicalPages; }));
    }

    TEST_F(FakeEnvironmentTest, ReportsCapturedVolumeGeometryThroughBothClasses)
    {
        const emulator_object<IO_STATUS_BLOCK<EmulatorTraits<Emu64>>> io_status{this->emu.memory, this->buffer};
        const auto output = this->buffer + 0x100;

        EXPECT_EQ(STATUS_SUCCESS,
                  syscalls::handle_NtQueryVolumeInformationFile(this->context(), NUL_HANDLE, io_status, output,
                                                                sizeof(FILE_FS_SIZE_INFORMATION), FileFsSizeInformation));
        const auto size = this->emu.memory.read_memory<FILE_FS_SIZE_INFORMATION>(output);
        EXPECT_EQ(captured_environment.volume_bytes_per_sector, size.BytesPerSector);
        EXPECT_EQ(captured_environment.volume_sectors_per_allocation_unit, size.SectorsPerAllocationUnit);
        EXPECT_EQ(captured_environment.volume_total_allocation_units, size.TotalAllocationUnits.QuadPart);
        EXPECT_EQ(captured_environment.volume_available_allocation_units, size.AvailableAllocationUnits.QuadPart);

        EXPECT_EQ(STATUS_SUCCESS,
                  syscalls::handle_NtQueryVolumeInformationFile(this->context(), NUL_HANDLE, io_status, output,
                                                                sizeof(FILE_FS_FULL_SIZE_INFORMATION),
                                                                FileFsFullSizeInformation));
        const auto full = this->emu.memory.read_memory<FILE_FS_FULL_SIZE_INFORMATION>(output);
        EXPECT_EQ(size.TotalAllocationUnits.QuadPart, full.TotalAllocationUnits.QuadPart);
        EXPECT_EQ(size.AvailableAllocationUnits.QuadPart, full.CallerAvailableAllocationUnits.QuadPart);
        EXPECT_EQ(size.AvailableAllocationUnits.QuadPart, full.ActualAvailableAllocationUnits.QuadPart);
    }

    TEST_F(FakeEnvironmentTest, ReportsConfiguredMinimumProcessCount)
    {
        using info_type = SYSTEM_PROCESS_INFORMATION<EmulatorTraits<Emu64>>;
        const auto output = this->buffer + 0x100;
        EXPECT_EQ(STATUS_SUCCESS,
                  syscalls::handle_NtQuerySystemInformation(this->context(), SystemProcessInformation, output, 0x10000,
                                                            {this->emu.memory, this->buffer}));

        uint32_t count = 0;
        auto address = output;
        for (;;)
        {
            ++count;
            const auto info = this->emu.memory.read_memory<info_type>(address);
            if (!info.NextEntryOffset)
            {
                break;
            }
            address += info.NextEntryOffset;
        }
        EXPECT_EQ(captured_environment.minimum_process_count, count);
        EXPECT_EQ(captured_environment.minimum_process_count - 1, this->emu.system_process_inventory().size());
        EXPECT_NE(nullptr, this->emu.find_system_process(0x10000));
    }

    TEST_F(FakeEnvironmentTest, RejectsOnlyDifferentEnvironmentAfterSetup)
    {
        EXPECT_NO_THROW(this->emu.set_fake_environment(captured_environment));
        auto different = captured_environment;
        ++different.physical_page_count;
        EXPECT_THROW(this->emu.set_fake_environment(different), std::logic_error);
    }
}
