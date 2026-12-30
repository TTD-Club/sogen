#include "macos_syscalls.hpp"
#include "../macos_emulator.hpp"

#include <array>

namespace sogen
{
    void sys_gettimeofday(const macos_syscall_context& c)
    {
        struct macos_timeval
        {
            int64_t seconds;
            int32_t microseconds;
            int32_t padding;
        };

        const auto time_pointer = get_macos_syscall_argument(c.emu, 0);
        const auto timezone_pointer = get_macos_syscall_argument(c.emu, 1);
        const auto absolute_time_pointer = get_macos_syscall_argument(c.emu, 2);

        const auto elapsed = c.emu_ref.clock().elapsed_nanoseconds();
        const macos_timeval now{
            .seconds = MACOS_EPOCH_SECONDS + static_cast<int64_t>(elapsed / 1'000'000'000ULL),
            .microseconds = static_cast<int32_t>((elapsed % 1'000'000'000ULL) / 1'000ULL),
            .padding = 0,
        };
        constexpr std::array<int32_t, 2> utc_timezone{};
        const auto absolute_time = elapsed;

        if ((time_pointer != 0 && !c.emu.try_write_memory(time_pointer, &now, sizeof(now))) ||
            (timezone_pointer != 0 && !c.emu.try_write_memory(timezone_pointer, utc_timezone.data(), sizeof(utc_timezone))) ||
            (absolute_time_pointer != 0 && !c.emu.try_write_memory(absolute_time_pointer, &absolute_time, sizeof(absolute_time))))
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
            return;
        }

        write_macos_syscall_success(c, 0);
    }
}
