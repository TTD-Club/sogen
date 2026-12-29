#include "../std_include.hpp"
#include "../linux_emulator.hpp"
#include "../linux_syscall_dispatcher.hpp"

#include <chrono>
#include <thread>

namespace sogen
{

    using namespace linux_errno; // NOLINT(google-build-using-namespace)

    namespace
    {
        // Linux clock IDs (for reference):
        // 0 = CLOCK_REALTIME, 1 = CLOCK_MONOTONIC, 2 = CLOCK_PROCESS_CPUTIME_ID,
        // 3 = CLOCK_THREAD_CPUTIME_ID, 4 = CLOCK_MONOTONIC_RAW,
        // 5 = CLOCK_REALTIME_COARSE, 6 = CLOCK_MONOTONIC_COARSE, 7 = CLOCK_BOOTTIME

        struct linux_timespec
        {
            int64_t tv_sec;
            int64_t tv_nsec;
        };

        struct linux_timeval
        {
            int64_t tv_sec;
            int64_t tv_usec;
        };

        bool has_other_runnable_thread(const linux_process_context& process)
        {
            const auto current_tid = process.active_thread ? process.active_thread->tid : 0;
            return std::ranges::any_of(process.threads, [current_tid](const auto& item) {
                const auto& thread = item.second;
                return thread.tid != current_tid && !thread.terminated && thread.wait_state == thread_wait_state::running;
            });
        }

        void sleep_thread(const linux_syscall_context& c, const uint64_t request_address, const bool absolute,
                          const int clock_id)
        {
            linux_timespec request{};
            if (!c.emu_ref.memory.try_read_memory(request_address, &request, sizeof(request)))
            {
                write_linux_syscall_result(c, -LINUX_EFAULT);
                return;
            }
            if (request.tv_sec < 0 || request.tv_nsec < 0 || request.tv_nsec >= 1'000'000'000)
            {
                write_linux_syscall_result(c, -LINUX_EINVAL);
                return;
            }

            const auto requested_ns =
                static_cast<uint64_t>(request.tv_sec) * 1'000'000'000ULL + static_cast<uint64_t>(request.tv_nsec);
            const auto wall_now = c.emu_ref.clock().realtime_nanoseconds();
            const auto clock_now = clock_id == 0 ? wall_now : c.emu_ref.clock().monotonic_nanoseconds();
            auto remaining = requested_ns;
            if (absolute)
            {
                remaining = requested_ns > clock_now ? requested_ns - clock_now : 0;
            }
            const auto deadline = wall_now + remaining;

            if (remaining != 0 && c.proc.active_thread && has_other_runnable_thread(c.proc))
            {
                c.proc.active_thread->wait_state = thread_wait_state::sleeping;
                c.proc.active_thread->sleep_deadline_ns = deadline;
                write_linux_syscall_result(c, 0);
                auto& emulator = c.emu_ref;
                emulator.after_syscall([&emulator] { (void)emulator.perform_thread_switch(); });
                return;
            }
            if (remaining != 0)
            {
                c.emu_ref.clock().wait_for(std::chrono::nanoseconds(remaining));
            }
            write_linux_syscall_result(c, 0);
        }
    }


    void sys_clock_gettime(const linux_syscall_context& c)
    {
        const auto clock_id = static_cast<int>(get_linux_syscall_argument(c.emu, 0));
        const auto tp_addr = get_linux_syscall_argument(c.emu, 1);

        const auto nanoseconds = clock_id == 1 || clock_id == 4
                                     ? c.emu_ref.clock().monotonic_nanoseconds()
                                     : c.emu_ref.clock().realtime_nanoseconds();

        linux_timespec ts{};
        ts.tv_sec = static_cast<int64_t>(nanoseconds / 1'000'000'000ULL);
        ts.tv_nsec = static_cast<int64_t>(nanoseconds % 1'000'000'000ULL);

        c.emu.write_memory(tp_addr, &ts, sizeof(ts));
        write_linux_syscall_result(c, 0);
    }

    void sys_gettimeofday(const linux_syscall_context& c)
    {
        const auto tv_addr = get_linux_syscall_argument(c.emu, 0);
        // tz_addr is arg 1, typically NULL

        const auto nanoseconds = c.emu_ref.clock().realtime_nanoseconds();

        linux_timeval tv{};
        tv.tv_sec = static_cast<int64_t>(nanoseconds / 1'000'000'000ULL);
        tv.tv_usec = static_cast<int64_t>((nanoseconds % 1'000'000'000ULL) / 1'000ULL);

        if (tv_addr != 0)
        {
            c.emu.write_memory(tv_addr, &tv, sizeof(tv));
        }

        write_linux_syscall_result(c, 0);
    }

    void sys_time(const linux_syscall_context& c)
    {
        const auto tloc_addr = get_linux_syscall_argument(c.emu, 0);

        const auto secs = static_cast<int64_t>(c.emu_ref.clock().realtime_nanoseconds() / 1'000'000'000ULL);

        if (tloc_addr != 0)
        {
            const int64_t value = secs;
            c.emu.write_memory(tloc_addr, &value, sizeof(value));
        }

        write_linux_syscall_result(c, secs);
    }

    // --- Phase 4b: Additional time syscalls ---

    void sys_nanosleep(const linux_syscall_context& c)
    {
        const auto req_addr = get_linux_syscall_argument(c.emu, 0);
        const auto rem_addr = get_linux_syscall_argument(c.emu, 1);
        sleep_thread(c, req_addr, false, 0);

        if (rem_addr != 0)
        {
            const linux_timespec remaining{};
            c.emu.write_memory(rem_addr, &remaining, sizeof(remaining));
        }
    }

    void sys_clock_nanosleep(const linux_syscall_context& c)
    {
        constexpr int linux_timer_abstime = 1;
        const auto clock_id = static_cast<int>(get_linux_syscall_argument(c.emu, 0));
        const auto flags = static_cast<int>(get_linux_syscall_argument(c.emu, 1));
        const auto req_addr = get_linux_syscall_argument(c.emu, 2);
        const auto rem_addr = get_linux_syscall_argument(c.emu, 3);
        sleep_thread(c, req_addr, (flags & linux_timer_abstime) != 0, clock_id);

        if (rem_addr != 0)
        {
            const linux_timespec remaining{};
            c.emu.write_memory(rem_addr, &remaining, sizeof(remaining));
        }
    }

} // namespace sogen
