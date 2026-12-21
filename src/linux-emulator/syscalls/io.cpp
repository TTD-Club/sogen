#include "../std_include.hpp"
#include "../linux_emulator.hpp"
#include "../linux_syscall_dispatcher.hpp"

#include <posix_pipe.hpp>

#include <array>
#include <algorithm>
#include <chrono>
#include <thread>
#include <fcntl.h>
#if defined(_WIN32)
#include <io.h>
#include <windows.h>
#else
#include <sys/select.h>
#include <unistd.h>
#endif

namespace sogen
{

    using namespace linux_errno; // NOLINT(google-build-using-namespace)

    // NOLINTBEGIN(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)

    namespace
    {
        constexpr int EPOLL_CTL_ADD = 1;
        constexpr int EPOLL_CTL_DEL = 2;
        constexpr int EPOLL_CTL_MOD = 3;

        constexpr uint32_t EPOLLIN = 0x001;
        constexpr uint64_t EVENTFD_COUNTER_MAX = UINT64_MAX - 1;
        constexpr uint32_t EPOLLET = 1U << 31U;
        constexpr uint32_t EPOLLOUT = 0x004;

        constexpr int16_t POLLIN = 0x0001;
        constexpr int16_t POLLOUT = 0x0004;
        constexpr int16_t POLLNVAL = 0x0020;
        constexpr auto INFINITE_EPOLL_POLL_INTERVAL = std::chrono::milliseconds(10);


        void create_pipe(const linux_syscall_context& c, const uint64_t pipefd_addr, const int flags)
        {
            constexpr int LINUX_O_CLOEXEC = 02000000;
            constexpr int LINUX_O_NONBLOCK = 04000;

            const auto result = posix_create_pipe(c.proc.fds, flags & LINUX_O_NONBLOCK, (flags & LINUX_O_CLOEXEC) != 0);
            if (const auto* error = std::get_if<posix_errno>(&result))
            {
                write_linux_syscall_result(c, -linux_errno_of(*error));
                return;
            }

            const auto& created = std::get<posix_pipe>(result);
            const std::array<int32_t, 2> descriptors{created.read_fd, created.write_fd};
            if (!c.emu_ref.memory.is_writable_range(pipefd_addr, sizeof(descriptors)) ||
                !c.emu_ref.memory.try_write_memory(pipefd_addr, descriptors.data(), sizeof(descriptors)))
            {
                c.proc.fds.close(created.read_fd);
                c.proc.fds.close(created.write_fd);
                write_linux_syscall_result(c, -LINUX_EFAULT);
                return;
            }

            write_linux_syscall_result(c, 0);
        }

        bool host_file_has_remaining_data(FILE* handle)
        {
            if (!handle)
            {
                return false;
            }

            const auto pos = ftell(handle);
            if (pos < 0)
            {
                return true;
            }

            if (fseek(handle, 0, SEEK_END) != 0)
            {
                return true;
            }

            const auto end = ftell(handle);
            (void)fseek(handle, pos, SEEK_SET);
            return end < 0 || pos < end;
        }

        bool host_pipe_has_readable_data(FILE* handle)
        {
            if (!handle)
            {
                return false;
            }

#if defined(_WIN32)
            auto* const os_handle = reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(handle)));
            if (os_handle == INVALID_HANDLE_VALUE)
            {
                return false;
            }

            DWORD available = 0;
            if (PeekNamedPipe(os_handle, nullptr, 0, nullptr, &available, nullptr) != 0)
            {
                return available > 0;
            }

            return GetLastError() == ERROR_BROKEN_PIPE;
#else
            const auto fd = fileno(handle);
            if (fd < 0 || fd >= FD_SETSIZE)
            {
                return false;
            }

            fd_set read_fds{};
            FD_ZERO(&read_fds);
            FD_SET(fd, &read_fds);
            timeval timeout{};
            const auto result = ::select(fd + 1, &read_fds, nullptr, nullptr, &timeout);
            return result > 0 && FD_ISSET(fd, &read_fds);
#endif
        }

        bool epoll_has_ready_entries(linux_process_context& proc, const posix_fd& epoll, std::vector<int>& epoll_stack);

        bool fd_has_readable_data(linux_process_context& proc, const int fd, const posix_fd& fd_entry, std::vector<int>& epoll_stack)
        {
            if (fd_entry.type == fd_type::eventfd)
            {
                return fd_entry.eventfd_counter != 0;
            }

            if (fd_entry.type == fd_type::memory_file)
            {
                return fd_entry.memory_file && fd_entry.memory_file->offset < fd_entry.memory_file->content.size();
            }

            if (fd_entry.type == fd_type::file)
            {
                return host_file_has_remaining_data(fd_entry.handle);
            }

            if (fd_entry.type == fd_type::pipe_read)
            {
                return host_pipe_has_readable_data(fd_entry.handle);
            }
            if (fd_entry.type == fd_type::socket && fd_entry.socket_state)
            {
                return posix_socket_readable(*fd_entry.socket_state);
            }

            if (fd_entry.type != fd_type::epoll)
            {
                return false;
            }

            if (std::ranges::find(epoll_stack, fd) != epoll_stack.end())
            {
                return false;
            }

            epoll_stack.push_back(fd);
            const auto has_ready_entries = epoll_has_ready_entries(proc, fd_entry, epoll_stack);
            epoll_stack.pop_back();
            return has_ready_entries;
        }

        bool fd_accepts_write_ready(const posix_fd& fd)
        {
            return (fd.type == fd_type::socket && fd.socket_state && posix_socket_writable(*fd.socket_state)) ||
                   fd.type == fd_type::file || fd.type == fd_type::pipe_write ||
                   (fd.type == fd_type::eventfd && fd.eventfd_counter < EVENTFD_COUNTER_MAX);
        }

        uint32_t ready_events_for_entry(linux_process_context& proc, const posix_epoll_entry& entry, std::vector<int>& epoll_stack)
        {
            auto* fd_entry = proc.fds.get(entry.fd);
            if (!fd_entry)
            {
                return 0;
            }

            uint32_t ready_events = 0;
            if ((entry.events & EPOLLIN) && fd_has_readable_data(proc, entry.fd, *fd_entry, epoll_stack))
            {
                ready_events |= EPOLLIN;
            }

            if ((entry.events & EPOLLOUT) && fd_accepts_write_ready(*fd_entry))
            {
                ready_events |= EPOLLOUT;
            }

            return ready_events;
        }

        bool epoll_has_ready_entries(linux_process_context& proc, const posix_fd& epoll, std::vector<int>& epoll_stack)
        {
            return std::ranges::any_of(epoll.epoll_entries, [&proc, &epoll_stack](const posix_epoll_entry& entry) {
                return ready_events_for_entry(proc, entry, epoll_stack) != 0;
            });
        }
        bool has_other_ready_thread(const linux_process_context& process, const uint64_t now_ns)
        {
            const auto current_tid = process.active_thread ? process.active_thread->tid : 0;
            return std::ranges::any_of(process.threads, [current_tid, now_ns](const auto& item) {
                const auto& thread = item.second;
                return thread.tid != current_tid && thread.is_thread_ready(now_ns);
            });
        }

#pragma pack(push, 1)
        struct linux_pollfd
        {
            int32_t fd{};
            int16_t events{};
            int16_t revents{};
        };
#pragma pack(pop)
        static_assert(sizeof(linux_pollfd) == 8);

        int scan_poll_descriptors(const linux_syscall_context& c, const uint64_t address, const uint32_t count)
        {
            int ready_count{};
            for (uint32_t index = 0; index < count; ++index)
            {
                const auto entry_address = address + static_cast<uint64_t>(index) * sizeof(linux_pollfd);
                linux_pollfd descriptor{};
                c.emu.read_memory(entry_address, &descriptor, sizeof(descriptor));
                descriptor.revents = 0;
                if (descriptor.fd >= 0)
                {
                    auto* file = c.proc.fds.get(descriptor.fd);
                    if (!file)
                    {
                        descriptor.revents = POLLNVAL;
                    }
                    else
                    {
                        std::vector<int> epoll_stack{};
                        if ((descriptor.events & POLLIN) &&
                            fd_has_readable_data(c.proc, descriptor.fd, *file, epoll_stack))
                        {
                            descriptor.revents |= POLLIN;
                        }
                        if ((descriptor.events & POLLOUT) && fd_accepts_write_ready(*file))
                        {
                            descriptor.revents |= POLLOUT;
                        }
                    }
                }
                ready_count += descriptor.revents != 0 ? 1 : 0;
                c.emu.write_memory(entry_address, &descriptor, sizeof(descriptor));
            }
            return ready_count;
        }

        int wait_for_poll(const linux_syscall_context& c, const uint64_t address, const uint32_t count,
                          const std::optional<std::chrono::nanoseconds> timeout)
        {
            auto ready = scan_poll_descriptors(c, address, count);
            const auto deadline = timeout ? std::chrono::steady_clock::now() + *timeout
                                          : std::chrono::steady_clock::time_point::max();
            while (ready == 0 && (!timeout || *timeout != std::chrono::nanoseconds::zero()) &&
                   !c.emu_ref.stop_requested() && std::chrono::steady_clock::now() < deadline)
            {
                std::this_thread::sleep_for(INFINITE_EPOLL_POLL_INTERVAL);
                ready = scan_poll_descriptors(c, address, count);
            }
            return ready;
        }

    }

    void sys_pipe(const linux_syscall_context& c)
    {
        create_pipe(c, get_linux_syscall_argument(c.emu, 0), 0);
    }

    void sys_pipe2(const linux_syscall_context& c)
    {
        create_pipe(c, get_linux_syscall_argument(c.emu, 0), static_cast<int>(get_linux_syscall_argument(c.emu, 1)));
    }

    void sys_eventfd(const linux_syscall_context& c)
    {
        const auto initial_value = static_cast<uint32_t>(get_linux_syscall_argument(c.emu, 0));

        posix_fd efd{};
        efd.type = fd_type::eventfd;
        efd.eventfd_counter = initial_value;

        const auto fd_num = c.proc.fds.allocate(std::move(efd));
        write_linux_syscall_result(c, fd_num);
    }

    void sys_eventfd2(const linux_syscall_context& c)
    {
        const auto initial_value = static_cast<uint32_t>(get_linux_syscall_argument(c.emu, 0));
        const auto flags = static_cast<int>(get_linux_syscall_argument(c.emu, 1));

        constexpr int LINUX_O_CLOEXEC = 02000000;

        posix_fd efd{};
        efd.type = fd_type::eventfd;
        efd.flags = flags;
        efd.eventfd_counter = initial_value;

        const auto fd_num = c.proc.fds.allocate(std::move(efd), (flags & LINUX_O_CLOEXEC) != 0);
        write_linux_syscall_result(c, fd_num);
    }

    namespace
    {

#pragma pack(push, 1)

        struct linux_epoll_event
        {
            uint32_t events;
            uint64_t data;
        };

#pragma pack(pop)

        static_assert(sizeof(linux_epoll_event) == 12);

    }

    void sys_epoll_create1(const linux_syscall_context& c)
    {
        const auto flags = static_cast<int>(get_linux_syscall_argument(c.emu, 0));
        constexpr int LINUX_O_CLOEXEC = 02000000;

        posix_fd efd{};
        efd.type = fd_type::epoll;

        const auto fd_num = c.proc.fds.allocate(std::move(efd), (flags & LINUX_O_CLOEXEC) != 0);

        write_linux_syscall_result(c, fd_num);
    }

    void sys_epoll_ctl(const linux_syscall_context& c)
    {
        const auto epfd = static_cast<int>(get_linux_syscall_argument(c.emu, 0));
        const auto op = static_cast<int>(get_linux_syscall_argument(c.emu, 1));
        const auto fd = static_cast<int>(get_linux_syscall_argument(c.emu, 2));
        const auto event_addr = get_linux_syscall_argument(c.emu, 3);

        auto* epoll_fd = c.proc.fds.get(epfd);
        if (!epoll_fd || epoll_fd->type != fd_type::epoll)
        {
            write_linux_syscall_result(c, -LINUX_EBADF);
            return;
        }

        linux_epoll_event ev{};
        if (event_addr != 0)
        {
            c.emu.read_memory(event_addr, &ev, sizeof(ev));
        }

        switch (op)
        {
        case EPOLL_CTL_ADD: {
            const auto duplicate = std::ranges::find_if(
                epoll_fd->epoll_entries,
                [fd](const posix_epoll_entry& entry) { return entry.fd == fd; });
            if (duplicate != epoll_fd->epoll_entries.end())
            {
                write_linux_syscall_result(c, -LINUX_EEXIST);
                break;
            }
            epoll_fd->epoll_entries.push_back({.fd = fd, .events = ev.events, .data = ev.data});
            write_linux_syscall_result(c, 0);
            break;
        }
        case EPOLL_CTL_DEL: {
            std::erase_if(epoll_fd->epoll_entries, [fd](const posix_epoll_entry& e) { return e.fd == fd; });
            write_linux_syscall_result(c, 0);
            break;
        }
        case EPOLL_CTL_MOD: {
            for (auto& entry : epoll_fd->epoll_entries)
            {
                if (entry.fd == fd)
                {
                    entry.events = ev.events;
                    entry.data = ev.data;
                    entry.last_ready_events = 0;
                    break;
                }
            }
            write_linux_syscall_result(c, 0);
            break;
        }
        default:
            write_linux_syscall_result(c, -LINUX_EINVAL);
            break;
        }
    }

    void sys_epoll_wait(const linux_syscall_context& c)
    {
        const auto epfd = static_cast<int>(get_linux_syscall_argument(c.emu, 0));
        const auto events_addr = get_linux_syscall_argument(c.emu, 1);
        const auto maxevents = static_cast<int>(get_linux_syscall_argument(c.emu, 2));
        const auto timeout = static_cast<int>(get_linux_syscall_argument(c.emu, 3));



        auto* epoll_fd = c.proc.fds.get(epfd);
        if (!epoll_fd || epoll_fd->type != fd_type::epoll)
        {
            write_linux_syscall_result(c, -LINUX_EBADF);
            return;
        }

        const auto collect_ready_events = [&]() {
            int ready_count = 0;
            std::vector<int> epoll_stack{epfd};
            for (auto& entry : epoll_fd->epoll_entries)
            {
                if (ready_count >= maxevents)
                {
                    break;
                }

                const auto ready_events = ready_events_for_entry(c.proc, entry, epoll_stack);
                const auto deliverable_events =
                    (entry.events & EPOLLET) != 0
                        ? ready_events & ~std::exchange(entry.last_ready_events, ready_events)
                        : ready_events;
                if (deliverable_events == 0)
                {
                    continue;
                }

                linux_epoll_event out_ev{};
                out_ev.events = deliverable_events;
                out_ev.data = entry.data;
                c.emu.write_memory(events_addr + static_cast<uint64_t>(ready_count) * sizeof(linux_epoll_event), &out_ev,
                                   sizeof(out_ev));
                ++ready_count;
            }
            return ready_count;
        };

        auto count = collect_ready_events();
        if (count == 0 && timeout != 0)
        {
            const auto now = std::chrono::system_clock::now().time_since_epoch();
            const auto now_ns =
                static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
            if (timeout > 0 && has_other_ready_thread(c.proc, now_ns) && c.proc.active_thread)
            {
                c.proc.active_thread->wait_state = thread_wait_state::sleeping;
                c.proc.active_thread->sleep_deadline_ns =
                    now_ns + static_cast<uint64_t>(timeout) * 1'000'000ULL;
                auto& emulator = c.emu_ref;
                emulator.after_syscall([&emulator] { (void)emulator.perform_thread_switch(); });
            }
            else if (timeout > 0)
            {
                std::this_thread::sleep_for(std::chrono::milliseconds(timeout));
            }
            else
            {
                if (has_other_ready_thread(c.proc, now_ns) && c.proc.active_thread)
                {
                    c.proc.active_thread->wait_state = thread_wait_state::sleeping;
                    c.proc.active_thread->sleep_deadline_ns =
                        now_ns + static_cast<uint64_t>(
                                     std::chrono::duration_cast<std::chrono::nanoseconds>(INFINITE_EPOLL_POLL_INTERVAL).count());
                    auto& emulator = c.emu_ref;
                    emulator.after_syscall([&emulator] { (void)emulator.perform_thread_switch(); });
                }
                else
                {
                    while (!c.emu_ref.stop_requested() && count == 0)
                    {
                        std::this_thread::sleep_for(INFINITE_EPOLL_POLL_INTERVAL);
                        count = collect_ready_events();
                        const auto later = std::chrono::system_clock::now().time_since_epoch();
                        const auto later_ns =
                            static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(later).count());
                        if (count == 0 && has_other_ready_thread(c.proc, later_ns))
                        {
                            auto& emulator = c.emu_ref;
                            emulator.after_syscall([&emulator] { (void)emulator.perform_thread_switch(); });
                            break;
                        }
                    }
                }
            }
        }

        write_linux_syscall_result(c, count);
    }

    void sys_epoll_pwait(const linux_syscall_context& c)
    {
        // Same as epoll_wait but with a signal mask argument (arg 4, arg 5)
        // We ignore the signal mask and delegate to epoll_wait logic
        sys_epoll_wait(c);
    }

    void sys_poll(const linux_syscall_context& c)
    {
        const auto timeout_ms = static_cast<int>(get_linux_syscall_argument(c.emu, 2));
        const auto count = static_cast<uint32_t>(get_linux_syscall_argument(c.emu, 1));
        if (count > 1024)
        {
            write_linux_syscall_result(c, -LINUX_EINVAL);
            return;
        }
        const auto timeout = timeout_ms < 0
                                 ? std::optional<std::chrono::nanoseconds>{}
                                 : std::optional<std::chrono::nanoseconds>{std::chrono::milliseconds(timeout_ms)};
        write_linux_syscall_result(
            c, wait_for_poll(c, get_linux_syscall_argument(c.emu, 0), count, timeout));
    }

    void sys_ppoll(const linux_syscall_context& c)
    {
        const auto timeout_pointer = get_linux_syscall_argument(c.emu, 2);
        const auto count = static_cast<uint32_t>(get_linux_syscall_argument(c.emu, 1));
        if (count > 1024)
        {
            write_linux_syscall_result(c, -LINUX_EINVAL);
            return;
        }
        std::optional<std::chrono::nanoseconds> timeout{};
        if (timeout_pointer != 0)
        {
            std::array<int64_t, 2> value{};
            c.emu.read_memory(timeout_pointer, value.data(), sizeof(value));
            if (value[0] < 0 || value[1] < 0 || value[1] >= 1'000'000'000 ||
                value[0] > (INT64_MAX - value[1]) / 1'000'000'000)
            {
                write_linux_syscall_result(c, -LINUX_EINVAL);
                return;
            }
            timeout = std::chrono::seconds(value[0]) + std::chrono::nanoseconds(value[1]);
        }
        write_linux_syscall_result(
            c, wait_for_poll(c, get_linux_syscall_argument(c.emu, 0), count, timeout));
    }

    void sys_select(const linux_syscall_context& c)
    {
        const auto nfds = static_cast<int>(get_linux_syscall_argument(c.emu, 0));
        const auto readfds_addr = get_linux_syscall_argument(c.emu, 1);
        const auto writefds_addr = get_linux_syscall_argument(c.emu, 2);
        const auto exceptfds_addr = get_linux_syscall_argument(c.emu, 3);
        // timeout is arg 4

        // fd_set is 128 bytes (1024 bits) on Linux
        constexpr size_t FD_SET_SIZE = 128;

        auto read_fd_set = [&](uint64_t addr, std::vector<uint8_t>& bits) {
            bits.resize(FD_SET_SIZE, 0);
            if (addr)
            {
                c.emu.read_memory(addr, bits.data(), FD_SET_SIZE);
            }
        };

        auto write_fd_set = [&](uint64_t addr, const std::vector<uint8_t>& bits) {
            if (addr)
            {
                c.emu.write_memory(addr, bits.data(), FD_SET_SIZE);
            }
        };

        auto fd_isset = [](int fd, const std::vector<uint8_t>& bits) -> bool {
            if (fd < 0 || static_cast<size_t>(fd / 8) >= bits.size())
            {
                return false;
            }
            return (bits.at(static_cast<size_t>(fd / 8)) & (1 << (fd % 8))) != 0;
        };

        auto fd_set_bit = [](int fd, std::vector<uint8_t>& bits) {
            if (fd >= 0 && static_cast<size_t>(fd / 8) < bits.size())
            {
                bits.at(static_cast<size_t>(fd / 8)) |= static_cast<uint8_t>(1 << (fd % 8));
            }
        };

        std::vector<uint8_t> read_bits;
        std::vector<uint8_t> write_bits;
        std::vector<uint8_t> except_bits;
        read_fd_set(readfds_addr, read_bits);
        read_fd_set(writefds_addr, write_bits);
        read_fd_set(exceptfds_addr, except_bits);

        // Clear output sets
        std::vector<uint8_t> out_read(FD_SET_SIZE, 0);
        std::vector<uint8_t> out_write(FD_SET_SIZE, 0);
        std::vector<uint8_t> out_except(FD_SET_SIZE, 0);

        int ready_count = 0;

        for (int fd = 0; fd < nfds; ++fd)
        {
            const bool want_read = readfds_addr && fd_isset(fd, read_bits);
            const bool want_write = writefds_addr && fd_isset(fd, write_bits);
            const bool want_except = exceptfds_addr && fd_isset(fd, except_bits);

            if (!want_read && !want_write && !want_except)
            {
                continue;
            }

            auto* fd_entry = c.proc.fds.get(fd);
            if (!fd_entry)
            {
                continue;
            }

            if (want_write && fd_accepts_write_ready(*fd_entry))
            {
                fd_set_bit(fd, out_write);
                ++ready_count;
            }
            std::vector<int> epoll_stack{};
            if (want_read && fd_has_readable_data(c.proc, fd, *fd_entry, epoll_stack))
            {
                fd_set_bit(fd, out_read);
                ++ready_count;
            }

            // No exceptions
            (void)want_except;
        }

        write_fd_set(readfds_addr, out_read);
        write_fd_set(writefds_addr, out_write);
        write_fd_set(exceptfds_addr, out_except);

        write_linux_syscall_result(c, ready_count);
    }

    void sys_pselect6(const linux_syscall_context& c)
    {
        // pselect6 is select with a timespec and signal mask
        // We ignore the signal mask and delegate to select logic
        sys_select(c);
    }

    // NOLINTEND(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)

} // namespace sogen
