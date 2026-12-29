#include "macos_syscalls.hpp"
#include "../macos_emulator.hpp"

#include <posix_descriptor_syscalls.hpp>
#include <posix_io_syscalls.hpp>
#include <posix_ioctl.hpp>
#include <posix_open.hpp>
#include <posix_pipe.hpp>

#include <network/address.hpp>
#include <array>
#include <algorithm>
#include <chrono>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <cstdio>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace sogen
{
    namespace
    {
        constexpr int MACOS_O_ACCMODE = 0x3;
        constexpr int MACOS_O_RDWR = 0x2;
        constexpr int MACOS_O_NONBLOCK = 0x4;
        constexpr int MACOS_O_APPEND = 0x8;
        constexpr int MACOS_O_CREAT = 0x200;
        constexpr int MACOS_O_TRUNC = 0x400;
        constexpr int MACOS_O_EXCL = 0x800;
        constexpr int MACOS_O_DIRECTORY = 0x100000;
        constexpr int MACOS_O_CLOEXEC = 0x1000000;

        // What F_GETFL reports back: the access mode and the status flags, without the flags that only act on open.
        constexpr int MACOS_DESCRIPTOR_STATUS_FLAGS = MACOS_O_ACCMODE | MACOS_O_NONBLOCK | MACOS_O_APPEND;

        constexpr uint64_t MACOS_F_DUPFD = 0;
        constexpr uint64_t MACOS_F_GETFD = 1;
        constexpr uint64_t MACOS_F_SETFD = 2;
        constexpr uint64_t MACOS_F_GETFL = 3;
        constexpr uint64_t MACOS_F_DUPFD_CLOEXEC = 67;
        constexpr uint64_t MACOS_F_NOCACHE = 48;
        constexpr uint64_t MACOS_F_GETPATH = 50;
        constexpr size_t MACOS_MAXPATHLEN = 1024;

        posix_io_context io_context(macos_emulator& emu)
        {
            return {
                .fds = emu.fds,
                .memory = emu.memory,
                .on_stdout = emu.on_stdout,
                .on_stderr = emu.on_stderr,
                .nonblock_flag = MACOS_O_NONBLOCK,
            };
        }

        std::optional<posix_file_ioctl> file_ioctl(const uint64_t request)
        {
            constexpr uint64_t fioclex = 0x20006601;
            constexpr uint64_t fionclex = 0x20006602;
            constexpr uint64_t fionread = 0x4004667F;
            constexpr uint64_t fionbio = 0x8004667E;
            constexpr uint64_t fioasync = 0x8004667D;

            switch (request)
            {
            case fioclex:
                return posix_file_ioctl::set_close_on_exec;
            case fionclex:
                return posix_file_ioctl::clear_close_on_exec;
            case fionread:
                return posix_file_ioctl::read_queued_bytes;
            case fionbio:
                return posix_file_ioctl::set_nonblocking;
            case fioasync:
                return posix_file_ioctl::set_async;
            default:
                return std::nullopt;
            }
        }

        bool takes_file_ioctl(const posix_fd& file, const posix_file_ioctl request)
        {
            switch (request)
            {
            case posix_file_ioctl::set_close_on_exec:
            case posix_file_ioctl::clear_close_on_exec:
            case posix_file_ioctl::set_nonblocking:
                return true;
            case posix_file_ioctl::set_async:
            case posix_file_ioctl::read_queued_bytes:
                return posix_has_file_ioctls(file);
            }

            return false;
        }

        int open_socket(posix_fd_table& fds, const int domain, const int type, const int protocol)
        {
            posix_fd socket{};
            socket.type = fd_type::socket;
            socket.flags = MACOS_O_RDWR;
            socket.socket_state = std::make_shared<posix_socket_state>();
            socket.socket_state->domain = domain;
            socket.socket_state->type = type;
            socket.socket_state->protocol = protocol;
            return fds.allocate(std::move(socket));
        }

#pragma pack(push, 1)
        struct macos_sockaddr_in
        {
            uint8_t length{sizeof(macos_sockaddr_in)};
            uint8_t family{2};
            uint16_t port{};
            uint32_t address{};
            std::array<uint8_t, 8> zero{};
        };
#pragma pack(pop)
#pragma pack(push, 1)
        struct macos_sockaddr_in6
        {
            uint8_t length{28};
            uint8_t family{30};
            uint16_t port{};
            uint32_t flowinfo{};
            std::array<uint8_t, 16> address{};
            uint32_t scope_id{};
        };
#pragma pack(pop)
        static_assert(sizeof(macos_sockaddr_in6) == 28);
        static_assert(sizeof(macos_sockaddr_in) == 16);

        uint64_t macos_socket_errno(const int error)
        {
            switch (error)
            {
            case EACCES:
                return macos_errno::MACOS_EACCES;
            case EAGAIN:
                return macos_errno::MACOS_EAGAIN;
            case EPIPE:
                return macos_errno::MACOS_EPIPE;
            case ENOTCONN:
                return macos_errno::MACOS_ENOTCONN;
            case ECONNRESET:
                return macos_errno::MACOS_ECONNRESET;
            case ECONNREFUSED:
                return macos_errno::MACOS_ECONNREFUSED;
            case EADDRINUSE:
                return macos_errno::MACOS_EADDRINUSE;
            case EADDRNOTAVAIL:
                return macos_errno::MACOS_EADDRNOTAVAIL;
            case EAFNOSUPPORT:
                return macos_errno::MACOS_EAFNOSUPPORT;
            case EPROTONOSUPPORT:
                return macos_errno::MACOS_EPROTONOSUPPORT;
            case ENETUNREACH:
                return macos_errno::MACOS_ENETUNREACH;
            case EHOSTUNREACH:
                return macos_errno::MACOS_EHOSTUNREACH;
            case ETIMEDOUT:
                return macos_errno::MACOS_ETIMEDOUT;
            case EINVAL:
                return macos_errno::MACOS_EINVAL;
            default:
                return macos_errno::MACOS_EIO;
            }
        }

        posix_socket_state* socket_state(posix_fd* file)
        {
            return file && file->type == fd_type::socket && file->socket_state ? file->socket_state.get() : nullptr;
        }

        network::address network_address(const macos_sockaddr_in& guest)
        {
            sockaddr_in host{};
            host.sin_family = AF_INET;
            host.sin_port = guest.port;
            host.sin_addr.s_addr = guest.address;
            return network::address{host};
        }

        macos_sockaddr_in guest_address(const network::address& host)
        {
            macos_sockaddr_in guest{};
            guest.port = host.get_in_addr().sin_port;
            guest.address = host.get_in_addr().sin_addr.s_addr;
            return guest;
        }

        std::optional<network::address> read_guest_address(const macos_syscall_context& c, const uint64_t pointer,
                                                           const uint64_t length)
        {
            std::array<uint8_t, 2> header{};
            if (length < header.size() || !c.emu.try_read_memory(pointer, header.data(), header.size()))
            {
                return std::nullopt;
            }
            if (header[1] == 2 && length >= sizeof(macos_sockaddr_in))
            {
                macos_sockaddr_in guest{};
                if (!c.emu.try_read_memory(pointer, &guest, sizeof(guest)))
                {
                    return std::nullopt;
                }
                return network_address(guest);
            }
            if (header[1] == 30 && length >= sizeof(macos_sockaddr_in6))
            {
                macos_sockaddr_in6 guest{};
                if (!c.emu.try_read_memory(pointer, &guest, sizeof(guest)))
                {
                    return std::nullopt;
                }
                sockaddr_in6 host{};
                host.sin6_family = AF_INET6;
                host.sin6_port = guest.port;
                host.sin6_flowinfo = guest.flowinfo;
                std::memcpy(&host.sin6_addr, guest.address.data(), guest.address.size());
                host.sin6_scope_id = guest.scope_id;
                return network::address{host};
            }
            return std::nullopt;
        }

        bool write_guest_address(const macos_syscall_context& c, const network::address& host,
                                 const uint64_t address_pointer, const uint64_t length_pointer)
        {
            if (address_pointer == 0 || length_pointer == 0)
            {
                return true;
            }
            uint32_t capacity{};
            if (!c.emu.try_read_memory(length_pointer, &capacity, sizeof(capacity)))
            {
                return false;
            }
            std::array<std::byte, sizeof(macos_sockaddr_in6)> encoded{};
            size_t actual{};
            if (host.is_ipv4())
            {
                const auto guest = guest_address(host);
                actual = sizeof(guest);
                std::memcpy(encoded.data(), &guest, actual);
            }
            else if (host.is_ipv6())
            {
                macos_sockaddr_in6 guest{};
                guest.port = host.get_in6_addr().sin6_port;
                guest.flowinfo = host.get_in6_addr().sin6_flowinfo;
                std::memcpy(guest.address.data(), &host.get_in6_addr().sin6_addr, guest.address.size());
                guest.scope_id = host.get_in6_addr().sin6_scope_id;
                actual = sizeof(guest);
                std::memcpy(encoded.data(), &guest, actual);
            }
            else
            {
                return false;
            }
            const auto copied = std::min<size_t>(capacity, actual);
            const auto actual32 = static_cast<uint32_t>(actual);
            return c.emu.try_write_memory(address_pointer, encoded.data(), copied) &&
                   c.emu.try_write_memory(length_pointer, &actual32, sizeof(actual32));
        }

#pragma pack(push, 1)
        struct macos_iovec
        {
            uint64_t base{};
            uint64_t size{};
        };

        struct macos_msghdr
        {
            uint64_t name{};
            uint32_t name_size{};
            uint32_t name_padding{};
            uint64_t iovecs{};
            int32_t iovec_count{};
            uint32_t iovec_padding{};
            uint64_t control{};
            uint32_t control_size{};
            int32_t flags{};
        };
#pragma pack(pop)
        static_assert(sizeof(macos_iovec) == 16);
        static_assert(sizeof(macos_msghdr) == 48);
        constexpr uint64_t macos_socket_payload_limit = 16ULL << 20;

        bool read_iovecs(const macos_syscall_context& c, const macos_msghdr& message,
                         std::vector<macos_iovec>& iovecs, std::vector<std::byte>& payload, const bool read_payload)
        {
            if (message.iovec_count < 0 || message.iovec_count > 1024)
            {
                return false;
            }
            iovecs.resize(static_cast<size_t>(message.iovec_count));
            if (!iovecs.empty() && !c.emu.try_read_memory(message.iovecs, iovecs.data(), iovecs.size() * sizeof(macos_iovec)))
            {
                return false;
            }
            uint64_t total{};
            for (const auto& iovec : iovecs)
            {
                if (iovec.size > macos_socket_payload_limit - total)
                {
                    return false;
                }
                total += iovec.size;
            }
            payload.resize(static_cast<size_t>(total));
            if (read_payload)
            {
                size_t offset{};
                for (const auto& iovec : iovecs)
                {
                    if (iovec.size != 0 &&
                        !c.emu.try_read_memory(iovec.base, payload.data() + offset, static_cast<size_t>(iovec.size)))
                    {
                        return false;
                    }
                    offset += static_cast<size_t>(iovec.size);
                }
            }
            return true;
        }
    }

    namespace
    {
        void open_guest_path(const macos_syscall_context& c, std::string guest_path, const int flags, const uint32_t mode)
        {
            const auto access = posix_access_mode_from_flags(flags);
            if (!access)
            {
                write_macos_syscall_error(c, macos_errno::MACOS_EINVAL);
                return;
            }
            if (guest_path.empty())
            {
                write_macos_syscall_error(c, macos_errno::MACOS_ENOENT);
                return;
            }

            const posix_open_request request{
                .guest_path = std::move(guest_path),
                .access = *access,
                .create = (flags & MACOS_O_CREAT) != 0,
                .exclusive = (flags & MACOS_O_EXCL) != 0,
                .truncate = (flags & MACOS_O_TRUNC) != 0,
                .append = (flags & MACOS_O_APPEND) != 0,
                .directory = (flags & MACOS_O_DIRECTORY) != 0,
                .close_on_exec = (flags & MACOS_O_CLOEXEC) != 0,
                .creation_mode = mode,
                .guest_flags = flags & MACOS_DESCRIPTOR_STATUS_FLAGS,
            };

            const auto result = posix_open(c.emu_ref.fds, c.emu_ref.file_system, request);
            const auto* fd = std::get_if<uint64_t>(&result);
            c.emu_ref.log.log("open(%s, 0x%x) -> %lld\n", request.guest_path.c_str(), static_cast<unsigned>(flags),
                              fd != nullptr ? static_cast<long long>(*fd) : -1LL);
            write_macos_syscall_result(c, result);
        }
    }

    void sys_write(const macos_syscall_context& c)
    {
        const auto fd = static_cast<int>(get_macos_syscall_argument(c.emu, 0));
        const auto buffer_address = get_macos_syscall_argument(c.emu, 1);
        const auto size = get_macos_syscall_argument(c.emu, 2);
        auto* file = c.emu_ref.fds.get(fd);
        if (auto* socket = socket_state(file))
        {
            std::vector<std::byte> buffer(static_cast<size_t>(size));
            if (size != 0 && !c.emu.try_read_memory(buffer_address, buffer.data(), buffer.size()))
            {
                write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
                return;
            }
            errno = 0;
            const auto result = c.emu_ref.network.send(*socket, buffer);
            if (result < 0)
            {
                write_macos_syscall_error(c, macos_socket_errno(errno));
                return;
            }
            write_macos_syscall_success(c, static_cast<uint64_t>(result));
            return;
        }
        write_macos_syscall_result(c, posix_write(io_context(c.emu_ref), fd, buffer_address, size));
    }

    void sys_read(const macos_syscall_context& c)
    {
        const auto fd = static_cast<int>(get_macos_syscall_argument(c.emu, 0));
        const auto buffer_address = get_macos_syscall_argument(c.emu, 1);
        const auto size = get_macos_syscall_argument(c.emu, 2);
        auto* file = c.emu_ref.fds.get(fd);
        if (auto* socket = socket_state(file))
        {
            std::vector<std::byte> buffer(static_cast<size_t>(size));
            errno = 0;
            const auto result = c.emu_ref.network.receive(*socket, buffer);
            if (result < 0)
            {
                write_macos_syscall_error(c, macos_socket_errno(errno));
                return;
            }
            if (result > 0 && !c.emu.try_write_memory(buffer_address, buffer.data(), static_cast<size_t>(result)))
            {
                write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
                return;
            }
            write_macos_syscall_success(c, static_cast<uint64_t>(result));
            return;
        }
        write_macos_syscall_result(c, posix_read(io_context(c.emu_ref), fd, buffer_address, size));
    }

    void sys_lseek(const macos_syscall_context& c)
    {
        const auto fd = static_cast<int>(get_macos_syscall_argument(c.emu, 0));
        const auto offset = static_cast<int64_t>(get_macos_syscall_argument(c.emu, 1));
        const auto whence = static_cast<uint32_t>(get_macos_syscall_argument(c.emu, 2));
        write_macos_syscall_result(c, posix_lseek(c.emu_ref.fds, fd, offset, whence));
    }

    void sys_open(const macos_syscall_context& c)
    {
        const auto requested_path = read_guest_string(c.emu, get_macos_syscall_argument(c.emu, 0));
        if (!requested_path)
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
            return;
        }
        open_guest_path(c, c.emu_ref.resolve_guest_path(*requested_path),
                        static_cast<int>(get_macos_syscall_argument(c.emu, 1)),
                        static_cast<uint32_t>(get_macos_syscall_argument(c.emu, 2)));
    }

    void sys_openat(const macos_syscall_context& c)
    {
        const auto directory = static_cast<int>(get_macos_syscall_argument(c.emu, 0));
        const auto path = read_guest_path_argument(c, 1, directory);
        if (const auto* error = std::get_if<posix_errno>(&path))
        {
            write_macos_syscall_error(c, macos_errno_of(*error));
            return;
        }
        open_guest_path(c, std::get<std::string>(path), static_cast<int>(get_macos_syscall_argument(c.emu, 2)),
                        static_cast<uint32_t>(get_macos_syscall_argument(c.emu, 3)));
    }

    void sys_dup(const macos_syscall_context& c)
    {
        const auto fd = static_cast<int>(get_macos_syscall_argument(c.emu, 0));
        write_macos_syscall_result(c, posix_dup(c.emu_ref.fds, fd, 0, false, MACOS_DESCRIPTOR_LIMIT));
    }

    void sys_dup2(const macos_syscall_context& c)
    {
        const auto fd = static_cast<int>(get_macos_syscall_argument(c.emu, 0));
        const auto new_fd = static_cast<int>(get_macos_syscall_argument(c.emu, 1));
        write_macos_syscall_result(c, posix_dup2(c.emu_ref.fds, fd, new_fd, MACOS_DESCRIPTOR_LIMIT));
    }

    // XNU returns both ends in registers; libSystem's pipe() stores them into the caller's array.
    void sys_pipe(const macos_syscall_context& c)
    {
        const auto result = posix_create_pipe(c.emu_ref.fds, 0, false);
        if (const auto* error = std::get_if<posix_errno>(&result))
        {
            write_macos_syscall_error(c, macos_errno_of(*error));
            return;
        }

        const auto& created = std::get<posix_pipe>(result);
        write_macos_syscall_success(c, static_cast<uint64_t>(created.read_fd));
        c.emu.reg(x86_register::rdx, static_cast<uint64_t>(created.write_fd));
    }

    void sys_getdtablesize(const macos_syscall_context& c)
    {
        write_macos_syscall_success(c, MACOS_DESCRIPTOR_LIMIT);
    }

    void sys_close(const macos_syscall_context& c)
    {
        const auto fd = static_cast<int>(get_macos_syscall_argument(c.emu, 0));
        write_macos_syscall_result(c, posix_close(c.emu_ref.fds, fd));
    }

    void sys_fcntl(const macos_syscall_context& c)
    {
        const auto fd = static_cast<int>(get_macos_syscall_argument(c.emu, 0));
        const auto command = get_macos_syscall_argument(c.emu, 1);
        const auto argument = get_macos_syscall_argument(c.emu, 2);

        c.emu_ref.log.log("fcntl(%d, %llu, 0x%llx)\n", fd, static_cast<unsigned long long>(command),
                          static_cast<unsigned long long>(argument));

        const auto* file = c.emu_ref.fds.get(fd);
        if (file == nullptr)
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EBADF);
            return;
        }

        switch (command)
        {
        case MACOS_F_DUPFD:
        case MACOS_F_DUPFD_CLOEXEC:
            write_macos_syscall_result(
                c, posix_dup(c.emu_ref.fds, fd, static_cast<int>(argument), command == MACOS_F_DUPFD_CLOEXEC, MACOS_DESCRIPTOR_LIMIT));
            return;
        case MACOS_F_GETFD:
            write_macos_syscall_result(c, posix_get_descriptor_flags(c.emu_ref.fds, fd));
            return;
        case MACOS_F_SETFD:
            write_macos_syscall_result(c, posix_set_descriptor_flags(c.emu_ref.fds, fd, argument));
            return;
        case MACOS_F_GETFL:
            write_macos_syscall_result(c, posix_get_status_flags(c.emu_ref.fds, fd));
            return;
        // XNU's F_GETPATH and F_NOCACHE only apply to vnodes; pipes and sockets get EBADF.
        case MACOS_F_NOCACHE:
            if (!is_vnode(*file))
            {
                write_macos_syscall_error(c, macos_errno::MACOS_EBADF);
                return;
            }

            write_macos_syscall_success(c, 0);
            return;
        case MACOS_F_GETPATH:
            if (!is_vnode(*file))
            {
                write_macos_syscall_error(c, macos_errno::MACOS_EBADF);
                return;
            }

            if (file->guest_path.size() + 1 > MACOS_MAXPATHLEN ||
                !c.emu.try_write_memory(argument, file->guest_path.c_str(), file->guest_path.size() + 1))
            {
                write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
                return;
            }

            write_macos_syscall_success(c, 0);
            return;
        default:
            write_macos_syscall_error(c, macos_errno::MACOS_EINVAL);
            return;
        }
    }

    void sys_fsgetpath(const macos_syscall_context& c)
    {
        const auto buffer = get_macos_syscall_argument(c.emu, 0);
        const auto buffer_size = get_macos_syscall_argument(c.emu, 1);
        const auto fsid_pointer = get_macos_syscall_argument(c.emu, 2);

        macos_file_id id{.object_id = get_macos_syscall_argument(c.emu, 3)};
        if (!c.emu.try_read_memory(fsid_pointer, id.fsid.data(), sizeof(id.fsid)))
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
            return;
        }

        const auto* path = c.emu_ref.file_ids.find(id);
        if (path == nullptr)
        {
            write_macos_syscall_error(c, macos_errno::MACOS_ENOENT);
            return;
        }

        const auto length = path->size() + 1;
        if (length > buffer_size || !c.emu.try_write_memory(buffer, path->c_str(), length))
        {
            write_macos_syscall_error(c, macos_errno::MACOS_ENOSPC);
            return;
        }

        write_macos_syscall_success(c, length);
    }

    // POSIX shared memory objects are created by system daemons (notifyd, ...), which do not run in the emulator.
    void sys_shm_open(const macos_syscall_context& c)
    {
        const auto name = read_guest_string(c.emu, get_macos_syscall_argument(c.emu, 0));
        c.emu_ref.log.log("shm_open(%s) -> ENOENT\n", name ? name->c_str() : "?");
        write_macos_syscall_error(c, name ? macos_errno::MACOS_ENOENT : macos_errno::MACOS_EFAULT);
    }

    // XNU's ioctl() sets close-on-exec and non-blocking mode for every descriptor. Pipes and the standard streams then
    // behave as its pipe_ioctl and files as its vn_ioctl: async and readable-byte queries succeed, and everything else
    // is ENOTTY.
    void sys_ioctl(const macos_syscall_context& c)
    {
        const auto fd = static_cast<int>(get_macos_syscall_argument(c.emu, 0));
        const auto request = get_macos_syscall_argument(c.emu, 1);
        const auto argument = get_macos_syscall_argument(c.emu, 2);

        const auto* file = c.emu_ref.fds.get(fd);
        if (file == nullptr)
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EBADF);
            return;
        }

        const auto file_request = file_ioctl(request);
        if (file_request && takes_file_ioctl(*file, *file_request))
        {
            write_macos_syscall_result(c, posix_ioctl(io_context(c.emu_ref), fd, *file_request, argument));
            return;
        }

        if (posix_has_file_ioctls(*file))
        {
            write_macos_syscall_error(c, macos_errno::MACOS_ENOTTY);
            return;
        }

        c.emu_ref.log.error("Unhandled ioctl(%d, 0x%llx)\n", fd, static_cast<unsigned long long>(request));
        c.emu_ref.stop();
    }

    void sys_socket(const macos_syscall_context& c)
    {
        constexpr int af_unix = 1;
        constexpr int af_inet = 2;
        constexpr int af_inet6 = 30;
        constexpr int sock_stream = 1;
        constexpr int sock_dgram = 2;

        const auto domain = static_cast<int>(get_macos_syscall_argument(c.emu, 0));
        const auto type = static_cast<int>(get_macos_syscall_argument(c.emu, 1));
        [[maybe_unused]] const auto protocol = static_cast<int>(get_macos_syscall_argument(c.emu, 2));
        if ((domain != af_unix && domain != af_inet && domain != af_inet6) ||
            (type != sock_stream && type != sock_dgram))
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EAFNOSUPPORT);
            return;
        }
        write_macos_syscall_success(c, static_cast<uint64_t>(open_socket(c.emu_ref.fds, domain, type, protocol)));
    }

    void sys_connect(const macos_syscall_context& c)
    {
        constexpr int af_unix = 1;
        auto* file = c.emu_ref.fds.get(static_cast<int>(get_macos_syscall_argument(c.emu, 0)));
        auto* socket = socket_state(file);
        if (!socket)
        {
            write_macos_syscall_error(c, file == nullptr ? macos_errno::MACOS_EBADF : macos_errno::MACOS_ENOTSOCK);
            return;
        }
        if (socket->domain == af_unix)
        {
            write_macos_syscall_error(c, macos_errno::MACOS_ENOENT);
            return;
        }
        const auto remote = read_guest_address(c, get_macos_syscall_argument(c.emu, 1),
                                               get_macos_syscall_argument(c.emu, 2));
        if (!remote || remote->get_family() != (socket->domain == 2 ? AF_INET : AF_INET6))
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EAFNOSUPPORT);
            return;
        }
        errno = 0;
        if (c.emu_ref.network.connect(*socket, *remote) != 0)
        {
            socket->so_error = errno;
            write_macos_syscall_error(c, macos_socket_errno(errno));
            return;
        }
        socket->connected = true;
        if (remote->is_ipv4())
        {
            socket->peer_port = remote->get_in_addr().sin_port;
            socket->peer_addr = remote->get_in_addr().sin_addr.s_addr;
        }
        write_macos_syscall_success(c, 0);
    }

    void sys_bind(const macos_syscall_context& c)
    {
        auto* file = c.emu_ref.fds.get(static_cast<int>(get_macos_syscall_argument(c.emu, 0)));
        auto* socket = socket_state(file);
        if (!socket)
        {
            write_macos_syscall_error(c, file == nullptr ? macos_errno::MACOS_EBADF : macos_errno::MACOS_ENOTSOCK);
            return;
        }
        const auto local = read_guest_address(c, get_macos_syscall_argument(c.emu, 1),
                                              get_macos_syscall_argument(c.emu, 2));
        if (!local || local->get_family() != (socket->domain == 2 ? AF_INET : AF_INET6))
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EAFNOSUPPORT);
            return;
        }
        errno = 0;
        if (c.emu_ref.network.bind(*socket, *local) != 0)
        {
            write_macos_syscall_error(c, macos_socket_errno(errno));
            return;
        }
        if (local->is_ipv4())
        {
            socket->bound_port = local->get_in_addr().sin_port;
            socket->bound_addr = local->get_in_addr().sin_addr.s_addr;
        }
        write_macos_syscall_success(c, 0);
    }

    void sys_listen(const macos_syscall_context& c)
    {
        auto* file = c.emu_ref.fds.get(static_cast<int>(get_macos_syscall_argument(c.emu, 0)));
        auto* socket = socket_state(file);
        if (!socket)
        {
            write_macos_syscall_error(c, file == nullptr ? macos_errno::MACOS_EBADF : macos_errno::MACOS_ENOTSOCK);
            return;
        }
        errno = 0;
        if (c.emu_ref.network.listen(*socket, static_cast<int>(get_macos_syscall_argument(c.emu, 1))) != 0)
        {
            write_macos_syscall_error(c, macos_socket_errno(errno));
            return;
        }
        socket->listening = true;
        write_macos_syscall_success(c, 0);
    }

    void sys_accept(const macos_syscall_context& c)
    {
        auto* file = c.emu_ref.fds.get(static_cast<int>(get_macos_syscall_argument(c.emu, 0)));
        auto* socket = socket_state(file);
        if (!socket)
        {
            write_macos_syscall_error(c, file == nullptr ? macos_errno::MACOS_EBADF : macos_errno::MACOS_ENOTSOCK);
            return;
        }
        auto accepted = std::make_shared<posix_socket_state>();
        network::address remote{};
        errno = 0;
        if (c.emu_ref.network.accept(*socket, *accepted, remote) != 0)
        {
            write_macos_syscall_error(c, macos_socket_errno(errno));
            return;
        }
        posix_fd descriptor{};
        descriptor.type = fd_type::socket;
        descriptor.flags = MACOS_O_RDWR;
        descriptor.socket_state = std::move(accepted);
        const auto result = c.emu_ref.fds.allocate(std::move(descriptor));
        if (!write_guest_address(c, remote, get_macos_syscall_argument(c.emu, 1),
                                 get_macos_syscall_argument(c.emu, 2)))
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
            return;
        }
        write_macos_syscall_success(c, static_cast<uint64_t>(result));
    }

    void sys_getsockname(const macos_syscall_context& c)
    {
        auto* file = c.emu_ref.fds.get(static_cast<int>(get_macos_syscall_argument(c.emu, 0)));
        auto* socket = socket_state(file);
        if (!socket)
        {
            write_macos_syscall_error(c, file == nullptr ? macos_errno::MACOS_EBADF : macos_errno::MACOS_ENOTSOCK);
            return;
        }
        const auto local = posix_network::local_endpoint(*socket);
        if (!local || !write_guest_address(c, *local, get_macos_syscall_argument(c.emu, 1),
                                            get_macos_syscall_argument(c.emu, 2)))
        {
            write_macos_syscall_error(c, local ? macos_errno::MACOS_EFAULT : macos_errno::MACOS_EINVAL);
            return;
        }
        write_macos_syscall_success(c, 0);
    }

    void sys_getsockopt(const macos_syscall_context& c)
    {
        constexpr int sol_socket = 0xFFFF;
        constexpr int so_reuseaddr = 0x0004;
        constexpr int so_keepalive = 0x0008;
        constexpr int so_reuseport = 0x0200;
        constexpr int so_sndbuf = 0x1001;
        constexpr int so_rcvbuf = 0x1002;
        constexpr int so_error = 0x1007;
        constexpr int so_type = 0x1008;
        auto* file = c.emu_ref.fds.get(static_cast<int>(get_macos_syscall_argument(c.emu, 0)));
        auto* socket = socket_state(file);
        if (!socket)
        {
            write_macos_syscall_error(c, file == nullptr ? macos_errno::MACOS_EBADF : macos_errno::MACOS_ENOTSOCK);
            return;
        }
        if (static_cast<int>(get_macos_syscall_argument(c.emu, 1)) != sol_socket)
        {
            write_macos_syscall_error(c, macos_errno::MACOS_ENOPROTOOPT);
            return;
        }
        int value{};
        switch (static_cast<int>(get_macos_syscall_argument(c.emu, 2)))
        {
        case so_reuseaddr:
            value = socket->so_reuseaddr;
            break;
        case so_keepalive:
            value = socket->so_keepalive;
            break;
        case so_reuseport:
            value = socket->so_reuseport;
            break;
        case so_sndbuf:
            value = socket->so_sndbuf;
            break;
        case so_rcvbuf:
            value = socket->so_rcvbuf;
            break;
        case so_error:
            value = socket->so_error;
            socket->so_error = 0;
            break;
        case so_type:
            value = socket->type;
            break;
        default:
            write_macos_syscall_error(c, macos_errno::MACOS_ENOPROTOOPT);
            return;
        }
        uint32_t capacity{};
        const auto value_pointer = get_macos_syscall_argument(c.emu, 3);
        const auto length_pointer = get_macos_syscall_argument(c.emu, 4);
        if (!c.emu.try_read_memory(length_pointer, &capacity, sizeof(capacity)) || capacity < sizeof(value) ||
            !c.emu.try_write_memory(value_pointer, &value, sizeof(value)))
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
            return;
        }
        const uint32_t actual = sizeof(value);
        c.emu.write_memory(length_pointer, &actual, sizeof(actual));
        write_macos_syscall_success(c, 0);
    }

    void sys_shutdown(const macos_syscall_context& c)
    {
        auto* file = c.emu_ref.fds.get(static_cast<int>(get_macos_syscall_argument(c.emu, 0)));
        auto* socket = socket_state(file);
        const auto how = static_cast<int>(get_macos_syscall_argument(c.emu, 1));
        if (!socket)
        {
            write_macos_syscall_error(c, file == nullptr ? macos_errno::MACOS_EBADF : macos_errno::MACOS_ENOTSOCK);
            return;
        }
        if (how < 0 || how > 2)
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EINVAL);
            return;
        }
        errno = 0;
        if (c.emu_ref.network.shutdown(*socket, how) != 0)
        {
            write_macos_syscall_error(c, macos_socket_errno(errno));
            return;
        }
        write_macos_syscall_success(c, 0);
    }

    void sys_socketpair(const macos_syscall_context& c)
    {
        const auto domain = static_cast<int>(get_macos_syscall_argument(c.emu, 0));
        const auto type = static_cast<int>(get_macos_syscall_argument(c.emu, 1));
        [[maybe_unused]] const auto protocol = static_cast<int>(get_macos_syscall_argument(c.emu, 2));
        if (domain != 1 || (type != SOCK_STREAM && type != SOCK_DGRAM))
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EAFNOSUPPORT);
            return;
        }
#if defined(_WIN32)
        write_macos_syscall_error(c, macos_errno::MACOS_ENOTSUP);
#else
        std::array<int, 2> host{};
        if (::socketpair(AF_UNIX, type, protocol, host.data()) != 0)
        {
            write_macos_syscall_error(c, macos_socket_errno(errno));
            return;
        }
        std::array<int, 2> guest{};
        for (size_t index = 0; index < guest.size(); ++index)
        {
            posix_fd descriptor{};
            descriptor.type = fd_type::socket;
            descriptor.flags = MACOS_O_RDWR;
            descriptor.socket_state = std::make_shared<posix_socket_state>();
            descriptor.socket_state->domain = domain;
            descriptor.socket_state->type = type;
            descriptor.socket_state->protocol = protocol;
            descriptor.socket_state->connected = true;
            descriptor.socket_state->internal = true;
            descriptor.socket_state->host_socket = host[index];
            guest[index] = c.emu_ref.fds.allocate(std::move(descriptor));
        }
        if (!c.emu.try_write_memory(get_macos_syscall_argument(c.emu, 3), guest.data(), sizeof(guest)))
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
            return;
        }
        write_macos_syscall_success(c, 0);
#endif
    }

    void sys_setsockopt(const macos_syscall_context& c)
    {
        constexpr int sol_socket = 0xFFFF;
        constexpr int so_reuseaddr = 0x0004;
        constexpr int so_keepalive = 0x0008;
        constexpr int so_reuseport = 0x0200;
        constexpr int so_sndbuf = 0x1001;
        constexpr int so_rcvbuf = 0x1002;
        constexpr int so_nosigpipe = 0x1022;
        auto* file = c.emu_ref.fds.get(static_cast<int>(get_macos_syscall_argument(c.emu, 0)));
        auto* socket = socket_state(file);
        if (!socket)
        {
            write_macos_syscall_error(c, file == nullptr ? macos_errno::MACOS_EBADF : macos_errno::MACOS_ENOTSOCK);
            return;
        }
        const auto level = static_cast<int>(get_macos_syscall_argument(c.emu, 1));
        const auto option = static_cast<int>(get_macos_syscall_argument(c.emu, 2));
        const auto value_address = get_macos_syscall_argument(c.emu, 3);
        const auto value_size = get_macos_syscall_argument(c.emu, 4);
        int value{};
        if (level != sol_socket || value_size != sizeof(value) ||
            !c.emu.try_read_memory(value_address, &value, sizeof(value)))
        {
            write_macos_syscall_error(c, level == sol_socket ? macos_errno::MACOS_EFAULT : macos_errno::MACOS_ENOPROTOOPT);
            return;
        }
        switch (option)
        {
        case so_reuseaddr:
            socket->so_reuseaddr = value;
            break;
        case so_keepalive:
            socket->so_keepalive = value;
            break;
        case so_reuseport:
            socket->so_reuseport = value;
            break;
        case so_sndbuf:
            socket->so_sndbuf = value;
            break;
        case so_rcvbuf:
            socket->so_rcvbuf = value;
            break;
        case so_nosigpipe:
            break;
        default:
            write_macos_syscall_error(c, macos_errno::MACOS_ENOPROTOOPT);
            return;
        }
#if !defined(_WIN32)
        if (socket->host_socket >= 0 && option != so_nosigpipe)
        {
            int host_option{};
            switch (option)
            {
            case so_reuseaddr:
                host_option = SO_REUSEADDR;
                break;
            case so_keepalive:
                host_option = SO_KEEPALIVE;
                break;
            case so_reuseport:
                host_option = SO_REUSEPORT;
                break;
            case so_sndbuf:
                host_option = SO_SNDBUF;
                break;
            default:
                host_option = SO_RCVBUF;
                break;
            }
            (void)::setsockopt(socket->host_socket, SOL_SOCKET, host_option, &value, sizeof(value));
        }
#endif
        write_macos_syscall_success(c, 0);
    }

    void sys_sendto(const macos_syscall_context& c)
    {
        auto* file = c.emu_ref.fds.get(static_cast<int>(get_macos_syscall_argument(c.emu, 0)));
        auto* socket = socket_state(file);
        if (!socket)
        {
            write_macos_syscall_error(c, file == nullptr ? macos_errno::MACOS_EBADF : macos_errno::MACOS_ENOTSOCK);
            return;
        }
        const auto buffer_address = get_macos_syscall_argument(c.emu, 1);
        const auto size = static_cast<size_t>(get_macos_syscall_argument(c.emu, 2));
        const auto flags = static_cast<int>(get_macos_syscall_argument(c.emu, 3));
        const auto address_pointer = get_macos_syscall_argument(c.emu, 4);
        const auto address_length = get_macos_syscall_argument(c.emu, 5);
        std::vector<std::byte> buffer(size);
        if (size != 0 && !c.emu.try_read_memory(buffer_address, buffer.data(), size))
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
            return;
        }
        errno = 0;
        int64_t result{};
        if (address_pointer == 0)
        {
            result = c.emu_ref.network.send(*socket, buffer, flags);
        }
        else
        {
            const auto remote = read_guest_address(c, address_pointer, address_length);
            if (!remote)
            {
                write_macos_syscall_error(c, macos_errno::MACOS_EAFNOSUPPORT);
                return;
            }
            result = c.emu_ref.network.send_to(*socket, *remote, buffer, flags);
            if (result >= 0 && remote->is_ipv4())
            {
                socket->peer_port = remote->get_in_addr().sin_port;
                socket->peer_addr = remote->get_in_addr().sin_addr.s_addr;
            }
        }
        if (result < 0)
        {
            write_macos_syscall_error(c, macos_socket_errno(errno));
            return;
        }
        write_macos_syscall_success(c, static_cast<uint64_t>(result));
    }

    void sys_sendmsg(const macos_syscall_context& c)
    {
        auto* file = c.emu_ref.fds.get(static_cast<int>(get_macos_syscall_argument(c.emu, 0)));
        auto* socket = socket_state(file);
        if (!socket)
        {
            write_macos_syscall_error(c, file == nullptr ? macos_errno::MACOS_EBADF : macos_errno::MACOS_ENOTSOCK);
            return;
        }
        macos_msghdr message{};
        const auto message_pointer = get_macos_syscall_argument(c.emu, 1);
        if (!c.emu.try_read_memory(message_pointer, &message, sizeof(message)))
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
            return;
        }
        std::vector<macos_iovec> iovecs{};
        std::vector<std::byte> payload{};
        if (!read_iovecs(c, message, iovecs, payload, true))
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EINVAL);
            return;
        }
        errno = 0;
        int64_t result{};
        if (message.name == 0)
        {
            result = c.emu_ref.network.send(*socket, payload, static_cast<int>(get_macos_syscall_argument(c.emu, 2)));
        }
        else
        {
            const auto remote = read_guest_address(c, message.name, message.name_size);
            if (!remote)
            {
                write_macos_syscall_error(c, macos_errno::MACOS_EAFNOSUPPORT);
                return;
            }
            result = c.emu_ref.network.send_to(*socket, *remote, payload,
                                               static_cast<int>(get_macos_syscall_argument(c.emu, 2)));
            if (result >= 0 && remote->is_ipv4())
            {
                socket->peer_port = remote->get_in_addr().sin_port;
                socket->peer_addr = remote->get_in_addr().sin_addr.s_addr;
            }
        }
        if (result < 0)
        {
            write_macos_syscall_error(c, macos_socket_errno(errno));
            return;
        }
        write_macos_syscall_success(c, static_cast<uint64_t>(result));
    }

    void sys_recvmsg(const macos_syscall_context& c)
    {
        auto* file = c.emu_ref.fds.get(static_cast<int>(get_macos_syscall_argument(c.emu, 0)));
        auto* socket = socket_state(file);
        if (!socket)
        {
            write_macos_syscall_error(c, file == nullptr ? macos_errno::MACOS_EBADF : macos_errno::MACOS_ENOTSOCK);
            return;
        }
        macos_msghdr message{};
        const auto message_pointer = get_macos_syscall_argument(c.emu, 1);
        if (!c.emu.try_read_memory(message_pointer, &message, sizeof(message)))
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
            return;
        }
        std::vector<macos_iovec> iovecs{};
        std::vector<std::byte> payload{};
        if (!read_iovecs(c, message, iovecs, payload, false))
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EINVAL);
            return;
        }
        network::address remote{};
        errno = 0;
        const auto result = c.emu_ref.network.receive_from(
            *socket, remote, payload, static_cast<int>(get_macos_syscall_argument(c.emu, 2)));
        if (result < 0)
        {
            write_macos_syscall_error(c, macos_socket_errno(errno));
            return;
        }
        auto remaining = static_cast<size_t>(result);
        size_t offset{};
        for (const auto& iovec : iovecs)
        {
            const auto copied = std::min<size_t>(remaining, static_cast<size_t>(iovec.size));
            if (copied != 0 && !c.emu.try_write_memory(iovec.base, payload.data() + offset, copied))
            {
                write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
                return;
            }
            offset += copied;
            remaining -= copied;
            if (remaining == 0)
            {
                break;
            }
        }
        if (message.name != 0 &&
            !write_guest_address(c, remote, message.name, message_pointer + 8))
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
            return;
        }
        const uint32_t no_control{};
        const int32_t no_flags{};
        c.emu.write_memory(message_pointer + 40, &no_control, sizeof(no_control));
        c.emu.write_memory(message_pointer + 44, &no_flags, sizeof(no_flags));
        write_macos_syscall_success(c, static_cast<uint64_t>(result));
    }

    void sys_recvfrom(const macos_syscall_context& c)
    {
        auto* file = c.emu_ref.fds.get(static_cast<int>(get_macos_syscall_argument(c.emu, 0)));
        auto* socket = socket_state(file);
        if (!socket)
        {
            write_macos_syscall_error(c, file == nullptr ? macos_errno::MACOS_EBADF : macos_errno::MACOS_ENOTSOCK);
            return;
        }
        const auto buffer_address = get_macos_syscall_argument(c.emu, 1);
        const auto size = static_cast<size_t>(get_macos_syscall_argument(c.emu, 2));
        const auto flags = static_cast<int>(get_macos_syscall_argument(c.emu, 3));
        const auto address_pointer = get_macos_syscall_argument(c.emu, 4);
        const auto address_length_pointer = get_macos_syscall_argument(c.emu, 5);
        std::vector<std::byte> buffer(size);
        network::address remote{};
        errno = 0;
        const auto result = c.emu_ref.network.receive_from(*socket, remote, buffer, flags);
        if (result < 0)
        {
            write_macos_syscall_error(c, macos_socket_errno(errno));
            return;
        }
        if (result > 0 && !c.emu.try_write_memory(buffer_address, buffer.data(), static_cast<size_t>(result)))
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
            return;
        }
        if (!write_guest_address(c, remote, address_pointer, address_length_pointer))
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
            return;
        }
        write_macos_syscall_success(c, static_cast<uint64_t>(result));
    }

    void sys_poll(const macos_syscall_context& c)
    {
#pragma pack(push, 1)
        struct macos_pollfd
        {
            int32_t fd{};
            int16_t events{};
            int16_t revents{};
        };
#pragma pack(pop)
        static_assert(sizeof(macos_pollfd) == 8);
        constexpr int16_t pollin = 0x0001;
        constexpr int16_t pollout = 0x0004;
        constexpr int16_t pollnval = 0x0020;

        const auto descriptors = get_macos_syscall_argument(c.emu, 0);
        const auto count = get_macos_syscall_argument(c.emu, 1);
        const auto timeout = static_cast<int>(get_macos_syscall_argument(c.emu, 2));
        if (count > 1024)
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EINVAL);
            return;
        }
        const auto scan = [&]() -> std::optional<uint64_t> {
            uint64_t ready{};
            for (uint64_t index = 0; index < count; ++index)
            {
                const auto address = descriptors + index * sizeof(macos_pollfd);
                macos_pollfd descriptor{};
                if (!c.emu.try_read_memory(address, &descriptor, sizeof(descriptor)))
                {
                    return std::nullopt;
                }
                descriptor.revents = 0;
                const auto* file = c.emu_ref.fds.get(descriptor.fd);
                if (file == nullptr)
                {
                    descriptor.revents = pollnval;
                }
                else if (file->type == fd_type::socket && file->socket_state)
                {
                    if ((descriptor.events & pollin) != 0 && posix_socket_readable(*file->socket_state))
                    {
                        descriptor.revents |= pollin;
                    }
                    if ((descriptor.events & pollout) != 0 && posix_socket_writable(*file->socket_state))
                    {
                        descriptor.revents |= pollout;
                    }
                }
                else if ((descriptor.events & (pollin | pollout)) != 0)
                {
                    descriptor.revents = static_cast<int16_t>(descriptor.events & (pollin | pollout));
                }
                if (descriptor.revents != 0)
                {
                    ++ready;
                }
                if (!c.emu.try_write_memory(address, &descriptor, sizeof(descriptor)))
                {
                    return std::nullopt;
                }
            }
            return ready;
        };
        const auto start = c.emu_ref.clock().monotonic_nanoseconds();
        const auto timeout_ns = timeout < 0 ? UINT64_MAX : static_cast<uint64_t>(timeout) * 1'000'000ULL;
        const auto deadline = timeout_ns == UINT64_MAX || timeout_ns > UINT64_MAX - start ? UINT64_MAX : start + timeout_ns;
        auto ready = scan();
        while (ready && *ready == 0 && timeout != 0 && !c.emu_ref.stop_requested() &&
               !c.emu_ref.clock().expired() && c.emu_ref.clock().monotonic_nanoseconds() < deadline)
        {
            c.emu_ref.clock().wait_for(std::chrono::milliseconds(1));
            ready = scan();
        }
        if (!ready)
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
            return;
        }
        write_macos_syscall_success(c, *ready);
    }

    void sys_select(const macos_syscall_context& c)
    {
        constexpr size_t fd_set_size = 128;
        const auto descriptor_count = static_cast<int>(get_macos_syscall_argument(c.emu, 0));
        if (descriptor_count < 0 || descriptor_count > static_cast<int>(fd_set_size * 8))
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EINVAL);
            return;
        }
        const auto read_pointer = get_macos_syscall_argument(c.emu, 1);
        const auto write_pointer = get_macos_syscall_argument(c.emu, 2);
        const auto except_pointer = get_macos_syscall_argument(c.emu, 3);
        const auto timeout_pointer = get_macos_syscall_argument(c.emu, 4);
        std::array<uint8_t, fd_set_size> requested_read{};
        std::array<uint8_t, fd_set_size> requested_write{};
        std::array<uint8_t, fd_set_size> requested_except{};
        const auto read_set = [&](const uint64_t pointer, auto& set) {
            return pointer == 0 || c.emu.try_read_memory(pointer, set.data(), set.size());
        };
        if (!read_set(read_pointer, requested_read) || !read_set(write_pointer, requested_write) ||
            !read_set(except_pointer, requested_except))
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
            return;
        }
        for (int fd = 0; fd < descriptor_count; ++fd)
        {
            const auto mask = static_cast<uint8_t>(1U << (fd % 8));
            const auto index = static_cast<size_t>(fd / 8);
            if (((requested_read[index] | requested_write[index] | requested_except[index]) & mask) != 0 &&
                c.emu_ref.fds.get(fd) == nullptr)
            {
                write_macos_syscall_error(c, macos_errno::MACOS_EBADF);
                return;
            }
        }
        int64_t timeout_us = -1;
        if (timeout_pointer != 0)
        {
            std::array<int64_t, 2> timeout{};
            if (!c.emu.try_read_memory(timeout_pointer, timeout.data(), sizeof(timeout)) ||
                timeout[0] < 0 || timeout[1] < 0 || timeout[1] >= 1'000'000 ||
                timeout[0] > (INT64_MAX - timeout[1]) / 1'000'000)
            {
                write_macos_syscall_error(c, macos_errno::MACOS_EINVAL);
                return;
            }
            timeout_us = timeout[0] * 1'000'000 + timeout[1];
        }
        const auto scan = [&]() -> std::optional<int> {
            std::array<uint8_t, fd_set_size> ready_read{};
            std::array<uint8_t, fd_set_size> ready_write{};
            int ready{};
            for (int fd = 0; fd < descriptor_count; ++fd)
            {
                const auto mask = static_cast<uint8_t>(1U << (fd % 8));
                const auto index = static_cast<size_t>(fd / 8);
                const auto* file = c.emu_ref.fds.get(fd);
                if (file == nullptr)
                {
                    continue;
                }
                bool descriptor_ready{};
                if ((requested_read[index] & mask) != 0 &&
                    (file->type != fd_type::socket ||
                     (file->socket_state && posix_socket_readable(*file->socket_state))))
                {
                    ready_read[index] |= mask;
                    descriptor_ready = true;
                }
                if ((requested_write[index] & mask) != 0 &&
                    (file->type != fd_type::socket ||
                     (file->socket_state && posix_socket_writable(*file->socket_state))))
                {
                    ready_write[index] |= mask;
                    descriptor_ready = true;
                }
                ready += descriptor_ready ? 1 : 0;
            }
            if ((read_pointer != 0 && !c.emu.try_write_memory(read_pointer, ready_read.data(), ready_read.size())) ||
                (write_pointer != 0 && !c.emu.try_write_memory(write_pointer, ready_write.data(), ready_write.size())))
            {
                return std::nullopt;
            }
            if (except_pointer != 0)
            {
                const std::array<uint8_t, fd_set_size> empty{};
                if (!c.emu.try_write_memory(except_pointer, empty.data(), empty.size()))
                {
                    return std::nullopt;
                }
            }
            return ready;
        };
        const auto start = c.emu_ref.clock().monotonic_nanoseconds();
        const auto wait_ns = timeout_us < 0 ? UINT64_MAX : static_cast<uint64_t>(timeout_us) * 1'000ULL;
        const auto deadline = wait_ns == UINT64_MAX || wait_ns > UINT64_MAX - start ? UINT64_MAX : start + wait_ns;
        auto ready = scan();
        while (ready && *ready == 0 && timeout_us != 0 && !c.emu_ref.stop_requested() &&
               !c.emu_ref.clock().expired() && c.emu_ref.clock().monotonic_nanoseconds() < deadline)
        {
            c.emu_ref.clock().wait_for(std::chrono::milliseconds(1));
            ready = scan();
        }
        if (!ready)
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
            return;
        }
        write_macos_syscall_success(c, static_cast<uint64_t>(*ready));
    }

    void sys_getpeername(const macos_syscall_context& c)
    {
        auto* file = c.emu_ref.fds.get(static_cast<int>(get_macos_syscall_argument(c.emu, 0)));
        auto* socket = socket_state(file);
        if (!socket)
        {
            write_macos_syscall_error(c, file == nullptr ? macos_errno::MACOS_EBADF : macos_errno::MACOS_ENOTSOCK);
            return;
        }
        if (!socket->connected)
        {
            write_macos_syscall_error(c, macos_errno::MACOS_ENOTCONN);
            return;
        }
        auto peer = posix_network::peer_endpoint(*socket);
        if (!peer && socket->domain == 2)
        {
            sockaddr_in fallback{};
            fallback.sin_family = AF_INET;
            fallback.sin_port = socket->peer_port;
            fallback.sin_addr.s_addr = socket->peer_addr;
            peer = network::address{fallback};
        }
        if (!peer || !write_guest_address(c, *peer, get_macos_syscall_argument(c.emu, 1),
                                          get_macos_syscall_argument(c.emu, 2)))
        {
            write_macos_syscall_error(c, peer ? macos_errno::MACOS_EFAULT : macos_errno::MACOS_ENOTCONN);
            return;
        }
        write_macos_syscall_success(c, 0);
    }
    namespace
    {
#pragma pack(push, 1)
        struct macos_kevent
        {
            uint64_t ident{};
            int16_t filter{};
            uint16_t flags{};
            uint32_t fflags{};
            int64_t data{};
            uint64_t udata{};
        };
#pragma pack(pop)
        static_assert(sizeof(macos_kevent) == 32);
        constexpr int16_t evfilt_read = -1;
        constexpr int16_t evfilt_write = -2;
        constexpr int16_t evfilt_user = -10;
        constexpr uint16_t ev_add = 0x0001;
        constexpr uint16_t ev_delete = 0x0002;
        constexpr uint16_t ev_enable = 0x0004;
        constexpr uint16_t ev_disable = 0x0008;
        constexpr uint16_t ev_oneshot = 0x0010;
        constexpr uint16_t ev_clear = 0x0020;
        constexpr uint16_t supported_flags = ev_add | ev_delete | ev_enable | ev_disable | ev_oneshot | ev_clear;
        constexpr uint32_t kqueue_filter_mask = 0xFFFF;
        constexpr uint32_t kqueue_clear = 1U << 30U;
        constexpr uint32_t kqueue_oneshot = 1U << 31U;
    }

    void sys_kqueue(const macos_syscall_context& c)
    {
        posix_fd queue{};
        queue.type = fd_type::kqueue;
        write_macos_syscall_success(c, c.emu_ref.fds.allocate(std::move(queue), true));
    }

    void sys_kevent(const macos_syscall_context& c)
    {
        const auto queue_number = static_cast<int>(get_macos_syscall_argument(c.emu, 0));
        auto* queue = c.emu_ref.fds.get(queue_number);
        const auto changes_address = get_macos_syscall_argument(c.emu, 1);
        const auto change_count = get_macos_syscall_argument(c.emu, 2);
        const auto events_address = get_macos_syscall_argument(c.emu, 3);
        const auto event_count = get_macos_syscall_argument(c.emu, 4);
        const auto timeout_address = get_macos_syscall_argument(c.emu, 5);
        if (queue == nullptr || queue->type != fd_type::kqueue)
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EBADF);
            return;
        }
        if (change_count > 1024 || event_count > 1024)
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EINVAL);
            return;
        }
        std::vector<macos_kevent> changes(static_cast<size_t>(change_count));
        if (change_count != 0 &&
            !c.emu.try_read_memory(changes_address, changes.data(), changes.size() * sizeof(macos_kevent)))
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
            return;
        }
        for (const auto& change : changes)
        {
            if ((change.flags & ~supported_flags) != 0 ||
                (change.filter != evfilt_read && change.filter != evfilt_write && change.filter != evfilt_user))
            {
                write_macos_syscall_error(c, macos_errno::MACOS_ENOTSUP);
                return;
            }
            if (change.filter == evfilt_user)
            {
                continue;
            }
            const auto fd = static_cast<int>(change.ident);
            if (c.emu_ref.fds.get(fd) == nullptr)
            {
                write_macos_syscall_error(c, macos_errno::MACOS_EBADF);
                return;
            }
            const auto event = change.filter == evfilt_read ? uint32_t{1} : uint32_t{4};
            const auto found = std::ranges::find_if(queue->epoll_entries, [fd, event](const posix_epoll_entry& entry) {
                return entry.fd == fd && (entry.events & kqueue_filter_mask) == event;
            });
            if ((change.flags & ev_delete) != 0)
            {
                if (found != queue->epoll_entries.end())
                {
                    queue->epoll_entries.erase(found);
                }
                continue;
            }
            if ((change.flags & ev_disable) != 0)
            {
                if (found != queue->epoll_entries.end())
                {
                    found->last_ready_events = UINT64_MAX;
                }
                continue;
            }
            const auto stored_event = event | ((change.flags & ev_clear) != 0 ? kqueue_clear : 0) |
                                      ((change.flags & ev_oneshot) != 0 ? kqueue_oneshot : 0);
            if (found == queue->epoll_entries.end())
            {
                queue->epoll_entries.push_back({.fd = fd, .events = stored_event, .data = change.udata});
            }
            else
            {
                found->events = stored_event;
                found->data = change.udata;
                if ((change.flags & (ev_add | ev_enable)) != 0)
                {
                    found->last_ready_events = 0;
                }
            }
        }
        int64_t timeout_ns = -1;
        if (timeout_address != 0)
        {
            std::array<int64_t, 2> timeout{};
            if (!c.emu.try_read_memory(timeout_address, timeout.data(), sizeof(timeout)) ||
                timeout[0] < 0 || timeout[1] < 0 || timeout[1] >= 1'000'000'000 ||
                timeout[0] > (INT64_MAX - timeout[1]) / 1'000'000'000)
            {
                write_macos_syscall_error(c, macos_errno::MACOS_EINVAL);
                return;
            }
            timeout_ns = timeout[0] * 1'000'000'000 + timeout[1];
        }
        const auto collect = [&]() -> std::optional<uint64_t> {
            uint64_t ready{};
            for (auto& entry : queue->epoll_entries)
            {
                if (ready >= event_count || entry.last_ready_events == UINT64_MAX)
                {
                    continue;
                }
                const auto* file = c.emu_ref.fds.get(entry.fd);
                const auto* socket = file != nullptr ? socket_state(const_cast<posix_fd*>(file)) : nullptr;
                const auto filter = entry.events & kqueue_filter_mask;
                const auto readable = filter == 1 && socket != nullptr && posix_socket_readable(*socket);
                const auto writable = filter == 4 && socket != nullptr && posix_socket_writable(*socket);
                const auto clear = (entry.events & kqueue_clear) != 0;
                if (!readable && !writable)
                {
                    if (clear)
                    {
                        entry.last_ready_events = 0;
                    }
                    continue;
                }
                if (clear && entry.last_ready_events != 0)
                {
                    continue;
                }
                const auto oneshot = (entry.events & kqueue_oneshot) != 0;
                macos_kevent event{
                    .ident = static_cast<uint64_t>(entry.fd),
                    .filter = filter == 1 ? evfilt_read : evfilt_write,
                    .flags = static_cast<uint16_t>((clear ? ev_clear : 0) | (oneshot ? ev_oneshot : 0)),
                    .data = 1,
                    .udata = entry.data,
                };
                if (!c.emu.try_write_memory(events_address + ready * sizeof(event), &event, sizeof(event)))
                {
                    return std::nullopt;
                }
                ++ready;
                entry.last_ready_events = 0;
                if (oneshot)
                {
                    entry.last_ready_events = UINT64_MAX;
                }
                else if (clear)
                {
                    entry.last_ready_events = filter;
                }
            }
            return ready;
        };
        if (event_count == 0)
        {
            write_macos_syscall_success(c, 0);
            return;
        }
        const auto start = c.emu_ref.clock().monotonic_nanoseconds();
        const auto wait_ns = timeout_ns < 0 ? UINT64_MAX : static_cast<uint64_t>(timeout_ns);
        const auto deadline = wait_ns == UINT64_MAX || wait_ns > UINT64_MAX - start ? UINT64_MAX : start + wait_ns;
        auto ready = collect();
        while (ready && *ready == 0 && timeout_ns != 0 && !c.emu_ref.stop_requested() &&
               !c.emu_ref.clock().expired() && c.emu_ref.clock().monotonic_nanoseconds() < deadline)
        {
            c.emu_ref.clock().wait_for(std::chrono::milliseconds(1));
            ready = collect();
        }
        if (!ready)
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
            return;
        }
        write_macos_syscall_success(c, *ready);
    }



    namespace
    {
        constexpr int16_t evfilt_workloop = -17;
        constexpr uint32_t note_workloop_thread_request = 0x00000001;

        bool clear_kevent_data_available(const macos_syscall_context& c)
        {
            const auto data_available = try_get_macos_syscall_argument(c.emu, 6);
            if (!data_available)
            {
                write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
                return false;
            }
            if (*data_available != 0)
            {
                const uint64_t no_data = 0;
                if (!c.emu.try_write_memory(*data_available, &no_data, sizeof(no_data)))
                {
                    write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
                    return false;
                }
            }
            return true;
        }
    }

    void sys_kevent_qos(const macos_syscall_context& c)
    {
        const auto change_list = get_macos_syscall_argument(c.emu, 1);
        const auto change_count = get_macos_syscall_argument(c.emu, 2);
        if (change_count > 1024)
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EINVAL);
            return;
        }

        std::vector<macos_kevent_qos> changes(static_cast<size_t>(change_count));
        if (change_count != 0 &&
            !c.emu.try_read_memory(change_list, changes.data(), changes.size() * sizeof(macos_kevent_qos)))
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
            return;
        }
        if (!clear_kevent_data_available(c))
        {
            return;
        }

        const auto workloop_id = get_macos_syscall_argument(c.emu, 0);
        for (const auto& change : changes)
        {
            if (change.filter == evfilt_workloop && (change.fflags & note_workloop_thread_request) != 0 &&
                !c.emu_ref.queue_workloop(workloop_id, change))
            {
                write_macos_syscall_error(c, macos_errno::MACOS_EINVAL);
                return;
            }
        }
        write_macos_syscall_success(c, 0);
    }

}
