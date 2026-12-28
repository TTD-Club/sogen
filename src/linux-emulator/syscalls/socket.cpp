#include "../std_include.hpp"
#include "../linux_emulator.hpp"
#include "../linux_syscall_dispatcher.hpp"

#include <cerrno>
#include <cstring>
#include <array>
#include <bit>
#if !defined(_WIN32)
#include <netinet/in.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <unistd.h>
#endif

namespace sogen
{

    using namespace linux_errno; // NOLINT(google-build-using-namespace)

    // Linux socket constants
    namespace
    {
        // Address families
        constexpr int LINUX_AF_UNIX = 1;
        constexpr int LINUX_AF_INET = 2;
        constexpr int LINUX_AF_INET6 = 10;

        // Socket types (lower bits)
        constexpr int LINUX_SOCK_STREAM = 1;
        constexpr int LINUX_SOCK_DGRAM = 2;
        constexpr int LINUX_SOCK_RAW = 3;
        constexpr int LINUX_SOCK_TYPE_MASK = 0xF;

        // Socket type flags (upper bits)
        constexpr int LINUX_SOCK_CLOEXEC = 02000000;
        constexpr int LINUX_SOCK_NONBLOCK = 04000;

        // Shutdown how
        // constexpr int SHUT_RD = 0;
        // constexpr int SHUT_WR = 1;
        // constexpr int SHUT_RDWR = 2;

        // LINUX_SOL_SOCKET
        constexpr int LINUX_SOL_SOCKET = 1;

        // Socket options
        constexpr int LINUX_SO_REUSEADDR = 2;
        constexpr int LINUX_SO_TYPE = 3;
        constexpr int LINUX_SO_ERROR = 4;
        constexpr int LINUX_SO_KEEPALIVE = 9;
        constexpr int LINUX_SO_REUSEPORT = 15;
        constexpr int LINUX_SO_SNDBUF = 7;
        constexpr int LINUX_SO_RCVBUF = 8;

        // Message flags
        // constexpr int MSG_DONTWAIT = 0x40;

        // Linux sockaddr_in (16 bytes)
        // NOLINTBEGIN(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
#pragma pack(push, 1)

        struct linux_sockaddr_in
        {
            uint16_t sin_family;
            uint16_t sin_port;
            uint32_t sin_addr;
            uint8_t sin_zero[8];
        };

        struct linux_sockaddr_in6
        {
            uint16_t sin6_family{};
            uint16_t sin6_port{};
            uint32_t sin6_flowinfo{};
            std::array<uint8_t, 16> sin6_addr{};
            uint32_t sin6_scope_id{};
        };

#pragma pack(pop)
        // NOLINTEND(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)

        static_assert(sizeof(linux_sockaddr_in) == 16);
        static_assert(sizeof(linux_sockaddr_in6) == 28);

        uint16_t read_network_u16(const uint16_t value)
        {
            const auto bytes = std::bit_cast<std::array<uint8_t, sizeof(value)>>(value);
            return static_cast<uint16_t>((static_cast<uint16_t>(bytes.at(0)) << 8U) | static_cast<uint16_t>(bytes.at(1)));
        }

        uint32_t read_network_u32(const uint32_t value)
        {
            const auto bytes = std::bit_cast<std::array<uint8_t, sizeof(value)>>(value);
            return (static_cast<uint32_t>(bytes.at(0)) << 24U) | (static_cast<uint32_t>(bytes.at(1)) << 16U) |
                   (static_cast<uint32_t>(bytes.at(2)) << 8U) | static_cast<uint32_t>(bytes.at(3));
        }

        posix_socket_state* socket_state_for_fd(posix_fd* fd_entry)
        {
            if (!fd_entry || fd_entry->type != fd_type::socket || !fd_entry->socket_state)
            {
                return nullptr;
            }

            return fd_entry->socket_state.get();
        }

        const posix_socket_state* socket_state_for_fd(const posix_fd* fd_entry)
        {
            if (!fd_entry || fd_entry->type != fd_type::socket || !fd_entry->socket_state)
            {
                return nullptr;
            }

            return fd_entry->socket_state.get();
        }

        std::optional<network::address> read_linux_address(const linux_syscall_context& c, const uint64_t pointer,
                                                           const uint32_t length)
        {
            uint16_t family{};
            if (pointer == 0 || length < sizeof(family))
            {
                return std::nullopt;
            }
            c.emu.read_memory(pointer, &family, sizeof(family));
            if (family == LINUX_AF_INET && length >= sizeof(linux_sockaddr_in))
            {
                linux_sockaddr_in guest{};
                c.emu.read_memory(pointer, &guest, sizeof(guest));
                sockaddr_in host{};
                host.sin_family = AF_INET;
                host.sin_port = guest.sin_port;
                host.sin_addr.s_addr = guest.sin_addr;
                return network::address{host};
            }
            if (family == LINUX_AF_INET6 && length >= sizeof(linux_sockaddr_in6))
            {
                linux_sockaddr_in6 guest{};
                c.emu.read_memory(pointer, &guest, sizeof(guest));
                sockaddr_in6 host{};
                host.sin6_family = AF_INET6;
                host.sin6_port = guest.sin6_port;
                host.sin6_flowinfo = guest.sin6_flowinfo;
                std::memcpy(&host.sin6_addr, guest.sin6_addr.data(), guest.sin6_addr.size());
                host.sin6_scope_id = guest.sin6_scope_id;
                return network::address{host};
            }
            return std::nullopt;
        }

        void write_linux_address(const linux_syscall_context& c, const network::address& host,
                                 const uint64_t pointer, const uint64_t length_pointer)
        {
            if (pointer == 0 || length_pointer == 0)
            {
                return;
            }
            uint32_t capacity{};
            c.emu.read_memory(length_pointer, &capacity, sizeof(capacity));
            std::array<std::byte, sizeof(linux_sockaddr_in6)> encoded{};
            size_t actual{};
            if (host.is_ipv4())
            {
                linux_sockaddr_in guest{};
                guest.sin_family = LINUX_AF_INET;
                guest.sin_port = host.get_in_addr().sin_port;
                guest.sin_addr = host.get_in_addr().sin_addr.s_addr;
                actual = sizeof(guest);
                std::memcpy(encoded.data(), &guest, actual);
            }
            else if (host.is_ipv6())
            {
                linux_sockaddr_in6 guest{};
                guest.sin6_family = LINUX_AF_INET6;
                guest.sin6_port = host.get_in6_addr().sin6_port;
                guest.sin6_flowinfo = host.get_in6_addr().sin6_flowinfo;
                std::memcpy(guest.sin6_addr.data(), &host.get_in6_addr().sin6_addr, guest.sin6_addr.size());
                guest.sin6_scope_id = host.get_in6_addr().sin6_scope_id;
                actual = sizeof(guest);
                std::memcpy(encoded.data(), &guest, actual);
            }
            const auto copied = std::min<size_t>(capacity, actual);
            c.emu.write_memory(pointer, encoded.data(), copied);
            const auto actual32 = static_cast<uint32_t>(actual);
            c.emu.write_memory(length_pointer, &actual32, sizeof(actual32));
        }
    }

    int64_t map_socket_errno_to_linux(const int host_errno)
    {
        switch (host_errno)
        {
        case EACCES:
            return LINUX_EACCES;
        case EADDRINUSE:
            return LINUX_EADDRINUSE;
        case EADDRNOTAVAIL:
            return LINUX_EADDRNOTAVAIL;
        case EAFNOSUPPORT:
            return LINUX_EAFNOSUPPORT;
        case EPROTONOSUPPORT:
            return LINUX_EPROTONOSUPPORT;
        case EAGAIN:
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
        case EWOULDBLOCK:
#endif
            return LINUX_EAGAIN;
        case EINTR:
            return LINUX_EINTR;
        case EBADF:
            return LINUX_EBADF;
        case EINVAL:
            return LINUX_EINVAL;
        case EPIPE:
            return LINUX_EPIPE;
#if defined(ECONNRESET)
        case ECONNRESET:
            return LINUX_ECONNRESET;
#endif
#if defined(ECONNREFUSED)
        case ECONNREFUSED:
            return LINUX_ECONNREFUSED;
#endif
#if defined(ENETUNREACH)
        case ENETUNREACH:
            return LINUX_ENETUNREACH;
#endif
#if defined(EHOSTUNREACH)
        case EHOSTUNREACH:
            return LINUX_EHOSTUNREACH;
#endif
#if defined(ETIMEDOUT)
        case ETIMEDOUT:
            return LINUX_ETIMEDOUT;
#endif
#if defined(EINPROGRESS)
        case EINPROGRESS:
            return LINUX_EINPROGRESS;
#endif
#if defined(EALREADY)
        case EALREADY:
            return LINUX_EALREADY;
#endif
#if defined(ENOTCONN)
        case ENOTCONN:
            return LINUX_ENOTCONN;
#endif
        default:
            return LINUX_EIO;
        }
    }

    int host_send_flags(const int guest_flags)
    {
#if defined(MSG_NOSIGNAL)
        return guest_flags | MSG_NOSIGNAL;
#else
        return guest_flags;
#endif
    }

    void apply_host_socket_flags(posix_socket_state& state, const posix_fd& fd_entry)
    {
#if !defined(_WIN32)
        if (state.host_socket < 0)
        {
            return;
        }

        const auto current = ::fcntl(state.host_socket, F_GETFL, 0);
        if (current < 0)
        {
            return;
        }

        const auto desired = ((fd_entry.flags & LINUX_SOCK_NONBLOCK) != 0) ? (current | O_NONBLOCK) : (current & ~O_NONBLOCK);
        if (desired != current)
        {
            (void)::fcntl(state.host_socket, F_SETFL, desired);
        }
#else
        (void)state;
        (void)fd_entry;
#endif
    }

    bool linux_socket_has_host_socket(const posix_fd& fd_entry)
    {
        const auto* state = socket_state_for_fd(&fd_entry);
        return state != nullptr && state->host_socket >= 0;
    }

    void linux_socket_apply_fd_flags(const int fd, const posix_fd& fd_entry)
    {
        (void)fd;
        if (fd_entry.type == fd_type::socket && fd_entry.socket_state)
        {
            apply_host_socket_flags(*fd_entry.socket_state, fd_entry);
        }
    }

    int64_t linux_socket_send_guest_buffer(const linux_syscall_context& c, const int fd, const uint64_t buf_addr, const size_t count,
                                           const int flags)
    {
        auto* fd_entry = c.proc.fds.get(fd);
        if (!fd_entry)
        {
            return -LINUX_EBADF;
        }

        auto* state = socket_state_for_fd(fd_entry);
        if (!state)
        {
            return -LINUX_ENOTCONN;
        }
        apply_host_socket_flags(*state, *fd_entry);

        std::vector<std::byte> buffer(count);
        if (count != 0)
        {
            c.emu.read_memory(buf_addr, buffer.data(), count);
        }

        errno = 0;
        const auto written = c.emu_ref.network.send(*state, buffer, host_send_flags(flags));
        return written < 0 ? -map_socket_errno_to_linux(errno) : written;
    }

    int64_t linux_socket_recv_guest_buffer(const linux_syscall_context& c, const int fd, const uint64_t buf_addr, const size_t count,
                                           const int flags)
    {
        auto* fd_entry = c.proc.fds.get(fd);
        if (!fd_entry)
        {
            return -LINUX_EBADF;
        }

        auto* state = socket_state_for_fd(fd_entry);
        if (!state)
        {
            return -LINUX_ENOTCONN;
        }
        apply_host_socket_flags(*state, *fd_entry);

        std::vector<std::byte> buffer(count);
        errno = 0;
        const auto bytes_read = c.emu_ref.network.receive(*state, buffer, flags);
        if (bytes_read < 0)
        {
            return -map_socket_errno_to_linux(errno);
        }

        if (bytes_read > 0)
        {
            c.emu.write_memory(buf_addr, buffer.data(), static_cast<size_t>(bytes_read));
        }
        return bytes_read;
    }

    int64_t linux_socket_writev_from_guest_with_flags(const linux_syscall_context& c, const int fd, const uint64_t iov_addr,
                                                      const int iovcnt, const int flags)
    {
        int64_t total_written = 0;
        for (int i = 0; i < iovcnt; ++i)
        {
            const auto entry_addr = iov_addr + static_cast<uint64_t>(i) * 16;
            uint64_t iov_base{};
            uint64_t iov_len{};
            c.emu.read_memory(entry_addr, &iov_base, 8);
            c.emu.read_memory(entry_addr + 8, &iov_len, 8);
            if (iov_len == 0)
            {
                continue;
            }

            const auto written = linux_socket_send_guest_buffer(c, fd, iov_base, static_cast<size_t>(iov_len), flags);
            if (written < 0)
            {
                return total_written > 0 ? total_written : written;
            }

            total_written += written;
            if (written < static_cast<int64_t>(iov_len))
            {
                break;
            }
        }

        return total_written;
    }

    int64_t linux_socket_writev_from_guest(const linux_syscall_context& c, const int fd, const uint64_t iov_addr, const int iovcnt)
    {
        return linux_socket_writev_from_guest_with_flags(c, fd, iov_addr, iovcnt, 0);
    }

    int64_t linux_socket_readv_to_guest_with_flags(const linux_syscall_context& c, const int fd, const uint64_t iov_addr, const int iovcnt,
                                                   const int flags)
    {
        int64_t total_read = 0;
        for (int i = 0; i < iovcnt; ++i)
        {
            const auto entry_addr = iov_addr + static_cast<uint64_t>(i) * 16;
            uint64_t iov_base{};
            uint64_t iov_len{};
            c.emu.read_memory(entry_addr, &iov_base, 8);
            c.emu.read_memory(entry_addr + 8, &iov_len, 8);
            if (iov_len == 0)
            {
                continue;
            }

            const auto bytes_read = linux_socket_recv_guest_buffer(c, fd, iov_base, static_cast<size_t>(iov_len), flags);
            if (bytes_read < 0)
            {
                return total_read > 0 ? total_read : bytes_read;
            }

            total_read += bytes_read;
            if (bytes_read < static_cast<int64_t>(iov_len))
            {
                break;
            }
        }

        return total_read;
    }

    int64_t linux_socket_readv_to_guest(const linux_syscall_context& c, const int fd, const uint64_t iov_addr, const int iovcnt)
    {
        return linux_socket_readv_to_guest_with_flags(c, fd, iov_addr, iovcnt, 0);
    }

    void sys_socket(const linux_syscall_context& c)
    {
        const auto domain = static_cast<int>(get_linux_syscall_argument(c.emu, 0));
        const auto type_raw = static_cast<int>(get_linux_syscall_argument(c.emu, 1));
        const auto protocol = static_cast<int>(get_linux_syscall_argument(c.emu, 2));

        const auto type = type_raw & LINUX_SOCK_TYPE_MASK;
        const bool cloexec = (type_raw & LINUX_SOCK_CLOEXEC) != 0;

        // Validate domain
        if (domain != LINUX_AF_UNIX && domain != LINUX_AF_INET && domain != LINUX_AF_INET6)
        {
            write_linux_syscall_result(c, -LINUX_EAFNOSUPPORT);
            return;
        }

        // Raw host sockets would escape the configured TCP/UDP egress policy and normally require host privilege.
        if (type == LINUX_SOCK_RAW)
        {
            write_linux_syscall_result(c, -LINUX_EPROTONOSUPPORT);
            return;
        }
        if (type != LINUX_SOCK_STREAM && type != LINUX_SOCK_DGRAM)
        {
            write_linux_syscall_result(c, -LINUX_EINVAL);
            return;
        }

        posix_fd new_fd{};
        new_fd.type = fd_type::socket;
        new_fd.flags = type_raw & ~LINUX_SOCK_TYPE_MASK;
        new_fd.socket_state = std::make_shared<posix_socket_state>();
        new_fd.socket_state->domain = domain;
        new_fd.socket_state->type = type;
        new_fd.socket_state->protocol = protocol;

        const auto fd_num = c.proc.fds.allocate(std::move(new_fd), cloexec);

        write_linux_syscall_result(c, fd_num);
    }

    void cleanup_linux_socket_state(const int fd)
    {
        (void)fd;
    }

    void sys_connect(const linux_syscall_context& c)
    {
        const auto sockfd = static_cast<int>(get_linux_syscall_argument(c.emu, 0));
        auto* fd_entry = c.proc.fds.get(sockfd);
        auto* state = socket_state_for_fd(fd_entry);
        if (!fd_entry || !state)
        {
            write_linux_syscall_result(c, fd_entry ? -LINUX_ENOTSOCK : -LINUX_EBADF);
            return;
        }
        const auto intended = read_linux_address(c, get_linux_syscall_argument(c.emu, 1),
                                                 static_cast<uint32_t>(get_linux_syscall_argument(c.emu, 2)));
        if (!intended || intended->get_family() != (state->domain == LINUX_AF_INET ? AF_INET : AF_INET6))
        {
            write_linux_syscall_result(c, -LINUX_EAFNOSUPPORT);
            return;
        }
        auto remote = *intended;
        bool explicitly_mapped{};
        if (remote.is_ipv4() && (read_network_u32(remote.get_in_addr().sin_addr.s_addr) >> 24U) == 127)
        {
            const auto mapped_port = c.emu_ref.port_mapper.get_host_port(read_network_u16(remote.get_in_addr().sin_port));
            if (mapped_port == 0)
            {
                write_linux_syscall_result(c, -LINUX_ECONNREFUSED);
                return;
            }
            remote.get_in_addr().sin_port = htons(mapped_port);
            remote.get_in_addr().sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            explicitly_mapped = true;
        }
        else if (remote.is_ipv6() && IN6_IS_ADDR_LOOPBACK(&remote.get_in6_addr().sin6_addr))
        {
            const auto mapped_port = c.emu_ref.port_mapper.get_host_port(ntohs(remote.get_in6_addr().sin6_port));
            if (mapped_port == 0)
            {
                write_linux_syscall_result(c, -LINUX_ECONNREFUSED);
                return;
            }
            remote.get_in6_addr().sin6_port = htons(mapped_port);
            explicitly_mapped = true;
        }
        errno = 0;
        if (c.emu_ref.network.connect(*state, remote, &*intended, explicitly_mapped) != 0)
        {
            state->so_error = errno;
            write_linux_syscall_result(c, -map_socket_errno_to_linux(errno));
            return;
        }
        state->connected = true;
        if (intended->is_ipv4())
        {
            state->peer_port = intended->get_in_addr().sin_port;
            state->peer_addr = intended->get_in_addr().sin_addr.s_addr;
        }
        apply_host_socket_flags(*state, *fd_entry);
        write_linux_syscall_result(c, 0);
    }

    void sys_accept(const linux_syscall_context& c)
    {
        const auto sockfd = static_cast<int>(get_linux_syscall_argument(c.emu, 0));
        auto* fd_entry = c.proc.fds.get(sockfd);
        auto* state = socket_state_for_fd(fd_entry);
        if (!fd_entry || !state)
        {
            write_linux_syscall_result(c, fd_entry ? -LINUX_ENOTSOCK : -LINUX_EBADF);
            return;
        }
        auto accepted = std::make_shared<posix_socket_state>();
        network::address remote{};
        errno = 0;
        if (c.emu_ref.network.accept(*state, *accepted, remote) != 0)
        {
            write_linux_syscall_result(c, -map_socket_errno_to_linux(errno));
            return;
        }
        posix_fd descriptor{};
        descriptor.type = fd_type::socket;
        descriptor.socket_state = std::move(accepted);
        const auto result = c.proc.fds.allocate(std::move(descriptor));
        write_linux_address(c, remote, get_linux_syscall_argument(c.emu, 1),
                            get_linux_syscall_argument(c.emu, 2));
        write_linux_syscall_result(c, result);
    }

    void sys_accept4(const linux_syscall_context& c)
    {
        const auto flags = static_cast<int>(get_linux_syscall_argument(c.emu, 3));
        if ((flags & ~(LINUX_SOCK_CLOEXEC | LINUX_SOCK_NONBLOCK)) != 0)
        {
            write_linux_syscall_result(c, -LINUX_EINVAL);
            return;
        }
        const auto sockfd = static_cast<int>(get_linux_syscall_argument(c.emu, 0));
        auto* fd_entry = c.proc.fds.get(sockfd);
        auto* state = socket_state_for_fd(fd_entry);
        if (!fd_entry || !state)
        {
            write_linux_syscall_result(c, fd_entry ? -LINUX_ENOTSOCK : -LINUX_EBADF);
            return;
        }
        auto accepted = std::make_shared<posix_socket_state>();
        network::address remote{};
        errno = 0;
        if (c.emu_ref.network.accept(*state, *accepted, remote) != 0)
        {
            write_linux_syscall_result(c, -map_socket_errno_to_linux(errno));
            return;
        }
        posix_fd descriptor{};
        descriptor.type = fd_type::socket;
        descriptor.flags = flags & LINUX_SOCK_NONBLOCK;
        descriptor.socket_state = std::move(accepted);
        const auto result = c.proc.fds.allocate(std::move(descriptor), (flags & LINUX_SOCK_CLOEXEC) != 0);
        apply_host_socket_flags(*c.proc.fds.get(result)->socket_state, *c.proc.fds.get(result));
        write_linux_address(c, remote, get_linux_syscall_argument(c.emu, 1),
                            get_linux_syscall_argument(c.emu, 2));
        write_linux_syscall_result(c, result);
    }

    void sys_sendto(const linux_syscall_context& c)
    {
        const auto sockfd = static_cast<int>(get_linux_syscall_argument(c.emu, 0));
        const auto buf_addr = get_linux_syscall_argument(c.emu, 1);
        const auto len = static_cast<size_t>(get_linux_syscall_argument(c.emu, 2));
        const auto flags = static_cast<int>(get_linux_syscall_argument(c.emu, 3));
        const auto addr_ptr = get_linux_syscall_argument(c.emu, 4);
        const auto addrlen = static_cast<uint32_t>(get_linux_syscall_argument(c.emu, 5));

        auto* fd_entry = c.proc.fds.get(sockfd);
        auto* state = socket_state_for_fd(fd_entry);
        if (!state)
        {
            write_linux_syscall_result(c, fd_entry ? -LINUX_ENOTCONN : -LINUX_EBADF);
            return;
        }
        if (addr_ptr == 0)
        {
            write_linux_syscall_result(c, linux_socket_send_guest_buffer(c, sockfd, buf_addr, len, flags));
            return;
        }
        const auto remote = read_linux_address(c, addr_ptr, addrlen);
        if (!remote || remote->get_family() != (state->domain == LINUX_AF_INET ? AF_INET : AF_INET6))
        {
            write_linux_syscall_result(c, -LINUX_EAFNOSUPPORT);
            return;
        }
        std::vector<std::byte> buffer(len);
        if (len != 0)
        {
            c.emu.read_memory(buf_addr, buffer.data(), len);
        }
        errno = 0;
        const auto written = c.emu_ref.network.send_to(*state, *remote, buffer, host_send_flags(flags));
        if (written < 0)
        {
            write_linux_syscall_result(c, -map_socket_errno_to_linux(errno));
            return;
        }
        if (remote->is_ipv4())
        {
            state->peer_port = remote->get_in_addr().sin_port;
            state->peer_addr = remote->get_in_addr().sin_addr.s_addr;
        }
        write_linux_syscall_result(c, written);
    }

    void sys_recvfrom(const linux_syscall_context& c)
    {
        const auto sockfd = static_cast<int>(get_linux_syscall_argument(c.emu, 0));
        const auto buf_addr = get_linux_syscall_argument(c.emu, 1);
        const auto len = static_cast<size_t>(get_linux_syscall_argument(c.emu, 2));
        const auto flags = static_cast<int>(get_linux_syscall_argument(c.emu, 3));
        const auto addr_ptr = get_linux_syscall_argument(c.emu, 4);
        const auto addrlen_ptr = get_linux_syscall_argument(c.emu, 5);

        auto* fd_entry = c.proc.fds.get(sockfd);
        auto* state = socket_state_for_fd(fd_entry);
        if (!state)
        {
            write_linux_syscall_result(c, fd_entry ? -LINUX_ENOTCONN : -LINUX_EBADF);
            return;
        }
        std::vector<std::byte> buffer(len);
        network::address source{};
        errno = 0;
        const auto received = c.emu_ref.network.receive_from(*state, source, buffer, flags);
        if (received < 0)
        {
            write_linux_syscall_result(c, -map_socket_errno_to_linux(errno));
            return;
        }
        if (received > 0)
        {
            c.emu.write_memory(buf_addr, buffer.data(), static_cast<size_t>(received));
        }
        write_linux_address(c, source, addr_ptr, addrlen_ptr);
        write_linux_syscall_result(c, received);
    }

    void sys_sendmsg(const linux_syscall_context& c)
    {
        const auto sockfd = static_cast<int>(get_linux_syscall_argument(c.emu, 0));
        const auto msg_addr = get_linux_syscall_argument(c.emu, 1);
        const auto flags = static_cast<int>(get_linux_syscall_argument(c.emu, 2));
        auto* fd_entry = c.proc.fds.get(sockfd);
        auto* state = socket_state_for_fd(fd_entry);
        if (!fd_entry || !state)
        {
            write_linux_syscall_result(c, fd_entry ? -LINUX_ENOTSOCK : -LINUX_EBADF);
            return;
        }
        uint64_t name_address{};
        uint32_t name_length{};
        uint64_t iov_address{};
        uint64_t iov_count{};
        c.emu.read_memory(msg_addr, &name_address, sizeof(name_address));
        c.emu.read_memory(msg_addr + 8, &name_length, sizeof(name_length));
        c.emu.read_memory(msg_addr + 16, &iov_address, sizeof(iov_address));
        c.emu.read_memory(msg_addr + 24, &iov_count, sizeof(iov_count));
        if (iov_count > 1024)
        {
            write_linux_syscall_result(c, -LINUX_EINVAL);
            return;
        }
        std::vector<std::byte> payload{};
        for (uint64_t index = 0; index < iov_count; ++index)
        {
            uint64_t address{};
            uint64_t length{};
            c.emu.read_memory(iov_address + index * 16, &address, sizeof(address));
            c.emu.read_memory(iov_address + index * 16 + 8, &length, sizeof(length));
            if (length > (16ULL << 20) || payload.size() > (16ULL << 20) - length)
            {
                write_linux_syscall_result(c, -LINUX_EINVAL);
                return;
            }
            const auto offset = payload.size();
            payload.resize(offset + static_cast<size_t>(length));
            if (length != 0)
            {
                c.emu.read_memory(address, payload.data() + offset, static_cast<size_t>(length));
            }
        }
        apply_host_socket_flags(*state, *fd_entry);
        errno = 0;
        int64_t result{};
        if (name_address != 0)
        {
            const auto remote = read_linux_address(c, name_address, name_length);
            if (!remote || remote->get_family() != (state->domain == LINUX_AF_INET ? AF_INET : AF_INET6))
            {
                write_linux_syscall_result(c, -LINUX_EAFNOSUPPORT);
                return;
            }
            result = c.emu_ref.network.send_to(*state, *remote, payload, host_send_flags(flags));
            if (result >= 0 && remote->is_ipv4())
            {
                state->peer_port = remote->get_in_addr().sin_port;
                state->peer_addr = remote->get_in_addr().sin_addr.s_addr;
            }
        }
        else
        {
            result = c.emu_ref.network.send(*state, payload, host_send_flags(flags));
        }
        write_linux_syscall_result(c, result < 0 ? -map_socket_errno_to_linux(errno) : result);
    }

    void sys_recvmsg(const linux_syscall_context& c)
    {
        const auto sockfd = static_cast<int>(get_linux_syscall_argument(c.emu, 0));
        const auto msg_addr = get_linux_syscall_argument(c.emu, 1);
        const auto flags = static_cast<int>(get_linux_syscall_argument(c.emu, 2));
        auto* fd_entry = c.proc.fds.get(sockfd);
        auto* state = socket_state_for_fd(fd_entry);
        if (!fd_entry || !state)
        {
            write_linux_syscall_result(c, fd_entry ? -LINUX_ENOTSOCK : -LINUX_EBADF);
            return;
        }
        uint64_t name_address{};
        uint32_t name_length{};
        uint64_t iov_address{};
        uint64_t iov_count{};
        c.emu.read_memory(msg_addr, &name_address, sizeof(name_address));
        c.emu.read_memory(msg_addr + 8, &name_length, sizeof(name_length));
        c.emu.read_memory(msg_addr + 16, &iov_address, sizeof(iov_address));
        c.emu.read_memory(msg_addr + 24, &iov_count, sizeof(iov_count));
        if (iov_count > 1024)
        {
            write_linux_syscall_result(c, -LINUX_EINVAL);
            return;
        }
        std::vector<std::pair<uint64_t, size_t>> vectors{};
        size_t capacity{};
        for (uint64_t index = 0; index < iov_count; ++index)
        {
            uint64_t address{};
            uint64_t length{};
            c.emu.read_memory(iov_address + index * 16, &address, sizeof(address));
            c.emu.read_memory(iov_address + index * 16 + 8, &length, sizeof(length));
            if (length > (16ULL << 20) || capacity > (16ULL << 20) - length)
            {
                write_linux_syscall_result(c, -LINUX_EINVAL);
                return;
            }
            vectors.emplace_back(address, static_cast<size_t>(length));
            capacity += static_cast<size_t>(length);
        }
        std::vector<std::byte> payload(capacity);
        network::address source{};
        apply_host_socket_flags(*state, *fd_entry);
        errno = 0;
        const auto result = state->type == LINUX_SOCK_DGRAM
                                ? c.emu_ref.network.receive_from(*state, source, payload, flags)
                                : c.emu_ref.network.receive(*state, payload, flags);
        if (result < 0)
        {
            write_linux_syscall_result(c, -map_socket_errno_to_linux(errno));
            return;
        }
        size_t copied{};
        for (const auto& [address, length] : vectors)
        {
            const auto chunk = std::min(length, static_cast<size_t>(result) - copied);
            if (chunk == 0)
            {
                break;
            }
            c.emu.write_memory(address, payload.data() + copied, chunk);
            copied += chunk;
        }
        write_linux_address(c, source, name_address, msg_addr + 8);
        uint32_t msg_flags{};
        c.emu.write_memory(msg_addr + 48, &msg_flags, sizeof(msg_flags));
        write_linux_syscall_result(c, result);
    }

    void sys_shutdown(const linux_syscall_context& c)
    {
        const auto sockfd = static_cast<int>(get_linux_syscall_argument(c.emu, 0));
        auto* fd_entry = c.proc.fds.get(sockfd);
        auto* state = socket_state_for_fd(fd_entry);
        const auto how = static_cast<int>(get_linux_syscall_argument(c.emu, 1));
        if (!fd_entry || !state)
        {
            write_linux_syscall_result(c, fd_entry ? -LINUX_ENOTSOCK : -LINUX_EBADF);
            return;
        }
        if (how < 0 || how > 2)
        {
            write_linux_syscall_result(c, -LINUX_EINVAL);
            return;
        }
        errno = 0;
        if (c.emu_ref.network.shutdown(*state, how) != 0)
        {
            write_linux_syscall_result(c, -map_socket_errno_to_linux(errno));
            return;
        }
        write_linux_syscall_result(c, 0);
    }

    void sys_bind(const linux_syscall_context& c)
    {
        const auto sockfd = static_cast<int>(get_linux_syscall_argument(c.emu, 0));
        auto* fd_entry = c.proc.fds.get(sockfd);
        auto* state = socket_state_for_fd(fd_entry);
        if (!fd_entry || !state)
        {
            write_linux_syscall_result(c, fd_entry ? -LINUX_ENOTSOCK : -LINUX_EBADF);
            return;
        }
        const auto local = read_linux_address(c, get_linux_syscall_argument(c.emu, 1),
                                              static_cast<uint32_t>(get_linux_syscall_argument(c.emu, 2)));
        if (!local || local->get_family() != (state->domain == LINUX_AF_INET ? AF_INET : AF_INET6))
        {
            write_linux_syscall_result(c, -LINUX_EAFNOSUPPORT);
            return;
        }
        errno = 0;
        if (c.emu_ref.network.bind(*state, *local) != 0)
        {
            write_linux_syscall_result(c, -map_socket_errno_to_linux(errno));
            return;
        }
        if (local->is_ipv4())
        {
            state->bound_port = local->get_in_addr().sin_port;
            state->bound_addr = local->get_in_addr().sin_addr.s_addr;
        }
        write_linux_syscall_result(c, 0);
    }

    void sys_listen(const linux_syscall_context& c)
    {
        const auto sockfd = static_cast<int>(get_linux_syscall_argument(c.emu, 0));
        auto* fd_entry = c.proc.fds.get(sockfd);
        auto* state = socket_state_for_fd(fd_entry);
        if (!fd_entry || !state)
        {
            write_linux_syscall_result(c, fd_entry ? -LINUX_ENOTSOCK : -LINUX_EBADF);
            return;
        }
        errno = 0;
        if (c.emu_ref.network.listen(*state, static_cast<int>(get_linux_syscall_argument(c.emu, 1))) != 0)
        {
            write_linux_syscall_result(c, -map_socket_errno_to_linux(errno));
            return;
        }
        state->listening = true;
        write_linux_syscall_result(c, 0);
    }

    void sys_setsockopt(const linux_syscall_context& c)
    {
        const auto sockfd = static_cast<int>(get_linux_syscall_argument(c.emu, 0));
        const auto level = static_cast<int>(get_linux_syscall_argument(c.emu, 1));
        const auto optname = static_cast<int>(get_linux_syscall_argument(c.emu, 2));
        const auto optval_addr = get_linux_syscall_argument(c.emu, 3);
        const auto optlen = static_cast<uint32_t>(get_linux_syscall_argument(c.emu, 4));

        auto* fd_entry = c.proc.fds.get(sockfd);
        if (!fd_entry || fd_entry->type != fd_type::socket)
        {
            write_linux_syscall_result(c, -LINUX_EBADF);
            return;
        }

        auto* state = socket_state_for_fd(fd_entry);
        if (!state)
        {
            write_linux_syscall_result(c, -LINUX_EBADF);
            return;
        }

        if (level != LINUX_SOL_SOCKET || !optval_addr || optlen < sizeof(int))
        {
            write_linux_syscall_result(c, level == LINUX_SOL_SOCKET ? -LINUX_EINVAL : -LINUX_ENOPROTOOPT);
            return;
        }
        int val{};
        c.emu.read_memory(optval_addr, &val, sizeof(val));
        [[maybe_unused]] int host_option{-1};
        switch (optname)
        {
        case LINUX_SO_REUSEADDR:
            state->so_reuseaddr = val;
#if !defined(_WIN32)
            host_option = SO_REUSEADDR;
#endif
            break;
        case LINUX_SO_REUSEPORT:
            state->so_reuseport = val;
#if !defined(_WIN32) && defined(SO_REUSEPORT)
            host_option = SO_REUSEPORT;
#endif
            break;
        case LINUX_SO_KEEPALIVE:
            state->so_keepalive = val;
#if !defined(_WIN32)
            host_option = SO_KEEPALIVE;
#endif
            break;
        case LINUX_SO_SNDBUF:
            state->so_sndbuf = val;
#if !defined(_WIN32)
            host_option = SO_SNDBUF;
#endif
            break;
        case LINUX_SO_RCVBUF:
            state->so_rcvbuf = val;
#if !defined(_WIN32)
            host_option = SO_RCVBUF;
#endif
            break;
        default:
            write_linux_syscall_result(c, -LINUX_ENOPROTOOPT);
            return;
        }
#if !defined(_WIN32)
        if (state->host_socket >= 0 && host_option >= 0 &&
            ::setsockopt(state->host_socket, SOL_SOCKET, host_option, &val, sizeof(val)) != 0)
        {
            write_linux_syscall_result(c, -map_socket_errno_to_linux(errno));
            return;
        }
#endif
        write_linux_syscall_result(c, 0);
    }

    void sys_getsockopt(const linux_syscall_context& c)
    {
        const auto sockfd = static_cast<int>(get_linux_syscall_argument(c.emu, 0));
        const auto level = static_cast<int>(get_linux_syscall_argument(c.emu, 1));
        const auto optname = static_cast<int>(get_linux_syscall_argument(c.emu, 2));
        const auto optval_addr = get_linux_syscall_argument(c.emu, 3);
        const auto optlen_addr = get_linux_syscall_argument(c.emu, 4);

        auto* fd_entry = c.proc.fds.get(sockfd);
        if (!fd_entry || fd_entry->type != fd_type::socket)
        {
            write_linux_syscall_result(c, -LINUX_EBADF);
            return;
        }

        auto* state = socket_state_for_fd(fd_entry);
        if (!state)
        {
            write_linux_syscall_result(c, -LINUX_EBADF);
            return;
        }

        if (level != LINUX_SOL_SOCKET || optval_addr == 0 || optlen_addr == 0)
        {
            write_linux_syscall_result(c, level == LINUX_SOL_SOCKET ? -LINUX_EFAULT : -LINUX_ENOPROTOOPT);
            return;
        }
        int val{};
        switch (optname)
        {
        case LINUX_SO_REUSEADDR:
            val = state->so_reuseaddr;
            break;
        case LINUX_SO_REUSEPORT:
            val = state->so_reuseport;
            break;
        case LINUX_SO_KEEPALIVE:
            val = state->so_keepalive;
            break;
        case LINUX_SO_SNDBUF:
            val = state->so_sndbuf;
            break;
        case LINUX_SO_RCVBUF:
            val = state->so_rcvbuf;
            break;
        case LINUX_SO_TYPE:
            val = state->type;
            break;
        case LINUX_SO_ERROR:
            val = state->so_error;
            state->so_error = 0;
            break;
        default:
            write_linux_syscall_result(c, -LINUX_ENOPROTOOPT);
            return;
        }
        uint32_t capacity{};
        c.emu.read_memory(optlen_addr, &capacity, sizeof(capacity));
        if (capacity < sizeof(val))
        {
            write_linux_syscall_result(c, -LINUX_EINVAL);
            return;
        }
        c.emu.write_memory(optval_addr, &val, sizeof(val));
        const uint32_t len = sizeof(val);
        c.emu.write_memory(optlen_addr, &len, sizeof(len));
        write_linux_syscall_result(c, 0);
    }

    void sys_socketpair(const linux_syscall_context& c)
    {
        const auto domain = static_cast<int>(get_linux_syscall_argument(c.emu, 0));
        const auto type_raw = static_cast<int>(get_linux_syscall_argument(c.emu, 1));
        const auto protocol = static_cast<int>(get_linux_syscall_argument(c.emu, 2));
        const auto descriptors_address = get_linux_syscall_argument(c.emu, 3);
        const auto type = type_raw & LINUX_SOCK_TYPE_MASK;
        const bool close_on_exec = (type_raw & LINUX_SOCK_CLOEXEC) != 0;

        if (domain != LINUX_AF_UNIX)
        {
            write_linux_syscall_result(c, -LINUX_EAFNOSUPPORT);
            return;
        }
        if (type != LINUX_SOCK_STREAM && type != LINUX_SOCK_DGRAM)
        {
            write_linux_syscall_result(c, -LINUX_EINVAL);
            return;
        }

#if defined(_WIN32)
        (void)protocol;
        (void)descriptors_address;
        (void)close_on_exec;
        write_linux_syscall_result(c, -LINUX_EOPNOTSUPP);
#else
        const auto host_type = type == LINUX_SOCK_STREAM ? SOCK_STREAM : SOCK_DGRAM;
        std::array<int, 2> host_descriptors{-1, -1};
        if (::socketpair(AF_UNIX, host_type, protocol, host_descriptors.data()) != 0)
        {
            write_linux_syscall_result(c, -map_socket_errno_to_linux(errno));
            return;
        }

        std::array<int32_t, 2> guest_descriptors{};
        for (size_t index = 0; index < host_descriptors.size(); ++index)
        {
            posix_fd fd{};
            fd.type = fd_type::socket;
            fd.flags = type_raw & ~LINUX_SOCK_TYPE_MASK;
            fd.socket_state = std::make_shared<posix_socket_state>();
            fd.socket_state->domain = domain;
            fd.socket_state->type = type;
            fd.socket_state->protocol = protocol;
            fd.socket_state->connected = true;
            fd.socket_state->internal = true;
            fd.socket_state->host_socket = host_descriptors[index];
            guest_descriptors[index] = c.proc.fds.allocate(std::move(fd), close_on_exec);
            linux_socket_apply_fd_flags(guest_descriptors[index], *c.proc.fds.get(guest_descriptors[index]));
        }

        c.emu.write_memory(descriptors_address, guest_descriptors.data(), sizeof(guest_descriptors));
        write_linux_syscall_result(c, 0);
#endif
    }

    void sys_getsockname(const linux_syscall_context& c)
    {
        const auto sockfd = static_cast<int>(get_linux_syscall_argument(c.emu, 0));
        const auto addr_ptr = get_linux_syscall_argument(c.emu, 1);
        const auto addrlen_ptr = get_linux_syscall_argument(c.emu, 2);

        auto* fd_entry = c.proc.fds.get(sockfd);
        if (!fd_entry || fd_entry->type != fd_type::socket)
        {
            write_linux_syscall_result(c, -LINUX_EBADF);
            return;
        }

        auto* state = socket_state_for_fd(fd_entry);
        if (!state)
        {
            write_linux_syscall_result(c, -LINUX_EBADF);
            return;
        }

        auto local = c.emu_ref.network.local_endpoint(*state);
        if (!local && state->domain == LINUX_AF_INET)
        {
            sockaddr_in fallback{};
            fallback.sin_family = AF_INET;
            fallback.sin_port = state->bound_port;
            fallback.sin_addr.s_addr = state->bound_addr;
            local = network::address{fallback};
        }
        else if (!local && state->domain == LINUX_AF_INET6)
        {
            sockaddr_in6 fallback{};
            fallback.sin6_family = AF_INET6;
            local = network::address{fallback};
        }
        if (!local)
        {
            write_linux_syscall_result(c, -LINUX_EAFNOSUPPORT);
            return;
        }
        write_linux_address(c, *local, addr_ptr, addrlen_ptr);

        write_linux_syscall_result(c, 0);
    }

    void sys_getpeername(const linux_syscall_context& c)
    {
        const auto sockfd = static_cast<int>(get_linux_syscall_argument(c.emu, 0));

        auto* fd_entry = c.proc.fds.get(sockfd);
        if (!fd_entry || fd_entry->type != fd_type::socket)
        {
            write_linux_syscall_result(c, -LINUX_EBADF);
            return;
        }

        auto* state = socket_state_for_fd(fd_entry);
        if (!state || !state->connected)
        {
            write_linux_syscall_result(c, -LINUX_ENOTCONN);
            return;
        }

        const auto addr_ptr = get_linux_syscall_argument(c.emu, 1);
        const auto addrlen_ptr = get_linux_syscall_argument(c.emu, 2);

        auto peer = c.emu_ref.network.peer_endpoint(*state);
        if (!peer && state->domain == LINUX_AF_INET)
        {
            sockaddr_in fallback{};
            fallback.sin_family = AF_INET;
            fallback.sin_port = state->peer_port;
            fallback.sin_addr.s_addr = state->peer_addr;
            peer = network::address{fallback};
        }
        if (!peer)
        {
            write_linux_syscall_result(c, -LINUX_ENOTCONN);
            return;
        }
        write_linux_address(c, *peer, addr_ptr, addrlen_ptr);

        write_linux_syscall_result(c, 0);
    }

} // namespace sogen
