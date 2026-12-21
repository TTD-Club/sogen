#include "posix_network.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>

#if !defined(_WIN32)
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace sogen
{

    posix_network::posix_network(posix_network_settings settings)
        : settings_(std::move(settings))
    {
    }

    const posix_network_settings& posix_network::settings() const
    {
        return this->settings_;
    }

    void posix_network::configure(posix_network_settings settings)
    {
        this->settings_ = std::move(settings);
    }

    int posix_network::ensure_socket(posix_socket_state& socket, const int family)
    {
#if defined(_WIN32)
        (void)socket;
        (void)family;
        errno = EAFNOSUPPORT;
        return -1;
#else
        if (socket.host_socket >= 0)
        {
            return 0;
        }
        socket.host_socket = ::socket(family, socket.type, socket.protocol);
        if (socket.host_socket < 0)
        {
            return -1;
        }
#if defined(__APPLE__) && defined(SO_NOSIGPIPE)
        int no_sigpipe{1};
        setsockopt(socket.host_socket, SOL_SOCKET, SO_NOSIGPIPE, &no_sigpipe, sizeof(no_sigpipe));
#endif
        const auto set_option = [&socket](const int option, const int value) {
            if (value != 0)
            {
                (void)::setsockopt(socket.host_socket, SOL_SOCKET, option, &value, sizeof(value));
            }
        };
        set_option(SO_REUSEADDR, socket.so_reuseaddr);
        set_option(SO_KEEPALIVE, socket.so_keepalive);
#ifdef SO_REUSEPORT
        set_option(SO_REUSEPORT, socket.so_reuseport);
#endif
        set_option(SO_SNDBUF, socket.so_sndbuf);
        set_option(SO_RCVBUF, socket.so_rcvbuf);
        return 0;
#endif
    }

    network::address posix_network::route(const network::address& remote) const
    {
        if (this->settings_.dns_proxy && remote.get_port() == 53)
        {
            return *this->settings_.dns_proxy;
        }
        return remote;
    }

    std::string posix_network::protocol(const posix_socket_state& socket) const
    {
        switch (socket.type)
        {
        case SOCK_STREAM:
            return "tcp";
        case SOCK_DGRAM:
            return "udp";
        default:
            return "socket";
        }
    }

    std::string posix_network::local_address_text(const posix_socket_state& socket) const
    {
#if defined(_WIN32)
        (void)socket;
        return {};
#else
        if (socket.host_socket < 0)
        {
            return {};
        }
        sockaddr_storage storage{};
        socklen_t length = sizeof(storage);
        if (::getsockname(socket.host_socket, reinterpret_cast<sockaddr*>(&storage), &length) != 0)
        {
            return {};
        }
        return network::address{reinterpret_cast<const sockaddr*>(&storage), length}.to_string();
#endif
    }

    void posix_network::report(const posix_socket_state& socket, std::string action, const network::address* remote,
                               const uint64_t bytes, const int error, const bool blocked,
                               const std::span<const std::byte> payload) const
    {
        if (!this->on_event)
        {
            return;
        }
        const auto dns_port = remote != nullptr ? remote->get_port() : static_cast<uint16_t>(
            (socket.peer_port >> 8U) | (socket.peer_port << 8U));
        const auto hostname = (action == "send" || action == "sendto") && (dns_port == 53 || dns_port == 5353)
                                  ? network::dns_query_hostname(payload)
                                  : std::string{};
        this->on_event({
            .socket_id = reinterpret_cast<uintptr_t>(&socket),
            .action = std::move(action),
            .protocol = this->protocol(socket),
            .local_address = this->local_address_text(socket),
            .remote_address = remote ? remote->to_string() : std::string{},
            .byte_count = bytes,
            .error = error,
            .blocked = blocked,
            .payload = payload,
            .hostname = hostname,
        });
    }

    int posix_network::connect(posix_socket_state& socket, const network::address& remote,
                               const network::address* reported_remote)
    {
        const auto& intent = reported_remote != nullptr ? *reported_remote : remote;
        this->intended_remotes_.insert_or_assign(&socket, intent);
        if (this->settings_.mode == network::native_network_mode::offline)
        {
            errno = ENETUNREACH;
            this->report(socket, "connect", &intent, 0, errno, true);
            return -1;
        }
#if defined(_WIN32)
        errno = EAFNOSUPPORT;
        this->report(socket, "connect", &intent, 0, errno, false);
        return -1;
#else
        const auto target = this->route(remote);
        if (this->ensure_socket(socket, target.get_family()) != 0)
        {
            const auto error = errno;
            this->report(socket, "connect", &intent, 0, error, false);
            errno = error;
            return -1;
        }
        const auto result = ::connect(socket.host_socket, &target.get_addr(), target.get_size());
        const auto error = result == 0 ? 0 : errno;
        this->report(socket, "connect", &intent, 0, error, error == EACCES);
        errno = error;
        return result;
#endif
    }

    int posix_network::bind(posix_socket_state& socket, const network::address& local)
    {
        if (this->settings_.mode == network::native_network_mode::offline)
        {
            errno = ENETUNREACH;
            this->report(socket, "bind", &local, 0, errno, true);
            return -1;
        }
#if defined(_WIN32)
        errno = EAFNOSUPPORT;
        this->report(socket, "bind", &local, 0, errno, false);
        return -1;
#else
        if (this->ensure_socket(socket, local.get_family()) != 0)
        {
            const auto error = errno;
            this->report(socket, "bind", &local, 0, error, false);
            return -1;
        }
        const auto result = ::bind(socket.host_socket, &local.get_addr(), local.get_size());
        const auto error = result == 0 ? 0 : errno;
        this->report(socket, "bind", &local, 0, error, error == EACCES);
        errno = error;
        return result;
#endif
    }

    int posix_network::listen(posix_socket_state& socket, const int backlog)
    {
        if (this->settings_.mode != network::native_network_mode::live)
        {
            errno = this->settings_.mode == network::native_network_mode::offline ? ENETUNREACH : EACCES;
            this->report(socket, "listen", nullptr, 0, errno, true);
            return -1;
        }
#if defined(_WIN32)
        errno = EAFNOSUPPORT;
        return -1;
#else
        if (socket.host_socket < 0)
        {
            errno = ENOTCONN;
            return -1;
        }
        const auto result = ::listen(socket.host_socket, backlog);
        const auto error = result == 0 ? 0 : errno;
        this->report(socket, "listen", nullptr, 0, error, false);
        errno = error;
        return result;
#endif
    }

    int posix_network::accept(posix_socket_state& socket, posix_socket_state& accepted, network::address& remote)
    {
        if (this->settings_.mode != network::native_network_mode::live)
        {
            errno = this->settings_.mode == network::native_network_mode::offline ? ENETUNREACH : EACCES;
            this->report(socket, "accept", nullptr, 0, errno, true);
            return -1;
        }
#if defined(_WIN32)
        (void)accepted;
        (void)remote;
        errno = EAFNOSUPPORT;
        return -1;
#else
        if (socket.host_socket < 0 || !posix_socket_readable(socket))
        {
            errno = EAGAIN;
            return -1;
        }
        sockaddr_storage address{};
        socklen_t length = sizeof(address);
        const auto result = ::accept(socket.host_socket, reinterpret_cast<sockaddr*>(&address), &length);
        if (result < 0)
        {
            return -1;
        }
        remote = network::address{reinterpret_cast<const sockaddr*>(&address), length};
        accepted.domain = socket.domain;
        accepted.type = socket.type;
        accepted.protocol = socket.protocol;
        accepted.connected = true;
        accepted.host_socket = result;
        this->report(accepted, "accept", &remote, 0, 0, false);
        return 0;
#endif
    }

    int posix_network::shutdown(posix_socket_state& socket, const int how)
    {
        if (socket.host_socket < 0)
        {
            errno = ENOTCONN;
            return -1;
        }
#if defined(_WIN32)
        (void)how;
        errno = EAFNOSUPPORT;
        return -1;
#else
        const auto result = ::shutdown(socket.host_socket, how);
        const auto error = result == 0 ? 0 : errno;
        this->report(socket, "shutdown", nullptr, 0, error, false);
        errno = error;
        return result;
#endif
    }

    std::optional<network::address> posix_network::local_endpoint(const posix_socket_state& socket) const
    {
#if defined(_WIN32)
        (void)socket;
        return std::nullopt;
#else
        if (socket.host_socket < 0)
        {
            return std::nullopt;
        }
        sockaddr_storage address{};
        socklen_t length = sizeof(address);
        if (::getsockname(socket.host_socket, reinterpret_cast<sockaddr*>(&address), &length) != 0)
        {
            return std::nullopt;
        }
        return network::address{reinterpret_cast<const sockaddr*>(&address), length};
#endif
    }

    std::optional<network::address> posix_network::peer_endpoint(const posix_socket_state& socket) const
    {
#if defined(_WIN32)
        (void)socket;
        return std::nullopt;
#else
        if (socket.host_socket < 0)
        {
            return std::nullopt;
        }
        sockaddr_storage address{};
        socklen_t length = sizeof(address);
        if (::getpeername(socket.host_socket, reinterpret_cast<sockaddr*>(&address), &length) != 0)
        {
            return std::nullopt;
        }
        return network::address{reinterpret_cast<const sockaddr*>(&address), length};
#endif
    }

    int64_t posix_network::send(posix_socket_state& socket, const std::span<const std::byte> data, const int flags)
    {
        if (this->settings_.mode == network::native_network_mode::offline || socket.host_socket < 0)
        {
            errno = this->settings_.mode == network::native_network_mode::offline ? ENETUNREACH : ENOTCONN;
            this->report(socket, "send", nullptr, 0, errno, this->settings_.mode == network::native_network_mode::offline, data);
            return -1;
        }
#if defined(_WIN32)
        (void)flags;
        errno = EAFNOSUPPORT;
        return -1;
#else
        auto host_flags = flags;
#if defined(MSG_NOSIGNAL)
        host_flags |= MSG_NOSIGNAL;
#endif
        const auto result = ::send(socket.host_socket, data.data(), data.size(), host_flags);
        const auto error = result < 0 ? errno : 0;
        this->report(socket, "send", nullptr, result > 0 ? static_cast<uint64_t>(result) : 0, error,
                     error == EACCES, data);
        errno = error;
        return result;
#endif
    }

    int64_t posix_network::receive(posix_socket_state& socket, const std::span<std::byte> data, const int flags)
    {
        if (this->settings_.mode == network::native_network_mode::offline || socket.host_socket < 0)
        {
            errno = this->settings_.mode == network::native_network_mode::offline ? ENETUNREACH : ENOTCONN;
            this->report(socket, "receive", nullptr, 0, errno, this->settings_.mode == network::native_network_mode::offline);
            return -1;
        }
#if defined(_WIN32)
        (void)data;
        (void)flags;
        errno = EAFNOSUPPORT;
        return -1;
#else
        const auto result = ::recv(socket.host_socket, data.data(), data.size(), flags);
        const auto error = result < 0 ? errno : 0;
        const auto received = result > 0 ? data.first(static_cast<size_t>(result)) : std::span<std::byte>{};
        this->report(socket, "receive", nullptr, result > 0 ? static_cast<uint64_t>(result) : 0, error, false, received);
        errno = error;
        return result;
#endif
    }

    int64_t posix_network::send_to(posix_socket_state& socket, const network::address& remote,
                                   const std::span<const std::byte> data, const int flags)
    {
        if (this->settings_.mode == network::native_network_mode::offline)
        {
            errno = ENETUNREACH;
            this->report(socket, "sendto", &remote, 0, errno, true, data);
            return -1;
        }
#if defined(_WIN32)
        (void)flags;
        errno = EAFNOSUPPORT;
        return -1;
#else
        const auto target = this->route(remote);
        this->intended_remotes_.insert_or_assign(&socket, remote);
        if (this->ensure_socket(socket, target.get_family()) != 0)
        {
            const auto error = errno;
            this->report(socket, "sendto", &remote, 0, error, false, data);
            errno = error;
            return -1;
        }
        auto host_flags = flags;
#if defined(MSG_NOSIGNAL)
        host_flags |= MSG_NOSIGNAL;
#endif
        const auto result = ::sendto(socket.host_socket, data.data(), data.size(), host_flags,
                                     &target.get_addr(), target.get_size());
        const auto error = result < 0 ? errno : 0;
        this->report(socket, "sendto", &remote, result > 0 ? static_cast<uint64_t>(result) : 0, error,
                     error == EACCES, data);
        errno = error;
        return result;
#endif
    }

    int64_t posix_network::receive_from(posix_socket_state& socket, network::address& remote,
                                        const std::span<std::byte> data, const int flags)
    {
        if (this->settings_.mode == network::native_network_mode::offline || socket.host_socket < 0)
        {
            errno = this->settings_.mode == network::native_network_mode::offline ? ENETUNREACH : ENOTCONN;
            this->report(socket, "recvfrom", nullptr, 0, errno, this->settings_.mode == network::native_network_mode::offline);
            return -1;
        }
#if defined(_WIN32)
        (void)remote;
        (void)data;
        (void)flags;
        errno = EAFNOSUPPORT;
        return -1;
#else
        sockaddr_storage source{};
        socklen_t length = sizeof(source);
        const auto result = ::recvfrom(socket.host_socket, data.data(), data.size(), flags, reinterpret_cast<sockaddr*>(&source), &length);
        const auto error = result < 0 ? errno : 0;
        bool have_remote = false;
        if (result >= 0)
        {
            if ((source.ss_family == AF_INET && length >= sizeof(sockaddr_in)) ||
                (source.ss_family == AF_INET6 && length >= sizeof(sockaddr_in6)))
            {
                remote = network::address{reinterpret_cast<const sockaddr*>(&source), length};
                have_remote = true;
            }
            const auto intended = this->intended_remotes_.find(&socket);
            if (have_remote && this->settings_.dns_proxy && remote == *this->settings_.dns_proxy &&
                intended != this->intended_remotes_.end())
            {
                remote = intended->second;
            }
        }
        const auto received = result > 0 ? data.first(static_cast<size_t>(result)) : std::span<std::byte>{};
        this->report(socket, "recvfrom", have_remote ? &remote : nullptr,
                     result > 0 ? static_cast<uint64_t>(result) : 0, error, false, received);
        errno = error;
        return result;
#endif
    }

    void posix_network::close(posix_socket_state& socket)
    {
        this->report(socket, "close", nullptr, 0, 0, false);
        this->intended_remotes_.erase(&socket);
#if !defined(_WIN32)
        if (socket.host_socket >= 0)
        {
            ::close(socket.host_socket);
            socket.host_socket = -1;
        }
#else
        (void)socket;
#endif
    }
}
