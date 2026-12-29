#pragma once

#include "posix_fd_table.hpp"

#include <network/address.hpp>
#include <network/native_network.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>

namespace sogen
{
    struct posix_network_settings
    {
        network::native_network_mode mode{network::native_network_mode::offline};
        std::optional<network::address> dns_proxy{};
    };

    class posix_network
    {
      public:
        explicit posix_network(posix_network_settings settings = {});

        const posix_network_settings& settings() const;
        void configure(posix_network_settings settings);

        std::function<void(const network::native_network_event&)> on_event{};

        int connect(posix_socket_state& socket, const network::address& remote,
                    const network::address* reported_remote = nullptr, bool allow_offline = false);
        int bind(posix_socket_state& socket, const network::address& local);
        int listen(posix_socket_state& socket, int backlog);
        int accept(posix_socket_state& socket, posix_socket_state& accepted, network::address& remote);
        int shutdown(posix_socket_state& socket, int how);
        int64_t send(posix_socket_state& socket, std::span<const std::byte> data, int flags = 0);
        int64_t receive(posix_socket_state& socket, std::span<std::byte> data, int flags = 0);
        int64_t send_to(posix_socket_state& socket, const network::address& remote, std::span<const std::byte> data, int flags = 0);
        int64_t receive_from(posix_socket_state& socket, network::address& remote, std::span<std::byte> data, int flags = 0);
        void close(posix_socket_state& socket);
        static std::optional<network::address> local_endpoint(const posix_socket_state& socket);
        static std::optional<network::address> peer_endpoint(const posix_socket_state& socket);

      private:
        posix_network_settings settings_{};
        std::map<const posix_socket_state*, network::address> intended_remotes_{};

        static int ensure_socket(posix_socket_state& socket, int family);
        network::address route(const network::address& remote) const;
        bool is_offline(const posix_socket_state& socket) const;
        static std::string protocol(const posix_socket_state& socket);
        static std::string local_address_text(const posix_socket_state& socket);
        void report(const posix_socket_state& socket, std::string action, const network::address* remote,
                    uint64_t bytes, int error, bool blocked, std::span<const std::byte> payload = {}) const;
    };
}
