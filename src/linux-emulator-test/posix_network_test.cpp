#include <gtest/gtest.h>

#include <posix_network.hpp>
#include <network/native_pcap.hpp>
#include <network/native_network.hpp>

#include <array>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>
#include <system_error>

#if !defined(_WIN32)
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace sogen
{
#if !defined(_WIN32)
    namespace
    {
        class host_fd
        {
          public:
            explicit host_fd(const int fd)
                : fd_(fd)
            {
            }

            ~host_fd()
            {
                if (this->fd_ >= 0)
                {
                    ::close(this->fd_);
                }
            }

            host_fd(const host_fd&) = delete;
            host_fd& operator=(const host_fd&) = delete;

            int get() const
            {
                return this->fd_;
            }

          private:
            int fd_{};
        };

        network::address loopback_listener(const int fd)
        {
            sockaddr_in address{};
            address.sin_family = AF_INET;
            address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            if (::bind(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0 || ::listen(fd, 1) != 0)
            {
                throw std::system_error(errno, std::generic_category(), "create controlled listener");
            }
            socklen_t size = sizeof(address);
            if (::getsockname(fd, reinterpret_cast<sockaddr*>(&address), &size) != 0)
            {
                throw std::system_error(errno, std::generic_category(), "read controlled listener address");
            }
            return network::address{address};
        }

        uint32_t read_pcap_u32(const std::vector<uint8_t>& bytes, const size_t offset)
        {
            return static_cast<uint32_t>(bytes.at(offset)) | (static_cast<uint32_t>(bytes.at(offset + 1)) << 8U) |
                   (static_cast<uint32_t>(bytes.at(offset + 2)) << 16U) | (static_cast<uint32_t>(bytes.at(offset + 3)) << 24U);
        }

        size_t pcap_packet_count(const std::vector<uint8_t>& bytes)
        {
            size_t count{};
            size_t offset{24};
            while (offset + 16 <= bytes.size())
            {
                const auto captured = read_pcap_u32(bytes, offset + 8);
                offset += 16 + captured;
                if (offset > bytes.size())
                {
                    return 0;
                }
                count++;
            }
            return offset == bytes.size() ? count : 0;
        }

    }

    TEST(posix_network_test, offline_mode_blocks_without_opening_a_host_socket)
    {
        posix_network backend{};
        posix_socket_state socket{};
        socket.domain = AF_INET;
        socket.type = SOCK_STREAM;
        std::vector<network::native_network_event> events{};
        backend.on_event = [&events](const auto& event) { events.push_back(event); };

        errno = 0;
        EXPECT_EQ(-1, backend.connect(socket, network::address{std::string{"127.0.0.1"}, uint16_t{9}}));
        EXPECT_EQ(ENETUNREACH, errno);
        EXPECT_EQ(-1, socket.host_socket);
        ASSERT_EQ(1U, events.size());
        EXPECT_TRUE(events.front().blocked);
        EXPECT_EQ("connect", events.front().action);
    }

    TEST(posix_network_test, offline_mode_allows_explicitly_mapped_loopback)
    {
        const host_fd listener{::socket(AF_INET, SOCK_STREAM, 0)};
        ASSERT_GE(listener.get(), 0);
        const auto endpoint = loopback_listener(listener.get());

        posix_network backend{};
        posix_socket_state socket{};
        socket.domain = AF_INET;
        socket.type = SOCK_STREAM;
        ASSERT_EQ(0, backend.connect(socket, endpoint, &endpoint, true));
        const host_fd peer{::accept(listener.get(), nullptr, nullptr)};
        ASSERT_GE(peer.get(), 0);
    }

    TEST(posix_network_test, offline_mode_allows_internal_socketpairs)
    {
        std::array<int, 2> pair{-1, -1};
        ASSERT_EQ(0, ::socketpair(AF_UNIX, SOCK_STREAM, 0, pair.data()));
        posix_socket_state socket{};
        socket.domain = AF_UNIX;
        socket.type = SOCK_STREAM;
        socket.connected = true;
        socket.internal = true;
        socket.host_socket = pair[0];
        const host_fd peer{pair[1]};

        posix_network backend{};
        const std::string message{"internal"};
        ASSERT_EQ(static_cast<int64_t>(message.size()), backend.send(socket, std::as_bytes(std::span{message})));
        std::array<char, 16> received{};
        ASSERT_EQ(static_cast<ssize_t>(message.size()), ::recv(peer.get(), received.data(), received.size(), 0));
        EXPECT_EQ(message, std::string(received.data(), message.size()));
    }

    TEST(posix_network_test, egress_mode_exchanges_data_with_a_controlled_listener)
    {
        const host_fd listener{::socket(AF_INET, SOCK_STREAM, 0)};
        ASSERT_GE(listener.get(), 0);
        const auto endpoint = loopback_listener(listener.get());

        posix_network backend{{.mode = network::native_network_mode::egress}};
        posix_socket_state socket{};
        socket.domain = AF_INET;
        socket.type = SOCK_STREAM;
        ASSERT_EQ(0, backend.connect(socket, endpoint));

        const host_fd peer{::accept(listener.get(), nullptr, nullptr)};
        ASSERT_GE(peer.get(), 0);
        const std::string request{"sogen-network"};
        const auto request_bytes = std::as_bytes(std::span{request});
        EXPECT_EQ(static_cast<int64_t>(request.size()), backend.send(socket, request_bytes));
        std::array<char, 64> received{};
        ASSERT_EQ(static_cast<ssize_t>(request.size()), ::recv(peer.get(), received.data(), received.size(), 0));
        EXPECT_EQ(request, std::string(received.data(), request.size()));

        const std::string response{"ok"};
        ASSERT_EQ(static_cast<ssize_t>(response.size()), ::send(peer.get(), response.data(), response.size(), 0));
        std::array<std::byte, 8> reply{};
        EXPECT_EQ(static_cast<int64_t>(response.size()), backend.receive(socket, reply));
        EXPECT_EQ(0, std::memcmp(reply.data(), response.data(), response.size()));
    }

    TEST(posix_network_test, live_mode_accepts_a_controlled_inbound_connection)
    {
        posix_network backend{{.mode = network::native_network_mode::live}};
        posix_socket_state listener{};
        listener.domain = AF_INET;
        listener.type = SOCK_STREAM;
        ASSERT_EQ(0, backend.bind(listener, network::address{std::string{"127.0.0.1"}, uint16_t{0}}));
        ASSERT_EQ(0, backend.listen(listener, 1));
        const auto endpoint = posix_network::local_endpoint(listener);
        ASSERT_TRUE(endpoint.has_value());
        EXPECT_NE(0, endpoint->get_port());

        const host_fd client{::socket(AF_INET, SOCK_STREAM, 0)};
        ASSERT_GE(client.get(), 0);
        ASSERT_EQ(0, ::connect(client.get(), &endpoint->get_addr(), endpoint->get_size()));

        posix_socket_state accepted{};
        network::address remote{};
        ASSERT_EQ(0, backend.accept(listener, accepted, remote));
        EXPECT_TRUE(remote.is_local());
        const std::string request{"inbound"};
        ASSERT_EQ(static_cast<ssize_t>(request.size()), ::send(client.get(), request.data(), request.size(), 0));
        std::array<std::byte, 16> received{};
        EXPECT_EQ(static_cast<int64_t>(request.size()), backend.receive(accepted, received));
        EXPECT_EQ(0, std::memcmp(received.data(), request.data(), request.size()));
        backend.close(accepted);
        backend.close(listener);
    }

    TEST(posix_network_test, egress_mode_rejects_inbound_listeners)
    {
        posix_network backend{{.mode = network::native_network_mode::egress}};
        posix_socket_state socket{};
        socket.domain = AF_INET;
        socket.type = SOCK_STREAM;
        errno = 0;
        EXPECT_EQ(-1, backend.listen(socket, 1));
        EXPECT_EQ(EACCES, errno);
        EXPECT_EQ(-1, socket.host_socket);
    }

    TEST(posix_network_test, dns_traffic_uses_the_configured_proxy)
    {
        const host_fd proxy{::socket(AF_INET, SOCK_DGRAM, 0)};
        ASSERT_GE(proxy.get(), 0);
        timeval timeout{.tv_sec = 1, .tv_usec = 0};
        ASSERT_EQ(0, ::setsockopt(proxy.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)));
        sockaddr_in proxy_address{};
        proxy_address.sin_family = AF_INET;
        proxy_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ASSERT_EQ(0, ::bind(proxy.get(), reinterpret_cast<const sockaddr*>(&proxy_address), sizeof(proxy_address)));
        socklen_t proxy_size = sizeof(proxy_address);
        ASSERT_EQ(0, ::getsockname(proxy.get(), reinterpret_cast<sockaddr*>(&proxy_address), &proxy_size));

        posix_network backend{{
            .mode = network::native_network_mode::egress,
            .dns_proxy = network::address{proxy_address},
        }};
        posix_socket_state socket{};
        socket.domain = AF_INET;
        socket.type = SOCK_DGRAM;
        const network::address guest_dns{std::string{"198.51.100.53"}, uint16_t{53}};
        const std::string query{"dns-query"};
        ASSERT_EQ(static_cast<int64_t>(query.size()), backend.send_to(socket, guest_dns, std::as_bytes(std::span{query})));

        std::array<char, 64> received{};
        ASSERT_EQ(static_cast<ssize_t>(query.size()), ::recv(proxy.get(), received.data(), received.size(), 0));
        EXPECT_EQ(query, std::string(received.data(), query.size()));
    }

    TEST(posix_network_test, native_pcap_contains_raw_ip_handshake_and_payload_frames)
    {
        const auto path = std::filesystem::temp_directory_path() / ("sogen-native-network-" + std::to_string(::getpid()) + ".pcap");
        const std::string payload{"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"};
        {
            network::native_pcap_writer writer{path};
            writer.append({
                .socket_id = 77,
                .action = "connect",
                .protocol = "tcp",
                .local_address = "10.0.2.15:49152",
                .remote_address = "198.51.100.8:80",
            });
            writer.append({
                .socket_id = 77,
                .action = "send",
                .protocol = "tcp",
                .local_address = "10.0.2.15:49152",
                .remote_address = "198.51.100.8:80",
                .byte_count = payload.size(),
                .payload = std::as_bytes(std::span{payload}),
            });
        }
        std::ifstream input{path, std::ios::binary};
        const std::vector<uint8_t> bytes{
            std::istreambuf_iterator<char>{input},
            std::istreambuf_iterator<char>{},
        };
        std::filesystem::remove(path);
        ASSERT_GT(bytes.size(), 40U);
        EXPECT_EQ(101U, bytes[20]);
        EXPECT_EQ(4U, bytes[40] >> 4U);
        EXPECT_EQ(4U, pcap_packet_count(bytes));
    }

    TEST(posix_network_test, native_report_hex_encodes_payload_bytes)
    {
        const auto path = std::filesystem::temp_directory_path() / ("sogen-native-network-" + std::to_string(::getpid()) + ".jsonl");
        const std::array payload{std::byte{0xAB}, std::byte{0x01}};
        {
            network::native_network_reporter reporter{path};
            reporter.append(7, 11,
                            {
                                .socket_id = 79,
                                .action = "sendto",
                                .protocol = "udp",
                                .local_address = "10.0.2.15:49152",
                                .remote_address = "10.0.2.3:53",
                                .byte_count = payload.size(),
                                .payload = payload,
                            });
        }
        std::ifstream input{path};
        const std::string report{
            std::istreambuf_iterator<char>{input},
            std::istreambuf_iterator<char>{},
        };
        std::filesystem::remove(path);
        EXPECT_NE(std::string::npos, report.find("\"payload_hex\":\"ab01\""));
    }

    TEST(posix_network_test, native_pcap_does_not_invent_a_handshake_for_blocked_payloads)
    {
        const auto path = std::filesystem::temp_directory_path() / ("sogen-native-network-blocked-" + std::to_string(::getpid()) + ".pcap");
        const std::string payload{"blocked-intent"};
        {
            network::native_pcap_writer writer{path};
            writer.append({
                .socket_id = 78,
                .action = "connect",
                .protocol = "tcp",
                .remote_address = "198.51.100.9:443",
                .error = EACCES,
                .blocked = true,
            });
            writer.append({
                .socket_id = 78,
                .action = "send",
                .protocol = "tcp",
                .remote_address = "198.51.100.9:443",
                .blocked = true,
                .payload = std::as_bytes(std::span{payload}),
            });
        }
        std::ifstream input{path, std::ios::binary};
        const std::vector<uint8_t> bytes{
            std::istreambuf_iterator<char>{input},
            std::istreambuf_iterator<char>{},
        };
        std::filesystem::remove(path);
        EXPECT_EQ(2U, pcap_packet_count(bytes));
    }

#endif
}
