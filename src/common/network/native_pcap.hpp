#pragma once

#include "native_network.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <optional>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace sogen::network
{
    class native_pcap_writer
    {
      public:
        explicit native_pcap_writer(const std::filesystem::path& output);

        native_pcap_writer(const native_pcap_writer&) = delete;
        native_pcap_writer& operator=(const native_pcap_writer&) = delete;

        void append(const native_network_event& event);

        struct endpoint
        {
            int family{};
            std::array<uint8_t, 16> address{};
            uint16_t port{};

            bool valid() const;
        };

      private:
        struct tcp_flow
        {
            endpoint local{};
            endpoint remote{};
            uint32_t send_sequence{};
            uint32_t receive_sequence{};
            bool connected{};
        };

        std::ofstream output_{};
        std::mutex lock_{};
        std::unordered_map<uint64_t, tcp_flow> tcp_flows_{};
        uint16_t next_ip_id_{1};

        static std::optional<endpoint> parse_endpoint(std::string_view value);
        static endpoint synthetic_local(int family, uint64_t socket_id);
        tcp_flow* ensure_tcp_flow(const native_network_event& event, bool establish);
        void write_tcp(tcp_flow& flow, bool outbound, uint8_t flags, std::span<const std::byte> payload = {});
        void write_udp(const endpoint& local, const endpoint& remote, bool outbound, std::span<const std::byte> payload);
        void write_ip_packet(const endpoint& source, const endpoint& destination, uint8_t protocol,
                             std::vector<std::byte> transport);
        void write_packet(std::span<const std::byte> packet);
    };
}
