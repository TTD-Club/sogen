#pragma once

#include <cstddef>
#include <cstdint>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include "address.hpp"

namespace sogen::network
{
    enum class native_network_mode : uint8_t
    {
        offline,
        live,
        egress,
    };

    native_network_mode parse_native_network_mode(std::string_view value);
    std::string_view to_string(native_network_mode mode);
    struct native_dns_exchange
    {
        std::vector<std::byte> query{};
        std::vector<std::byte> response{};
    };

    native_dns_exchange build_native_dns_exchange(std::string_view hostname, std::span<const address> results);
    // Returns the first uncompressed question name from a DNS query, or an empty string for malformed/non-query data.
    std::string dns_query_hostname(std::span<const std::byte> payload);



    struct native_network_event
    {
        uint64_t socket_id{};
        std::string action{};
        std::string protocol{};
        std::string local_address{};
        std::string remote_address{};
        uint64_t byte_count{};
        int error{};
        bool blocked{};
        std::span<const std::byte> payload{};
        std::string hostname{};
    };

    class native_network_reporter
    {
      public:
        explicit native_network_reporter(const std::filesystem::path& output);

        native_network_reporter(const native_network_reporter&) = delete;
        native_network_reporter& operator=(const native_network_reporter&) = delete;

        void append(uint32_t process_id, uint64_t position, const native_network_event& event);

      private:
        std::chrono::steady_clock::time_point started_{std::chrono::steady_clock::now()};
        std::mutex lock_{};
        std::ofstream output_{};
    };
}
