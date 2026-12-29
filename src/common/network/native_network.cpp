#include "native_network.hpp"
#include <algorithm>

#include <array>
#include <iomanip>
#include <functional>
#include <stdexcept>

namespace sogen::network
{
    namespace
    {
        std::string json_string(const std::string_view value)
        {
            std::string result{"\""};
            result.reserve(value.size() + 2);
            for (const auto character : value)
            {
                switch (character)
                {
                case '\\':
                    result += "\\\\";
                    break;
                case '"':
                    result += "\\\"";
                    break;
                case '\n':
                    result += "\\n";
                    break;
                case '\r':
                    result += "\\r";
                    break;
                case '\t':
                    result += "\\t";
                    break;
                default:
                    if (static_cast<unsigned char>(character) < 0x20)
                    {
                        constexpr std::string_view digits{"0123456789abcdef"};
                        result += "\\u00";
                        result += digits.at((static_cast<unsigned char>(character) >> 4U) & 0xFU);
                        result += digits.at(static_cast<unsigned char>(character) & 0xFU);
                    }
                    else
                    {
                        result += character;
                    }
                    break;
                }
            }
            result += '"';
            return result;
        }

        std::string hex_payload(const std::span<const std::byte> data)
        {
            constexpr std::string_view digits{"0123456789abcdef"};
            constexpr size_t payload_limit = 512;
            const auto bounded = data.first(std::min(data.size(), payload_limit));
            std::string result{};
            result.reserve(bounded.size() * 2);
            for (const auto value : bounded)
            {
                const auto byte = std::to_integer<uint8_t>(value);
                result += digits.at(byte >> 4U);
                result += digits.at(byte & 0xFU);
            }
            return result;
        }
        void append_dns_u16(std::vector<std::byte>& data, const uint16_t value)
        {
            data.push_back(static_cast<std::byte>(value >> 8U));
            data.push_back(static_cast<std::byte>(value & 0xFFU));
        }

        void append_dns_u32(std::vector<std::byte>& data, const uint32_t value)
        {
            append_dns_u16(data, static_cast<uint16_t>(value >> 16U));
            append_dns_u16(data, static_cast<uint16_t>(value & 0xFFFFU));
        }

    }
    native_dns_exchange build_native_dns_exchange(const std::string_view hostname, const std::span<const address> results)
    {
        native_dns_exchange exchange{};
        const auto transaction = static_cast<uint16_t>(std::hash<std::string_view>{}(hostname));
        append_dns_u16(exchange.query, transaction);
        append_dns_u16(exchange.query, 0x0100);
        append_dns_u16(exchange.query, 1);
        append_dns_u16(exchange.query, 0);
        append_dns_u16(exchange.query, 0);
        append_dns_u16(exchange.query, 0);
        size_t start{};
        while (start < hostname.size())
        {
            const auto end = hostname.find('.', start);
            const auto length = (end == std::string_view::npos ? hostname.size() : end) - start;
            if (length == 0 || length > 63)
            {
                return {};
            }
            exchange.query.push_back(static_cast<std::byte>(length));
            exchange.query.insert(
                exchange.query.end(),
                reinterpret_cast<const std::byte*>(hostname.data() + start),
                reinterpret_cast<const std::byte*>(hostname.data() + start + length));
            if (end == std::string_view::npos)
            {
                break;
            }
            start = end + 1;
        }
        exchange.query.push_back(std::byte{});
        append_dns_u16(exchange.query, 255);
        append_dns_u16(exchange.query, 1);

        exchange.response = exchange.query;
        exchange.response[2] = static_cast<std::byte>(0x81);
        exchange.response[3] = static_cast<std::byte>(results.empty() ? 0x83 : 0x80);
        const auto answer_count = static_cast<uint16_t>(std::count_if(results.begin(), results.end(), [](const auto& result) {
            return result.is_ipv4() || result.is_ipv6();
        }));
        exchange.response[6] = static_cast<std::byte>(answer_count >> 8U);
        exchange.response[7] = static_cast<std::byte>(answer_count & 0xFFU);
        for (const auto& result : results)
        {
            if (!result.is_ipv4() && !result.is_ipv6())
            {
                continue;
            }
            append_dns_u16(exchange.response, 0xC00C);
            append_dns_u16(exchange.response, result.is_ipv4() ? 1 : 28);
            append_dns_u16(exchange.response, 1);
            append_dns_u32(exchange.response, 60);
            const auto length = static_cast<uint16_t>(result.is_ipv4() ? 4 : 16);
            append_dns_u16(exchange.response, length);
            const auto* bytes = result.is_ipv4()
                                    ? reinterpret_cast<const std::byte*>(&result.get_in_addr().sin_addr)
                                    : reinterpret_cast<const std::byte*>(&result.get_in6_addr().sin6_addr);
            exchange.response.insert(exchange.response.end(), bytes, bytes + length);
        }
        return exchange;
    }

    std::string dns_query_hostname(const std::span<const std::byte> payload)
    {
        constexpr size_t dns_header_size = 12;
        if (payload.size() <= dns_header_size)
        {
            return {};
        }
        std::string hostname{};
        size_t offset = dns_header_size;
        while (offset < payload.size())
        {
            const auto length = std::to_integer<uint8_t>(payload[offset++]);
            if (length == 0)
            {
                return hostname;
            }
            if ((length & 0xC0U) != 0 || length > 63 || length > payload.size() - offset)
            {
                return {};
            }
            if (!hostname.empty())
            {
                hostname.push_back('.');
            }
            for (size_t index = 0; index < length; ++index)
            {
                const auto character = std::to_integer<uint8_t>(payload[offset + index]);
                if (character <= 0x20 || character >= 0x7F)
                {
                    return {};
                }
                hostname.push_back(static_cast<char>(character));
            }
            offset += length;
        }
        return {};
    }


    native_network_mode parse_native_network_mode(const std::string_view value)
    {
        if (value == "offline")
        {
            return native_network_mode::offline;
        }
        if (value == "live")
        {
            return native_network_mode::live;
        }
        if (value == "egress")
        {
            return native_network_mode::egress;
        }
        throw std::invalid_argument("Network mode must be offline, live, or egress, not: " + std::string(value));
    }

    std::string_view to_string(const native_network_mode mode)
    {
        switch (mode)
        {
        case native_network_mode::offline:
            return "offline";
        case native_network_mode::live:
            return "live";
        case native_network_mode::egress:
            return "egress";
        }
        throw std::runtime_error("Unknown native network mode");
    }

    native_network_reporter::native_network_reporter(const std::filesystem::path& output)
        : output_(output, std::ios::out | std::ios::trunc)
    {
        if (!this->output_)
        {
            throw std::runtime_error("Failed to open native network report: " + output.string());
        }
    }

    void native_network_reporter::append(const uint32_t process_id, const uint64_t position, const native_network_event& event)
    {
        const auto payload = hex_payload(event.payload);
        const auto timestamp = std::chrono::duration<double>(
            std::chrono::steady_clock::now() - this->started_).count();
        const std::scoped_lock guard{this->lock_};
        this->output_ << R"({"schema":1,"pid":)" << process_id << R"(,"position":)" << position
                      << R"(,"timestamp":)" << timestamp << R"(,"socket":)" << event.socket_id
                      << R"(,"action":)" << json_string(event.action) << R"(,"protocol":)" << json_string(event.protocol)
                      << R"(,"local":)" << json_string(event.local_address) << R"(,"remote":)"
                      << json_string(event.remote_address) << R"(,"hostname":)" << json_string(event.hostname)
                      << R"(,"bytes":)" << event.byte_count << R"(,"error":)" << event.error
                      << R"(,"blocked":)" << (event.blocked ? "true" : "false") << R"(,"payload_hex":)"
                      << json_string(payload) << "}\n";
        this->output_.flush();
        if (!this->output_)
        {
            throw std::runtime_error("Failed to write native network report");
        }
    }
}
