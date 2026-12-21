#include "dns_lookup.hpp"

#include <utils/finally.hpp>
#include <network/udp_socket.hpp>

#include <atomic>
#include <chrono>
#include <cstring>
#include <cstdlib>
#include <thread>
#if !defined(_WIN32)
#include <netdb.h>
#endif

namespace sogen
{

    namespace network
    {
        namespace
        {
#ifdef OS_EMSCRIPTEN
            struct http_dns_lookup final : dns_lookup
            {
                std::vector<address> resolve_host(const std::string_view hostname, const std::optional<int> family) override
                {
                    if (hostname.empty() || (family && *family != AF_UNSPEC && *family != AF_INET && *family != AF_INET6))
                    {
                        return {};
                    }
                    this->notify_query(hostname, family);

                    // fetch() resolves the Host authority; the guest only needs a synthetic address to connect.
                    address resolved{};
                    if (family && *family == AF_INET6)
                    {
                        in6_addr placeholder{};
                        if (inet_pton(AF_INET6, "2001:db8::1", &placeholder) != 1)
                        {
                            return {};
                        }
                        resolved.set_ipv6(placeholder);
                    }
                    else
                    {
                        in_addr placeholder{};
                        if (inet_pton(AF_INET, "198.18.0.1", &placeholder) != 1)
                        {
                            return {};
                        }
                        resolved.set_ipv4(placeholder);
                    }

                    const std::vector results{resolved};
                    this->notify_resolution(hostname, results);
                    return results;
                }
            };
#endif

            struct null_dns_lookup final : dns_lookup
            {
                std::vector<address> resolve_host(const std::string_view hostname, const std::optional<int> family) override
                {
                    this->notify_query(hostname, family);
                    this->notify_resolution(hostname, {});
                    return {};
                }
            };

            uint16_t read_u16(const std::string_view data, const size_t offset)
            {
                return static_cast<uint16_t>((static_cast<uint8_t>(data[offset]) << 8U) |
                                             static_cast<uint8_t>(data[offset + 1]));
            }

            std::optional<size_t> skip_dns_name(const std::string_view data, size_t offset)
            {
                while (offset < data.size())
                {
                    const auto length = static_cast<uint8_t>(data[offset++]);
                    if (length == 0)
                    {
                        return offset;
                    }
                    if ((length & 0xC0U) == 0xC0U)
                    {
                        return offset < data.size() ? std::optional<size_t>{offset + 1} : std::nullopt;
                    }
                    if (length > 63 || offset + length > data.size())
                    {
                        return std::nullopt;
                    }
                    offset += length;
                }
                return std::nullopt;
            }

            std::vector<address> resolve_with_proxy(const std::string_view hostname, const std::optional<int> family,
                                                    const std::string_view proxy_host, const uint16_t proxy_port)
            {
                if (hostname.empty() || (family && *family != AF_UNSPEC && *family != AF_INET) || proxy_port == 0)
                {
                    return {};
                }
                static std::atomic<uint16_t> next_id{1};
                const auto request_id = next_id.fetch_add(1);
                std::string query(12, '\0');
                query[0] = static_cast<char>(request_id >> 8U);
                query[1] = static_cast<char>(request_id & 0xFFU);
                query[2] = 1;
                query[5] = 1;
                size_t start = 0;
                while (start < hostname.size())
                {
                    const auto end = hostname.find('.', start);
                    const auto length = (end == std::string_view::npos ? hostname.size() : end) - start;
                    if (length == 0 || length > 63)
                    {
                        return {};
                    }
                    query.push_back(static_cast<char>(length));
                    query.append(hostname.substr(start, length));
                    if (end == std::string_view::npos)
                    {
                        break;
                    }
                    start = end + 1;
                }
                query.push_back('\0');
                query.push_back('\0');
                query.push_back('\1');
                query.push_back('\0');
                query.push_back('\1');

                udp_socket socket{AF_INET};
                if (!socket || !socket.set_blocking(false))
                {
                    return {};
                }
                address proxy{std::string(proxy_host), proxy_port};
                if (!socket.send(proxy, query))
                {
                    return {};
                }
                const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
                std::optional<std::pair<address, std::string>> packet{};
                while (std::chrono::steady_clock::now() < deadline)
                {
                    packet = socket.receive();
                    if (packet)
                    {
                        break;
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(2));
                }
                if (!packet || packet->second.size() < 12 || read_u16(packet->second, 0) != request_id)
                {
                    return {};
                }
                const auto response = std::string_view{packet->second};
                const auto questions = read_u16(response, 4);
                const auto answers = read_u16(response, 6);
                size_t offset = 12;
                for (uint16_t index = 0; index < questions; ++index)
                {
                    const auto next = skip_dns_name(response, offset);
                    if (!next || *next + 4 > response.size())
                    {
                        return {};
                    }
                    offset = *next + 4;
                }
                std::vector<address> results{};
                for (uint16_t index = 0; index < answers; ++index)
                {
                    const auto next = skip_dns_name(response, offset);
                    if (!next || *next + 10 > response.size())
                    {
                        return results;
                    }
                    offset = *next;
                    const auto type = read_u16(response, offset);
                    const auto record_class = read_u16(response, offset + 2);
                    const auto length = read_u16(response, offset + 8);
                    offset += 10;
                    if (offset + length > response.size())
                    {
                        return results;
                    }
                    if (type == 1 && record_class == 1 && length == 4)
                    {
                        in_addr ip{};
                        memcpy(&ip, response.data() + offset, sizeof(ip));
                        address resolved{};
                        resolved.set_ipv4(ip);
                        results.push_back(resolved);
                    }
                    offset += length;
                }
                return results;
            }
        }

        dns_lookup::dns_lookup()
        {
            initialize_wsa();
        }

        void dns_lookup::notify_query(const std::string_view hostname, const std::optional<int> family) const
        {
            if (this->on_query)
            {
                this->on_query(hostname, family);
            }
        }

        void dns_lookup::notify_resolution(const std::string_view hostname, const std::span<const address> results) const
        {
            if (this->on_resolution)
            {
                this->on_resolution(hostname, results);
            }
        }

        std::vector<address> dns_lookup::resolve_host(const std::string_view hostname, const std::optional<int> family)
        {
            this->notify_query(hostname, family);
            if (const auto* proxy_host = std::getenv("PANDBOX_DNS_ADDR"))
            {
                const auto* proxy_port_text = std::getenv("PANDBOX_DNS_PORT");
                const auto proxy_port = proxy_port_text ? std::strtoul(proxy_port_text, nullptr, 10) : 0;
                if (proxy_port > 0 && proxy_port <= UINT16_MAX)
                {
                    auto results = resolve_with_proxy(hostname, family, proxy_host, static_cast<uint16_t>(proxy_port));
                    this->notify_resolution(hostname, results);
                    return results;
                }
            }
            addrinfo hints{};
            if (family)
            {
                hints.ai_family = *family;
            }

            const auto hostname_string = std::string(hostname);
            addrinfo* result = nullptr;
            const auto status = getaddrinfo(hostname_string.c_str(), nullptr, &hints, &result);
            if (status != 0)
            {
                this->notify_resolution(hostname, {});
                return {};
            }

            const auto cleanup = utils::finally([&result] { freeaddrinfo(result); });

            std::vector<address> results{};
            for (const auto* current = result; current != nullptr; current = current->ai_next)
            {
                if (current->ai_family != AF_INET && current->ai_family != AF_INET6)
                {
                    continue;
                }

                address resolved{};
                resolved.set_address(current->ai_addr, static_cast<socklen_t>(current->ai_addrlen));
                results.push_back(resolved);
            }

            this->notify_resolution(hostname, results);
            return results;
        }

        std::unique_ptr<dns_lookup> create_dns_lookup(const network_mode mode)
        {
            if (mode == network_mode::live || mode == network_mode::egress)
            {
#ifdef OS_EMSCRIPTEN
                return std::make_unique<http_dns_lookup>();
#else
                return std::make_unique<dns_lookup>();
#endif
            }

            return std::make_unique<null_dns_lookup>();
        }
    }

} // namespace sogen
