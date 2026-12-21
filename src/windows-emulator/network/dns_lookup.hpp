#pragma once

#include <functional>
#include <memory>
#include <optional>
#include <string_view>
#include <span>
#include <vector>

#include <network/address.hpp>

#include "network_mode.hpp"

namespace sogen
{

    namespace network
    {
        struct dns_lookup
        {
            dns_lookup();
            virtual ~dns_lookup() = default;
            std::function<void(std::string_view, std::optional<int>)> on_query{};
            std::function<void(std::string_view, std::span<const address>)> on_resolution{};

            virtual std::vector<address> resolve_host(std::string_view hostname, std::optional<int> family = std::nullopt);

          protected:
            void notify_query(std::string_view hostname, std::optional<int> family) const;
            void notify_resolution(std::string_view hostname, std::span<const address> results) const;
        };

        std::unique_ptr<dns_lookup> create_dns_lookup(network_mode mode);
    }

} // namespace sogen
