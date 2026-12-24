#pragma once

#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>

namespace sogen
{

    namespace network
    {
        enum class network_mode : uint8_t
        {
            offline,
            live,
            egress,
        };

        inline network_mode parse_network_mode(const std::string_view value)
        {
            if (value == "offline")
            {
                return network_mode::offline;
            }

            if (value == "live")
            {
                return network_mode::live;
            }
            if (value == "egress")
            {
                return network_mode::egress;
            }

            throw std::invalid_argument("Network mode must be offline, live, or egress, not: " + std::string(value));
        }

        inline std::string_view to_string(const network_mode mode)
        {
            switch (mode)
            {
            case network_mode::offline:
                return "offline";
            case network_mode::live:
                return "live";
            case network_mode::egress:
                return "egress";
            }

            throw std::runtime_error("Unknown network mode");
        }
    }

} // namespace sogen
