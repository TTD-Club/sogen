#include <gtest/gtest.h>

#include <network/socket_factory.hpp>

#include <string>

namespace sogen
{
    TEST(network_policy_test, egress_factory_refuses_host_listener_ports)
    {
        auto factory = network::create_socket_factory(network::network_mode::egress);
        auto socket = factory->create_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        ASSERT_NE(nullptr, socket);
        EXPECT_FALSE(socket->bind(network::address{std::string{"127.0.0.1"}, uint16_t{28960}}));
        EXPECT_FALSE(socket->listen(1));
    }

    TEST(network_policy_test, egress_factory_allows_ephemeral_outbound_bind)
    {
#ifdef OS_EMSCRIPTEN
        GTEST_SKIP() << "Host sockets need the ws module under Node.js";
#else
        auto factory = network::create_socket_factory(network::network_mode::egress);
        auto socket = factory->create_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        ASSERT_NE(nullptr, socket);
        EXPECT_TRUE(socket->bind(network::address{std::string{"127.0.0.1"}, uint16_t{0}}));
#endif
    }
}
