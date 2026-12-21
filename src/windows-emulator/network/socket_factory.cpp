#include "socket_factory.hpp"
#include "socket_wrapper.hpp"
#include "static_socket_factory.hpp"
#include "emscripten_http_socket_factory.hpp"
#include <cerrno>
#include <utility>
#if !defined(_WIN32)
#include <poll.h>
#endif

namespace sogen
{

    namespace network
    {
        namespace
        {
            int poll_host_sockets(const std::span<poll_entry> entries, const std::chrono::milliseconds timeout)
            {
                std::vector<pollfd> poll_data{};
                poll_data.reserve(entries.size());

                for (const auto& entry : entries)
                {
                    if (!entry.s)
                    {
                        throw std::runtime_error("Bad socket given!");
                    }

                    const auto* wrapper = dynamic_cast<socket_wrapper*>(entry.s);
                    if (!wrapper)
                    {
                        throw std::runtime_error("Socket was not created using the given factory");
                    }

                    pollfd fd{};
                    fd.fd = wrapper->get().get_socket();
                    fd.events = entry.events;
                    fd.revents = entry.revents;

                    poll_data.push_back(fd);
                }

                const auto res = poll(poll_data.data(), static_cast<uint32_t>(poll_data.size()), static_cast<int>(timeout.count()));

                for (size_t i = 0; i < poll_data.size() && i < entries.size(); ++i)
                {
                    auto& entry = entries[i];
                    const auto& fd = poll_data[i];

                    entry.events = fd.events;
                    entry.revents = fd.revents;
                }

                return res;
            }

            void set_socket_error(const int error)
            {
#if defined(_WIN32)
                WSASetLastError(error);
#else
                errno = error;
#endif
            }

            void set_access_denied()
            {
                set_socket_error(SERR(EACCES));
            }


            struct reporting_socket_wrapper : socket_wrapper
            {
                reporting_socket_wrapper(const int af, const int type, const int protocol,
                                         std::function<void(const native_network_event&)>* callback,
                                         std::optional<address> dns_proxy)
                    : socket_wrapper(af, type, protocol),
                      type_(type),
                      callback_(callback),
                      dns_proxy_(std::move(dns_proxy))
                {
                }

                ~reporting_socket_wrapper() override
                {
                    const auto remote = this->guest_peer_ ? this->guest_peer_ : this->get_remote_address();
                    this->report("close", remote ? &*remote : nullptr, 0, 0, false);
                }

                bool connect(const address& remote) override
                {
                    const auto target = this->route(remote);
                    const auto result = socket_wrapper::connect(target);
                    const auto error = result ? 0 : GET_SOCKET_ERROR();
                    if (target != remote)
                    {
                        this->guest_peer_ = remote;
                    }
                    this->report("connect", &remote, 0, error, error == SERR(EACCES));
                    set_socket_error(error);
                    return result;
                }

                sent_size send(const std::span<const std::byte> data) override
                {
                    const auto result = socket_wrapper::send(data);
                    const auto error = result >= 0 ? 0 : GET_SOCKET_ERROR();
                    const auto remote = this->guest_peer_ ? this->guest_peer_ : this->get_remote_address();
                    this->report("send", remote ? &*remote : nullptr, result > 0 ? static_cast<uint64_t>(result) : 0,
                                 error, error == SERR(EACCES), data);
                    set_socket_error(error);
                    return result;
                }

                sent_size sendto(const address& destination, const std::span<const std::byte> data) override
                {
                    const auto target = this->route(destination);
                    const auto result = socket_wrapper::sendto(target, data);
                    const auto error = result >= 0 ? 0 : GET_SOCKET_ERROR();
                    if (target != destination)
                    {
                        this->guest_peer_ = destination;
                    }
                    this->report("sendto", &destination, result > 0 ? static_cast<uint64_t>(result) : 0,
                                 error, error == SERR(EACCES), data);
                    set_socket_error(error);
                    return result;
                }

                sent_size recv(const std::span<std::byte> data) override
                {
                    const auto result = socket_wrapper::recv(data);
                    const auto error = result >= 0 ? 0 : GET_SOCKET_ERROR();
                    const auto remote = this->guest_peer_ ? this->guest_peer_ : this->get_remote_address();
                    const auto payload = result > 0 ? data.first(static_cast<size_t>(result)) : std::span<std::byte>{};
                    this->report("receive", remote ? &*remote : nullptr, result > 0 ? static_cast<uint64_t>(result) : 0,
                                 error, false, payload);
                    set_socket_error(error);
                    return result;
                }

                sent_size recvfrom(address& source, const std::span<std::byte> data) override
                {
                    const auto result = socket_wrapper::recvfrom(source, data);
                    const auto error = result >= 0 ? 0 : GET_SOCKET_ERROR();
                    if (result >= 0 && this->guest_peer_ && this->dns_proxy_ && source == *this->dns_proxy_)
                    {
                        source = *this->guest_peer_;
                    }
                    const auto payload = result > 0 ? data.first(static_cast<size_t>(result)) : std::span<std::byte>{};
                    this->report("recvfrom", result >= 0 ? &source : nullptr,
                                 result > 0 ? static_cast<uint64_t>(result) : 0, error, false, payload);
                    set_socket_error(error);
                    return result;
                }

              protected:
                address route(const address& remote) const
                {
                    return this->type_ == SOCK_DGRAM && this->dns_proxy_ && remote.get_port() == 53
                               ? *this->dns_proxy_
                               : remote;
                }

                void report(std::string action, const address* remote, const uint64_t bytes, const int error,
                            const bool blocked, const std::span<const std::byte> payload = {})
                {
                    if (!this->callback_ || !*this->callback_)
                    {
                        return;
                    }
                    const auto local = this->get_local_address();
                    (*this->callback_)({
                        .socket_id = reinterpret_cast<uintptr_t>(this),
                        .action = std::move(action),
                        .protocol = this->type_ == SOCK_DGRAM ? "udp" : "tcp",
                        .local_address = local ? local->to_string() : std::string{},
                        .remote_address = remote ? remote->to_string() : std::string{},
                        .byte_count = bytes,
                        .error = error,
                        .blocked = blocked,
                        .payload = payload,
                    });
                }

              private:
                int type_{};
                std::function<void(const native_network_event&)>* callback_{};
                std::optional<address> dns_proxy_{};
                std::optional<address> guest_peer_{};
            };

            struct egress_socket_wrapper final : reporting_socket_wrapper
            {
                using reporting_socket_wrapper::reporting_socket_wrapper;

                bool bind(const address& addr) override
                {
                    if (addr.get_port() != 0)
                    {
                        set_access_denied();
                        return false;
                    }
                    return socket_wrapper::bind(addr);
                }

                bool listen(int) override
                {
                    set_access_denied();
                    return false;
                }

                std::unique_ptr<i_socket> accept(address&) override
                {
                    set_access_denied();
                    return {};
                }
            };

            struct live_socket_factory : socket_factory
            {
                explicit live_socket_factory(const bool egress_only = false, std::optional<address> dns_proxy = std::nullopt)
                    : egress_only_(egress_only),
                      dns_proxy_(std::move(dns_proxy))
                {
                }

                std::unique_ptr<i_socket> create_socket(const int af, const int type, const int protocol) override
                {
                    if (this->egress_only_)
                    {
                        return std::make_unique<egress_socket_wrapper>(af, type, protocol, &this->on_event, this->dns_proxy_);
                    }
                    return std::make_unique<reporting_socket_wrapper>(af, type, protocol, &this->on_event, this->dns_proxy_);
                }

                int wait_for_sockets(const std::span<poll_entry> entries, const std::chrono::milliseconds wait) override
                {
                    return poll_host_sockets(entries, wait);
                }

              private:
                bool egress_only_{};
                std::optional<address> dns_proxy_{};
            };
        }

        socket_factory::socket_factory()
        {
            initialize_wsa();
        }

        std::unique_ptr<i_socket> socket_factory::create_socket(int af, int type, int protocol)
        {
            return std::make_unique<socket_wrapper>(af, type, protocol);
        }

        int socket_factory::poll_sockets(const std::span<poll_entry> entries)
        {
            return poll_host_sockets(entries, std::chrono::milliseconds(0));
        }

        std::vector<address> socket_factory::get_local_addresses(const int family)
        {
            return address::get_local_addresses(family);
        }

        std::unique_ptr<socket_factory> create_socket_factory(const network_mode mode,
                                                              std::optional<address> dns_proxy)
        {
            if (mode == network_mode::live)
            {
#ifdef OS_EMSCRIPTEN
                // No TCP in a browser, so live networking is forwarded over fetch() instead.
                return create_emscripten_http_socket_factory();
#else
                return std::make_unique<live_socket_factory>(false, std::move(dns_proxy));
#endif
            }
            if (mode == network_mode::egress)
            {
                return std::make_unique<live_socket_factory>(true, std::move(dns_proxy));
            }

            (void)mode;
            return create_static_socket_factory();
        }
    }

} // namespace sogen
