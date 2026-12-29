#include "native_pcap.hpp"

#include "address.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstring>
#include <limits>
#include <stdexcept>

namespace sogen::network
{
    namespace
    {
        constexpr uint8_t protocol_tcp = 6;
        constexpr uint8_t protocol_udp = 17;
        constexpr size_t tcp_chunk_size = 60000;

        void append_be16(std::vector<std::byte>& data, const uint16_t value)
        {
            data.push_back(static_cast<std::byte>(value >> 8U));
            data.push_back(static_cast<std::byte>(value & 0xFFU));
        }

        void append_be32(std::vector<std::byte>& data, const uint32_t value)
        {
            data.push_back(static_cast<std::byte>(value >> 24U));
            data.push_back(static_cast<std::byte>((value >> 16U) & 0xFFU));
            data.push_back(static_cast<std::byte>((value >> 8U) & 0xFFU));
            data.push_back(static_cast<std::byte>(value & 0xFFU));
        }

        void set_be16(std::vector<std::byte>& data, const size_t offset, const uint16_t value)
        {
            data.at(offset) = static_cast<std::byte>(value >> 8U);
            data.at(offset + 1) = static_cast<std::byte>(value & 0xFFU);
        }

        uint32_t checksum_sum(const std::span<const std::byte> data, uint32_t sum = 0)
        {
            size_t offset{};
            while (offset + 1 < data.size())
            {
                sum += (std::to_integer<uint8_t>(data[offset]) << 8U) |
                       std::to_integer<uint8_t>(data[offset + 1]);
                offset += 2;
            }
            if (offset < data.size())
            {
                sum += std::to_integer<uint8_t>(data[offset]) << 8U;
            }
            return sum;
        }

        uint16_t finish_checksum(uint32_t sum)
        {
            while (sum >> 16U)
            {
                sum = (sum & 0xFFFFU) + (sum >> 16U);
            }
            return static_cast<uint16_t>(~sum);
        }

        uint16_t transport_checksum(const native_pcap_writer::endpoint& source,
                                    const native_pcap_writer::endpoint& destination,
                                    const uint8_t protocol, const std::span<const std::byte> transport)
        {
            std::vector<std::byte> pseudo{};
            if (source.family == AF_INET)
            {
                pseudo.insert(pseudo.end(), reinterpret_cast<const std::byte*>(source.address.data()),
                              reinterpret_cast<const std::byte*>(source.address.data() + 4));
                pseudo.insert(pseudo.end(), reinterpret_cast<const std::byte*>(destination.address.data()),
                              reinterpret_cast<const std::byte*>(destination.address.data() + 4));
                pseudo.push_back(std::byte{});
                pseudo.push_back(static_cast<std::byte>(protocol));
                append_be16(pseudo, static_cast<uint16_t>(transport.size()));
            }
            else
            {
                pseudo.insert(pseudo.end(), reinterpret_cast<const std::byte*>(source.address.data()),
                              reinterpret_cast<const std::byte*>(source.address.data() + 16));
                pseudo.insert(pseudo.end(), reinterpret_cast<const std::byte*>(destination.address.data()),
                              reinterpret_cast<const std::byte*>(destination.address.data() + 16));
                append_be32(pseudo, static_cast<uint32_t>(transport.size()));
                pseudo.insert(pseudo.end(), 3, std::byte{});
                pseudo.push_back(static_cast<std::byte>(protocol));
            }
            return finish_checksum(checksum_sum(transport, checksum_sum(pseudo)));
        }

        void write_le16(std::ofstream& output, const uint16_t value)
        {
            const std::array bytes{
                static_cast<uint8_t>(value & 0xFFU),
                static_cast<uint8_t>(value >> 8U),
            };
            output.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        }

        void write_le32(std::ofstream& output, const uint32_t value)
        {
            const std::array bytes{
                static_cast<uint8_t>(value & 0xFFU),
                static_cast<uint8_t>((value >> 8U) & 0xFFU),
                static_cast<uint8_t>((value >> 16U) & 0xFFU),
                static_cast<uint8_t>(value >> 24U),
            };
            output.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        }
    }

    native_pcap_writer::native_pcap_writer(const std::filesystem::path& output)
        : output_(output, std::ios::binary | std::ios::out | std::ios::trunc)
    {
        if (!this->output_)
        {
            throw std::runtime_error("Failed to open native network PCAP: " + output.string());
        }
        write_le32(this->output_, 0xA1B2C3D4U);
        write_le16(this->output_, 2);
        write_le16(this->output_, 4);
        write_le32(this->output_, 0);
        write_le32(this->output_, 0);
        write_le32(this->output_, 262144);
        write_le32(this->output_, 101);
    }

    bool native_pcap_writer::endpoint::valid() const
    {
        return this->family == AF_INET || this->family == AF_INET6;
    }

    std::optional<native_pcap_writer::endpoint> native_pcap_writer::parse_endpoint(const std::string_view value)
    {
        if (value.empty() || value == "?")
        {
            return std::nullopt;
        }
        std::string_view host{};
        std::string_view port_text{};
        if (value.front() == '[')
        {
            const auto end = value.find(']');
            if (end == std::string_view::npos || end + 1 >= value.size() || value[end + 1] != ':')
            {
                return std::nullopt;
            }
            host = value.substr(1, end - 1);
            port_text = value.substr(end + 2);
        }
        else
        {
            const auto separator = value.rfind(':');
            if (separator == std::string_view::npos)
            {
                return std::nullopt;
            }
            host = value.substr(0, separator);
            port_text = value.substr(separator + 1);
        }
        uint64_t port{};
        const auto [end, error] = std::from_chars(port_text.data(), port_text.data() + port_text.size(), port);
        if (error != std::errc{} || end != port_text.data() + port_text.size())
        {
            return std::nullopt;
        }
        if (port > std::numeric_limits<uint16_t>::max())
        {
            return std::nullopt;
        }
        endpoint result{};
        result.port = static_cast<uint16_t>(port);
        if (inet_pton(AF_INET, std::string(host).c_str(), result.address.data()) == 1)
        {
            result.family = AF_INET;
            return result;
        }
        if (inet_pton(AF_INET6, std::string(host).c_str(), result.address.data()) == 1)
        {
            result.family = AF_INET6;
            return result;
        }
        return std::nullopt;
    }

    native_pcap_writer::endpoint native_pcap_writer::synthetic_local(const int family, const uint64_t socket_id)
    {
        endpoint result{};
        result.family = family;
        result.port = static_cast<uint16_t>(49152 + (socket_id % 16384));
        const auto* address = family == AF_INET6 ? "fd00::2" : "10.0.2.15";
        if (inet_pton(family, address, result.address.data()) != 1)
        {
            return {};
        }
        return result;
    }

    native_pcap_writer::tcp_flow* native_pcap_writer::ensure_tcp_flow(const native_network_event& event,
                                                                       const bool establish)
    {
        auto existing = this->tcp_flows_.find(event.socket_id);
        if (existing == this->tcp_flows_.end())
        {
            const auto remote = parse_endpoint(event.remote_address);
            if (!remote)
            {
                return nullptr;
            }
            auto local = parse_endpoint(event.local_address).value_or(synthetic_local(remote->family, event.socket_id));
            if (local.port == 0)
            {
                local = synthetic_local(remote->family, event.socket_id);
            }
            if (!local.valid() || local.family != remote->family)
            {
                return nullptr;
            }
            tcp_flow flow{
                .local = local,
                .remote = *remote,
                .send_sequence = static_cast<uint32_t>(event.socket_id) ^ 0x50414E44U,
                .receive_sequence = static_cast<uint32_t>(event.socket_id >> 1U) ^ 0x534F4745U,
            };
            existing = this->tcp_flows_.emplace(event.socket_id, flow).first;
            this->write_tcp(existing->second, true, 0x02);
            existing->second.send_sequence++;
        }
        if (establish && !existing->second.connected)
        {
            this->write_tcp(existing->second, false, 0x12);
            existing->second.receive_sequence++;
            this->write_tcp(existing->second, true, 0x10);
            existing->second.connected = true;
        }
        return &existing->second;
    }

    void native_pcap_writer::append(const native_network_event& event)
    {
        const std::scoped_lock guard{this->lock_};
        if (event.protocol == "tcp")
        {
            if (event.action == "connect")
            {
                (void)this->ensure_tcp_flow(event, event.error == 0);
                return;
            }
            if (event.action == "close")
            {
                const auto flow = this->tcp_flows_.find(event.socket_id);
                if (flow != this->tcp_flows_.end())
                {
                    if (flow->second.connected)
                    {
                        this->write_tcp(flow->second, true, 0x11);
                    }
                    this->tcp_flows_.erase(flow);
                }
                return;
            }
            const auto outbound = event.action == "send" || event.action == "sendto";
            const auto inbound = event.action == "receive" || event.action == "recvfrom";
            if ((!outbound && !inbound) ||
                (event.byte_count == 0 && (!event.blocked || event.payload.empty())) ||
                (event.error != 0 && !event.blocked))
            {
                return;
            }
            auto* flow = this->ensure_tcp_flow(event, !event.blocked);
            if (!flow)
            {
                return;
            }
            const auto captured_size = event.blocked
                                           ? event.payload.size()
                                           : std::min<uint64_t>(event.payload.size(), event.byte_count);
            const auto captured = event.payload.first(static_cast<size_t>(captured_size));
            size_t offset{};
            while (offset < captured.size())
            {
                const auto size = std::min(tcp_chunk_size, captured.size() - offset);
                this->write_tcp(*flow, outbound, 0x18, captured.subspan(offset, size));
                if (outbound)
                {
                    flow->send_sequence += static_cast<uint32_t>(size);
                }
                else
                {
                    flow->receive_sequence += static_cast<uint32_t>(size);
                }
                offset += size;
            }
            return;
        }
        if (event.protocol == "udp" && (event.action == "sendto" || event.action == "recvfrom") &&
            (event.byte_count != 0 || (event.blocked && !event.payload.empty())) &&
            (event.error == 0 || event.blocked))
        {
            const auto remote = parse_endpoint(event.remote_address);
            if (!remote)
            {
                return;
            }
            auto local = parse_endpoint(event.local_address).value_or(synthetic_local(remote->family, event.socket_id));
            if (local.port == 0)
            {
                local = synthetic_local(remote->family, event.socket_id);
            }
            if (!local.valid() || local.family != remote->family)
            {
                return;
            }
            const auto captured_size = event.blocked
                                           ? event.payload.size()
                                           : std::min<uint64_t>(event.payload.size(), event.byte_count);
            const auto captured = event.payload.first(static_cast<size_t>(captured_size));
            this->write_udp(local, *remote, event.action == "sendto", captured);
        }
    }

    void native_pcap_writer::write_tcp(tcp_flow& flow, const bool outbound, const uint8_t flags,
                                        const std::span<const std::byte> payload)
    {
        const auto& source = outbound ? flow.local : flow.remote;
        const auto& destination = outbound ? flow.remote : flow.local;
        const auto sequence = outbound ? flow.send_sequence : flow.receive_sequence;
        const auto acknowledgement = outbound ? flow.receive_sequence : flow.send_sequence;
        std::vector<std::byte> segment{};
        segment.reserve(20 + payload.size());
        append_be16(segment, source.port);
        append_be16(segment, destination.port);
        append_be32(segment, sequence);
        append_be32(segment, acknowledgement);
        segment.push_back(static_cast<std::byte>(0x50));
        segment.push_back(static_cast<std::byte>(flags));
        append_be16(segment, 65535);
        append_be16(segment, 0);
        append_be16(segment, 0);
        segment.insert(segment.end(), payload.begin(), payload.end());
        set_be16(segment, 16, transport_checksum(source, destination, protocol_tcp, segment));
        this->write_ip_packet(source, destination, protocol_tcp, std::move(segment));
    }

    void native_pcap_writer::write_udp(const endpoint& local, const endpoint& remote, const bool outbound,
                                        const std::span<const std::byte> payload)
    {
        const auto& source = outbound ? local : remote;
        const auto& destination = outbound ? remote : local;
        if (payload.size() > 65507)
        {
            return;
        }
        std::vector<std::byte> datagram{};
        datagram.reserve(8 + payload.size());
        append_be16(datagram, source.port);
        append_be16(datagram, destination.port);
        append_be16(datagram, static_cast<uint16_t>(8 + payload.size()));
        append_be16(datagram, 0);
        datagram.insert(datagram.end(), payload.begin(), payload.end());
        auto checksum = transport_checksum(source, destination, protocol_udp, datagram);
        if (checksum == 0)
        {
            checksum = 0xFFFF;
        }
        set_be16(datagram, 6, checksum);
        this->write_ip_packet(source, destination, protocol_udp, std::move(datagram));
    }

    void native_pcap_writer::write_ip_packet(const endpoint& source, const endpoint& destination, const uint8_t protocol,
                                               std::vector<std::byte> transport)
    {
        std::vector<std::byte> packet{};
        if (source.family == AF_INET)
        {
            if (transport.size() > 65515)
            {
                return;
            }
            packet.resize(20, std::byte{});
            packet[0] = static_cast<std::byte>(0x45);
            set_be16(packet, 2, static_cast<uint16_t>(20 + transport.size()));
            set_be16(packet, 4, this->next_ip_id_++);
            set_be16(packet, 6, 0x4000);
            packet[8] = static_cast<std::byte>(64);
            packet[9] = static_cast<std::byte>(protocol);
            std::memcpy(packet.data() + 12, source.address.data(), 4);
            std::memcpy(packet.data() + 16, destination.address.data(), 4);
            set_be16(packet, 10, finish_checksum(checksum_sum(packet)));
        }
        else if (source.family == AF_INET6)
        {
            if (transport.size() > 65535)
            {
                return;
            }
            packet.resize(40, std::byte{});
            packet[0] = static_cast<std::byte>(0x60);
            set_be16(packet, 4, static_cast<uint16_t>(transport.size()));
            packet[6] = static_cast<std::byte>(protocol);
            packet[7] = static_cast<std::byte>(64);
            std::memcpy(packet.data() + 8, source.address.data(), 16);
            std::memcpy(packet.data() + 24, destination.address.data(), 16);
        }
        else
        {
            return;
        }
        packet.insert(packet.end(), transport.begin(), transport.end());
        this->write_packet(packet);
    }

    void native_pcap_writer::write_packet(const std::span<const std::byte> packet)
    {
        const auto now = std::chrono::system_clock::now().time_since_epoch();
        const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(now);
        const auto microseconds = std::chrono::duration_cast<std::chrono::microseconds>(now - seconds);
        write_le32(this->output_, static_cast<uint32_t>(seconds.count()));
        write_le32(this->output_, static_cast<uint32_t>(microseconds.count()));
        write_le32(this->output_, static_cast<uint32_t>(packet.size()));
        write_le32(this->output_, static_cast<uint32_t>(packet.size()));
        this->output_.write(reinterpret_cast<const char*>(packet.data()), static_cast<std::streamsize>(packet.size()));
        this->output_.flush();
        if (!this->output_)
        {
            throw std::runtime_error("Failed to write native network PCAP");
        }
    }
}
