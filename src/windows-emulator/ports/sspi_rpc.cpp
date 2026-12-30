#include "../std_include.hpp"
#include "sspi_rpc.hpp"
#include "sspi_context.hpp"
#include "sspi_tls_client.hpp"
#include "lsa_policy_lookup.hpp"

#include "binary_writer.hpp"
#include "../windows_emulator.hpp"
#include "../registry/registry_utils.hpp"

namespace sogen
{

    namespace
    {
        constexpr std::array<uint8_t, 16> k_sspi_rpc_interface = {0xc8, 0xad, 0x32, 0x4f, 0x52, 0x60, 0x04, 0x4a,
                                                                  0x87, 0x01, 0x29, 0x3c, 0xcf, 0x20, 0x96, 0xf0};
        constexpr std::array<uint8_t, 16> k_sspi_context_uuid = {0x53, 0x6f, 0x67, 0x65, 0x6e, 0x53, 0x73, 0x70,
                                                                 0x69, 0x43, 0x74, 0x78, 0x00, 0x00, 0x00, 0x01};
        constexpr std::array<uint8_t, 20> k_sspi_context_handle = {0x00, 0x00, 0x00, 0x00, 0x53, 0x6f, 0x67, 0x65, 0x6e, 0x53,
                                                                   0x73, 0x70, 0x69, 0x43, 0x74, 0x78, 0x00, 0x00, 0x00, 0x01};
        constexpr uint64_t k_credential_lower = 9;
        constexpr uint64_t k_credential_upper = 0x10498;
        constexpr uint64_t k_context_lower = 0;
        constexpr uint64_t k_context_upper = 0x104a0;
        constexpr uint64_t k_expiry = 0x7fffff36d5969fff;
        // Schannel reports the same stream attributes for every client request it serves; of the requested ones only
        // ISC_REQ_ALLOCATE_MEMORY changes the answer. The server certificate is never validated here, so the context
        // always reports manual credential validation.
        constexpr uint32_t k_context_attributes = 0x0008809c;
        constexpr uint32_t k_isc_req_allocate_memory = 0x00000100;
        constexpr uint32_t k_supported_request_attributes = 0x0009c19c;
        constexpr uint32_t k_unsupported_function = 0x80090302;
        constexpr uint32_t k_continue_needed = 0x00090312;
        constexpr uint32_t k_incomplete_message = 0x80090318;
        constexpr uint32_t k_illegal_message = 0x80090326;
        constexpr uint32_t k_invalid_handle = 0x80090301;
        constexpr auto status_no_such_package = static_cast<NTSTATUS>(0xC00000FE);

        // Schannel registers under three names, which callers pick freely (WinINet asks for "Default TLS SSP").
        constexpr std::array<std::u16string_view, 3> k_schannel_package_names = {
            u"Microsoft Unified Security Protocol Provider",
            u"Schannel",
            u"Default TLS SSP",
        };

        struct sspi_rpc_port : rpc_port
        {
            void serialize_object(utils::buffer_serializer& buffer) const override
            {
                rpc_port::serialize_object(buffer);
                buffer.write(this->connected_);
                buffer.write(this->credential_.acquisitions);
                buffer.write_map(this->contexts_);
                buffer.write(this->next_context_upper_);
            }

            void deserialize_object(utils::buffer_deserializer& buffer) override
            {
                rpc_port::deserialize_object(buffer);
                buffer.read(this->connected_);
                buffer.read(this->credential_.acquisitions);
                buffer.read_map(this->contexts_);
                buffer.read(this->next_context_upper_);
            }

            NTSTATUS handle_rpc(windows_emulator& win_emu, const uint32_t procedure_id, const lpc_request_context& c,
                                utils::aligned_binary_writer& writer, std::vector<alpc_reply_handle>& reply_handles) override
            {
                // On 19041-19045 sspicli calls SspirGetUserName as procedure 14, from 64-bit and 32-bit callers alike (15
                // fetches the in-process dispatch table there).
                const auto get_user_name_procedure = win_emu.version.is_build_within(19041, 19046) ? 14u : 15u;

                if (writer.pointer_size() == utils::aligned_binary_writer::pointer_size_32)
                {
                    // 32-bit (WOW64) clients: LsaConnectUntrusted, LsaDeregisterLogonProcess and the SPM API calls
                    // (package lookups and calls) are handled here; the rest as the LSA policy port answers it.
                    if (this->bound_interface() == k_sspi_rpc_interface)
                    {
                        switch (procedure_id)
                        {
                        case 0:
                            return handle_connect_rpc(win_emu, c, writer);
                        case 1:
                            return handle_disconnect_rpc(win_emu, c, writer);
                        case 3:
                            if (auto request = read_request(win_emu, c))
                            {
                                if (const auto api = spm_api(*request, 0x1c); api && *api != spm_enumerate_packages)
                                {
                                    return handle_spm_message_rpc(win_emu, *request, writer);
                                }
                            }
                            break;
                        default:
                            break;
                        }
                    }

                    // The fallback answers SspirGetUserName in its 32-bit layout as procedure 15.
                    auto procedure = procedure_id;
                    if (this->bound_interface() == k_sspi_rpc_interface && get_user_name_procedure != 15)
                    {
                        if (procedure_id == 15)
                        {
                            return STATUS_NOT_SUPPORTED;
                        }
                        if (procedure_id == get_user_name_procedure)
                        {
                            procedure = 15;
                        }
                    }

                    auto fallback = create_lsa_policy_lookup_port();
                    return dynamic_cast<rpc_port&>(*fallback).handle_rpc(win_emu, procedure, c, writer, reply_handles);
                }
                if (this->bound_interface() != k_sspi_rpc_interface)
                {
                    return STATUS_NOT_SUPPORTED;
                }

                if (procedure_id == get_user_name_procedure)
                {
                    return handle_get_user_name(win_emu, c, writer);
                }

                switch (procedure_id)
                {
                case 0:
                    return handle_connect_rpc(win_emu, c, writer);
                case 1:
                    return handle_disconnect_rpc(win_emu, c, writer);
                case 3:
                    return handle_call_rpc(win_emu, c, writer);
                case 4:
                    return handle_acquire_credentials(win_emu, c, writer);
                case 5:
                    return handle_free_credentials(win_emu, c, writer);
                case 6:
                    return handle_process_security_context(win_emu, c, writer);
                case 7:
                    return handle_delete_security_context(win_emu, c, writer);
                default:
                    return STATUS_NOT_SUPPORTED;
                }
            }

          private:
            static NTSTATUS handle_get_user_name(windows_emulator& win_emu, const lpc_request_context& c,
                                                 utils::aligned_binary_writer& writer)
            {
                if (c.send_buffer_length < 0x2c)
                {
                    return STATUS_INVALID_PARAMETER;
                }
                const auto format = win_emu.memory.read_memory<uint32_t>(c.send_buffer + 0x28);
                if ((format & ~0x10000u) != 2)
                {
                    writer.write<uint16_t>(0);
                    writer.write<uint16_t>(0);
                    writer.write_ndr_pointer(false);
                    writer.write<uint32_t>(0);
                    writer.write(STATUS_NOT_SUPPORTED);
                    return STATUS_SUCCESS;
                }
                auto name = registry_utils::get_user_name(win_emu.registry);
                if ((format & 0x10000) == 0)
                {
                    name = registry_utils::get_account_domain(win_emu.registry) + u"\\" + name;
                }
                writer.write(static_cast<uint16_t>(name.size() * sizeof(char16_t)));
                writer.write(static_cast<uint16_t>((name.size() + 1) * sizeof(char16_t)));
                writer.write_ndr_pointer(true);
                writer.write_ndr_u16string(name, false);
                writer.write<uint32_t>(0);
                writer.write(STATUS_SUCCESS);
                return STATUS_SUCCESS;
            }

            struct security_handle
            {
                uint64_t lower{};
                uint64_t upper{};

                bool operator==(const security_handle&) const = default;
            };

            struct decoded_buffer
            {
                uint32_t size{};
                uint32_t type{};
                uint64_t referent{};
                size_t payload_offset{};
            };

            struct context_request
            {
                security_handle credential{};
                security_handle context{};
                uint32_t requested_attributes{};
                uint32_t representation{};
                std::string target{};
                std::vector<decoded_buffer> buffers{};
                std::vector<uint8_t> bytes{};
            };

            struct credential_record
            {
                security_handle handle{.lower = k_credential_lower, .upper = k_credential_upper};
                uint32_t acquisitions{};
            };

            struct context_record
            {
                security_handle handle{.lower = k_context_lower, .upper = k_context_upper};
                std::string target{};
                std::unique_ptr<sspi::tls_client> tls{};
                bool finalized{};
                // A reproducible handshake's seed and the tokens it has processed: a load makes the same handshake
                // again from them, as mbedTLS's own state cannot be saved.
                std::optional<sspi::tls_client::reproducible> seed{};
                std::vector<std::vector<uint8_t>> inputs{};

                void serialize(utils::buffer_serializer& buffer) const
                {
                    if (this->tls && !this->seed)
                    {
                        throw std::runtime_error("Cannot snapshot an active SSPI TLS handshake");
                    }
                    buffer.write(this->handle);
                    buffer.write_string(this->target);
                    buffer.write(this->finalized);
                    buffer.write(this->tls != nullptr);
                    if (this->tls)
                    {
                        buffer.write(this->seed->seed);
                        buffer.write(this->seed->time);
                        buffer.write(static_cast<uint64_t>(this->inputs.size()));
                        for (const auto& input : this->inputs)
                        {
                            buffer.write_vector(input);
                        }
                    }
                }

                void deserialize(utils::buffer_deserializer& buffer)
                {
                    buffer.read(this->handle);
                    buffer.read_string(this->target);
                    buffer.read(this->finalized);
                    this->tls.reset();
                    this->seed.reset();
                    this->inputs.clear();
                    if (!buffer.read<bool>())
                    {
                        return;
                    }

                    this->seed = sspi::tls_client::reproducible{};
                    buffer.read(this->seed->seed);
                    buffer.read(this->seed->time);
                    this->inputs.resize(static_cast<size_t>(buffer.read<uint64_t>()));
                    for (auto& input : this->inputs)
                    {
                        buffer.read_vector(input);
                    }
                    this->tls = sspi::tls_client::create(this->target, this->seed);
                    if (!this->tls)
                    {
                        throw std::runtime_error("Cannot restore an SSPI TLS handshake");
                    }
                    for (const auto& input : this->inputs)
                    {
                        (void)this->tls->process(input);
                    }
                }
            };

            template <typename T>
            static bool read_value(const std::span<const uint8_t> bytes, const size_t offset, T& value)
            {
                if (offset > bytes.size() || bytes.size() - offset < sizeof(value))
                {
                    return false;
                }

                std::memcpy(&value, bytes.data() + offset, sizeof(value));
                return true;
            }

            static size_t align_up(const size_t value, const size_t alignment)
            {
                return (value + alignment - 1) & ~(alignment - 1);
            }

            static bool has_port_context(const std::span<const uint8_t> request)
            {
                return request.size() >= k_sspi_context_handle.size() &&
                       std::memcmp(request.data(), k_sspi_context_handle.data(), k_sspi_context_handle.size()) == 0;
            }

            static std::optional<std::vector<uint8_t>> read_request(windows_emulator& win_emu, const lpc_request_context& c)
            {
                constexpr size_t max_sspi_request_size = 1u << 20;
                if (c.send_buffer == 0 || c.send_buffer_length > max_sspi_request_size)
                {
                    return std::nullopt;
                }

                std::vector<uint8_t> request(c.send_buffer_length);
                if (!request.empty())
                {
                    win_emu.emu().read_memory(c.send_buffer, request.data(), request.size());
                }
                return request;
            }

            static bool matches_marshaled_handle(const security_handle value, const security_handle expected)
            {
                return value.upper == expected.upper && (value.lower == 0 || value.lower == expected.lower);
            }

            // The client marshals the credential with the index of the package it acquired it through in the lower half.
            bool matches_credential(const security_handle value) const
            {
                return value.upper == this->credential_.handle.upper &&
                       (value.lower == this->credential_.handle.lower || value.lower < k_schannel_package_names.size());
            }

            static bool finish_reply(utils::aligned_binary_writer& writer, const uint64_t start, const size_t expected_size)
            {
                const auto size = writer.offset() - start;
                if (size > expected_size)
                {
                    return false;
                }

                writer.pad(expected_size - static_cast<size_t>(size));
                return true;
            }

            static void write_callback_result(utils::aligned_binary_writer& writer)
            {
                writer.write<uint32_t>(0);
                writer.write_pointer_sized(0);
                writer.write_pointer_sized(0);
                writer.write<uint32_t>(0);
                writer.write<uint32_t>(0);
                writer.write_ndr_pointer(false);
                writer.write<int8_t>(0);
                writer.align_to(8);
                writer.write<int32_t>(0);
                writer.align_to(8);
            }

            static bool decode_context_request(windows_emulator& win_emu, const lpc_request_context& c, context_request& result)
            {
                auto request = read_request(win_emu, c);
                if (!request || request->size() < 0x38 || !has_port_context(*request))
                {
                    return false;
                }

                result.bytes = std::move(*request);
                const std::span<const uint8_t> bytes{result.bytes};
                uint64_t target_referent{};
                if (!read_value(bytes, 0x30, target_referent))
                {
                    return false;
                }

                // The target name is optional: a client may leave it out (or empty) after the first call.
                size_t arguments = 0x38;
                if (target_referent != 0)
                {
                    uint16_t target_length{};
                    uint16_t target_maximum_length{};
                    uint64_t target_buffer_referent{};
                    if (!read_value(bytes, 0x38, target_length) || !read_value(bytes, 0x3a, target_maximum_length) ||
                        !read_value(bytes, 0x40, target_buffer_referent) || target_length % 2 != 0 || target_maximum_length % 2 != 0 ||
                        target_length > target_maximum_length || (target_buffer_referent == 0 && target_length != 0))
                    {
                        return false;
                    }

                    arguments = 0x48;
                    if (target_buffer_referent != 0)
                    {
                        uint64_t target_maximum_count{};
                        uint64_t target_offset{};
                        uint64_t target_count{};
                        if (!read_value(bytes, 0x48, target_maximum_count) || !read_value(bytes, 0x50, target_offset) ||
                            !read_value(bytes, 0x58, target_count) || target_offset != 0 ||
                            target_maximum_count != target_maximum_length / 2 || target_count != target_length / 2 ||
                            target_count > (bytes.size() - 0x60) / sizeof(char16_t))
                        {
                            return false;
                        }

                        result.target.reserve(static_cast<size_t>(target_count));
                        for (size_t index = 0; index < target_count; ++index)
                        {
                            uint16_t character{};
                            if (!read_value(bytes, 0x60 + index * sizeof(character), character) || character > 0x7f)
                            {
                                return false;
                            }
                            result.target.push_back(static_cast<char>(character));
                        }

                        arguments = align_up(0x60 + static_cast<size_t>(target_count) * sizeof(char16_t), 8);
                    }
                }
                uint64_t input_ip_referent{};
                uint64_t arg_9_referent{};
                uint32_t arg_10_version{};
                uint32_t arg_10_buffer_count{};
                uint64_t arg_10_buffers_referent{};
                if (!read_value(bytes, arguments + 0x00, result.credential.lower) ||
                    !read_value(bytes, arguments + 0x08, result.credential.upper) ||
                    !read_value(bytes, arguments + 0x10, result.context.lower) ||
                    !read_value(bytes, arguments + 0x18, result.context.upper) ||
                    !read_value(bytes, arguments + 0x20, result.requested_attributes) ||
                    !read_value(bytes, arguments + 0x24, result.representation) ||
                    !read_value(bytes, arguments + 0x28, input_ip_referent) || !read_value(bytes, arguments + 0x30, arg_9_referent) ||
                    !read_value(bytes, arguments + 0x38, arg_10_version) || !read_value(bytes, arguments + 0x3c, arg_10_buffer_count) ||
                    !read_value(bytes, arguments + 0x40, arg_10_buffers_referent) || input_ip_referent != 0 || arg_9_referent != 0 ||
                    arg_10_version != 0)
                {
                    return false;
                }

                size_t offset = arguments + 0x48;
                uint64_t arg_10_deferred_count{};
                if (arg_10_buffers_referent != 0)
                {
                    if (!read_value(bytes, offset, arg_10_deferred_count) || arg_10_deferred_count != arg_10_buffer_count)
                    {
                        return false;
                    }
                    offset += sizeof(uint64_t);
                }
                else if (arg_10_buffer_count != 0)
                {
                    return false;
                }

                if (arg_10_deferred_count > (bytes.size() - offset) / 0x10)
                {
                    return false;
                }

                result.buffers.reserve(static_cast<size_t>(arg_10_deferred_count));
                for (size_t index = 0; index < arg_10_deferred_count; ++index)
                {
                    decoded_buffer buffer{};
                    const size_t buffer_offset = offset + index * 0x10;
                    if (!read_value(bytes, buffer_offset, buffer.size) || !read_value(bytes, buffer_offset + 4, buffer.type) ||
                        !read_value(bytes, buffer_offset + 8, buffer.referent))
                    {
                        return false;
                    }
                    result.buffers.push_back(buffer);
                }
                offset += static_cast<size_t>(arg_10_deferred_count) * 0x10;

                for (auto& buffer : result.buffers)
                {
                    if (buffer.referent == 0)
                    {
                        if (buffer.size != 0)
                        {
                            return false;
                        }
                        continue;
                    }

                    uint64_t payload_count{};
                    if (!read_value(bytes, offset, payload_count) || payload_count != buffer.size)
                    {
                        return false;
                    }
                    offset += sizeof(uint64_t);
                    if (payload_count > bytes.size() - offset)
                    {
                        return false;
                    }
                    buffer.payload_offset = offset;
                    offset = align_up(offset + static_cast<size_t>(payload_count), 8);
                }

                uint32_t arg_11_member_0{};
                uint32_t arg_11_member_1{};
                uint64_t arg_11_array_referent{};
                if (!read_value(bytes, offset, arg_11_member_0) || !read_value(bytes, offset + 4, arg_11_member_1) ||
                    !read_value(bytes, offset + 8, arg_11_array_referent) || arg_11_member_0 != 0)
                {
                    return false;
                }
                offset += 0x10;
                if (arg_11_array_referent != 0)
                {
                    uint64_t conformant_count{};
                    if (!read_value(bytes, offset, conformant_count) || conformant_count != arg_11_member_1 ||
                        conformant_count > (bytes.size() - offset - sizeof(uint64_t)) / 8)
                    {
                        return false;
                    }
                    offset += sizeof(uint64_t) + static_cast<size_t>(conformant_count) * 8;
                }
                else if (arg_11_member_1 != 0)
                {
                    return false;
                }

                return offset <= bytes.size() && bytes.size() - offset == 0x30;
            }

            static std::span<const uint8_t> buffer_payload(const context_request& request, const decoded_buffer& buffer)
            {
                return {request.bytes.data() + buffer.payload_offset, buffer.size};
            }

            // SPM API 17 asks the package for a context attribute. Schannel answers the remote certificate chain by handing
            // the serialized chain to its client-side callback, which rebuilds the certificate context in the caller.
            NTSTATUS handle_query_context_attributes(const std::vector<uint8_t>& request, const uint32_t message_length,
                                                     utils::aligned_binary_writer& writer)
            {
                constexpr size_t message_offset = 0x20;
                constexpr size_t status_offset = 0x2c;
                constexpr uint32_t secpkg_attr_remote_cert_chain = 0x67;
                constexpr uint32_t download_cert_context_callback = 6;
                constexpr uint32_t secbuffer_data = 1;

                security_handle handle{};
                uint32_t attribute{};
                if (request.size() < message_offset + message_length || message_length < 0x60 || !read_value(request, 0x60, handle.lower) ||
                    !read_value(request, 0x68, handle.upper) || !read_value(request, 0x70, attribute))
                {
                    return STATUS_INVALID_PARAMETER;
                }

                std::vector<uint8_t> message(request.begin() + message_offset, request.begin() + message_offset + message_length);
                std::vector<uint8_t> callback_data{};
                uint32_t status = k_unsupported_function;
                const auto context = this->contexts_.find(handle.upper);
                if (context == this->contexts_.end() || !matches_marshaled_handle(handle, context->second.handle))
                {
                    status = k_invalid_handle;
                }
                else if (attribute == secpkg_attr_remote_cert_chain && context->second.tls)
                {
                    const auto chain = context->second.tls->peer_certificates();
                    if (!chain.empty())
                    {
                        callback_data = sspi::serialize_certificate_context(chain);
                        status = 0;
                    }
                }
                std::memcpy(message.data() + status_offset, &status, sizeof(status));

                writer.write<int32_t>(static_cast<int32_t>(message.size()));
                writer.write_ndr_pointer(true);
                writer.write_pointer_sized(message.size());
                writer.write(message.data(), message.size(), 1);
                writer.align_to(8);

                writer.write<uint32_t>(callback_data.empty() ? 0 : download_cert_context_callback);
                writer.write_pointer_sized(0);
                writer.write_pointer_sized(0);
                writer.write<uint32_t>(static_cast<uint32_t>(callback_data.size()));
                writer.write<uint32_t>(callback_data.empty() ? 0 : secbuffer_data);
                writer.write_ndr_pointer(!callback_data.empty());
                writer.write<int8_t>(0);
                writer.align_to(8);
                if (!callback_data.empty())
                {
                    writer.write_pointer_sized(callback_data.size());
                    writer.write(callback_data.data(), callback_data.size(), 1);
                    writer.align_to(8);
                }
                writer.write<int32_t>(0);
                writer.align_to(8);
                return STATUS_SUCCESS;
            }

            // The SPM API message SspirCallRpc carries: a PORT_MESSAGE, then the API number and its status, then the API's
            // arguments (LSAP_LOOKUP_PACKAGE_ARGS, LSAP_CALL_PACKAGE_ARGS, ...).
            static constexpr size_t spm_api_offset = 0x28;
            static constexpr size_t spm_status_offset = 0x2c;
            static constexpr size_t spm_arguments_offset = 0x30;
            static constexpr uint32_t spm_lookup_package = 0;
            static constexpr uint32_t spm_call_package = 1;
            static constexpr uint32_t spm_enumerate_packages = 4;
            static constexpr uint32_t spm_query_context_attributes = 17;

            // `message_offset`: where the message starts in the request, 0x20 in NDR64 and 0x1c from 32-bit clients.
            static std::optional<uint32_t> spm_api(const std::span<const uint8_t> request, const size_t message_offset = 0x20)
            {
                uint32_t api{};
                if (request.size() < message_offset || !has_port_context(request) ||
                    !read_value(request, message_offset + spm_api_offset, api))
                {
                    return std::nullopt;
                }
                return api;
            }

            // Package ids as LsaLookupAuthenticationPackage reports them on Windows 11.
            static constexpr std::array<std::pair<std::string_view, uint32_t>, 12> authentication_packages{{
                {"Negotiate", 0},
                {"NegoExtender", 1},
                {"Kerberos", 2},
                {"NTLM", 3},
                {"TSSSP", 4},
                {"pku2u", 5},
                {"CloudAP", 6},
                {"WDigest", 7},
                {"Schannel", 8},
                {"Microsoft Unified Security Protocol Provider", 9},
                {"MICROSOFT_AUTHENTICATION_PACKAGE_V1_0", 11},
                {"Default TLS SSP", 12},
            }};

            static bool is_authentication_package(const uint32_t package)
            {
                return std::ranges::any_of(authentication_packages, [&](const auto& entry) { return entry.second == package; });
            }

            static std::optional<uint32_t> lookup_package(const std::string_view name)
            {
                const auto equals_ignoring_case = [](const std::string_view a, const std::string_view b) {
                    return std::ranges::equal(a, b, [](const char x, const char y) {
                        return std::tolower(static_cast<unsigned char>(x)) == std::tolower(static_cast<unsigned char>(y));
                    });
                };

                for (const auto& [package_name, id] : authentication_packages)
                {
                    if (equals_ignoring_case(name, package_name))
                    {
                        return id;
                    }
                }
                return std::nullopt;
            }

            static NTSTATUS lookup_package_api(std::vector<uint8_t>& message)
            {
                uint32_t name_length{};
                constexpr size_t name_offset = spm_arguments_offset + 8;
                constexpr size_t max_name_length = 127;
                if (!read_value(message, spm_arguments_offset + 4, name_length) || name_length > max_name_length ||
                    name_offset + name_length > message.size())
                {
                    return STATUS_INVALID_PARAMETER;
                }

                const std::string_view name{reinterpret_cast<const char*>(message.data() + name_offset), name_length};
                const auto package = lookup_package(name);
                if (!package)
                {
                    return status_no_such_package;
                }

                std::memcpy(message.data() + spm_arguments_offset, &*package, sizeof(*package));
                return STATUS_SUCCESS;
            }

            // LsaCallAuthenticationPackage: only Kerberos' domain extended policies query (whoami's claims check), answered
            // as for a machine outside a domain, Dynamic Access Control disabled. lsass allocates the return buffer in the
            // caller, which frees it with LsaFreeReturnBuffer. A 32-bit (WOW64) client's request has the 32-bit layout,
            // which Kerberos refuses: lsass reports STATUS_INVALID_PARAMETER as the protocol status, right after the
            // submit length, and no buffer (captured on Windows 11).
            static NTSTATUS call_package_api(windows_emulator& win_emu, std::vector<uint8_t>& message, const bool wow64_client)
            {
                constexpr uint32_t kerberos_package = 2;
                constexpr uint32_t kerb_query_domain_extended_policies_message = 32;
                constexpr uint32_t dac_disabled = 1;

                uint32_t package{};
                uint64_t submit_buffer{};
                uint32_t submit_length{};
                if (!read_value(message, spm_arguments_offset, package) ||
                    !read_value(message, spm_arguments_offset + 0x08, submit_buffer) ||
                    !read_value(message, spm_arguments_offset + 0x10, submit_length) || message.size() < spm_arguments_offset + 0x28)
                {
                    return STATUS_INVALID_PARAMETER;
                }

                if (!is_authentication_package(package))
                {
                    return status_no_such_package;
                }

                uint32_t message_type{};
                if (submit_buffer == 0 || submit_length < sizeof(message_type) ||
                    !win_emu.emu().try_read_memory(submit_buffer, &message_type, sizeof(message_type)))
                {
                    return STATUS_INVALID_PARAMETER;
                }

                if (package != kerberos_package || message_type != kerb_query_domain_extended_policies_message)
                {
                    win_emu.log.warn("Unsupported LsaCallAuthenticationPackage message %u to package %u\n", message_type, package);
                    return STATUS_INVALID_PARAMETER;
                }

                if (wow64_client)
                {
                    constexpr NTSTATUS protocol_status = STATUS_INVALID_PARAMETER;
                    std::memcpy(message.data() + spm_arguments_offset + 0x14, &protocol_status, sizeof(protocol_status));
                    return STATUS_SUCCESS;
                }

                const std::array<uint32_t, 4> response{kerb_query_domain_extended_policies_message, dac_disabled, 0, 0};
                const auto response_buffer = win_emu.memory.allocate_memory(static_cast<size_t>(page_align_up(sizeof(response))),
                                                                            nt_memory_permission{memory_permission::read_write});
                if (response_buffer == 0)
                {
                    return STATUS_NO_MEMORY;
                }
                win_emu.emu().write_memory(response_buffer, response.data(), sizeof(response));

                const uint32_t response_length = sizeof(response);
                const NTSTATUS protocol_status = STATUS_SUCCESS;
                std::memcpy(message.data() + spm_arguments_offset + 0x18, &response_buffer, sizeof(response_buffer));
                std::memcpy(message.data() + spm_arguments_offset + 0x20, &response_length, sizeof(response_length));
                std::memcpy(message.data() + spm_arguments_offset + 0x24, &protocol_status, sizeof(protocol_status));
                return STATUS_SUCCESS;
            }

            // Replies with the request's SPM message, its arguments updated by the API and its status set. The message
            // follows its length and conformant count (8 bytes in NDR64, 4 from 32-bit clients); 32-bit clients build
            // it with the 64-bit layout too.
            static NTSTATUS handle_spm_message_rpc(windows_emulator& win_emu, const std::span<const uint8_t> request,
                                                   utils::aligned_binary_writer& writer)
            {
                const auto ndr64 = writer.pointer_size() == utils::aligned_binary_writer::pointer_size_64;
                const size_t message_offset = ndr64 ? 0x20 : 0x1c;
                uint32_t declared_length{};
                uint64_t conformant_count{};
                uint32_t conformant_count_32{};
                const auto count_read =
                    ndr64 ? read_value(request, 0x18, conformant_count) : read_value(request, 0x18, conformant_count_32);
                if (!ndr64)
                {
                    conformant_count = conformant_count_32;
                }
                if (writer.offset() != 0x18 || !read_value(request, 0x14, declared_length) || !count_read ||
                    declared_length != conformant_count || declared_length < spm_arguments_offset ||
                    request.size() != message_offset + static_cast<size_t>(declared_length))
                {
                    return STATUS_INVALID_PARAMETER;
                }

                std::vector<uint8_t> message(request.begin() + static_cast<ptrdiff_t>(message_offset), request.end());
                uint32_t api{};
                read_value(message, spm_api_offset, api);

                NTSTATUS status{};
                switch (api)
                {
                case spm_lookup_package:
                    status = lookup_package_api(message);
                    break;
                case spm_call_package:
                    status = call_package_api(win_emu, message, !ndr64);
                    break;
                default:
                    win_emu.log.warn("Unsupported SSPI SPM API %u\n", api);
                    status = STATUS_NOT_SUPPORTED;
                    break;
                }
                std::memcpy(message.data() + spm_status_offset, &status, sizeof(status));

                const auto start = writer.offset();
                writer.write<int32_t>(static_cast<int32_t>(declared_length));
                writer.write_ndr_pointer(true);
                writer.write_pointer_sized(declared_length);
                writer.write(message.data(), message.size(), 1);
                writer.align_to(8);
                write_callback_result(writer);
                const size_t reply_overhead = ndr64 ? 0x68 : 0x48;
                return finish_reply(writer, start, reply_overhead + static_cast<size_t>(declared_length)) ? STATUS_SUCCESS
                                                                                                          : STATUS_INVALID_PARAMETER;
            }

            NTSTATUS handle_call_rpc(windows_emulator& win_emu, const lpc_request_context& c, utils::aligned_binary_writer& writer)
            {
                auto request = read_request(win_emu, c);
                const auto spm_api_number = request ? spm_api(*request) : std::nullopt;
                if (spm_api_number == spm_query_context_attributes &&
                    writer.pointer_size() == utils::aligned_binary_writer::pointer_size_64 && writer.offset() == 0x18)
                {
                    uint32_t message_length{};
                    uint64_t message_count{};
                    if (read_value(*request, 0x14, message_length) && read_value(*request, 0x18, message_count) &&
                        message_count == message_length)
                    {
                        return this->handle_query_context_attributes(*request, message_length, writer);
                    }
                }

                if (spm_api_number && *spm_api_number != spm_enumerate_packages)
                {
                    return handle_spm_message_rpc(win_emu, *request, writer);
                }

                uint32_t declared_length{};
                uint64_t conformant_count{};
                uint32_t api{};
                uint64_t package_id{};
                uint64_t client_context{};
                uint64_t client_process{};
                if (writer.pointer_size() != utils::aligned_binary_writer::pointer_size_64 || !request || request->size() != 0xf8 ||
                    !has_port_context(*request) || !read_value(*request, 0x14, declared_length) ||
                    !read_value(*request, 0x18, conformant_count) || !read_value(*request, 0x28, client_context) ||
                    !read_value(*request, 0x30, client_process) || !read_value(*request, 0x48, api) ||
                    !read_value(*request, 0x60, package_id) || declared_length != 0xd8 || conformant_count != 0xd8 || api != 4 ||
                    package_id >= 12 || writer.offset() != 0x18)
                {
                    return STATUS_INVALID_PARAMETER;
                }

                // Every binding is Schannel's, under the name the package id has among its three.
                const auto tls_package = package_id < k_schannel_package_names.size() ? static_cast<size_t>(package_id) : 0;
                const auto package_name = k_schannel_package_names[tls_package];
                constexpr std::u16string_view package_comment = u"Schannel Security Package";
                constexpr std::u16string_view module_name = u"C:\\Windows\\system32\\schannel.DLL";
                // The client takes ownership of the strings and frees their allocation, so every answer needs its own.
                const auto package_strings = win_emu.memory.allocate_memory(0x1000, nt_memory_permission{memory_permission::read_write});
                if (package_strings == 0)
                {
                    return STATUS_NO_MEMORY;
                }
                win_emu.emu().write_memory(package_strings, package_name.data(), package_name.size() * sizeof(char16_t));
                win_emu.emu().write_memory(package_strings + 0x5a, package_comment.data(), package_comment.size() * sizeof(char16_t));
                win_emu.emu().write_memory(package_strings + 0x8e, module_name.data(), module_name.size() * sizeof(char16_t));

                const auto start = writer.offset();
                writer.write<int32_t>(0xd8);
                writer.write_ndr_pointer(true);
                writer.write_pointer_sized(0xd8);
                writer.write<uint16_t>(0xb0);
                writer.write<uint16_t>(0xd8);
                writer.write<uint32_t>(0);
                writer.write<uint64_t>(client_context);
                writer.write<uint64_t>(client_process);
                writer.write<uint64_t>(0);
                writer.write<uint64_t>(0);
                writer.write<uint32_t>(api);
                writer.align_to(8);
                writer.write<uint64_t>(0);
                writer.write<uint64_t>(package_id);
                writer.write<uint64_t>(0);
                writer.write<uint16_t>(static_cast<uint16_t>(package_name.size() * sizeof(char16_t)));
                writer.write<uint16_t>(static_cast<uint16_t>((package_name.size() + 1) * sizeof(char16_t)));
                writer.align_to(8);
                writer.write<uint64_t>(package_strings);
                writer.write<uint16_t>(0x32);
                writer.write<uint16_t>(0x34);
                writer.align_to(8);
                writer.write<uint64_t>(package_strings + 0x5a);
                writer.write<uint16_t>(0x40);
                writer.write<uint16_t>(0x42);
                writer.align_to(8);
                writer.write<uint64_t>(package_strings + 0x8e);
                writer.write<uint32_t>(1);
                writer.write<uint32_t>(0x004107b3);
                writer.write<uint32_t>(0);
                writer.write<uint32_t>(14);
                writer.write<uint32_t>(1);
                writer.write<uint32_t>(0x6000);
                writer.write<uint32_t>(14);
                constexpr std::array<uint32_t, 16> context_thunks = {
                    6, 89, 84, 82, 91, 94, 102, 34, 103, 104, 113, 107, 117, 0x00c10076, 0, 0,
                };
                for (const auto thunk : context_thunks)
                {
                    writer.write<uint32_t>(thunk);
                }
                writer.write<uint32_t>(0);
                writer.write_pointer_sized(0);
                writer.write_pointer_sized(0);
                writer.write<uint32_t>(0);
                writer.write<uint32_t>(0);
                writer.write_ndr_pointer(false);
                writer.write<int8_t>(0);
                writer.align_to(8);
                writer.write<int32_t>(0);
                writer.align_to(8);
                if (!finish_reply(writer, start, 0x140))
                {
                    return STATUS_INVALID_PARAMETER;
                }

                return STATUS_SUCCESS;
            }

            NTSTATUS handle_acquire_credentials(windows_emulator& win_emu, const lpc_request_context& c,
                                                utils::aligned_binary_writer& writer)
            {
                auto request = read_request(win_emu, c);
                uint16_t package_length{};
                uint16_t package_maximum_length{};
                uint64_t package_referent{};
                uint64_t package_count{};
                uint32_t credential_use{};
                if (writer.pointer_size() != utils::aligned_binary_writer::pointer_size_64 || !request || request->size() < 0x6c ||
                    !has_port_context(*request) || !read_value(*request, 0x40, package_length) ||
                    !read_value(*request, 0x42, package_maximum_length) || !read_value(*request, 0x48, package_referent) ||
                    !read_value(*request, 0x60, package_count) || package_referent == 0 || writer.offset() != 0x18)
                {
                    return STATUS_INVALID_PARAMETER;
                }

                const auto is_requested_package = [&](const std::u16string_view name) {
                    const auto name_bytes = name.size() * sizeof(char16_t);
                    return package_length == name_bytes && package_maximum_length == name_bytes + sizeof(char16_t) &&
                           package_count == name.size() && request->size() >= 0x68 + name_bytes &&
                           std::memcmp(request->data() + 0x68, name.data(), name_bytes) == 0;
                };
                const auto package_index = static_cast<size_t>(std::ranges::find_if(k_schannel_package_names, is_requested_package) -
                                                               k_schannel_package_names.begin());
                if (package_index == k_schannel_package_names.size())
                {
                    return STATUS_INVALID_PARAMETER;
                }

                const auto credential_use_offset = align_up(0x68 + static_cast<size_t>(package_count) * sizeof(char16_t), 4);
                if (!read_value(*request, credential_use_offset, credential_use) || credential_use != 2)
                {
                    return STATUS_INVALID_PARAMETER;
                }

                ++this->credential_.acquisitions;
                const auto start = writer.offset();
                // sspicli expects the index of the package the credential was acquired through in the lower half.
                writer.write<uint64_t>(package_index);
                writer.write<uint64_t>(this->credential_.handle.upper);
                writer.write<uint64_t>(k_expiry);
                write_callback_result(writer);
                if (!finish_reply(writer, start, 0xa0))
                {
                    return STATUS_INVALID_PARAMETER;
                }
                return STATUS_SUCCESS;
            }

            static bool write_context_reply(utils::aligned_binary_writer& writer, const uint32_t context_attributes,
                                            const uint32_t context_flags, const std::span<const uint8_t> token,
                                            const uint32_t input_extra_size, const uint32_t input_extra_type, const security_handle context,
                                            const uint32_t package_status, const uint64_t expiry, const bool echo_input_buffers = false)
            {
                // A call that passed input buffers gets their descriptors back; the second one reports what was left over.
                const bool echo = echo_input_buffers || input_extra_type != 0;
                const auto start = writer.offset();
                writer.write<uint32_t>(context_flags);
                writer.align_to(8);
                writer.write<uint32_t>(0);
                writer.write<uint32_t>(1);
                writer.write_ndr_pointer(true);
                writer.write_pointer_sized(1);
                writer.write<uint32_t>(static_cast<uint32_t>(token.size()));
                writer.write<uint32_t>(2);
                writer.write_ndr_pointer(!token.empty());
                if (!token.empty())
                {
                    writer.write_pointer_sized(token.size());
                    writer.write(token.data(), token.size(), 1);
                    writer.align_to(8);
                }

                writer.write_ndr_pointer(echo);
                writer.write<uint32_t>(0);
                writer.write<uint32_t>(echo ? 2 : 0);
                writer.write_ndr_pointer(echo);
                if (echo)
                {
                    writer.write_pointer_sized(2);
                    writer.write<uint32_t>(0);
                    writer.write<uint32_t>(0);
                    writer.write<uint32_t>(input_extra_size);
                    writer.write<uint32_t>(input_extra_type);
                    writer.write_ndr_pointer(false);
                    writer.write_ndr_pointer(false);
                }

                writer.write<uint64_t>(context.lower);
                writer.write<uint64_t>(context.upper);
                writer.write<uint32_t>(context_attributes);
                writer.align_to(8);
                writer.write<uint64_t>(expiry);
                writer.write<uint32_t>(package_status);
                writer.align_to(8);
                write_callback_result(writer);
                const size_t token_size = token.empty() ? 0 : align_up(sizeof(uint64_t) + token.size(), 8);
                const size_t mutation_size = echo ? 0x28 : 0;
                return finish_reply(writer, start, 0x140 + token_size + mutation_size);
            }

            static bool write_final_context_reply(utils::aligned_binary_writer& writer, const uint32_t context_attributes,
                                                  const std::span<const uint8_t> token, const std::span<const uint8_t> provider_context,
                                                  const uint32_t input_extra_size, const uint32_t input_extra_type,
                                                  const security_handle context)
            {
                const auto start = writer.offset();
                writer.write<uint32_t>(0x2000);
                writer.align_to(8);
                writer.write<uint32_t>(0);
                writer.write<uint32_t>(1);
                writer.write_ndr_pointer(true);
                writer.write_pointer_sized(1);
                writer.write<uint32_t>(static_cast<uint32_t>(token.size()));
                writer.write<uint32_t>(2);
                writer.write_ndr_pointer(!token.empty());
                if (!token.empty())
                {
                    writer.write_pointer_sized(token.size());
                    writer.write(token.data(), token.size(), 1);
                    writer.align_to(8);
                }

                writer.write_ndr_pointer(input_extra_type != 0);
                writer.write<uint32_t>(static_cast<uint32_t>(provider_context.size()));
                writer.write<uint32_t>(0);
                writer.write_ndr_pointer(true);
                if (input_extra_type != 0)
                {
                    writer.write_pointer_sized(2);
                    writer.write<uint32_t>(0);
                    writer.write<uint32_t>(0);
                    writer.write<uint32_t>(input_extra_size);
                    writer.write<uint32_t>(input_extra_type);
                    writer.write_ndr_pointer(false);
                    writer.write_ndr_pointer(false);
                }
                writer.write_pointer_sized(provider_context.size());
                writer.write(provider_context.data(), provider_context.size(), 1);
                writer.align_to(8);
                writer.write<uint64_t>(context.lower);
                writer.write<uint64_t>(context.upper);
                writer.write<uint32_t>(context_attributes);
                writer.align_to(8);
                writer.write<uint64_t>(k_expiry);
                writer.write<uint32_t>(0);
                writer.align_to(8);
                write_callback_result(writer);
                const size_t token_size = token.empty() ? 0 : align_up(sizeof(uint64_t) + token.size(), 8);
                const size_t mutation_size = input_extra_type == 0 ? 0 : 0x28;
                return finish_reply(writer, start, 0x148 + token_size + align_up(provider_context.size(), 8) + mutation_size);
            }

            NTSTATUS handle_process_security_context(windows_emulator& win_emu, const lpc_request_context& c,
                                                     utils::aligned_binary_writer& writer)
            {
                context_request request{};
                const bool decoded = decode_context_request(win_emu, c, request);
                if (writer.pointer_size() != utils::aligned_binary_writer::pointer_size_64 || writer.offset() != 0x18 || !decoded ||
                    !matches_credential(request.credential) || (request.representation != 0x10 && request.representation != 0))
                {
                    return STATUS_INVALID_PARAMETER;
                }

                const uint32_t attributes = k_context_attributes | (request.requested_attributes & k_isc_req_allocate_memory);
                if ((request.requested_attributes & ~k_supported_request_attributes) != 0)
                {
                    return write_context_reply(writer, attributes, 0, {}, 0, 0, {}, k_unsupported_function, 0) ? STATUS_SUCCESS
                                                                                                               : STATUS_INVALID_PARAMETER;
                }

                std::span<const uint8_t> input{};
                context_record* context{};
                if (request.context == security_handle{})
                {
                    if (this->credential_.acquisitions == 0 || !request.buffers.empty() || request.target.empty())
                    {
                        return STATUS_INVALID_PARAMETER;
                    }
                    // A reproducible run makes the same handshake again, after a restore too.
                    std::optional<sspi::tls_client::reproducible> seed{};
                    if (win_emu.uses_relative_time())
                    {
                        seed = sspi::tls_client::reproducible{};
                        const auto instructions = win_emu.get_executed_instructions();
                        const auto context_upper = this->next_context_upper_;
                        std::memcpy(seed->seed.data(), &instructions, sizeof(instructions));
                        std::memcpy(seed->seed.data() + sizeof(instructions), &context_upper, sizeof(context_upper));
                        seed->time =
                            std::chrono::duration_cast<std::chrono::seconds>(win_emu.clock().system_now().time_since_epoch()).count();
                    }
                    auto tls = sspi::tls_client::create(request.target, seed);
                    if (!tls)
                    {
                        return write_context_reply(writer, attributes, 0, {}, 0, 0, {}, k_illegal_message, 0) ? STATUS_SUCCESS
                                                                                                              : STATUS_INVALID_PARAMETER;
                    }
                    const auto context_upper = this->next_context_upper_++;
                    auto entry = this->contexts_
                                     .emplace(context_upper,
                                              context_record{
                                                  .handle = {.lower = k_context_lower, .upper = context_upper},
                                                  .target = request.target,
                                                  .tls = std::move(tls),
                                                  .seed = seed,
                                              })
                                     .first;
                    context = &entry->second;
                }
                else
                {
                    const auto entry = this->contexts_.find(request.context.upper);
                    if (entry == this->contexts_.end())
                    {
                        return STATUS_INVALID_PARAMETER;
                    }
                    context = &entry->second;
                    if (context->finalized || (!request.target.empty() && request.target != context->target) ||
                        !matches_marshaled_handle(request.context, context->handle) || request.buffers.size() != 2 ||
                        request.buffers[0].type != 2 || request.buffers[0].referent == 0 || request.buffers[1].size != 0 ||
                        request.buffers[1].type != 0 || request.buffers[1].referent != 0)
                    {
                        return STATUS_INVALID_PARAMETER;
                    }
                    input = buffer_payload(request, request.buffers[0]);
                }

                if (context->seed)
                {
                    context->inputs.emplace_back(input.begin(), input.end());
                }
                auto result = context->tls->process(input);
                if (result.output_token.size() > std::numeric_limits<uint32_t>::max() ||
                    result.missing_size > std::numeric_limits<uint32_t>::max() || result.extra_size > std::numeric_limits<uint32_t>::max())
                {
                    result.status = sspi::handshake_status::failed;
                }

                if (result.status == sspi::handshake_status::failed)
                {
                    context->tls.reset();
                    context->inputs.clear();
                    context->finalized = true;
                    return write_context_reply(writer, attributes, 0, result.output_token, 0, 0, context->handle, k_illegal_message, 0)
                               ? STATUS_SUCCESS
                               : STATUS_INVALID_PARAMETER;
                }
                if (result.status == sspi::handshake_status::incomplete_message)
                {
                    return write_context_reply(writer, attributes, 0x10, result.output_token, static_cast<uint32_t>(result.missing_size), 4,
                                               context->handle, k_incomplete_message, 0)
                               ? STATUS_SUCCESS
                               : STATUS_INVALID_PARAMETER;
                }
                if (result.status == sspi::handshake_status::continue_needed)
                {
                    const uint32_t extra_type = result.extra_size == 0 ? 0 : 5;
                    return write_context_reply(writer, attributes, 0, result.output_token, static_cast<uint32_t>(result.extra_size),
                                               extra_type, context->handle, k_continue_needed, k_expiry, !input.empty())
                               ? STATUS_SUCCESS
                               : STATUS_INVALID_PARAMETER;
                }

                auto handoff = context->tls->take_handoff_state();
                if (handoff && request.requested_attributes == 0x0009819c)
                {
                    handoff->serialized_context_flags = 0x000000000840c400;
                }
                const auto provider_context = handoff ? sspi::build_provider_context(*handoff) : std::nullopt;
                if (!provider_context)
                {
                    return write_context_reply(writer, attributes, 0, result.output_token, 0, 0, context->handle, k_illegal_message, 0)
                               ? STATUS_SUCCESS
                               : STATUS_INVALID_PARAMETER;
                }
                const uint32_t extra_type = result.extra_size == 0 ? 0 : 5;
                if (!write_final_context_reply(writer, attributes, result.output_token, *provider_context,
                                               static_cast<uint32_t>(result.extra_size), extra_type, context->handle))
                {
                    return STATUS_INVALID_PARAMETER;
                }
                context->tls.reset();
                context->inputs.clear();
                context->finalized = true;
                return STATUS_SUCCESS;
            }

            NTSTATUS handle_delete_security_context(windows_emulator& win_emu, const lpc_request_context& c,
                                                    utils::aligned_binary_writer& writer)
            {
                auto request = read_request(win_emu, c);
                security_handle handle{};
                if (writer.pointer_size() != utils::aligned_binary_writer::pointer_size_64 || !request || request->size() != 0x38 ||
                    !has_port_context(*request) || !read_value(*request, 0x28, handle.lower) || !read_value(*request, 0x30, handle.upper) ||
                    writer.offset() != 0x18)
                {
                    return STATUS_INVALID_PARAMETER;
                }

                const auto context = this->contexts_.find(handle.upper);
                const uint32_t status =
                    context != this->contexts_.end() && matches_marshaled_handle(handle, context->second.handle) ? 0 : k_invalid_handle;
                if (status == 0)
                {
                    this->contexts_.erase(context);
                }
                const auto start = writer.offset();
                writer.write<uint32_t>(status);
                write_callback_result(writer);
                if (!finish_reply(writer, start, 0x38))
                {
                    return STATUS_INVALID_PARAMETER;
                }
                return STATUS_SUCCESS;
            }

            NTSTATUS handle_free_credentials(windows_emulator& win_emu, const lpc_request_context& c, utils::aligned_binary_writer& writer)
            {
                auto request = read_request(win_emu, c);
                security_handle handle{};
                if (writer.pointer_size() != utils::aligned_binary_writer::pointer_size_64 || !request || request->size() != 0x38 ||
                    !has_port_context(*request) || !read_value(*request, 0x28, handle.lower) || !read_value(*request, 0x30, handle.upper) ||
                    writer.offset() != 0x18)
                {
                    return STATUS_INVALID_PARAMETER;
                }

                const uint32_t status = this->credential_.acquisitions != 0 && this->matches_credential(handle) ? 0 : k_invalid_handle;
                if (status == 0)
                {
                    --this->credential_.acquisitions;
                }
                const auto start = writer.offset();
                writer.write<uint32_t>(status);
                write_callback_result(writer);
                if (!finish_reply(writer, start, 0x38))
                {
                    return STATUS_INVALID_PARAMETER;
                }
                return STATUS_SUCCESS;
            }

            NTSTATUS handle_connect_rpc(windows_emulator& win_emu, const lpc_request_context& c, utils::aligned_binary_writer& writer)
            {
                // The client name's referent (pointer-sized), then the mode.
                const auto pointer_size = writer.pointer_size();
                if (c.send_buffer_length != pointer_size + sizeof(uint32_t) || c.send_buffer == 0)
                {
                    return STATUS_INVALID_PARAMETER;
                }
                const uint64_t client_name_referent = pointer_size == utils::aligned_binary_writer::pointer_size_64
                                                          ? win_emu.emu().read_memory<uint64_t>(c.send_buffer)
                                                          : win_emu.emu().read_memory<uint32_t>(c.send_buffer);
                const auto mode = win_emu.emu().read_memory<uint32_t>(c.send_buffer + pointer_size);
                if (client_name_referent != 0 || (mode != 0 && mode != 2))
                {
                    return STATUS_INVALID_PARAMETER;
                }

                writer.write<int32_t>(0);
                writer.write<int32_t>(mode == 0 ? 0xd : static_cast<int32_t>(k_schannel_package_names.size()));
                writer.write<uint32_t>(0);
                writer.write(k_sspi_context_uuid.data(), k_sspi_context_uuid.size(), 1);
                writer.align_to(sizeof(uint32_t));
                writer.write<int32_t>(0);
                this->connected_ = true;
                return STATUS_SUCCESS;
            }

            // LsaDeregisterLogonProcess: the reply closes the context handle (all zeros) and reports success.
            NTSTATUS handle_disconnect_rpc(windows_emulator& win_emu, const lpc_request_context& c, utils::aligned_binary_writer& writer)
            {
                const auto request = read_request(win_emu, c);
                if (writer.offset() != 0x18 || !request || !has_port_context(*request))
                {
                    return STATUS_INVALID_PARAMETER;
                }

                this->connected_ = false;
                const auto start = writer.offset();
                writer.pad(k_sspi_context_handle.size());
                writer.write<int32_t>(0);
                const size_t reply_size = writer.pointer_size() == utils::aligned_binary_writer::pointer_size_64 ? 0x44 : 0x40;
                return finish_reply(writer, start, reply_size) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
            }

            bool connected_{};
            credential_record credential_{};
            std::map<uint64_t, context_record> contexts_{};
            uint64_t next_context_upper_{k_context_upper};
        };
    }

    std::unique_ptr<port> create_sspi_rpc_port()
    {
        return std::make_unique<sspi_rpc_port>();
    }

} // namespace sogen
