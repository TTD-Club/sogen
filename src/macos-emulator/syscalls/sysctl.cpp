#include "macos_syscalls.hpp"
#include "../macos_emulator.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include <utility>

namespace sogen
{
    namespace
    {
        constexpr size_t MACOS_CTL_MAXNAME = 12;
        constexpr int32_t MACOS_CTL_UNSPEC = 0;
        constexpr int32_t MACOS_CTL_UNSPEC_NAME2OID = 3;
        constexpr size_t MAX_NAME_LENGTH = 256;
        constexpr std::array<int32_t, 3> MACOS_KERN_PROC_PID{1, 14, 1};
        constexpr std::array<int32_t, 6> MACOS_NET_ROUTE_IFLIST{4, 17, 0, 0, 3, 0};
        constexpr size_t MACOS_KINFO_PROC_SIZE = 648;
        constexpr size_t MACOS_KINFO_PROC_FLAG_OFFSET = 32;
        constexpr size_t MACOS_KINFO_PROC_STATUS_OFFSET = 36;
        constexpr size_t MACOS_KINFO_PROC_PID_OFFSET = 40;
        constexpr size_t MACOS_KINFO_PROC_COMM_OFFSET = 243;
        constexpr size_t MACOS_KINFO_PROC_COMM_SIZE = 17;
        constexpr size_t MACOS_KINFO_PROC_RUID_OFFSET = 392;
        constexpr size_t MACOS_KINFO_PROC_SVUID_OFFSET = 396;
        constexpr size_t MACOS_KINFO_PROC_RGID_OFFSET = 400;
        constexpr size_t MACOS_KINFO_PROC_SVGID_OFFSET = 404;
        constexpr size_t MACOS_KINFO_PROC_CRED_REF_OFFSET = 416;
        constexpr size_t MACOS_KINFO_PROC_CRED_UID_OFFSET = 420;
        constexpr size_t MACOS_KINFO_PROC_CRED_NGROUPS_OFFSET = 424;
        constexpr size_t MACOS_KINFO_PROC_CRED_GROUPS_OFFSET = 428;
        constexpr size_t MACOS_KINFO_PROC_PPID_OFFSET = 560;
        constexpr size_t MACOS_KINFO_PROC_PGID_OFFSET = 564;
        constexpr int32_t MACOS_PROCESS_LP64 = 0x4;
        constexpr uint8_t MACOS_PROCESS_RUNNING = 2;

        struct named_sysctl
        {
            std::string_view name;
            std::vector<int32_t> oid;
            std::string value;
        };

        std::string integer_value(const int32_t value)
        {
            std::string bytes(sizeof(value), '\0');
            std::memcpy(bytes.data(), &value, sizeof(value));
            return bytes;
        }

        // Real XNU OIDs, so callers that hard-code them (CTL_KERN = 1, KERN_VERSION = 4, ...) see the same entries.
        const std::vector<named_sysctl>& named_sysctls()
        {
            static const std::vector<named_sysctl> sysctls{
                {
                    .name = "kern.hostname",
                    .oid = {1, 10},
                    .value = std::string{"localhost"} + '\0',
                },
                {
                    .name = "kern.ngroups",
                    .oid = {1, 18},
                    .value = integer_value(16),
                },
                {
                    .name = "kern.osversion",
                    .oid = {1, 65},
                    .value = std::string{"24H32"} + '\0',
                },
                {
                    .name = "kern.version",
                    .oid = {1, 4},
                    .value = std::string{"Darwin Kernel Version 24.6.0: Sun Aug 23 20:37:03 PDT 2026; "
                                         "root:xnu-11417.140.69.712.69~1/RELEASE_X86_64"} +
                             '\0',
                },
            };
            return sysctls;
        }

        void read_sysctl(const macos_syscall_context& c, const named_sysctl& entry, const uint64_t old_buffer,
                         const uint64_t old_length_pointer)
        {
            const uint64_t value_size = entry.value.size();
            if (old_length_pointer == 0)
            {
                write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
                return;
            }

            uint64_t old_length{};
            if (old_buffer != 0 && !c.emu.try_read_memory(old_length_pointer, &old_length, sizeof(old_length)))
            {
                write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
                return;
            }

            if (old_buffer != 0)
            {
                if (old_length < value_size)
                {
                    write_macos_syscall_error(c, macos_errno::MACOS_ENOMEM);
                    return;
                }

                if (!c.emu.try_write_memory(old_buffer, entry.value.data(), entry.value.size()))
                {
                    write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
                    return;
                }
            }

            if (!c.emu.try_write_memory(old_length_pointer, &value_size, sizeof(value_size)))
            {
                write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
                return;
            }

            write_macos_syscall_success(c, 0);
        }

        void name_to_oid(const macos_syscall_context& c, const uint64_t old_buffer, const uint64_t old_length_pointer,
                         const uint64_t new_buffer, const size_t new_length)
        {
            if (new_length == 0 || new_length > MAX_NAME_LENGTH)
            {
                write_macos_syscall_error(c, macos_errno::MACOS_EINVAL);
                return;
            }

            std::string name(new_length, '\0');
            uint64_t old_length{};
            if (!c.emu.try_read_memory(new_buffer, name.data(), name.size()) ||
                !c.emu.try_read_memory(old_length_pointer, &old_length, sizeof(old_length)))
            {
                write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
                return;
            }

            name.resize(name.find('\0') == std::string::npos ? name.size() : name.find('\0'));

            const auto& sysctls = named_sysctls();
            const auto it = std::ranges::find(sysctls, std::string_view{name}, &named_sysctl::name);
            c.emu_ref.log.log("sysctl name2oid(%s)%s\n", name.c_str(), it == sysctls.end() ? " -> ENOENT" : "");

            if (it == sysctls.end())
            {
                write_macos_syscall_error(c, macos_errno::MACOS_ENOENT);
                return;
            }

            const auto oid_size = it->oid.size() * sizeof(int32_t);
            if (old_length < oid_size)
            {
                write_macos_syscall_error(c, macos_errno::MACOS_ENOMEM);
                return;
            }

            const uint64_t written = oid_size;
            if (!c.emu.try_write_memory(old_buffer, it->oid.data(), oid_size) ||
                !c.emu.try_write_memory(old_length_pointer, &written, sizeof(written)))
            {
                write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
                return;
            }

            write_macos_syscall_success(c, 0);
        }

        void read_process_info(const macos_syscall_context& c, const int32_t process_id, const uint64_t old_buffer,
                               const uint64_t old_length_pointer)
        {
            if (process_id != static_cast<int32_t>(c.emu_ref.identity.process_id))
            {
                const uint64_t empty_size = 0;
                if (old_length_pointer == 0 ||
                    !c.emu.try_write_memory(old_length_pointer, &empty_size, sizeof(empty_size)))
                {
                    write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
                    return;
                }
                write_macos_syscall_success(c, 0);
                return;
            }

            std::string value(MACOS_KINFO_PROC_SIZE, '\0');
            const auto write = [&value]<typename T>(const size_t offset, const T field) {
                std::memcpy(value.data() + offset, &field, sizeof(field));
            };
            write(0, static_cast<int64_t>(MACOS_EPOCH_SECONDS - 1));
            write(MACOS_KINFO_PROC_FLAG_OFFSET, MACOS_PROCESS_LP64);
            write(MACOS_KINFO_PROC_STATUS_OFFSET, MACOS_PROCESS_RUNNING);
            write(MACOS_KINFO_PROC_PID_OFFSET, process_id);
            write(MACOS_KINFO_PROC_RUID_OFFSET, USER_ID);
            write(MACOS_KINFO_PROC_SVUID_OFFSET, USER_ID);
            write(MACOS_KINFO_PROC_RGID_OFFSET, GROUP_ID);
            write(MACOS_KINFO_PROC_SVGID_OFFSET, GROUP_ID);
            write(MACOS_KINFO_PROC_CRED_REF_OFFSET, int32_t{1});
            write(MACOS_KINFO_PROC_CRED_UID_OFFSET, USER_ID);
            write(MACOS_KINFO_PROC_CRED_NGROUPS_OFFSET, int16_t{1});
            write(MACOS_KINFO_PROC_CRED_GROUPS_OFFSET, GROUP_ID);
            write(MACOS_KINFO_PROC_PPID_OFFSET, c.emu_ref.identity.parent_process_id);
            write(MACOS_KINFO_PROC_PGID_OFFSET, c.emu_ref.identity.process_group_id);
            std::memcpy(value.data() + MACOS_KINFO_PROC_COMM_OFFSET, c.emu_ref.process_name.data(),
                        std::min(c.emu_ref.process_name.size(), MACOS_KINFO_PROC_COMM_SIZE - 1));

            read_sysctl(c, {.name = {}, .oid = {}, .value = std::move(value)}, old_buffer, old_length_pointer);
        }

        std::string format_mib(const std::vector<int32_t>& mib)
        {
            std::string text{};
            for (const auto component : mib)
            {
                if (!text.empty())
                {
                    text += '.';
                }

                text += std::to_string(component);
            }

            return text;
        }
    }

    void sys_sysctl(const macos_syscall_context& c)
    {
        const auto name = get_macos_syscall_argument(c.emu, 0);
        const auto name_length = static_cast<size_t>(get_macos_syscall_argument(c.emu, 1));

        if (name_length == 0 || name_length > MACOS_CTL_MAXNAME)
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EINVAL);
            return;
        }

        std::vector<int32_t> mib(name_length);
        if (!c.emu.try_read_memory(name, mib.data(), mib.size() * sizeof(int32_t)))
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
            return;
        }

        if (mib.size() == 2 && mib[0] == MACOS_CTL_UNSPEC && mib[1] == MACOS_CTL_UNSPEC_NAME2OID)
        {
            name_to_oid(c, get_macos_syscall_argument(c.emu, 2), get_macos_syscall_argument(c.emu, 3), get_macos_syscall_argument(c.emu, 4),
                        static_cast<size_t>(get_macos_syscall_argument(c.emu, 5)));
            return;
        }

        if (mib.size() == 4 && std::ranges::equal(std::span<const int32_t>{mib.data(), 3}, MACOS_KERN_PROC_PID))
        {
            read_process_info(c, mib[3], get_macos_syscall_argument(c.emu, 2), get_macos_syscall_argument(c.emu, 3));
            return;
        }
        if (std::ranges::equal(mib, MACOS_NET_ROUTE_IFLIST))
        {
            // Networking is intentionally absent from native emulation. An empty route-interface stream is the
            // kernel's representation of that state and lets getifaddrs complete without inventing an interface.
            read_sysctl(c, {.name = {}, .oid = {}, .value = {}}, get_macos_syscall_argument(c.emu, 2),
                        get_macos_syscall_argument(c.emu, 3));
            return;
        }


        const auto& sysctls = named_sysctls();
        const auto entry = std::ranges::find(sysctls, mib, &named_sysctl::oid);
        if (entry != sysctls.end())
        {
            read_sysctl(c, *entry, get_macos_syscall_argument(c.emu, 2), get_macos_syscall_argument(c.emu, 3));
            return;
        }

        c.emu_ref.log.error("Unhandled sysctl %s\n", format_mib(mib).c_str());
        c.emu_ref.stop();
    }

    void sys_sysctlbyname(const macos_syscall_context& c)
    {
        const auto name_address = get_macos_syscall_argument(c.emu, 0);
        const auto name_length = static_cast<size_t>(get_macos_syscall_argument(c.emu, 1));
        const auto new_buffer = get_macos_syscall_argument(c.emu, 4);
        const auto new_length = get_macos_syscall_argument(c.emu, 5);
        if (name_length == 0 || name_length > MAX_NAME_LENGTH)
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EINVAL);
            return;
        }
        if (new_buffer != 0 || new_length != 0)
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EPERM);
            return;
        }

        std::string name(name_length, '\0');
        if (!c.emu.try_read_memory(name_address, name.data(), name.size()))
        {
            write_macos_syscall_error(c, macos_errno::MACOS_EFAULT);
            return;
        }
        if (const auto nul = name.find('\0'); nul != std::string::npos)
        {
            name.resize(nul);
        }

        const auto& sysctls = named_sysctls();
        const auto entry = std::ranges::find(sysctls, std::string_view{name}, &named_sysctl::name);
        c.emu_ref.log.log("sysctlbyname(%s)%s\n", name.c_str(), entry == sysctls.end() ? " -> ENOENT" : "");
        if (entry == sysctls.end())
        {
            write_macos_syscall_error(c, macos_errno::MACOS_ENOENT);
            return;
        }

        read_sysctl(c, *entry, get_macos_syscall_argument(c.emu, 2), get_macos_syscall_argument(c.emu, 3));
    }
}
