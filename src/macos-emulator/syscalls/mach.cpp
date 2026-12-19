#include "macos_syscalls.hpp"
#include "../macos_commpage.hpp"
#include "../macos_emulator.hpp"
#include "../macos_memory_protection.hpp"
#include "../mig/macos_mig.hpp"

#include <address_utils.hpp>

#include <algorithm>
#include <array>
#include <optional>
#include <utility>
#include <vector>

namespace sogen
{
    void mach_vm_deallocate_trap(const macos_syscall_context& c)
    {
        const auto address = get_macos_syscall_argument(c.emu, 1);
        const auto size = get_macos_syscall_argument(c.emu, 2);

        if (size != 0)
        {
            c.emu_ref.memory.release_memory(address, static_cast<size_t>(size));
        }

        write_trap_result(c, macos_kern_return::KERN_SUCCESS);
    }

    void mach_vm_protect_trap(const macos_syscall_context& c)
    {
        const auto address = get_macos_syscall_argument(c.emu, 1);
        const auto size = get_macos_syscall_argument(c.emu, 2);
        const auto set_maximum = get_macos_syscall_argument(c.emu, 3) != 0;
        const auto protection = get_macos_syscall_argument(c.emu, 4);

        if (set_maximum || size == 0)
        {
            write_trap_result(c, macos_kern_return::KERN_SUCCESS);
            return;
        }

        const auto start = page_align_down(address);
        const auto end = page_align_up(address + size);
        const auto protected_memory =
            c.emu_ref.memory.protect_memory(start, static_cast<size_t>(end - start), to_memory_permission(protection));

        write_trap_result(c, protected_memory ? macos_kern_return::KERN_SUCCESS : macos_kern_return::KERN_INVALID_ADDRESS);
    }

    // With VM_FLAGS_ANYWHERE, mach_vm_map treats the incoming address as a placement hint and falls back to the
    // whole map, while mach_vm_allocate ignores it.
    std::optional<uint64_t> allocate_virtual_memory(macos_emulator& emu, const uint64_t address, const uint64_t size, const uint64_t mask,
                                                    const uint64_t flags, const memory_permission permissions, const bool honor_hint)
    {
        constexpr uint64_t vm_flags_anywhere = 0x1;

        if (size > MACOS_USER_ADDRESS_END || !std::in_range<size_t>(size) || mask >= MACOS_USER_ADDRESS_END)
        {
            return std::nullopt;
        }

        auto& memory = emu.memory;
        auto allocation_address = address;
        if (flags & vm_flags_anywhere)
        {
            const auto alignment = std::max<uint64_t>(mask + 1, 0x1000);
            const auto search_size = static_cast<size_t>(size + alignment - 0x1000);
            auto search_base = honor_hint ? memory.find_free_allocation_base(search_size, address) : 0;
            if (search_base == 0)
            {
                search_base = memory.find_free_allocation_base(search_size);
            }

            allocation_address = search_base ? align_up(search_base, alignment) : 0;
        }

        emu.log.log("  allocate 0x%llx bytes, flags 0x%llx, mask 0x%llx -> 0x%llx\n", static_cast<unsigned long long>(size),
                    static_cast<unsigned long long>(flags), static_cast<unsigned long long>(mask),
                    static_cast<unsigned long long>(allocation_address));

        if (allocation_address == 0 || allocation_address > MACOS_USER_ADDRESS_END - size ||
            !memory.allocate_memory(allocation_address, static_cast<size_t>(size), permissions))
        {
            return std::nullopt;
        }

        return allocation_address;
    }

    namespace
    {
        void allocate_virtual_memory(const macos_syscall_context& c, const uint64_t address_pointer, const uint64_t requested_size,
                                     const uint64_t mask, const uint64_t flags, const memory_permission permissions, const bool honor_hint)
        {
            const auto size = page_align_up(requested_size);

            uint64_t address{};
            if (size == 0 || !c.emu.try_read_memory(address_pointer, &address, sizeof(address)))
            {
                write_trap_result(c, macos_kern_return::KERN_INVALID_ARGUMENT);
                return;
            }

            const auto allocated = allocate_virtual_memory(c.emu_ref, address, size, mask, flags, permissions, honor_hint);
            if (!allocated)
            {
                write_trap_result(c, macos_kern_return::KERN_NO_SPACE);
                return;
            }

            if (!c.emu.try_write_memory(address_pointer, &*allocated, sizeof(*allocated)))
            {
                c.emu_ref.memory.release_memory(*allocated, static_cast<size_t>(size));
                write_trap_result(c, macos_kern_return::KERN_INVALID_ADDRESS);
                return;
            }

            write_trap_result(c, macos_kern_return::KERN_SUCCESS);
        }
    }

    void mach_vm_allocate_trap(const macos_syscall_context& c)
    {
        allocate_virtual_memory(c, get_macos_syscall_argument(c.emu, 1), get_macos_syscall_argument(c.emu, 2), 0,
                                get_macos_syscall_argument(c.emu, 3), memory_permission::read_write, false);
    }

    void mach_vm_map_trap(const macos_syscall_context& c)
    {
        allocate_virtual_memory(c, get_macos_syscall_argument(c.emu, 1), get_macos_syscall_argument(c.emu, 2),
                                get_macos_syscall_argument(c.emu, 3), get_macos_syscall_argument(c.emu, 4),
                                to_memory_permission(get_macos_syscall_argument(c.emu, 5)), true);
    }

    void mach_port_deallocate_trap(const macos_syscall_context& c)
    {
        const auto name = static_cast<uint32_t>(get_macos_syscall_argument(c.emu, 1));
        write_trap_result(c, c.emu_ref.mach_ports.find(name) != nullptr ? macos_kern_return::KERN_SUCCESS
                                                                        : macos_kern_return::KERN_INVALID_NAME);
    }

    void mach_port_mod_refs_trap(const macos_syscall_context& c)
    {
        mach_port_deallocate_trap(c);
    }

    void mach_port_construct_trap(const macos_syscall_context& c)
    {
        const auto name_pointer = get_macos_syscall_argument(c.emu, 3);
        const auto name = c.emu_ref.mach_ports.allocate_receive_right();

        if (!c.emu.try_write_memory(name_pointer, &name, sizeof(name)))
        {
            write_trap_result(c, macos_kern_return::KERN_INVALID_ARGUMENT);
            return;
        }

        write_trap_result(c, macos_kern_return::KERN_SUCCESS);
    }

    void mach_port_destruct_trap(const macos_syscall_context& c)
    {
        const auto name = static_cast<uint32_t>(get_macos_syscall_argument(c.emu, 1));
        write_trap_result(c, c.emu_ref.mach_ports.destroy(name) ? macos_kern_return::KERN_SUCCESS
                                                                : macos_kern_return::KERN_INVALID_NAME);
    }

    void mach_reply_port(const macos_syscall_context& c)
    {
        write_trap_result(c, c.emu_ref.mach_ports.allocate_receive_right());
    }

    void mach_host_create_mach_voucher_trap(const macos_syscall_context& c)
    {
        const auto host = static_cast<uint32_t>(get_macos_syscall_argument(c.emu, 0));
        const auto voucher_pointer = get_macos_syscall_argument(c.emu, 3);

        const auto* host_entry = c.emu_ref.mach_ports.find(host);
        if (host_entry == nullptr || host_entry->object != mach_port_object::host)
        {
            write_trap_result(c, macos_kern_return::KERN_INVALID_ARGUMENT);
            return;
        }

        const auto voucher = c.emu_ref.mach_ports.create_kernel_object(mach_port_object::voucher);
        if (!c.emu.try_write_memory(voucher_pointer, &voucher, sizeof(voucher)))
        {
            write_trap_result(c, macos_kern_return::KERN_INVALID_ADDRESS);
            return;
        }

        write_trap_result(c, macos_kern_return::KERN_SUCCESS);
    }

    void mach_thread_get_special_reply_port(const macos_syscall_context& c)
    {
        write_trap_result(c, c.emu_ref.mach_ports.allocate_receive_right());
    }

    void mach_thread_self_trap(const macos_syscall_context& c)
    {
        write_trap_result(c, c.emu_ref.current_thread_port());
    }

    void mach_task_self_trap(const macos_syscall_context& c)
    {
        write_trap_result(c, macos_mach_ports::TASK_PORT_NAME);
    }

    void mach_host_self_trap(const macos_syscall_context& c)
    {
        write_trap_result(c, macos_mach_ports::HOST_PORT_NAME);
    }

    void mach_generate_activity_id_trap(const macos_syscall_context& c)
    {
        const auto target = static_cast<uint32_t>(get_macos_syscall_argument(c.emu, 0));
        const auto count = get_macos_syscall_argument(c.emu, 1);
        const auto output = get_macos_syscall_argument(c.emu, 2);
        const auto* target_entry = c.emu_ref.mach_ports.find(target);
        if (target_entry == nullptr || target_entry->object != mach_port_object::task || count == 0 || count > 4096)
        {
            write_trap_result(c, macos_kern_return::KERN_INVALID_ARGUMENT);
            return;
        }

        std::vector<uint64_t> ids(static_cast<size_t>(count));
        for (auto& id : ids)
        {
            id = c.emu_ref.next_activity_id();
        }
        write_trap_result(c, c.emu.try_write_memory(output, ids.data(), ids.size() * sizeof(ids.front()))
                                 ? macos_kern_return::KERN_SUCCESS
                                 : macos_kern_return::KERN_INVALID_ADDRESS);
    }
    void mach_timebase_info_trap(const macos_syscall_context& c)
    {
        constexpr std::array<uint32_t, 2> timebase_info{1, 1};
        const auto info = get_macos_syscall_argument(c.emu, 0);
        write_trap_result(c, c.emu.try_write_memory(info, timebase_info.data(), sizeof(timebase_info))
                                 ? macos_kern_return::KERN_SUCCESS
                                 : macos_kern_return::KERN_INVALID_ADDRESS);
    }

    namespace
    {
        constexpr uint64_t mach_send_msg = 0x1;
        constexpr uint64_t mach_rcv_msg = 0x2;
        constexpr uint64_t mach_rcv_timeout = 0x100;
        constexpr uint64_t mach_rcv_timed_out = 0x10004003;
        constexpr uint64_t mach_rcv_invalid_data = 0x10004008;
        constexpr uint64_t mach_rcv_invalid_name = 0x10004002;

        void handle_mach_message(const macos_syscall_context& c, const uint64_t data, const uint64_t options,
                                 const uint32_t send_size, const uint32_t receive_size)
        {
            constexpr uint64_t mach_msg_success = 0;
            constexpr uint64_t mach_send_invalid_data = 0x10000002;
            constexpr uint64_t mach_send_invalid_dest = 0x10000003;
            constexpr uint64_t mach_send_msg_too_small = 0x10000008;
            constexpr uint64_t mach_rcv_too_large = 0x10004004;
            constexpr uint32_t max_message_size = 0x10000;

            if ((options & mach_send_msg) == 0)
            {
                const auto receive_name = static_cast<uint32_t>(get_macos_syscall_argument(c.emu, 4));
                const auto* receive_port = c.emu_ref.mach_ports.find(receive_name);
                if (receive_port == nullptr || !receive_port->has_receive_right)
                {
                    write_trap_result(c, mach_rcv_invalid_name);
                    return;
                }
                if ((options & (mach_rcv_msg | mach_rcv_timeout)) == (mach_rcv_msg | mach_rcv_timeout))
                {
                    // No user-port messages arrive asynchronously in single-threaded emulation. A bounded receive
                    // therefore reaches the same timeout the kernel would return when its queue remains empty.
                    write_trap_result(c, mach_rcv_timed_out);
                    return;
                }
                c.emu_ref.log.error("Unhandled blocking Mach receive (options 0x%llx, port 0x%llx, timeout %llu)\n",
                                    static_cast<unsigned long long>(options),
                                    static_cast<unsigned long long>(get_macos_syscall_argument(c.emu, 4)),
                                    static_cast<unsigned long long>(get_macos_syscall_argument(c.emu, 5)));
                c.emu_ref.stop();
                return;
            }

            if (send_size < sizeof(mach_msg_header) || send_size > max_message_size)
            {
                write_trap_result(c, mach_send_msg_too_small);
                return;
            }

            std::vector<std::byte> request(send_size);
            if (!c.emu.try_read_memory(data, request.data(), request.size()))
            {
                write_trap_result(c, mach_send_invalid_data);
                return;
            }

            const auto header = read_mig_field<mach_msg_header>(request, 0);
            const auto* destination = c.emu_ref.mach_ports.find(header.remote_port);
            c.emu_ref.log.log("  message %d to port 0x%x\n", header.id, header.remote_port);
            if (destination == nullptr || destination->object == mach_port_object::dead)
            {
                write_trap_result(c, mach_send_invalid_dest);
                return;
            }

            const auto routine = destination->object == mach_port_object::user ? nullptr : find_mig_routine(destination->object, header.id);
            if (routine == nullptr)
            {
                c.emu_ref.log.error("Unhandled Mach message: id %d to port 0x%x (object %u)\n", header.id, header.remote_port,
                                    static_cast<unsigned>(destination->object));
                c.emu_ref.stop();
                return;
            }

            std::vector<std::byte> reply{};
            try
            {
                reply = routine(c, request);
            }
            catch (const mig_truncated_message&)
            {
                reply = make_mig_return_code_reply(request, static_cast<uint32_t>(MIG_BAD_ARGUMENTS));
            }

            if (reply.empty())
            {
                c.emu_ref.stop();
                return;
            }

            if (options & mach_rcv_msg)
            {
                if (reply.size() > receive_size)
                {
                    write_trap_result(c, mach_rcv_too_large);
                    return;
                }
                if (!c.emu.try_write_memory(data, reply.data(), reply.size()))
                {
                    write_trap_result(c, mach_rcv_invalid_data);
                    return;
                }
            }

            write_trap_result(c, mach_msg_success);
        }
    }

    // The legacy mach_msg trap passes send and receive sizes directly in rdx and r10.
    void mach_msg_trap(const macos_syscall_context& c)
    {
        handle_mach_message(c, get_macos_syscall_argument(c.emu, 0), get_macos_syscall_argument(c.emu, 1),
                            static_cast<uint32_t>(get_macos_syscall_argument(c.emu, 2)),
                            static_cast<uint32_t>(get_macos_syscall_argument(c.emu, 3)));
    }

    // mach_msg2 packs the send size into the high half of rdx and places receive size and priority on the user stack.
    void mach_msg2_trap(const macos_syscall_context& c)
    {
        const auto options = get_macos_syscall_argument(c.emu, 1);
        uint64_t receive_size_and_priority{};
        if ((options & mach_rcv_msg) != 0 &&
            !c.emu.try_read_memory(c.emu.reg(x86_register::rsp) + sizeof(uint64_t), &receive_size_and_priority,
                                   sizeof(receive_size_and_priority)))
        {
            write_trap_result(c, mach_rcv_invalid_data);
            return;
        }

        handle_mach_message(c, get_macos_syscall_argument(c.emu, 0), options,
                            static_cast<uint32_t>(get_macos_syscall_argument(c.emu, 2) >> 32),
                            static_cast<uint32_t>(receive_size_and_priority));
    }
}
