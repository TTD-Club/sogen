#include "macos_syscall_dispatcher.hpp"
#include "macos_emulator.hpp"
#include "syscalls/macos_syscalls.hpp"

#include <cinttypes>

namespace sogen
{
    namespace
    {
        // XNU encodes the trap class in the top byte of rax: 1 = Mach, 2 = Unix (BSD), 3 = machine-dependent.
        constexpr uint64_t SYSCALL_CLASS_SHIFT = 24;
        constexpr uint64_t SYSCALL_NUMBER_MASK = 0xFFFFFF;
        constexpr uint64_t SYSCALL_CLASS_MACH = 1;
        constexpr uint64_t SYSCALL_CLASS_UNIX = 2;
        constexpr uint64_t SYSCALL_CLASS_MACHDEP = 3;

        constexpr uint64_t MACHDEP_THREAD_FAST_SET_CTHREAD_SELF = 3;

        constexpr uint64_t MACH_VM_ALLOCATE_TRAP = 10;
        constexpr uint64_t MACH_VM_DEALLOCATE_TRAP = 12;
        constexpr uint64_t MACH_VM_PROTECT_TRAP = 14;
        constexpr uint64_t MACH_VM_MAP_TRAP = 15;
        constexpr uint64_t MACH_PORT_DEALLOCATE_TRAP = 18;
        constexpr uint64_t MACH_PORT_MOD_REFS_TRAP = 19;
        constexpr uint64_t MACH_PORT_CONSTRUCT_TRAP = 24;
        constexpr uint64_t MACH_PORT_DESTRUCT_TRAP = 25;
        constexpr uint64_t MACH_REPLY_PORT = 26;
        constexpr uint64_t MACH_THREAD_SELF_TRAP = 27;
        constexpr uint64_t MACH_TASK_SELF_TRAP = 28;
        constexpr uint64_t MACH_MSG_TRAP = 31;
        constexpr uint64_t MACH_GENERATE_ACTIVITY_ID_TRAP = 43;
        constexpr uint64_t MACH_MSG2_TRAP = 47;
        constexpr uint64_t MACH_THREAD_GET_SPECIAL_REPLY_PORT_TRAP = 50;
        constexpr uint64_t MACH_HOST_CREATE_MACH_VOUCHER_TRAP = 70;
        constexpr uint64_t MACH_TIMEBASE_INFO_TRAP = 89;
        constexpr uint64_t MACH_HOST_SELF_TRAP = 29;

        std::string_view unix_syscall_name(const uint64_t syscall_class, const uint64_t number)
        {
            if (syscall_class != SYSCALL_CLASS_UNIX || number >= MACOS_UNIX_SYSCALL_NAMES.size())
            {
                return "?";
            }

            const auto name = MACOS_UNIX_SYSCALL_NAMES.at(static_cast<size_t>(number));
            return name.empty() ? "?" : name;
        }
    }

    macos_syscall_dispatcher::macos_syscall_dispatcher()
    {
        this->register_unix_handler(MACOS_SYS_exit, sys_exit);
        this->register_unix_handler(MACOS_SYS_fork, sys_fork);
        this->register_unix_handler(MACOS_SYS_read, sys_read);
        this->register_unix_handler(MACOS_SYS_write, sys_write);
        this->register_unix_handler(MACOS_SYS_open, sys_open);
        this->register_unix_handler(MACOS_SYS_close, sys_close);
        this->register_unix_handler(MACOS_SYS_unlink, sys_unlink);
        this->register_unix_handler(MACOS_SYS_wait4, sys_wait4);
        this->register_unix_handler(MACOS_SYS_chdir, sys_chdir);
        this->register_unix_handler(MACOS_SYS_fchdir, sys_fchdir);
        this->register_unix_handler(MACOS_SYS_getpid, sys_getpid);
        this->register_unix_handler(MACOS_SYS_getuid, sys_getuid);
        this->register_unix_handler(MACOS_SYS_geteuid, sys_geteuid);
        this->register_unix_handler(MACOS_SYS_getpeername, sys_getpeername);
        this->register_unix_handler(MACOS_SYS_sendmsg, sys_sendmsg);
        this->register_unix_handler(MACOS_SYS_recvmsg, sys_recvmsg);
        this->register_unix_handler(MACOS_SYS_accept, sys_accept);
        this->register_unix_handler(MACOS_SYS_getsockname, sys_getsockname);
        this->register_unix_handler(MACOS_SYS_access, sys_access);
        this->register_unix_handler(MACOS_SYS_getppid, sys_getppid);
        this->register_unix_handler(MACOS_SYS_dup, sys_dup);
        this->register_unix_handler(MACOS_SYS_pipe, sys_pipe);
        this->register_unix_handler(MACOS_SYS_getegid, sys_getegid);
        this->register_unix_handler(MACOS_SYS_sigaction, sys_sigaction);
        this->register_unix_handler(MACOS_SYS_getgid, sys_getgid);
        this->register_unix_handler(MACOS_SYS_sigprocmask, sys_sigprocmask);
        this->register_unix_handler(MACOS_SYS_sigaltstack, sys_sigaltstack);
        this->register_unix_handler(MACOS_SYS_ioctl, sys_ioctl);
        this->register_unix_handler(MACOS_SYS_execve, sys_execve);
        this->register_unix_handler(MACOS_SYS_readlink, sys_readlink);
        this->register_unix_handler(MACOS_SYS_posix_spawn, sys_posix_spawn);
        this->register_unix_handler(MACOS_SYS_munmap, sys_munmap);
        this->register_unix_handler(MACOS_SYS_mprotect, sys_mprotect);
        this->register_unix_handler(MACOS_SYS_getgroups, sys_getgroups);
        this->register_unix_handler(MACOS_SYS_getpgrp, sys_getpgrp);
        this->register_unix_handler(MACOS_SYS_setpgid, sys_setpgid);
        this->register_unix_handler(MACOS_SYS_setsid, sys_setsid);
        this->register_unix_handler(MACOS_SYS_getdtablesize, sys_getdtablesize);
        this->register_unix_handler(MACOS_SYS_dup2, sys_dup2);
        this->register_unix_handler(MACOS_SYS_fcntl, sys_fcntl);
        this->register_unix_handler(MACOS_SYS_socket, sys_socket);
        this->register_unix_handler(MACOS_SYS_connect, sys_connect);
        this->register_unix_handler(MACOS_SYS_sendto, sys_sendto);
        this->register_unix_handler(MACOS_SYS_recvfrom, sys_recvfrom);
        this->register_unix_handler(MACOS_SYS_poll, sys_poll);
        this->register_unix_handler(MACOS_SYS_bind, sys_bind);
        this->register_unix_handler(MACOS_SYS_listen, sys_listen);
        this->register_unix_handler(MACOS_SYS_getsockopt, sys_getsockopt);
        this->register_unix_handler(MACOS_SYS_shutdown, sys_shutdown);
        this->register_unix_handler(MACOS_SYS_socketpair, sys_socketpair);
        this->register_unix_handler(MACOS_SYS_select, sys_select);
        this->register_unix_handler(MACOS_SYS_gettimeofday, sys_gettimeofday);
        this->register_unix_handler(MACOS_SYS_csops, sys_csops);
        this->register_unix_handler(MACOS_SYS_csops_audittoken, sys_csops_audittoken);
        this->register_unix_handler(MACOS_SYS_sigreturn, sys_sigreturn);
        this->register_unix_handler(MACOS_SYS_pathconf, sys_pathconf);
        this->register_unix_handler(MACOS_SYS_getrlimit, sys_getrlimit);
        this->register_unix_handler(MACOS_SYS_mmap, sys_mmap);
        this->register_unix_handler(MACOS_SYS_lseek, sys_lseek);
        this->register_unix_handler(MACOS_SYS_sysctl, sys_sysctl);
        this->register_unix_handler(MACOS_SYS_sysctlbyname, sys_sysctlbyname);
        this->register_unix_handler(MACOS_SYS_getattrlist, sys_getattrlist);
        this->register_unix_handler(MACOS_SYS_fgetattrlist, sys_fgetattrlist);
        this->register_unix_handler(MACOS_SYS_shm_open, sys_shm_open);
        this->register_unix_handler(MACOS_SYS_shared_region_check_np, sys_shared_region_check_np);
        this->register_unix_handler(MACOS_SYS_issetugid, sys_issetugid);
        this->register_unix_handler(MACOS_SYS_proc_info, sys_proc_info);
        this->register_unix_handler(MACOS_SYS_stat64, sys_stat64);
        this->register_unix_handler(MACOS_SYS_fstat64, sys_fstat64);
        this->register_unix_handler(MACOS_SYS_lstat64, sys_lstat64);
        this->register_unix_handler(MACOS_SYS_getdirentries64, sys_getdirentries64);
        this->register_unix_handler(MACOS_SYS_fstatfs64, sys_fstatfs64);
        this->register_unix_handler(MACOS_SYS_getfsstat64, sys_getfsstat64);
        this->register_unix_handler(MACOS_SYS_disable_threadsignal, sys_disable_threadsignal);
        this->register_unix_handler(MACOS_SYS_bsdthread_create, sys_bsdthread_create);
        this->register_unix_handler(MACOS_SYS_bsdthread_terminate, sys_bsdthread_terminate);
        this->register_unix_handler(MACOS_SYS_bsdthread_register, sys_bsdthread_register);
        this->register_unix_handler(MACOS_SYS_workq_open, sys_workq_open);
        this->register_unix_handler(MACOS_SYS_workq_kernreturn, sys_workq_kernreturn);
        this->register_unix_handler(MACOS_SYS_setsockopt, sys_setsockopt);
        this->register_unix_handler(MACOS_SYS_connect_nocancel, sys_connect);
        this->register_unix_handler(MACOS_SYS_kqueue, sys_kqueue);
        this->register_unix_handler(MACOS_SYS_kevent, sys_kevent);
        this->register_unix_handler(MACOS_SYS_kevent_qos, sys_kevent_qos);
        this->register_unix_handler(MACOS_SYS_kevent_id, sys_kevent_qos);
        this->register_unix_handler(MACOS_SYS_read_nocancel, sys_read);
        this->register_unix_handler(MACOS_SYS_write_nocancel, sys_write);
        this->register_unix_handler(MACOS_SYS_open_nocancel, sys_open);
        this->register_unix_handler(MACOS_SYS_openat, sys_openat);
        this->register_unix_handler(MACOS_SYS_close_nocancel, sys_close);
        this->register_unix_handler(MACOS_SYS_wait4_nocancel, sys_wait4);
        this->register_unix_handler(MACOS_SYS_fcntl_nocancel, sys_fcntl);
        this->register_unix_handler(MACOS_SYS_thread_selfid, sys_thread_selfid);
        this->register_unix_handler(MACOS_SYS_gettid, sys_gettid);
        this->register_unix_handler(MACOS_SYS_mac_syscall, sys_mac_syscall);
        this->register_unix_handler(MACOS_SYS_fsgetpath, sys_fsgetpath);
        this->register_unix_handler(MACOS_SYS_getattrlistbulk, sys_getattrlistbulk);
        this->register_unix_handler(MACOS_SYS_fstatat64, sys_fstatat64);
        this->register_unix_handler(MACOS_SYS_csrctl, sys_csrctl);
        this->register_unix_handler(MACOS_SYS_getentropy, sys_getentropy);
        this->register_unix_handler(MACOS_SYS_abort_with_payload, sys_abort_with_payload);
        this->register_unix_handler(MACOS_SYS_map_with_linking_np, sys_map_with_linking_np);

        this->register_machdep_handler(MACHDEP_THREAD_FAST_SET_CTHREAD_SELF, machdep_thread_fast_set_cthread_self,
                                       "thread_fast_set_cthread_self");

        this->register_mach_handler(MACH_VM_ALLOCATE_TRAP, mach_vm_allocate_trap, "_kernelrpc_mach_vm_allocate_trap");
        this->register_mach_handler(MACH_VM_DEALLOCATE_TRAP, mach_vm_deallocate_trap, "_kernelrpc_mach_vm_deallocate_trap");
        this->register_mach_handler(MACH_VM_PROTECT_TRAP, mach_vm_protect_trap, "_kernelrpc_mach_vm_protect_trap");
        this->register_mach_handler(MACH_VM_MAP_TRAP, mach_vm_map_trap, "_kernelrpc_mach_vm_map_trap");
        this->register_mach_handler(MACH_PORT_DEALLOCATE_TRAP, mach_port_deallocate_trap, "_kernelrpc_mach_port_deallocate_trap");
        this->register_mach_handler(MACH_PORT_MOD_REFS_TRAP, mach_port_mod_refs_trap, "_kernelrpc_mach_port_mod_refs_trap");
        this->register_mach_handler(MACH_PORT_CONSTRUCT_TRAP, mach_port_construct_trap, "_kernelrpc_mach_port_construct_trap");
        this->register_mach_handler(MACH_PORT_DESTRUCT_TRAP, mach_port_destruct_trap, "_kernelrpc_mach_port_destruct_trap");
        this->register_mach_handler(MACH_REPLY_PORT, mach_reply_port, "mach_reply_port");
        this->register_mach_handler(MACH_THREAD_SELF_TRAP, mach_thread_self_trap, "thread_self_trap");
        this->register_mach_handler(MACH_TASK_SELF_TRAP, mach_task_self_trap, "task_self_trap");
        this->register_mach_handler(MACH_HOST_SELF_TRAP, mach_host_self_trap, "host_self_trap");
        this->register_mach_handler(MACH_MSG_TRAP, mach_msg_trap, "mach_msg_trap");
        this->register_mach_handler(MACH_GENERATE_ACTIVITY_ID_TRAP, mach_generate_activity_id_trap, "mach_generate_activity_id");
        this->register_mach_handler(MACH_MSG2_TRAP, mach_msg2_trap, "mach_msg2_trap");
        this->register_mach_handler(MACH_THREAD_GET_SPECIAL_REPLY_PORT_TRAP, mach_thread_get_special_reply_port,
                                    "thread_get_special_reply_port");
        this->register_mach_handler(MACH_HOST_CREATE_MACH_VOUCHER_TRAP, mach_host_create_mach_voucher_trap,
                                    "host_create_mach_voucher_trap");
        this->register_mach_handler(MACH_TIMEBASE_INFO_TRAP, mach_timebase_info_trap, "mach_timebase_info_trap");
    }

    void macos_syscall_dispatcher::register_unix_handler(const uint64_t number, const macos_syscall_handler handler)
    {
        const auto index = static_cast<size_t>(number);
        this->unix_handlers_.at(index) = {.handler = handler, .name = std::string{MACOS_UNIX_SYSCALL_NAMES.at(index)}};
    }

    void macos_syscall_dispatcher::register_mach_handler(const uint64_t number, const macos_syscall_handler handler,
                                                         const std::string_view name)
    {
        this->mach_handlers_.at(static_cast<size_t>(number)) = {.handler = handler, .name = std::string{name}};
    }

    void macos_syscall_dispatcher::register_machdep_handler(const uint64_t number, const macos_syscall_handler handler,
                                                            const std::string_view name)
    {
        this->machdep_handlers_.at(static_cast<size_t>(number)) = {.handler = handler, .name = std::string{name}};
    }

    const macos_syscall_entry* macos_syscall_dispatcher::find_entry(const uint64_t syscall_class, const uint64_t number) const
    {
        if (syscall_class == SYSCALL_CLASS_UNIX && number < this->unix_handlers_.size())
        {
            return &this->unix_handlers_.at(static_cast<size_t>(number));
        }

        if (syscall_class == SYSCALL_CLASS_MACH && number < this->mach_handlers_.size())
        {
            return &this->mach_handlers_.at(static_cast<size_t>(number));
        }

        if (syscall_class == SYSCALL_CLASS_MACHDEP && number < this->machdep_handlers_.size())
        {
            return &this->machdep_handlers_.at(static_cast<size_t>(number));
        }

        return nullptr;
    }

    instruction_hook_continuation macos_syscall_dispatcher::dispatch(macos_emulator& emu) const
    {
        const auto rax = emu.emu().reg(x86_register::rax);
        const auto syscall_class = rax >> SYSCALL_CLASS_SHIFT;
        const auto number = rax & SYSCALL_NUMBER_MASK;
        const auto* entry = this->find_entry(syscall_class, number);
        const auto fallback_name = unix_syscall_name(syscall_class, number);
        const auto name = entry != nullptr && !entry->name.empty() ? std::string_view{entry->name} : fallback_name;
        const auto returned = [&](const instruction_hook_continuation continuation) {
            if (emu.on_syscall_return)
            {
                emu.on_syscall_return(rax, name);
            }
            if (emu.on_syscall_complete)
            {
                emu.on_syscall_complete(rax, name, continuation);
            }
        };

        if (emu.on_syscall)
        {
            const auto continuation = emu.on_syscall(rax, name);
            if (continuation != instruction_hook_continuation::run_instruction)
            {
                returned(continuation);
                return continuation;
            }
        }

        if (entry == nullptr || entry->handler == nullptr)
        {
            emu.log.error("Unimplemented syscall %.*s: class %" PRIu64 ", number %" PRIu64 " (rax=0x%" PRIx64 ")\n",
                          static_cast<int>(name.size()), name.data(), syscall_class, number, rax);
            emu.stop();
            returned(instruction_hook_continuation::skip_instruction);
            return instruction_hook_continuation::skip_instruction;
        }

        emu.log.log("%s (rip 0x%" PRIx64 ")\n", entry->name.c_str(), emu.emu().read_instruction_pointer());
        entry->handler({.emu_ref = emu, .emu = emu.emu()});
        returned(instruction_hook_continuation::skip_instruction);
        return instruction_hook_continuation::skip_instruction;
    }
}
