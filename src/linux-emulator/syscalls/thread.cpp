#include "../std_include.hpp"
#include "../linux_emulator.hpp"
#include "../linux_syscall_dispatcher.hpp"

#include <cstring>

namespace sogen
{

    using namespace linux_errno; // NOLINT(google-build-using-namespace)

    // --- Phase 4b: Threading syscalls ---

    // clone flags — use LINUX_ prefix to avoid Emscripten/Linux sysroot macro clashes
    namespace
    {
        constexpr uint64_t LINUX_CLONE_THREAD = 0x00010000;
        constexpr uint64_t LINUX_CLONE_PIDFD = 0x00001000;
        constexpr uint64_t LINUX_CLONE_SETTLS = 0x00080000;
        constexpr uint64_t LINUX_CLONE_PARENT_SETTID = 0x00100000;
        constexpr uint64_t LINUX_CLONE_CHILD_CLEARTID = 0x00200000;
        constexpr uint64_t LINUX_CLONE_CHILD_SETTID = 0x01000000;

        // Futex operations
        constexpr int LINUX_FUTEX_WAIT = 0;
        constexpr int LINUX_FUTEX_WAKE = 1;
        constexpr int LINUX_FUTEX_WAIT_BITSET = 9;
        constexpr int LINUX_FUTEX_WAKE_BITSET = 10;
        constexpr int LINUX_FUTEX_PRIVATE_FLAG = 128;
        constexpr int LINUX_FUTEX_CMD_MASK = ~LINUX_FUTEX_PRIVATE_FLAG;

        constexpr uint32_t LINUX_FUTEX_BITSET_MATCH_ANY = 0xFFFFFFFF;
    }

    namespace
    {
        void clone_thread(const linux_syscall_context& c, const uint64_t flags, const uint64_t child_stack,
                          const uint64_t parent_tid_addr, const uint64_t child_tid_addr, const uint64_t tls)
        {
            if (child_stack == 0)
            {
                write_linux_syscall_result(c, -LINUX_EINVAL);
                return;
            }

            const auto new_tid = c.proc.next_tid++;
            linux_thread new_thread{};
            new_thread.tid = new_tid;
            new_thread.stack_base = child_stack;
            new_thread.stack_size = 0;
            if (c.proc.active_thread)
            {
                new_thread.signal_mask = c.proc.active_thread->signal_mask;
            }
            new_thread.save(c.emu);
            if (c.return_instruction_pointer != 0)
            {
                new_thread.saved_regs.rip = c.return_instruction_pointer;
            }
            new_thread.saved_regs.rax = 0;
            new_thread.saved_regs.rsp = child_stack;
            if (flags & LINUX_CLONE_SETTLS)
            {
                new_thread.fs_base = tls;
                new_thread.saved_regs.fs_base = tls;
            }
            if (flags & LINUX_CLONE_CHILD_CLEARTID)
            {
                new_thread.clear_child_tid = child_tid_addr;
            }
            if (flags & LINUX_CLONE_CHILD_SETTID)
            {
                const auto tid32 = static_cast<int32_t>(new_tid);
                c.emu.write_memory(child_tid_addr, &tid32, sizeof(tid32));
            }
            if (flags & LINUX_CLONE_PARENT_SETTID)
            {
                const auto tid32 = static_cast<int32_t>(new_tid);
                c.emu.write_memory(parent_tid_addr, &tid32, sizeof(tid32));
            }

            auto [thread_it, inserted] = c.proc.threads.emplace(new_tid, new_thread);
            (void)inserted;
            c.emu_ref.on_thread_create(thread_it->second);
            write_linux_syscall_result(c, static_cast<int64_t>(new_tid));
        }

        void clone_process(const linux_syscall_context& c, const uint64_t flags, const uint64_t child_stack,
                           const uint64_t parent_tid_addr, const uint64_t child_tid_addr, const uint64_t tls)
        {
            const auto child_pid = c.emu_ref.fork_process([&](linux_emulator& child) {
                auto* thread = child.process.active_thread;
                if (child_stack != 0)
                {
                    thread->saved_regs.rsp = child_stack;
                }
                if (flags & LINUX_CLONE_SETTLS)
                {
                    thread->fs_base = tls;
                    thread->saved_regs.fs_base = tls;
                }
                if (flags & LINUX_CLONE_CHILD_CLEARTID)
                {
                    thread->clear_child_tid = child_tid_addr;
                }
                if (flags & LINUX_CLONE_CHILD_SETTID)
                {
                    const auto tid32 = static_cast<int32_t>(child.process.pid);
                    child.emu().write_memory(child_tid_addr, &tid32, sizeof(tid32));
                }
                if (flags & LINUX_CLONE_PARENT_SETTID)
                {
                    const auto tid32 = static_cast<int32_t>(child.process.pid);
                    c.emu.write_memory(parent_tid_addr, &tid32, sizeof(tid32));
                }
                thread->restore(child.emu());
            });
            write_linux_syscall_result(c, static_cast<int64_t>(child_pid));
        }
    }

    void sys_clone(const linux_syscall_context& c)
    {
        const auto flags = get_linux_syscall_argument(c.emu, 0);
        const auto child_stack = get_linux_syscall_argument(c.emu, 1);
        const auto parent_tid_addr = get_linux_syscall_argument(c.emu, 2);
        const auto child_tid_addr = get_linux_syscall_argument(c.emu, 3);
        const auto tls = get_linux_syscall_argument(c.emu, 4);
        if (flags & LINUX_CLONE_THREAD)
        {
            clone_thread(c, flags, child_stack, parent_tid_addr, child_tid_addr, tls);
            return;
        }
        clone_process(c, flags, child_stack, parent_tid_addr, child_tid_addr, tls);
    }

    void sys_fork(const linux_syscall_context& c)
    {
        write_linux_syscall_result(c, static_cast<int64_t>(c.emu_ref.fork_process()));
    }

    void sys_vfork(const linux_syscall_context& c)
    {
        write_linux_syscall_result(c, static_cast<int64_t>(c.emu_ref.fork_process()));
    }

    void sys_clone3(const linux_syscall_context& c)
    {
        struct clone_args
        {
            uint64_t flags;
            uint64_t pidfd;
            uint64_t child_tid;
            uint64_t parent_tid;
            uint64_t exit_signal;
            uint64_t stack;
            uint64_t stack_size;
            uint64_t tls;
            uint64_t set_tid;
            uint64_t set_tid_size;
            uint64_t cgroup;
        };

        const auto args_address = get_linux_syscall_argument(c.emu, 0);
        const auto args_size = get_linux_syscall_argument(c.emu, 1);
        if (args_size < offsetof(clone_args, tls) + sizeof(uint64_t))
        {
            write_linux_syscall_result(c, -LINUX_EINVAL);
            return;
        }
        clone_args args{};
        if (!c.emu.try_read_memory(args_address, &args, static_cast<size_t>(std::min<uint64_t>(args_size, sizeof(args)))))
        {
            write_linux_syscall_result(c, -LINUX_EFAULT);
            return;
        }
        if (args.set_tid_size != 0 || args.cgroup != 0 || (args.flags & LINUX_CLONE_PIDFD) != 0)
        {
            write_linux_syscall_result(c, -LINUX_EINVAL);
            return;
        }

        const auto child_stack = args.stack == 0 ? 0 : args.stack + args.stack_size;
        if (args.flags & LINUX_CLONE_THREAD)
        {
            clone_thread(c, args.flags, child_stack, args.parent_tid, args.child_tid, args.tls);
            return;
        }
        clone_process(c, args.flags, child_stack, args.parent_tid, args.child_tid, args.tls);
    }

    void sys_futex(const linux_syscall_context& c)
    {
        const auto uaddr = get_linux_syscall_argument(c.emu, 0);
        const auto futex_op = static_cast<int>(get_linux_syscall_argument(c.emu, 1));
        const auto val = static_cast<uint32_t>(get_linux_syscall_argument(c.emu, 2));
        // timeout/val2 is arg 3
        // uaddr2 is arg 4
        const auto val3 = static_cast<uint32_t>(get_linux_syscall_argument(c.emu, 5));

        const auto cmd = futex_op & LINUX_FUTEX_CMD_MASK;

        switch (cmd)
        {
        case LINUX_FUTEX_WAIT:
        case LINUX_FUTEX_WAIT_BITSET: {
            // Read the current value at uaddr
            uint32_t current_val{};
            c.emu.read_memory(uaddr, &current_val, sizeof(current_val));

            if (current_val != val)
            {
                // Value changed — return EAGAIN (spurious wakeup)
                write_linux_syscall_result(c, -LINUX_EAGAIN);
                return;
            }

            // Check if there are other threads that could wake us
            bool has_other_threads = false;
            for (const auto& [tid, t] : c.proc.threads)
            {
                if (tid != c.proc.active_thread->tid && !t.terminated)
                {
                    has_other_threads = true;
                    break;
                }
            }

            if (!has_other_threads)
            {
                // Single-threaded: no one can wake us, return EAGAIN to avoid deadlock
                write_linux_syscall_result(c, -LINUX_EAGAIN);
                return;
            }

            // Multi-threaded: mark this thread as waiting on the futex
            const auto bitset = (cmd == LINUX_FUTEX_WAIT_BITSET) ? val3 : LINUX_FUTEX_BITSET_MATCH_ANY;

            c.proc.active_thread->wait_state = thread_wait_state::futex_wait;
            c.proc.active_thread->futex_wait_address = uaddr;
            c.proc.active_thread->futex_wait_val = val;
            c.proc.active_thread->futex_wait_bitset = bitset;

            // The result will be set when the thread is woken (0) or on timeout (-ETIMEDOUT)
            // For now, pre-set the result to 0 (success) — it will be woken by FUTEX_WAKE
            write_linux_syscall_result(c, 0);
            auto& emulator = c.emu_ref;
            emulator.after_syscall([&emulator] { (void)emulator.perform_thread_switch(); });
            break;
        }

        case LINUX_FUTEX_WAKE:
        case LINUX_FUTEX_WAKE_BITSET: {
            // Wake up to val threads waiting on this futex address.
            const auto bitset = (cmd == LINUX_FUTEX_WAKE_BITSET) ? val3 : LINUX_FUTEX_BITSET_MATCH_ANY;
            int woken = 0;
            const auto max_wake = static_cast<int>(val);

            for (auto& [tid, t] : c.proc.threads)
            {
                if (woken >= max_wake)
                {
                    break;
                }

                if (t.wait_state == thread_wait_state::futex_wait && t.futex_wait_address == uaddr && (t.futex_wait_bitset & bitset) != 0)
                {
                    t.wake_from_futex();
                    ++woken;
                }
            }

            write_linux_syscall_result(c, static_cast<int64_t>(woken));
            break;
        }

        default:
            c.emu_ref.log.warn("futex: unsupported operation %d\n", cmd);
            write_linux_syscall_result(c, -LINUX_ENOSYS);
            break;
        }
    }

} // namespace sogen
