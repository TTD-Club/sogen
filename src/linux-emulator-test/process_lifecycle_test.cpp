#include "linux_emulation_test_utils.hpp"

#include <linux_syscall_utils.hpp>
#include <posix_child_processes.hpp>

namespace sogen
{
    void sys_clone3(const linux_syscall_context& c);
    void sys_fork(const linux_syscall_context& c);
    void sys_wait4(const linux_syscall_context& c);

    namespace linux_test
    {
        namespace
        {
            linux_emulator make_process_emulator(const std::filesystem::path& executable)
            {
                auto create_backend = [] { return create_x86_64_emulator(); };
                return linux_emulator(create_backend, get_linux_emulation_root(), executable, {executable.generic_string()},
                                      default_envp());
            }
        }

        TEST(LinuxProcessLifecycleTest, ForkCreatesWaitableChildWithCopiedIdentity)
        {
            const auto executable = get_linux_test_root() / "hello";
            auto emulator = make_process_emulator(executable);
            emulator.log.disable_output(true);

            uint32_t observed_pid{};
            emulator.on_fork = [&](linux_emulator& child) {
                observed_pid = child.process.pid;
                EXPECT_EQ(child.process.ppid, emulator.process.pid);
                EXPECT_EQ(child.process.executable_path, emulator.process.executable_path);
                EXPECT_EQ(child.emu().reg<uint64_t>(x86_register::rax), 0U);
                child.process.exit_status = 23;
            };

            linux_syscall_context context{.emu_ref = emulator, .emu = emulator.emu(), .proc = emulator.process};
            sys_fork(context);
            EXPECT_EQ(emulator.emu().reg<uint64_t>(x86_register::rax), observed_pid);

            const auto status_address = emulator.memory.allocate_memory(0x1000, memory_permission::read_write);
            ASSERT_NE(status_address, 0U);
            emulator.emu().reg(x86_register::rdi, static_cast<uint64_t>(observed_pid));
            emulator.emu().reg(x86_register::rsi, status_address);
            emulator.emu().reg(x86_register::r10, uint64_t{0});
            sys_wait4(context);

            EXPECT_EQ(emulator.emu().reg<uint64_t>(x86_register::rax), observed_pid);
            int status{};
            emulator.memory.read_memory(status_address, &status, sizeof(status));
            EXPECT_EQ(status, posix_exited_wait_status(23));
        }

        TEST(LinuxProcessLifecycleTest, Clone3CreatesProcessChild)
        {
            struct clone_args
            {
                uint64_t flags{};
                uint64_t pidfd{};
                uint64_t child_tid{};
                uint64_t parent_tid{};
                uint64_t exit_signal{17};
                uint64_t stack{};
                uint64_t stack_size{};
                uint64_t tls{};
                uint64_t set_tid{};
                uint64_t set_tid_size{};
                uint64_t cgroup{};
            };

            const auto executable = get_linux_test_root() / "hello";
            auto emulator = make_process_emulator(executable);
            emulator.log.disable_output(true);
            uint32_t observed_pid{};
            emulator.on_fork = [&](linux_emulator& child) {
                observed_pid = child.process.pid;
                child.process.exit_status = 0;
            };

            const auto args_address = emulator.memory.allocate_memory(0x1000, memory_permission::read_write);
            ASSERT_NE(args_address, 0U);
            const clone_args args{.pidfd = args_address};
            emulator.memory.write_memory(args_address, &args, sizeof(args));
            emulator.emu().reg(x86_register::rdi, args_address);
            emulator.emu().reg(x86_register::rsi, static_cast<uint64_t>(sizeof(args)));

            linux_syscall_context context{.emu_ref = emulator, .emu = emulator.emu(), .proc = emulator.process};
            sys_clone3(context);
            EXPECT_EQ(emulator.emu().reg<uint64_t>(x86_register::rax), observed_pid);
            EXPECT_NE(observed_pid, emulator.process.pid);
        }

        TEST(LinuxProcessLifecycleTest, Clone3CreatesPthreadWithPopulatedUnusedPidfdField)
        {
            struct clone_args
            {
                uint64_t flags{};
                uint64_t pidfd{};
                uint64_t child_tid{};
                uint64_t parent_tid{};
                uint64_t exit_signal{};
                uint64_t stack{};
                uint64_t stack_size{};
                uint64_t tls{};
                uint64_t set_tid{};
                uint64_t set_tid_size{};
                uint64_t cgroup{};
            };

            const auto executable = get_linux_test_root() / "hello";
            auto emulator = make_process_emulator(executable);
            emulator.log.disable_output(true);
            const auto args_address = emulator.memory.allocate_memory(0x1000, memory_permission::read_write);
            const auto tid_address = emulator.memory.allocate_memory(0x1000, memory_permission::read_write);
            const auto stack = emulator.memory.allocate_memory(0x2000, memory_permission::read_write);
            const auto tls = emulator.memory.allocate_memory(0x1000, memory_permission::read_write);
            ASSERT_NE(args_address, 0U);
            ASSERT_NE(tid_address, 0U);
            ASSERT_NE(stack, 0U);
            ASSERT_NE(tls, 0U);
            constexpr uint64_t pthread_flags = 0x003D0F00;
            const clone_args args{
                .flags = pthread_flags,
                .pidfd = tid_address,
                .child_tid = tid_address,
                .parent_tid = tid_address,
                .stack = stack,
                .stack_size = 0x2000,
                .tls = tls,
            };
            emulator.memory.write_memory(args_address, &args, sizeof(args));
            emulator.emu().reg(x86_register::rdi, args_address);
            emulator.emu().reg(x86_register::rsi, static_cast<uint64_t>(sizeof(args)));

            constexpr uint64_t return_instruction_pointer = 0x12345678;
            linux_syscall_context context{.emu_ref = emulator,
                                          .emu = emulator.emu(),
                                          .proc = emulator.process,
                                          .return_instruction_pointer = return_instruction_pointer};
            sys_clone3(context);

            const auto tid = emulator.emu().reg<uint64_t>(x86_register::rax);
            ASSERT_NE(tid, 0U);
            ASSERT_TRUE(emulator.process.threads.contains(static_cast<uint32_t>(tid)));
            const auto& thread = emulator.process.threads.at(static_cast<uint32_t>(tid));
            EXPECT_EQ(thread.saved_regs.rsp, stack + 0x2000);
            EXPECT_EQ(thread.saved_regs.rip, return_instruction_pointer);
            EXPECT_EQ(thread.fs_base, tls);
            EXPECT_EQ(emulator.emu().read_memory<uint32_t>(tid_address), tid);
        }

        TEST(LinuxProcessLifecycleTest, ExecImageReplacesExecutableAndRunsNewEntryPoint)
        {
            const auto root = get_linux_test_root();
            auto emulator = make_process_emulator(root / "hello");
            emulator.log.disable_output(true);

            const auto replacement = root / "exit42";
            const std::vector<std::string> argv{replacement.generic_string(), "--check", ""};
            const std::vector<std::string> envp{"PATH=/usr/bin:/bin", "HOME=/root"};
            std::vector<std::pair<uint64_t, size_t>> expected_releases{};
            for (const auto& [address, region] : emulator.memory.get_mapped_regions())
            {
                expected_releases.emplace_back(address, region.length);
            }
            std::vector<std::pair<uint64_t, size_t>> releases{};
            const auto release_callback = emulator.memory.add_memory_release_callback(
                [&releases](const uint64_t address, const size_t size) { releases.emplace_back(address, size); });
            size_t exec_events{};
            const auto callback = emulator.on_exec.add([&exec_events] { ++exec_events; });
            emulator.exec_image(replacement, argv, envp);
            emulator.start();

            ASSERT_LINUX_TERMINATED_WITH_STATUS(emulator, 42);
            EXPECT_EQ(std::filesystem::path(emulator.process.executable_path).filename(), replacement.filename());
            EXPECT_EQ(emulator.process.argv, argv);
            EXPECT_EQ(emulator.process.envp, envp);
            EXPECT_EQ(exec_events, 1);
            EXPECT_EQ(releases, expected_releases);
            EXPECT_EQ(emulator.process.threads.size(), 1U);
            emulator.on_exec.remove(callback);
            emulator.memory.remove_memory_callback(release_callback);
        }
    } // namespace linux_test
} // namespace sogen
