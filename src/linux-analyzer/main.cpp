#include <algorithm>
#include <array>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <optional>
#include <ranges>
#include <string>
#include <string_view>
#include <vector>

#include <backend_selection.hpp>
#include <gdb_stub.hpp>
#include <linux_emulator.hpp>
#include <linux_x64_gdb_stub_handler.hpp>
#include <native_ttd_recorder.hpp>
#include <network/address.hpp>
#include <serialization.hpp>

#include <CLI/CLI.hpp>

#if defined(OS_EMSCRIPTEN) && !defined(SOGEN_EMSCRIPTEN_SUPPORT_NODEJS)
#include <linux_event_handler.hpp>
#include <utils/finally.hpp>
#endif

namespace sogen
{
    namespace
    {
        struct cli_options
        {
            std::filesystem::path emulation_root{};
            std::filesystem::path executable{};
            std::vector<std::string> argv{};
            std::vector<std::string> envp{};
            bool verbose{false};
            bool use_gdb{false};
            bool pause_before_start{false};
            std::filesystem::path ttd_record{};
            uint64_t ttd_checkpoint_interval{500000};
            uint64_t ttd_max_instructions{};
            bool ttd_no_reads{false};
            bool ttd_no_writes{false};
            bool ttd_no_execute{false};
        };

        uint64_t recorded_kinds(const cli_options& options)
        {
            const auto writes = static_cast<uint64_t>(ttd::access_kind::write) |
                                static_cast<uint64_t>(ttd::access_kind::host_write);
            return (options.ttd_no_reads ? 0 : static_cast<uint64_t>(ttd::access_kind::read)) |
                   (options.ttd_no_writes ? 0 : writes) |
                   (options.ttd_no_execute ? 0 : static_cast<uint64_t>(ttd::access_kind::execute));
        }

        uint32_t protection(const memory_permission permission)
        {
            return static_cast<uint32_t>(static_cast<uint8_t>(permission));
        }

        ttd::native_module_info module_info(const linux_mapped_module& module)
        {
            ttd::native_module_info result{.base = module.image_base,
                                           .size = module.size_of_image,
                                           .name = module.name,
                                           .path = module.path.string(),
                                           .machine = module.machine};
            result.exports.reserve(module.exports.size());
            for (const auto& symbol : module.exports)
            {
                result.exports.push_back({.rva = symbol.rva, .name = symbol.name});
            }
            return result;
        }

        void run_recording(linux_emulator& emu, const cli_options& options)
        {
            ttd::native_recorder recorder(
                emu.emu(), options.ttd_record,
                {.access_mask = recorded_kinds(options),
                 .manifest = {{"platform", "linux"},
                              {"architecture", "x86_64"},
                              {"syscall_abi", "linux-x86_64"},
                              {"executable", options.executable.string()},
                              {"emulation_root", options.emulation_root.string()},
                              {"memory_protection", "posix-rwx-bits"},
                              {"trace_scope", "process"},
                              {"process_id", std::to_string(emu.process.pid)},
                              {"parent_process_id", std::to_string(emu.process.ppid)},
                              {"process_creation", "thread-clone-only"},
                              {"replay", "history-only"}},
                 .save_state =
                     [&emu] {
                         utils::buffer_serializer state{};
                         state.write(std::string{"LINUX_NATIVE_TTD_STATE_V2"});
                         state.write(emu.emu().save_registers());
                         state.write(emu.get_executed_instructions());
                         emu.memory.serialize_memory_layout(state);
                         return state.move_buffer();
                     },
                 .current_thread =
                     [&emu]() -> std::optional<ttd::native_thread_info> {
                         const auto* thread = emu.current_thread();
                         if (!thread)
                         {
                             return std::nullopt;
                         }
                         return ttd::native_thread_info{.id = thread->tid,
                                                        .name = "tid-" + std::to_string(thread->tid),
                                                        .stack_base = thread->stack_base + thread->stack_size,
                                                        .stack_limit = thread->stack_base};
                     }});

            for (const auto& module : emu.mod_manager.get_modules() | std::views::values)
            {
                recorder.add_module(module_info(module));
            }
            const auto module_callback = emu.on_module_load.add(
                [&recorder](linux_mapped_module& module) { recorder.add_module(module_info(module)); });
            for (const auto& region : emu.memory.get_mapped_region_infos())
            {
                recorder.add_initial_memory_region(
                    {.address = region.start, .size = region.length, .protection = protection(region.permissions)});
            }
            const auto allocate_callback = emu.memory.add_memory_allocate_callback(
                [&recorder](const uint64_t address, const size_t size, const memory_permission permissions, bool) {
                    recorder.memory_changed(
                        {.address = address, .size = size, .protection = protection(permissions), .mapped = true});
                });
            const auto protect_callback = emu.memory.add_memory_protect_callback(
                [&recorder](const uint64_t address, const size_t size, const memory_permission permissions) {
                    recorder.memory_changed(
                        {.address = address, .size = size, .protection = protection(permissions), .mapped = true});
                });
            const auto release_callback = emu.memory.add_memory_release_callback(
                [&recorder](const uint64_t address, const size_t size) {
                    recorder.memory_changed({.address = address, .size = size, .mapped = false});
                });

            emu.on_syscall = [&emu, &recorder](const uint64_t id, const std::string_view name) {
                auto& cpu = emu.emu();
                recorder.enter_syscall(static_cast<uint32_t>(id), name,
                                       {cpu.reg<uint64_t>(x86_register::rdi), cpu.reg<uint64_t>(x86_register::rsi),
                                        cpu.reg<uint64_t>(x86_register::rdx), cpu.reg<uint64_t>(x86_register::r10)},
                                       cpu.reg<uint64_t>(x86_register::rsp));
                return instruction_hook_continuation::run_instruction;
            };
            emu.on_syscall_return = [&emu, &recorder](uint64_t, std::string_view) {
                recorder.leave_syscall(emu.emu().reg<uint64_t>(x86_register::rax));
            };

            if (!options.ttd_checkpoint_interval)
            {
                emu.start(static_cast<size_t>(options.ttd_max_instructions));
            }
            else
            {
                const auto end = options.ttd_max_instructions ? options.ttd_max_instructions : UINT64_MAX;
                while (!emu.process.exit_status && emu.get_executed_instructions() < end)
                {
                    const auto before = emu.get_executed_instructions();
                    const auto budget = std::min(options.ttd_checkpoint_interval, end - before);
                    emu.start(static_cast<size_t>(budget));
                    if (emu.process.exit_status || emu.get_executed_instructions() - before < budget)
                    {
                        break;
                    }
                    if (emu.get_executed_instructions() < end)
                    {
                        recorder.checkpoint();
                    }
                }
            }

            emu.on_syscall = {};
            emu.on_syscall_return = {};
            emu.on_module_load.remove(module_callback);
            emu.memory.remove_memory_callback(allocate_callback);
            emu.memory.remove_memory_callback(protect_callback);
            emu.memory.remove_memory_callback(release_callback);
            recorder.finish();
            std::printf("TTD recorded %" PRIu64 " instructions and %" PRIu64 " events to %s\n", recorder.position(),
                        recorder.event_count(), options.ttd_record.string().c_str());
            std::printf("Process %u exit status: %d\n", emu.process.pid, emu.process.exit_status.value_or(-1));
        }
    }

    int run_main(int argc, char** argv)
    {
        CLI::App app{"Sogen Linux Analyzer"};
        argv = app.ensure_utf8(argv);
        app.prefix_command();

        cli_options opts{};
        opts.envp = {"PATH=/usr/bin:/bin", "HOME=/root", "TERM=xterm"};
        app.add_option("--root", opts.emulation_root, "Set emulation root directory");
        app.add_flag("--verbose", opts.verbose, "Enable verbose logging");
        app.add_flag("-d,--gdb", opts.use_gdb, "Wait for GDB connection on 127.0.0.1:28960");
        app.add_flag("--break-start", opts.pause_before_start, "Pause before executing the first instruction");
        app.add_option("--ttd-record", opts.ttd_record, "Record a native Sogen TTD trace");
        app.add_option("--ttd-checkpoint-interval", opts.ttd_checkpoint_interval, "Instructions between TTD checkpoints");
        app.add_option("--ttd-max-instructions", opts.ttd_max_instructions, "Stop TTD recording after this many instructions");
        app.add_flag("--ttd-no-read-trace", opts.ttd_no_reads, "Do not record memory reads");
        app.add_flag("--ttd-no-write-trace", opts.ttd_no_writes, "Do not record memory writes");
        app.add_flag("--ttd-no-execute-trace", opts.ttd_no_execute, "Do not record instruction execution");

        CLI11_PARSE(app, argc, argv);
        const auto application = app.remaining();
        if (application.empty())
        {
            std::fprintf(stderr, "Error: No executable specified\n");
            std::fputs(app.help().c_str(), stderr);
            return 1;
        }
        opts.executable = application.front();
        opts.argv.assign(application.begin(), application.end());
        if (!std::filesystem::exists(opts.executable))
        {
            std::fprintf(stderr, "Error: Executable not found: %s\n", opts.executable.string().c_str());
            return 1;
        }
        if (opts.use_gdb && !opts.ttd_record.empty())
        {
            std::fprintf(stderr, "Error: --gdb and --ttd-record cannot be combined\n");
            return 1;
        }
        if (!opts.ttd_record.empty() && !recorded_kinds(opts))
        {
            std::fprintf(stderr, "Error: TTD recording needs at least one access kind\n");
            return 1;
        }

        try
        {
            auto emu = create_x86_64_emulator();
            linux_emulator linux_emu(std::move(emu), opts.emulation_root, opts.executable, opts.argv, opts.envp);
            if (!opts.verbose)
            {
                linux_emu.log.disable_output(true);
            }

#if defined(OS_EMSCRIPTEN) && !defined(SOGEN_EMSCRIPTEN_SUPPORT_NODEJS)
            std::optional<int> exit_status{};
            const auto exit_handler = utils::finally([&] { linux_debugger::handle_exit(linux_emu, exit_status); });
            linux_debugger::event_context ec{.linux_emu = linux_emu};
            linux_emu.on_periodic_event = [&ec] { linux_debugger::handle_events(ec); };
#endif

            if (opts.use_gdb)
            {
                const auto address = network::address{"127.0.0.1:28960", AF_INET};
                std::printf("Waiting for GDB connection on %s...\n", address.to_string().c_str());
                linux_x64_gdb_stub_handler handler{linux_emu};
                gdb_stub::run_gdb_stub(address, handler);
            }
            else if (!opts.ttd_record.empty())
            {
                run_recording(linux_emu, opts);
            }
            else
            {
#if defined(OS_EMSCRIPTEN) && !defined(SOGEN_EMSCRIPTEN_SUPPORT_NODEJS)
                if (opts.pause_before_start)
                {
                    linux_debugger::event_context pause_ec{.linux_emu = linux_emu};
                    linux_debugger::pause_before_start(pause_ec);
                }
#endif
                linux_emu.start();
            }

#if defined(OS_EMSCRIPTEN) && !defined(SOGEN_EMSCRIPTEN_SUPPORT_NODEJS)
            exit_status = linux_emu.process.exit_status;
#endif
            const auto final_exit_status = linux_emu.process.exit_status.value_or(-1);
            std::printf("\n--- Emulation finished ---\n");
            std::printf("Exit status: %d\n", final_exit_status);
            std::printf("Instructions executed: %" PRIu64 "\n", linux_emu.get_executed_instructions());
            return final_exit_status;
        }
        catch (const std::exception& e)
        {
            std::fprintf(stderr, "Fatal error: %s\n", e.what());
            return 1;
        }
    }

    int linux_main(const int argc, char** argv)
    {
        return run_main(argc, argv);
    }
}
