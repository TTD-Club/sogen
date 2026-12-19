#include <algorithm>
#include <array>
#include <cinttypes>
#include <cstdio>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <backend_selection.hpp>
#include <macos_emulator.hpp>
#include <native_ttd_recorder.hpp>
#include <serialization.hpp>

#include <CLI/CLI.hpp>

namespace sogen
{
    namespace
    {
        struct cli_options
        {
            std::filesystem::path emulation_root{};
            std::filesystem::path executable{};
            std::vector<std::string> argv{};
            bool verbose{false};
            std::filesystem::path ttd_record{};
            uint64_t ttd_checkpoint_interval{500000};
            uint64_t ttd_max_instructions{};
            bool ttd_no_reads{false};
            bool ttd_no_writes{false};
            bool ttd_no_execute{false};
            std::vector<std::pair<std::string, std::filesystem::path>> writable_paths{};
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

        ttd::native_module_info module_info(const macos_loaded_module& module)
        {
            return {.base = module.base, .size = module.size, .name = module.name, .path = module.path, .machine = 0x8664};
        }

        std::filesystem::path process_trace_path(const std::filesystem::path& root_trace, const uint32_t process_id)
        {
            auto name = root_trace.stem().string() + ".pid-" + std::to_string(process_id) + root_trace.extension().string();
            return root_trace.parent_path() / name;
        }

        void run_recording(macos_emulator& emu, const cli_options& options, const std::filesystem::path& trace_path)
        {
            ttd::native_recorder recorder(
                emu.emu(), trace_path,
                {.access_mask = recorded_kinds(options),
                 .manifest = {{"platform", "macos"},
                              {"architecture", "x86_64"},
                              {"syscall_abi", "xnu-x86_64"},
                              {"executable", emu.loaded_modules.empty() ? options.executable.string() : emu.loaded_modules.front().path},
                              {"emulation_root", options.emulation_root.string()},
                              {"memory_protection", "posix-rwx-bits"},
                              {"trace_scope", "process"},
                              {"process_id", std::to_string(emu.identity.process_id)},
                              {"process_trace_naming", "pid-sidecar-v1"},
                              {"trace_group", options.ttd_record.filename().string()},
                              {"process_creation", "fork-pid-sidecars"},
                              {"asynchronous_workqueues", "deterministic-sequential-v1"},
                              {"parent_process_id", std::to_string(emu.identity.parent_process_id)},
                              {"replay", "history-only"}},
                 .save_state =
                     [&emu] {
                         utils::buffer_serializer state{};
                         state.write(std::string{"MACOS_NATIVE_TTD_STATE_V2"});
                         state.write(emu.emu().save_registers());
                         state.write(emu.get_executed_instructions());
                         emu.memory.serialize_memory_layout(state);
                         return state.move_buffer();
                     },
                 .current_thread =
                     [&emu]() -> std::optional<ttd::native_thread_info> {
                         const auto rsp = emu.emu().reg<uint64_t>(x86_register::rsp);
                         const auto stack = emu.memory.get_region_info(rsp);
                         return ttd::native_thread_info{
                             .id = static_cast<uint32_t>(emu.current_thread_id()),
                             .name = emu.current_thread_name(),
                             .stack_base = stack ? stack->start + stack->length : 0,
                             .stack_limit = stack ? stack->start : 0,
                         };
                     }});

            for (const auto& module : emu.loaded_modules)
            {
                recorder.add_module(module_info(module));
            }
            const auto load_callback =
                emu.on_module_load.add([&recorder](const macos_loaded_module& module) { recorder.add_module(module_info(module)); });
            const auto unload_callback =
                emu.on_module_unload.add([&recorder](const macos_loaded_module& module) { recorder.remove_module(module.base); });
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
            emu.on_fork = [&options](macos_emulator& child) {
                run_recording(child, options, process_trace_path(options.ttd_record, child.identity.process_id));
            };

            if (!options.ttd_checkpoint_interval)
            {
                emu.start(static_cast<size_t>(options.ttd_max_instructions));
            }
            else
            {
                const auto end = options.ttd_max_instructions ? options.ttd_max_instructions : UINT64_MAX;
                while (!emu.exit_status && emu.get_executed_instructions() < end)
                {
                    const auto before = emu.get_executed_instructions();
                    const auto budget = std::min(options.ttd_checkpoint_interval, end - before);
                    emu.start(static_cast<size_t>(budget));
                    if (emu.exit_status || emu.get_executed_instructions() - before < budget)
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
            emu.on_fork = {};
            emu.on_module_load.remove(load_callback);
            emu.on_module_unload.remove(unload_callback);
            emu.memory.remove_memory_callback(allocate_callback);
            emu.memory.remove_memory_callback(protect_callback);
            emu.memory.remove_memory_callback(release_callback);
            recorder.finish();
            std::printf("TTD recorded %" PRIu64 " instructions and %" PRIu64 " events to %s\n", recorder.position(),
                        recorder.event_count(), trace_path.string().c_str());
            std::printf("Process %u exit status: %d\n", emu.identity.process_id, emu.exit_status.value_or(-1));
        }
    }

    int macos_main(int argc, char** argv)
    {
        CLI::App app{"Sogen macOS Analyzer"};
        argv = app.ensure_utf8(argv);
        app.prefix_command();

        cli_options options{};
        app.add_option("--root", options.emulation_root, "Set emulation root directory");
        app.add_flag("--verbose", options.verbose, "Enable verbose logging");
        app.add_option("--writable-path", options.writable_paths, "Map a guest path to a writable host directory")
            ->type_name("GUEST HOST")
            ->allow_extra_args(false);
        app.add_option("--ttd-record", options.ttd_record, "Record a native Sogen TTD trace");
        app.add_option("--ttd-checkpoint-interval", options.ttd_checkpoint_interval, "Instructions between TTD checkpoints");
        app.add_option("--ttd-max-instructions", options.ttd_max_instructions, "Stop TTD recording after this many instructions");
        app.add_flag("--ttd-no-read-trace", options.ttd_no_reads, "Do not record memory reads");
        app.add_flag("--ttd-no-write-trace", options.ttd_no_writes, "Do not record memory writes");
        app.add_flag("--ttd-no-execute-trace", options.ttd_no_execute, "Do not record instruction execution");

        CLI11_PARSE(app, argc, argv);
        const auto application = app.remaining();
        if (application.empty())
        {
            std::fprintf(stderr, "Error: No executable specified\n");
            std::fputs(app.help().c_str(), stderr);
            return 1;
        }
        options.executable = application.front();
        options.argv.assign(application.begin(), application.end());
        if (!std::filesystem::exists(options.executable))
        {
            std::fprintf(stderr, "Error: Executable not found: %s\n", options.executable.string().c_str());
            return 1;
        }
        if (!options.ttd_record.empty() && !recorded_kinds(options))
        {
            std::fprintf(stderr, "Error: TTD recording needs at least one access kind\n");
            return 1;
        }

        try
        {
            macos_emulator macos_emu([] { return create_x86_64_emulator_from_environment(); }, options.emulation_root,
                                     options.executable, options.argv, {});
            for (const auto& [guest_path, host_path] : options.writable_paths)
            {
                const auto absolute_host_path = std::filesystem::absolute(host_path);
                std::filesystem::create_directories(absolute_host_path);
                macos_emu.file_system.add_path_mapping(guest_path, absolute_host_path, false);
            }
            if (!options.verbose)
            {
                macos_emu.log.disable_output(true);
            }
            if (options.ttd_record.empty())
            {
                macos_emu.start();
            }
            else
            {
                run_recording(macos_emu, options, options.ttd_record);
            }

            const auto exit_status = macos_emu.exit_status.value_or(-1);
            std::printf("\n--- Emulation finished ---\n");
            std::printf("Exit status: %d\n", exit_status);
            std::printf("Instructions executed: %" PRIu64 "\n", macos_emu.get_executed_instructions());
            return exit_status;
        }
        catch (const std::exception& e)
        {
            std::fprintf(stderr, "Fatal error: %s\n", e.what());
            return 1;
        }
    }
}
