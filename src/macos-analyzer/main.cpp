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
#include <macos_syscall_numbers.generated.hxx>
#include <native_ttd_input_hooks.hpp>
#include <native_ttd_recorder.hpp>
#include <native_ttd_replay.hpp>
#include <native_memory_artifact.hpp>
#include <network/address.hpp>
#include <network/native_network.hpp>
#include <network/native_pcap.hpp>
#include <serialization.hpp>
#include <utils/interupt_handler.hpp>

#include <CLI/CLI.hpp>

namespace sogen
{
    namespace
    {
        struct cli_options
        {
            std::filesystem::path emulation_root{};
            std::filesystem::path executable{};
            std::string guest_application{};
            std::vector<std::string> argv{};
            std::vector<std::string> envp{};
            bool verbose{false};
            std::filesystem::path ttd_record{};
            std::filesystem::path ttd_replay{};
            uint64_t ttd_checkpoint_interval{500000};
            uint64_t ttd_max_instructions{};
            uint64_t virtual_clock_rate{};
            uint64_t max_virtual_seconds{};
            bool ttd_no_reads{false};
            bool ttd_no_writes{false};
            bool ttd_no_execute{false};
            std::vector<std::pair<std::string, std::filesystem::path>> writable_paths{};
            std::filesystem::path memory_dump_directory{};
            uint64_t memory_dump_max_bytes{32ULL << 20};
            uint64_t memory_dump_process_max_bytes{256ULL << 20};
            uint64_t memory_dump_total_max_bytes{512ULL << 20};
            bool process_memory_dump{false};
            network::native_network_mode network_mode{network::native_network_mode::offline};
            std::optional<network::address> dns_proxy{};
            std::filesystem::path network_report{};
            std::filesystem::path network_pcap{};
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

        uint64_t input_fingerprint(macos_emulator& emu, const uint64_t call)
        {
            auto& cpu = emu.emu();
            ttd::native_input_hasher hash{cpu, call};
            const auto number = call & 0xFFFFFFU;
            const auto fd = static_cast<int>(cpu.reg<uint64_t>(x86_register::rdi));
            const auto* descriptor = emu.fds.get(fd);
            const auto socket_write = descriptor != nullptr && descriptor->type == fd_type::socket;
            switch (number)
            {
            case MACOS_SYS_connect:
            case MACOS_SYS_connect_nocancel:
            case MACOS_SYS_bind:
                hash.add_memory(cpu.reg<uint64_t>(x86_register::rsi), cpu.reg<uint64_t>(x86_register::rdx));
                break;
            case MACOS_SYS_sendto:
                hash.add_memory(cpu.reg<uint64_t>(x86_register::rsi), cpu.reg<uint64_t>(x86_register::rdx));
                if (cpu.reg<uint64_t>(x86_register::r8) != 0)
                {
                    hash.add_memory(cpu.reg<uint64_t>(x86_register::r8), cpu.reg<uint64_t>(x86_register::r9));
                }
                break;
            case MACOS_SYS_write:
            case MACOS_SYS_write_nocancel:
                if (socket_write)
                {
                    hash.add_memory(cpu.reg<uint64_t>(x86_register::rsi), cpu.reg<uint64_t>(x86_register::rdx));
                }
                break;
            case MACOS_SYS_poll:
                hash.add_memory(cpu.reg<uint64_t>(x86_register::rdi),
                                std::min<uint64_t>(cpu.reg<uint64_t>(x86_register::rsi), 1024) * 8);
                break;
            case MACOS_SYS_kevent:
            case MACOS_SYS_kevent_qos:
            case MACOS_SYS_kevent_id:
                hash.add_memory(cpu.reg<uint64_t>(x86_register::rsi),
                                std::min<uint64_t>(cpu.reg<uint64_t>(x86_register::rdx), 1024) *
                                    (number == MACOS_SYS_kevent ? 32 : 64));
                break;
            case MACOS_SYS_setsockopt:
                hash.add_memory(cpu.reg<uint64_t>(x86_register::r10), cpu.reg<uint64_t>(x86_register::r8));
                break;
            default:
                break;
            }
            return hash.value();
        }

        uint64_t fault_fingerprint(const uint64_t address, const size_t size)
        {
            return address ^ (static_cast<uint64_t>(size) * 0x9E3779B97F4A7C15ULL);
        }

        std::vector<std::byte> save_replay_state(const macos_emulator& emu)
        {
            utils::buffer_serializer state{};
            emu.serialize_ttd_replay_state(state);
            return state.move_buffer();
        }

        std::vector<std::byte> save_checkpoint(const macos_emulator& emu)
        {
            utils::buffer_serializer state{};
            emu.serialize_ttd_checkpoint(state);
            return state.move_buffer();
        }

        ttd::native_module_info module_info(const macos_loaded_module& module)
        {
            return {.base = module.base, .size = module.size, .name = module.name, .path = module.path, .machine = 0x8664};
        }

        std::vector<native_memory_region> memory_regions(const posix_memory_manager& memory)
        {
            std::vector<native_memory_region> regions{};
            for (const auto& region : memory.get_mapped_region_infos())
            {
                regions.push_back({.address = region.start,
                                   .size = region.length,
                                   .protection = protection(region.permissions)});
            }
            return regions;
        }

        std::filesystem::path process_trace_path(const std::filesystem::path& root_trace, const uint32_t process_id)
        {
            auto name = root_trace.stem().string() + ".pid-" + std::to_string(process_id) + root_trace.extension().string();
            return root_trace.parent_path() / name;
        }

        void run_recording(macos_emulator& emu, const cli_options& options, const std::filesystem::path& trace_path,
                           const std::shared_ptr<network::native_network_reporter>& network_reporter,
                           const std::shared_ptr<network::native_pcap_writer>& network_pcap)
        {
            const auto trace_start_ticks = emu.clock().ticks();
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
                              {"process_images", "native-v1"},
                              {"parent_process_id", std::to_string(emu.identity.parent_process_id)},
                              {"network", std::string(network::to_string(options.network_mode))},
                              {"network_events", "native-network-v1"},
                              {"input_fingerprint", "native-x64-v2"},
                              {"replay", "deterministic-v1"},
                              {"nondeterministic_inputs", "native-inputs-v1"},
                              {"checkpoint_state", "macos-complete-v1"},
                              {"clock", options.virtual_clock_rate ? "instruction-virtual-v1" : "host"},
                              {"virtual_clock_rate", std::to_string(options.virtual_clock_rate)},
                              {"virtual_clock_limit_seconds", std::to_string(options.max_virtual_seconds)},
                              {"virtual_clock_start_ticks", std::to_string(trace_start_ticks)}},
                 .save_state = [&emu] { return save_checkpoint(emu); },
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


            const auto add_process_image = [&emu, &recorder] {
                recorder.add_process_image({
                    .executable = emu.executable_path,
                    .arguments = emu.argv,
                    .environment = emu.envp,
                });
            };
            add_process_image();
            const auto exec_callback = emu.on_exec.add(add_process_image);
            emu.network.on_event = [&emu, &recorder, network_reporter, network_pcap](const network::native_network_event& event) {
                auto scoped_event = event;
                scoped_event.socket_id ^= static_cast<uint64_t>(emu.identity.process_id) << 32U;
                recorder.add_network_event({
                    .process_id = emu.identity.process_id,
                    .socket_id = scoped_event.socket_id,
                    .action = scoped_event.action,
                    .protocol = scoped_event.protocol,
                    .local_address = scoped_event.local_address,
                    .remote_address = scoped_event.remote_address,
                    .hostname = scoped_event.hostname,
                    .byte_count = scoped_event.byte_count,
                    .error = scoped_event.error,
                    .blocked = scoped_event.blocked,
                    .payload = {scoped_event.payload.begin(), scoped_event.payload.end()},
                });
                if (network_reporter)
                {
                    network_reporter->append(emu.identity.process_id, recorder.position(), scoped_event);
                }
                if (network_pcap)
                {
                    network_pcap->append(scoped_event);
                }
            };
            std::optional<native_memory_artifact_writer> memory_artifacts{};
            if (!options.memory_dump_directory.empty())
            {
                memory_artifacts.emplace(
                    native_memory_artifact_options{
                        .output_directory = options.memory_dump_directory,
                        .platform = "macos",
                        .process_id = emu.identity.process_id,
                        .max_dump_bytes = options.memory_dump_max_bytes,
                        .max_process_bytes = options.memory_dump_process_max_bytes,
                        .max_total_bytes = options.memory_dump_total_max_bytes,
                    },
                    [&emu](const uint64_t address, void* data, const size_t size) {
                        return emu.memory.try_read_memory(address, data, size);
                    });
            }
            const auto capture_executable_region =
                [&emu, &recorder, &memory_artifacts](const uint64_t address, const size_t size,
                                                    const memory_permission permissions, const std::string& trigger) {
                    if (!memory_artifacts || !is_executable(permissions))
                    {
                        return;
                    }
                    const auto end = address + size;
                    for (const auto& region : emu.memory.get_mapped_region_infos())
                    {
                        if (region.start >= end || address >= region.start + region.length || !is_executable(region.permissions))
                        {
                            continue;
                        }
                        const auto shared_cache_page = std::ranges::any_of(
                            emu.loaded_modules, [&region](const macos_loaded_module& module) {
                                return module.name.starts_with("dyld_shared_cache_") &&
                                       region.start < module.base + module.size &&
                                       module.base < region.start + region.length;
                            });
                        if (shared_cache_page)
                        {
                            continue;
                        }
                        memory_artifacts->capture_region(
                            {.address = region.start,
                             .size = region.length,
                             .protection = protection(region.permissions)},
                            trigger, recorder.position(), address, size);
                    }
                };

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
                [&recorder, &capture_executable_region](const uint64_t address, const size_t size,
                                                       const memory_permission permissions, bool) {
                    recorder.memory_changed(
                        {.address = address, .size = size, .protection = protection(permissions), .mapped = true});
                    capture_executable_region(address, size, permissions, "executable_allocation");
                });
            const auto protect_callback = emu.memory.add_memory_protect_callback(
                [&recorder, &capture_executable_region](const uint64_t address, const size_t size,
                                                       const memory_permission permissions) {
                    recorder.memory_changed({.address = address,
                                             .size = size,
                                             .protection = protection(permissions),
                                             .mapped = true,
                                             .change = ttd::native_replay_effect_kind::protect});
                    capture_executable_region(address, size, permissions, "executable_protection");
                });
            const auto release_callback = emu.memory.add_memory_release_callback(
                [&recorder](const uint64_t address, const size_t size) {
                    recorder.memory_changed({.address = address,
                                             .size = size,
                                             .mapped = false,
                                             .change = ttd::native_replay_effect_kind::unmap});
                });

            std::optional<instruction_hook_continuation> deferred_input{};
            const auto finish_input = [&emu, &recorder](const instruction_hook_continuation continuation) {
                recorder.finish_input(static_cast<uint8_t>(continuation), save_replay_state(emu));
            };
            emu.on_syscall = [&emu, &recorder](const uint64_t id, const std::string_view name) {
                auto& cpu = emu.emu();
                recorder.begin_input(ttd::native_replay_input_kind::syscall, id, input_fingerprint(emu, id));
                recorder.enter_syscall(static_cast<uint32_t>(id), name,
                                       {cpu.reg<uint64_t>(x86_register::rdi), cpu.reg<uint64_t>(x86_register::rsi),
                                        cpu.reg<uint64_t>(x86_register::rdx), cpu.reg<uint64_t>(x86_register::r10)},
                                       cpu.reg<uint64_t>(x86_register::rsp));
                return instruction_hook_continuation::run_instruction;
            };
            emu.on_syscall_return = [&emu, &recorder](uint64_t, std::string_view) {
                recorder.leave_syscall(emu.emu().reg<uint64_t>(x86_register::rax));
            };
            emu.on_syscall_complete = [&emu, &deferred_input, &finish_input](
                                          uint64_t, std::string_view, const instruction_hook_continuation continuation) {
                if (emu.has_deferred_syscall_operation())
                {
                    deferred_input = continuation;
                }
                else
                {
                    finish_input(continuation);
                }
            };
            emu.on_after_syscall = [&deferred_input, &finish_input] {
                if (!deferred_input)
                {
                    throw std::runtime_error("macOS deferred syscall completed without a native replay input");
                }
                finish_input(instruction_hook_continuation::finalized_instruction_pointer);
                deferred_input.reset();
            };
            [[maybe_unused]] const auto timestamp_hooks =
                ttd::hook_timestamp_inputs(emu.emu(), [&emu, &recorder](const bool rdtscp) {
                    auto& cpu = emu.emu();
                    const auto call = static_cast<uint64_t>(rdtscp);
                    recorder.begin_input(ttd::native_replay_input_kind::timestamp_counter, call,
                                         ttd::native_input_hasher{cpu, call}.value());
                    ttd::write_timestamp_counter(cpu, rdtscp,
                                                 emu.clock().is_virtual() ? emu.clock().elapsed_nanoseconds()
                                                                          : emu.clock().monotonic_nanoseconds());
                    recorder.finish_input(static_cast<uint8_t>(instruction_hook_continuation::skip_instruction),
                                          save_replay_state(emu));
                    return instruction_hook_continuation::skip_instruction;
                });
            emu.on_shared_memory_fault = [&emu, &recorder](const uint64_t address, const size_t size) {
                if (!emu.shared_region || address < emu.shared_region->base_address() ||
                    address - emu.shared_region->base_address() >= emu.shared_region->size())
                {
                    return false;
                }
                recorder.begin_input(ttd::native_replay_input_kind::shared_memory_fault, 0, fault_fingerprint(address, size));
                const auto handled = emu.shared_region->handle_fault(emu.memory, address, size);
                if (!handled)
                {
                    recorder.cancel_input();
                    return false;
                }
                recorder.finish_input(static_cast<uint8_t>(instruction_hook_continuation::run_instruction), save_replay_state(emu));
                return true;
            };
            emu.on_fork = [&options, network_reporter, network_pcap](macos_emulator& child) {
                run_recording(child, options, process_trace_path(options.ttd_record, child.identity.process_id),
                              network_reporter, network_pcap);
            };

            if (!options.ttd_checkpoint_interval && !emu.clock().is_virtual())
            {
                emu.start(static_cast<size_t>(options.ttd_max_instructions));
            }
            else
            {
                const auto end = options.ttd_max_instructions ? options.ttd_max_instructions : UINT64_MAX;
                const auto interval = options.ttd_checkpoint_interval ? options.ttd_checkpoint_interval : 1'000'000;
                while (!emu.exit_status && emu.get_executed_instructions() < end && !emu.clock().expired())
                {
                    const auto before = emu.get_executed_instructions();
                    auto budget = std::min(interval, end - before);
                    if (emu.clock().is_virtual() && emu.clock().limit_ticks())
                    {
                        budget = std::min(budget, emu.clock().limit_ticks() - emu.clock().ticks());
                    }
                    if (!budget)
                    {
                        break;
                    }
                    emu.start(static_cast<size_t>(budget));
                    if (emu.exit_status || emu.stop_requested() || emu.clock().expired())
                    {
                        break;
                    }
                    if (options.ttd_checkpoint_interval && emu.get_executed_instructions() < end)
                    {
                        recorder.checkpoint();
                    }
                }
            }

            if (memory_artifacts && options.process_memory_dump)
            {
                const auto regions = memory_regions(emu.memory);
                memory_artifacts->capture_process(regions, "analysis_end", recorder.position());
            }

            emu.on_syscall = {};
            emu.network.on_event = {};
            emu.on_syscall_return = {};
            emu.on_syscall_complete = {};
            emu.on_after_syscall = {};
            emu.on_shared_memory_fault = {};
            emu.on_fork = {};
            emu.on_module_load.remove(load_callback);
            emu.on_module_unload.remove(unload_callback);
            emu.on_exec.remove(exec_callback);
            emu.memory.remove_memory_callback(allocate_callback);
            emu.memory.remove_memory_callback(protect_callback);
            emu.memory.remove_memory_callback(release_callback);
            const auto trace_end_ticks = emu.clock().ticks();
            const auto trace_elapsed_ticks = trace_end_ticks - trace_start_ticks;
            const auto clock_frequency = emu.clock().frequency();
            const auto trace_elapsed_ns =
                clock_frequency ? (trace_elapsed_ticks / clock_frequency) * 1'000'000'000 +
                                      (trace_elapsed_ticks % clock_frequency) * 1'000'000'000 / clock_frequency
                                : 0;
            recorder.set_manifest("virtual_clock_end_ticks", std::to_string(trace_end_ticks));
            recorder.set_manifest("virtual_clock_elapsed_ns", std::to_string(trace_elapsed_ns));
            recorder.finish();
            std::printf("TTD recorded %" PRIu64 " instructions and %" PRIu64 " events to %s\n", recorder.position(),
                        recorder.event_count(), trace_path.string().c_str());
            std::printf("Process %u exit status: %d\n", emu.identity.process_id, emu.exit_status.value_or(-1));
        }

        void apply_replay_effect(macos_emulator& emu, const ttd::native_replay_effect& effect)
        {
            if (effect.size > SIZE_MAX)
            {
                throw std::runtime_error("macOS TTD replay effect exceeds host addressable size");
            }
            const auto size = static_cast<size_t>(effect.size);
            const auto permissions = static_cast<memory_permission>(effect.protection);
            bool applied = true;
            switch (effect.kind)
            {
            case ttd::native_replay_effect_kind::host_write:
                emu.memory.write_memory(effect.address, effect.data.data(), effect.data.size());
                return;
            case ttd::native_replay_effect_kind::map:
                applied = emu.memory.allocate_memory(effect.address, size, permissions);
                break;
            case ttd::native_replay_effect_kind::protect:
                applied = emu.memory.protect_memory(effect.address, size, permissions);
                break;
            case ttd::native_replay_effect_kind::unmap:
                applied = emu.memory.release_memory(effect.address, size);
                break;
            }
            if (!applied)
            {
                throw std::runtime_error("macOS TTD replay could not apply a recorded memory effect");
            }
        }

        void run_replay(macos_emulator& emu, const std::filesystem::path& trace_path)
        {
            ttd::trace recorded(trace_path);
            if (recorded.manifest_value("platform") != std::optional<std::string_view>{"macos"} ||
                recorded.manifest_value("architecture") != std::optional<std::string_view>{"x86_64"} ||
                recorded.manifest_value("replay") != std::optional<std::string_view>{"deterministic-v1"} ||
                recorded.manifest_value("input_fingerprint") != std::optional<std::string_view>{"native-x64-v2"})
            {
                throw std::runtime_error("TTD trace is not a deterministic macOS x86-64 native-x64-v2 recording");
            }

            const auto initial = recorded.checkpoint_for_step(recorded.start_position());
            utils::buffer_deserializer initial_state{*initial.state};
            emu.deserialize_ttd_checkpoint(initial_state);

            ttd::native_replayer replayer(
                recorded,
                {.position = [&emu] { return emu.get_executed_instructions(); },
                 .apply_effect = [&emu](const ttd::native_replay_effect& effect) { apply_replay_effect(emu, effect); },
                 .restore_state =
                     [&emu](const std::span<const std::byte> state) {
                         utils::buffer_deserializer input_state{state};
                         emu.deserialize_ttd_replay_state(input_state);
                         if (input_state.get_remaining_size() != 0)
                         {
                             throw std::runtime_error("macOS TTD replay input has trailing state");
                         }
                     }});
            emu.on_syscall = [&emu, &replayer](const uint64_t id, std::string_view) {
                return replayer.consume(ttd::native_replay_input_kind::syscall, id, input_fingerprint(emu, id));
            };
            [[maybe_unused]] const auto timestamp_hooks =
                ttd::hook_timestamp_inputs(emu.emu(), [&emu, &replayer](const bool rdtscp) {
                    const auto call = static_cast<uint64_t>(rdtscp);
                    return replayer.consume(ttd::native_replay_input_kind::timestamp_counter, call,
                                            ttd::native_input_hasher{emu.emu(), call}.value());
                });
            emu.on_shared_memory_fault = [&replayer](const uint64_t address, const size_t size) {
                replayer.consume(ttd::native_replay_input_kind::shared_memory_fault, 0, fault_fingerprint(address, size));
                return true;
            };
            emu.on_fork = [](macos_emulator&) { throw std::runtime_error("macOS TTD replay executed an unrecorded fork"); };

            for (const auto& checkpoint : recorded.checkpoints())
            {
                const auto before = emu.get_executed_instructions();
                if (checkpoint.step < before)
                {
                    throw std::runtime_error("macOS TTD checkpoints are not monotonic");
                }
                emu.start(static_cast<size_t>(checkpoint.step - before));
                if (emu.get_executed_instructions() != checkpoint.step)
                {
                    throw std::runtime_error("macOS TTD replay stopped before checkpoint " + std::to_string(checkpoint.step));
                }
                const auto expected = recorded.checkpoint_for_step(checkpoint.step);
                if (save_checkpoint(emu) != *expected.state)
                {
                    throw std::runtime_error("macOS TTD replay state differs at checkpoint " + std::to_string(checkpoint.step));
                }
            }
            replayer.finish();
            if (emu.get_executed_instructions() != recorded.metadata().instruction_count)
            {
                throw std::runtime_error("macOS TTD replay instruction count differs from the recording");
            }
            emu.on_syscall = {};
            emu.on_shared_memory_fault = {};
            emu.on_fork = {};
            std::printf("TTD replay verified %" PRIu64 " instructions and %zu native inputs from %s\n",
                        recorded.metadata().instruction_count, replayer.consumed(), trace_path.string().c_str());
        }
    }

    int macos_main(int argc, char** argv)
    {
        CLI::App app{"Sogen macOS Analyzer"};
        argv = app.ensure_utf8(argv);
        app.prefix_command();

        cli_options options{};
        app.add_option("--root", options.emulation_root, "Set emulation root directory");
        app.add_option("--guest-application", options.guest_application,
                       "Path exposed to the emulated process when it differs from the host executable path");
        std::vector<std::pair<std::string, std::string>> environment{};
        app.add_option("--env", environment, "Set an environment variable")->type_name("NAME VALUE")->allow_extra_args(false);
        app.add_flag("--verbose", options.verbose, "Enable verbose logging");
        app.add_option("--writable-path", options.writable_paths, "Map a guest path to a writable host directory")
            ->type_name("GUEST HOST")
            ->allow_extra_args(false);
        app.add_option("--ttd-record", options.ttd_record, "Record a native Sogen TTD trace");
        app.add_option("--ttd-replay", options.ttd_replay, "Deterministically replay a native Sogen TTD trace");
        app.add_option("--ttd-checkpoint-interval", options.ttd_checkpoint_interval, "Instructions between TTD checkpoints");
        app.add_option("--ttd-max-instructions", options.ttd_max_instructions, "Stop TTD recording after this many instructions");
        app.add_option("--virtual-clock-rate", options.virtual_clock_rate,
                       "Guest instructions per virtual second; zero uses host clocks");
        app.add_option("--ttd-max-virtual-seconds", options.max_virtual_seconds,
                       "Stop TTD recording at this virtual process-tree time");
        app.add_flag("--ttd-no-read-trace", options.ttd_no_reads, "Do not record memory reads");
        app.add_flag("--ttd-no-write-trace", options.ttd_no_writes, "Do not record memory writes");
        app.add_flag("--ttd-no-execute-trace", options.ttd_no_execute, "Do not record instruction execution");
        app.add_option("--memory-dump-dir", options.memory_dump_directory, "Write live memory-capture artifacts to this directory");
        app.add_option("--memory-dump-max-bytes", options.memory_dump_max_bytes, "Maximum bytes in one allocation capture");
        app.add_option("--memory-dump-process-max-bytes", options.memory_dump_process_max_bytes,
                       "Maximum bytes in one process-memory capture");
        app.add_option("--memory-dump-total-max-bytes", options.memory_dump_total_max_bytes,
                       "Maximum memory-capture bytes for one process");
        app.add_flag("--process-memory-dump", options.process_memory_dump, "Capture mapped process memory at analysis end");
        std::string network_mode{network::to_string(options.network_mode)};
        std::string dns_proxy{};
        app.add_option("--network", network_mode, "Guest network access: offline, egress-only, or live")
            ->check(CLI::IsMember({"offline", "egress", "live"}));
        app.add_option("--dns-proxy", dns_proxy, "Optional host DNS proxy address as IP:port");
        app.add_option("--network-report", options.network_report, "Write structured native network events as JSONL");
        app.add_option("--network-pcap", options.network_pcap, "Write synthetic guest socket frames as a raw-IP PCAP");

        CLI11_PARSE(app, argc, argv);
        if (options.ttd_record.empty() && (!options.network_report.empty() || !options.network_pcap.empty() ||
                                           !options.memory_dump_directory.empty() || options.process_memory_dump))
        {
            std::fprintf(stderr,
                         "Error: --network-report, --network-pcap, --memory-dump-dir and --process-memory-dump require --ttd-record\n");
            return 1;
        }
        if ((options.virtual_clock_rate == 0) != (options.max_virtual_seconds == 0))
        {
            std::fprintf(stderr, "Error: --virtual-clock-rate and --ttd-max-virtual-seconds must be used together\n");
            return 1;
        }
        options.network_mode = network::parse_native_network_mode(network_mode);
        if (!dns_proxy.empty())
        {
            options.dns_proxy = network::address::resolve_address(dns_proxy);
        }
        const auto application = app.remaining();
        if (application.empty())
        {
            std::fprintf(stderr, "Error: No executable specified\n");
            std::fputs(app.help().c_str(), stderr);
            return 1;
        }
        options.executable = application.front();
        options.argv.assign(application.begin(), application.end());
        if (options.guest_application.empty())
        {
            options.guest_application = options.executable.string();
        }
        options.argv.front() = options.guest_application;
        options.envp = {"PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "HOME=/Users/analyst",
                        "USER=analyst", "LOGNAME=analyst", "SHELL=/bin/bash", "TMPDIR=/private/tmp"};
        for (const auto& [name, value] : environment)
        {
            const auto prefix = name + "=";
            std::erase_if(options.envp, [&prefix](const std::string& entry) { return entry.starts_with(prefix); });
            options.envp.push_back(prefix + value);
        }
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
        if (!options.ttd_record.empty() && !options.ttd_replay.empty())
        {
            std::fprintf(stderr, "Error: --ttd-record and --ttd-replay cannot be combined\n");
            return 1;
        }

        try
        {
            macos_emulator macos_emu([] { return create_x86_64_emulator_from_environment(); }, options.emulation_root,
                                     options.executable, options.guest_application, options.argv, options.envp);
            if (options.ttd_replay.empty() && options.virtual_clock_rate)
            {
                macos_emu.configure_virtual_clock(options.virtual_clock_rate, options.max_virtual_seconds);
            }
            macos_emu.network.configure({.mode = options.ttd_replay.empty() ? options.network_mode : network::native_network_mode::offline,
                                         .dns_proxy = options.ttd_replay.empty() ? options.dns_proxy : std::nullopt});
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
            utils::interupt_handler interrupt_guard{[&] { macos_emu.stop(); }};
            if (!options.ttd_replay.empty())
            {
                run_replay(macos_emu, options.ttd_replay);
            }
            else if (!options.ttd_record.empty())
            {
                const auto network_reporter = options.network_report.empty()
                                                  ? std::shared_ptr<network::native_network_reporter>{}
                                                  : std::make_shared<network::native_network_reporter>(options.network_report);
                const auto network_pcap = options.network_pcap.empty()
                                              ? std::shared_ptr<network::native_pcap_writer>{}
                                              : std::make_shared<network::native_pcap_writer>(options.network_pcap);
                run_recording(macos_emu, options, options.ttd_record, network_reporter, network_pcap);
            }
            else
            {
                macos_emu.start();
            }

            const auto exit_status = macos_emu.exit_status.value_or(-1);
            const auto stopped_without_exit = macos_emu.stop_requested() && !macos_emu.exit_status;
            std::printf("\n--- Emulation finished ---\n");
            std::printf("Exit status: %d\n", exit_status);
            std::printf("Instructions executed: %" PRIu64 "\n", macos_emu.get_executed_instructions());
            if (!options.ttd_replay.empty())
            {
                return 0;
            }
            if (options.ttd_record.empty())
            {
                return exit_status;
            }
            return stopped_without_exit ? 1 : 0;
        }
        catch (const std::exception& e)
        {
            std::fprintf(stderr, "Fatal error: %s\n", e.what());
            return 1;
        }
    }
}
