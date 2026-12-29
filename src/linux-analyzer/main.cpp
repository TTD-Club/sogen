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
#include <linux_syscall_numbers.hpp>
#include <linux_x64_gdb_stub_handler.hpp>
#include <native_memory_artifact.hpp>
#include <native_ttd_input_hooks.hpp>
#include <native_ttd_recorder.hpp>
#include <native_ttd_replay.hpp>
#include <network/address.hpp>
#include <network/native_network.hpp>
#include <network/native_pcap.hpp>
#include <serialization.hpp>
#include <utils/interupt_handler.hpp>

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
            std::string guest_application{};
            std::vector<std::string> argv{};
            std::vector<std::string> envp{};
            bool verbose{false};
            bool use_gdb{false};
            bool pause_before_start{false};
            std::filesystem::path ttd_record{};
            std::filesystem::path ttd_replay{};
            uint64_t ttd_checkpoint_interval{500000};
            uint64_t ttd_max_instructions{};
            uint64_t virtual_clock_rate{};
            uint64_t max_virtual_seconds{};
            bool ttd_no_reads{false};
            bool ttd_no_writes{false};
            bool ttd_no_execute{false};
            std::filesystem::path memory_dump_directory{};
            uint64_t memory_dump_max_bytes{32ULL << 20};
            uint64_t memory_dump_process_max_bytes{256ULL << 20};
            uint64_t memory_dump_total_max_bytes{512ULL << 20};
            bool process_memory_dump{false};
            uint32_t uid{1000};
            uint32_t gid{1000};
            network::native_network_mode network_mode{network::native_network_mode::offline};
            std::vector<std::pair<uint16_t, uint16_t>> port_mappings{};
            std::optional<network::address> dns_proxy{};
            std::filesystem::path network_report{};
            std::filesystem::path network_pcap{};
        };

        uint64_t recorded_kinds(const cli_options& options)
        {
            const auto writes = static_cast<uint64_t>(ttd::access_kind::write) | static_cast<uint64_t>(ttd::access_kind::host_write);
            return (options.ttd_no_reads ? 0 : static_cast<uint64_t>(ttd::access_kind::read)) | (options.ttd_no_writes ? 0 : writes) |
                   (options.ttd_no_execute ? 0 : static_cast<uint64_t>(ttd::access_kind::execute));
        }

        uint32_t protection(const memory_permission permission)
        {
            return static_cast<uint32_t>(static_cast<uint8_t>(permission));
        }

        uint64_t input_fingerprint(linux_emulator& emu, const uint64_t call)
        {
            using linux_syscalls::LINUX_SYS_bind;
            using linux_syscalls::LINUX_SYS_connect;
            using linux_syscalls::LINUX_SYS_epoll_ctl;
            using linux_syscalls::LINUX_SYS_poll;
            using linux_syscalls::LINUX_SYS_ppoll;
            using linux_syscalls::LINUX_SYS_pselect6;
            using linux_syscalls::LINUX_SYS_select;
            using linux_syscalls::LINUX_SYS_sendmsg;
            using linux_syscalls::LINUX_SYS_sendto;
            using linux_syscalls::LINUX_SYS_setsockopt;
            using linux_syscalls::LINUX_SYS_write;
            using linux_syscalls::LINUX_SYS_writev;
            auto& cpu = emu.emu();
            ttd::native_input_hasher hash{cpu, call};
            const auto fd = static_cast<int>(cpu.reg<uint64_t>(x86_register::rdi));
            const auto* descriptor = emu.process.fds.get(fd);
            const auto socket_write = descriptor != nullptr && descriptor->type == fd_type::socket;
            const auto add_iovecs = [&hash, &cpu](const uint64_t address, const uint64_t count) {
                const auto bounded = std::min<uint64_t>(count, 1024);
                hash.add_memory(address, bounded * 16);
                for (uint64_t index = 0; index < bounded; ++index)
                {
                    uint64_t base{};
                    uint64_t size{};
                    if (!cpu.try_read_memory(address + index * 16, &base, sizeof(base)) ||
                        !cpu.try_read_memory(address + index * 16 + 8, &size, sizeof(size)))
                    {
                        break;
                    }
                    hash.add_memory(base, size);
                }
            };

            switch (call)
            {
            case LINUX_SYS_connect:
            case LINUX_SYS_bind:
                hash.add_memory(cpu.reg<uint64_t>(x86_register::rsi), cpu.reg<uint64_t>(x86_register::rdx));
                break;
            case LINUX_SYS_sendto:
                hash.add_memory(cpu.reg<uint64_t>(x86_register::rsi), cpu.reg<uint64_t>(x86_register::rdx));
                if (cpu.reg<uint64_t>(x86_register::r8) != 0)
                {
                    hash.add_memory(cpu.reg<uint64_t>(x86_register::r8), cpu.reg<uint64_t>(x86_register::r9));
                }
                break;
            case LINUX_SYS_write:
                if (socket_write)
                {
                    hash.add_memory(cpu.reg<uint64_t>(x86_register::rsi), cpu.reg<uint64_t>(x86_register::rdx));
                }
                break;
            case LINUX_SYS_writev:
                if (socket_write)
                {
                    add_iovecs(cpu.reg<uint64_t>(x86_register::rsi), cpu.reg<uint64_t>(x86_register::rdx));
                }
                break;
            case LINUX_SYS_sendmsg: {
                const auto message = cpu.reg<uint64_t>(x86_register::rsi);
                hash.add_memory(message, 56);
                uint64_t name{};
                uint32_t name_size{};
                uint64_t iovecs{};
                uint64_t iovec_count{};
                if (cpu.try_read_memory(message, &name, sizeof(name)) && cpu.try_read_memory(message + 8, &name_size, sizeof(name_size)) &&
                    cpu.try_read_memory(message + 16, &iovecs, sizeof(iovecs)) &&
                    cpu.try_read_memory(message + 24, &iovec_count, sizeof(iovec_count)))
                {
                    if (name != 0)
                    {
                        hash.add_memory(name, name_size);
                    }
                    add_iovecs(iovecs, iovec_count);
                }
                break;
            }
            case LINUX_SYS_poll:
            case LINUX_SYS_ppoll:
                hash.add_memory(cpu.reg<uint64_t>(x86_register::rdi), std::min<uint64_t>(cpu.reg<uint64_t>(x86_register::rsi), 1024) * 8);
                break;
            case LINUX_SYS_select:
            case LINUX_SYS_pselect6:
                for (const auto address :
                     {cpu.reg<uint64_t>(x86_register::rsi), cpu.reg<uint64_t>(x86_register::rdx), cpu.reg<uint64_t>(x86_register::r10)})
                {
                    if (address != 0)
                    {
                        hash.add_memory(address, 128);
                    }
                }
                break;
            case LINUX_SYS_epoll_ctl:
                if (cpu.reg<uint64_t>(x86_register::r10) != 0)
                {
                    hash.add_memory(cpu.reg<uint64_t>(x86_register::r10), 12);
                }
                break;
            case LINUX_SYS_setsockopt:
                hash.add_memory(cpu.reg<uint64_t>(x86_register::r10), cpu.reg<uint64_t>(x86_register::r8));
                break;
            default:
                break;
            }
            return hash.value();
        }

        std::vector<std::byte> save_replay_state(const linux_emulator& emu)
        {
            utils::buffer_serializer state{};
            emu.serialize_ttd_replay_state(state);
            return state.move_buffer();
        }

        std::vector<std::byte> save_checkpoint(const linux_emulator& emu)
        {
            utils::buffer_serializer state{};
            emu.serialize_ttd_checkpoint(state);
            return state.move_buffer();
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

        std::vector<native_memory_region> memory_regions(const posix_memory_manager& memory)
        {
            std::vector<native_memory_region> regions{};
            for (const auto& region : memory.get_mapped_region_infos())
            {
                regions.push_back({.address = region.start, .size = region.length, .protection = protection(region.permissions)});
            }
            return regions;
        }

        std::filesystem::path process_trace_path(const std::filesystem::path& root_trace, const uint32_t process_id)
        {
            auto name = root_trace.stem().string() + ".pid-" + std::to_string(process_id) + root_trace.extension().string();
            return root_trace.parent_path() / name;
        }

        void run_recording(linux_emulator& emu, const cli_options& options, const std::filesystem::path& trace_path,
                           const std::shared_ptr<network::native_network_reporter>& network_reporter,
                           const std::shared_ptr<network::native_pcap_writer>& network_pcap)
        {
            const auto trace_start_ticks = emu.clock().ticks();
            ttd::native_recorder recorder(emu.emu(), trace_path,
                                          {.access_mask = recorded_kinds(options),
                                           .manifest = {{"platform", "linux"},
                                                        {"architecture", "x86_64"},
                                                        {"syscall_abi", "linux-x86_64"},
                                                        {"executable", emu.process.executable_path},
                                                        {"emulation_root", options.emulation_root.string()},
                                                        {"memory_protection", "posix-rwx-bits"},
                                                        {"trace_scope", "process"},
                                                        {"process_id", std::to_string(emu.process.pid)},
                                                        {"parent_process_id", std::to_string(emu.process.ppid)},
                                                        {"process_trace_naming", "pid-sidecar-v1"},
                                                        {"process_creation", "fork-pid-sidecars"},
                                                        {"process_images", "native-v1"},
                                                        {"user_id", std::to_string(emu.process.uid)},
                                                        {"group_id", std::to_string(emu.process.gid)},
                                                        {"network", std::string(network::to_string(options.network_mode))},
                                                        {"network_events", "native-network-v1"},
                                                        {"input_fingerprint", "native-x64-v2"},
                                                        {"replay", "deterministic-v1"},
                                                        {"nondeterministic_inputs", "native-inputs-v1"},
                                                        {"checkpoint_state", "linux-complete-v1"},
                                                        {"clock", options.virtual_clock_rate ? "instruction-virtual-v1" : "host"},
                                                        {"virtual_clock_rate", std::to_string(options.virtual_clock_rate)},
                                                        {"virtual_clock_limit_seconds", std::to_string(options.max_virtual_seconds)},
                                                        {"virtual_clock_start_ticks", std::to_string(trace_start_ticks)}},
                                           .save_state = [&emu] { return save_checkpoint(emu); },
                                           .current_thread = [&emu]() -> std::optional<ttd::native_thread_info> {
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

            const auto add_process_image = [&emu, &recorder] {
                recorder.add_process_image({
                    .executable = emu.process.executable_path,
                    .arguments = emu.process.argv,
                    .environment = emu.process.envp,
                });
            };
            add_process_image();
            const auto exec_callback = emu.on_exec.add(add_process_image);
            emu.network.on_event = [&emu, &recorder, network_reporter, network_pcap](const network::native_network_event& event) {
                auto scoped_event = event;
                scoped_event.socket_id ^= static_cast<uint64_t>(emu.process.pid) << 32U;
                recorder.add_network_event({
                    .process_id = emu.process.pid,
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
                    network_reporter->append(emu.process.pid, recorder.position(), scoped_event);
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
                        .platform = "linux",
                        .process_id = emu.process.pid,
                        .max_dump_bytes = options.memory_dump_max_bytes,
                        .max_process_bytes = options.memory_dump_process_max_bytes,
                        .max_total_bytes = options.memory_dump_total_max_bytes,
                    },
                    [&emu](const uint64_t address, void* data, const size_t size) {
                        return emu.memory.try_read_memory(address, data, size);
                    });
            }
            const auto capture_executable_region = [&emu, &recorder, &memory_artifacts](const uint64_t address, const size_t size,
                                                                                        const memory_permission permissions,
                                                                                        const std::string& trigger) {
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
                    memory_artifacts->capture_region(
                        {.address = region.start, .size = region.length, .protection = protection(region.permissions)}, trigger,
                        recorder.position(), address, size);
                }
            };

            for (const auto& module : emu.mod_manager.get_modules() | std::views::values)
            {
                recorder.add_module(module_info(module));
            }
            const auto module_callback =
                emu.on_module_load.add([&recorder](linux_mapped_module& module) { recorder.add_module(module_info(module)); });
            const auto unload_callback =
                emu.on_module_unload.add([&recorder](linux_mapped_module& module) { recorder.remove_module(module.image_base); });
            for (const auto& region : emu.memory.get_mapped_region_infos())
            {
                recorder.add_initial_memory_region(
                    {.address = region.start, .size = region.length, .protection = protection(region.permissions)});
            }
            const auto allocate_callback =
                emu.memory.add_memory_allocate_callback([&recorder, &capture_executable_region](const uint64_t address, const size_t size,
                                                                                                const memory_permission permissions, bool) {
                    recorder.memory_changed({.address = address, .size = size, .protection = protection(permissions), .mapped = true});
                    capture_executable_region(address, size, permissions, "executable_allocation");
                });
            const auto protect_callback = emu.memory.add_memory_protect_callback(
                [&recorder, &capture_executable_region](const uint64_t address, const size_t size, const memory_permission permissions) {
                    recorder.memory_changed({.address = address,
                                             .size = size,
                                             .protection = protection(permissions),
                                             .mapped = true,
                                             .change = ttd::native_replay_effect_kind::protect});
                    capture_executable_region(address, size, permissions, "executable_protection");
                });
            const auto release_callback = emu.memory.add_memory_release_callback([&recorder](const uint64_t address, const size_t size) {
                recorder.memory_changed(
                    {.address = address, .size = size, .mapped = false, .change = ttd::native_replay_effect_kind::unmap});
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
            emu.on_syscall_complete = [&emu, &deferred_input, &finish_input](uint64_t, std::string_view,
                                                                             const instruction_hook_continuation continuation) {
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
                    throw std::runtime_error("Linux deferred syscall completed without a native replay input");
                }
                finish_input(instruction_hook_continuation::finalized_instruction_pointer);
                deferred_input.reset();
            };
            [[maybe_unused]] const auto timestamp_hooks = ttd::hook_timestamp_inputs(emu.emu(), [&emu, &recorder](const bool rdtscp) {
                auto& cpu = emu.emu();
                const auto call = static_cast<uint64_t>(rdtscp);
                recorder.begin_input(ttd::native_replay_input_kind::timestamp_counter, call, ttd::native_input_hasher{cpu, call}.value());
                ttd::write_timestamp_counter(
                    cpu, rdtscp, emu.clock().is_virtual() ? emu.clock().elapsed_nanoseconds() : emu.clock().monotonic_nanoseconds());
                recorder.finish_input(static_cast<uint8_t>(instruction_hook_continuation::skip_instruction), save_replay_state(emu));
                return instruction_hook_continuation::skip_instruction;
            });
            emu.on_fork = [&options, network_reporter, network_pcap](linux_emulator& child) {
                run_recording(child, options, process_trace_path(options.ttd_record, child.process.pid), network_reporter, network_pcap);
            };

            if (!options.ttd_checkpoint_interval && !emu.clock().is_virtual())
            {
                emu.start(static_cast<size_t>(options.ttd_max_instructions));
            }
            else
            {
                const auto end = options.ttd_max_instructions ? options.ttd_max_instructions : UINT64_MAX;
                const auto interval = options.ttd_checkpoint_interval ? options.ttd_checkpoint_interval : 1'000'000;
                while (!emu.process.exit_status && emu.get_executed_instructions() < end && !emu.clock().expired())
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
                    if (emu.process.exit_status || emu.stop_requested() || emu.clock().expired())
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
            emu.on_fork = {};
            emu.on_module_load.remove(module_callback);
            emu.on_module_unload.remove(unload_callback);
            emu.on_exec.remove(exec_callback);
            emu.memory.remove_memory_callback(allocate_callback);
            emu.memory.remove_memory_callback(protect_callback);
            emu.memory.remove_memory_callback(release_callback);
            const auto trace_end_ticks = emu.clock().ticks();
            const auto trace_elapsed_ticks = trace_end_ticks - trace_start_ticks;
            const auto clock_frequency = emu.clock().frequency();
            const auto trace_elapsed_ns = clock_frequency ? (trace_elapsed_ticks / clock_frequency) * 1'000'000'000 +
                                                                (trace_elapsed_ticks % clock_frequency) * 1'000'000'000 / clock_frequency
                                                          : 0;
            recorder.set_manifest("virtual_clock_end_ticks", std::to_string(trace_end_ticks));
            recorder.set_manifest("virtual_clock_elapsed_ns", std::to_string(trace_elapsed_ns));
            recorder.finish();
            std::printf("TTD recorded %" PRIu64 " instructions and %" PRIu64 " events to %s\n", recorder.position(), recorder.event_count(),
                        trace_path.string().c_str());
            std::printf("Process %u exit status: %d\n", emu.process.pid, emu.process.exit_status.value_or(-1));
        }

        void apply_replay_effect(linux_emulator& emu, const ttd::native_replay_effect& effect)
        {
            if (effect.size > SIZE_MAX)
            {
                throw std::runtime_error("Linux TTD replay effect exceeds host addressable size");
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
                auto detail = std::string{"Linux TTD replay could not apply recorded memory effect kind "} +
                              std::to_string(static_cast<uint8_t>(effect.kind)) + " at " + std::to_string(effect.address) + " with size " +
                              std::to_string(effect.size);
                if (const auto mapped = emu.memory.get_region_info(effect.address))
                {
                    detail += "; existing region starts at " + std::to_string(mapped->start) + " with size " +
                              std::to_string(mapped->length) + " and protection " +
                              std::to_string(static_cast<uint8_t>(mapped->permissions));
                }
                throw std::runtime_error(detail);
            }
        }

        void run_replay(linux_emulator& emu, const std::filesystem::path& trace_path)
        {
            ttd::trace recorded(trace_path);
            if (recorded.manifest_value("platform") != std::optional<std::string_view>{"linux"} ||
                recorded.manifest_value("architecture") != std::optional<std::string_view>{"x86_64"} ||
                recorded.manifest_value("replay") != std::optional<std::string_view>{"deterministic-v1"} ||
                recorded.manifest_value("input_fingerprint") != std::optional<std::string_view>{"native-x64-v2"})
            {
                throw std::runtime_error("TTD trace is not a deterministic Linux x86-64 native-x64-v2 recording");
            }

            const auto initial = recorded.checkpoint_for_step(recorded.start_position());
            utils::buffer_deserializer initial_state{*initial.state};
            emu.deserialize_ttd_checkpoint(initial_state);

            ttd::native_replayer replayer(
                recorded, {.position = [&emu] { return emu.get_executed_instructions(); },
                           .apply_effect = [&emu](const ttd::native_replay_effect& effect) { apply_replay_effect(emu, effect); },
                           .restore_state =
                               [&emu](const std::span<const std::byte> state) {
                                   utils::buffer_deserializer input_state{state};
                                   emu.deserialize_ttd_replay_state(input_state);
                                   if (input_state.get_remaining_size() != 0)
                                   {
                                       throw std::runtime_error("Linux TTD replay input has trailing state");
                                   }
                               }});
            emu.on_syscall = [&emu, &replayer](const uint64_t id, std::string_view) {
                return replayer.consume(ttd::native_replay_input_kind::syscall, id, input_fingerprint(emu, id));
            };
            [[maybe_unused]] const auto timestamp_hooks = ttd::hook_timestamp_inputs(emu.emu(), [&emu, &replayer](const bool rdtscp) {
                const auto call = static_cast<uint64_t>(rdtscp);
                return replayer.consume(ttd::native_replay_input_kind::timestamp_counter, call,
                                        ttd::native_input_hasher{emu.emu(), call}.value());
            });
            emu.on_fork = [](linux_emulator&) { throw std::runtime_error("Linux TTD replay executed an unrecorded fork"); };

            for (const auto& checkpoint : recorded.checkpoints())
            {
                const auto before = emu.get_executed_instructions();
                if (checkpoint.step < before)
                {
                    throw std::runtime_error("Linux TTD checkpoints are not monotonic");
                }
                emu.start(static_cast<size_t>(checkpoint.step - before));
                if (emu.get_executed_instructions() != checkpoint.step)
                {
                    throw std::runtime_error("Linux TTD replay stopped before checkpoint " + std::to_string(checkpoint.step));
                }
                const auto expected = recorded.checkpoint_for_step(checkpoint.step);
                if (save_checkpoint(emu) != *expected.state)
                {
                    throw std::runtime_error("Linux TTD replay state differs at checkpoint " + std::to_string(checkpoint.step));
                }
            }
            replayer.finish();
            if (emu.get_executed_instructions() != recorded.metadata().instruction_count)
            {
                throw std::runtime_error("Linux TTD replay instruction count differs from the recording");
            }
            emu.on_syscall = {};
            emu.on_fork = {};
            std::printf("TTD replay verified %" PRIu64 " instructions and %zu native inputs from %s\n",
                        recorded.metadata().instruction_count, replayer.consumed(), trace_path.string().c_str());
        }
    }

    int run_main(int argc, char** argv)
    {
        CLI::App app{"Sogen Linux Analyzer"};
        argv = app.ensure_utf8(argv);
        app.prefix_command();

        cli_options opts{};
        opts.envp = {"PATH=/usr/bin:/bin", "HOME=/root", "TERM=xterm"};
        std::vector<std::pair<std::string, std::string>> environment{};
        app.add_option("--root", opts.emulation_root, "Set emulation root directory");
        app.add_option("--guest-application", opts.guest_application,
                       "Path exposed to the emulated process when it differs from the host executable path");
        app.add_option("--uid", opts.uid, "Set the emulated real and effective user ID");
        app.add_option("--gid", opts.gid, "Set the emulated real and effective group ID");
        app.add_option("--env", environment, "Set an environment variable")->type_name("NAME VALUE")->allow_extra_args(false);
        app.add_flag("--verbose", opts.verbose, "Enable verbose logging");
        app.add_flag("-d,--gdb", opts.use_gdb, "Wait for GDB connection on 127.0.0.1:28960");
        app.add_flag("--break-start", opts.pause_before_start, "Pause before executing the first instruction");
        app.add_option("--ttd-record", opts.ttd_record, "Record a native Sogen TTD trace");
        app.add_option("--ttd-replay", opts.ttd_replay, "Deterministically replay a native Sogen TTD trace");
        app.add_option("--ttd-checkpoint-interval", opts.ttd_checkpoint_interval, "Instructions between TTD checkpoints");
        app.add_option("--ttd-max-instructions", opts.ttd_max_instructions, "Stop TTD recording after this many instructions");
        app.add_option("--virtual-clock-rate", opts.virtual_clock_rate, "Guest instructions per virtual second; zero uses host clocks");
        app.add_option("--ttd-max-virtual-seconds", opts.max_virtual_seconds, "Stop TTD recording at this virtual process-tree time");
        app.add_flag("--ttd-no-read-trace", opts.ttd_no_reads, "Do not record memory reads");
        app.add_flag("--ttd-no-write-trace", opts.ttd_no_writes, "Do not record memory writes");
        app.add_flag("--ttd-no-execute-trace", opts.ttd_no_execute, "Do not record instruction execution");
        app.add_option("--memory-dump-dir", opts.memory_dump_directory, "Write live memory-capture artifacts to this directory");
        app.add_option("--memory-dump-max-bytes", opts.memory_dump_max_bytes, "Maximum bytes in one allocation capture");
        app.add_option("--memory-dump-process-max-bytes", opts.memory_dump_process_max_bytes,
                       "Maximum bytes in one process-memory capture");
        app.add_option("--memory-dump-total-max-bytes", opts.memory_dump_total_max_bytes, "Maximum memory-capture bytes for one process");
        app.add_flag("--process-memory-dump", opts.process_memory_dump, "Capture mapped process memory at analysis end");
        std::string network_mode{network::to_string(opts.network_mode)};
        std::string dns_proxy{};
        app.add_option("--network", network_mode, "Guest network access: offline, egress-only, or live")
            ->check(CLI::IsMember({"offline", "egress", "live"}));
        app.add_option("--port-map", opts.port_mappings, "Map a guest loopback TCP port to a host port")
            ->type_name("GUEST HOST")
            ->allow_extra_args(false);
        app.add_option("--dns-proxy", dns_proxy, "Optional host DNS proxy address as IP:port");
        app.add_option("--network-report", opts.network_report, "Write structured native network events as JSONL");
        app.add_option("--network-pcap", opts.network_pcap, "Write synthetic guest socket frames as a raw-IP PCAP");

        CLI11_PARSE(app, argc, argv);
        opts.network_mode = network::parse_native_network_mode(network_mode);
        if (!dns_proxy.empty())
        {
            opts.dns_proxy = network::address::resolve_address(dns_proxy);
        }
        for (const auto& [name, value] : environment)
        {
            const auto prefix = name + "=";
            std::erase_if(opts.envp, [&prefix](const std::string& entry) { return entry.starts_with(prefix); });
            opts.envp.push_back(prefix + value);
        }
        const auto application = app.remaining();
        if (application.empty())
        {
            std::fprintf(stderr, "Error: No executable specified\n");
            std::fputs(app.help().c_str(), stderr);
            return 1;
        }
        opts.executable = application.front();
        opts.argv.assign(application.begin(), application.end());
        if (opts.guest_application.empty())
        {
            opts.guest_application = opts.executable.string();
        }
        opts.argv.front() = opts.guest_application;
        if (!std::filesystem::exists(opts.executable))
        {
            std::fprintf(stderr, "Error: Executable not found: %s\n", opts.executable.string().c_str());
            return 1;
        }
        if (opts.use_gdb && (!opts.ttd_record.empty() || !opts.ttd_replay.empty()))
        {
            std::fprintf(stderr, "Error: --gdb cannot be combined with TTD recording or replay\n");
            return 1;
        }
        if (!opts.ttd_record.empty() && !opts.ttd_replay.empty())
        {
            std::fprintf(stderr, "Error: --ttd-record and --ttd-replay cannot be combined\n");
            return 1;
        }
        if (!opts.ttd_record.empty() && !recorded_kinds(opts))
        {
            std::fprintf(stderr, "Error: TTD recording needs at least one access kind\n");
            return 1;
        }
        if (opts.ttd_record.empty() &&
            (!opts.network_report.empty() || !opts.network_pcap.empty() || !opts.memory_dump_directory.empty() || opts.process_memory_dump))
        {
            std::fprintf(stderr,
                         "Error: --network-report, --network-pcap, --memory-dump-dir and --process-memory-dump require --ttd-record\n");
            return 1;
        }
        if ((opts.virtual_clock_rate == 0) != (opts.max_virtual_seconds == 0))
        {
            std::fprintf(stderr, "Error: --virtual-clock-rate and --ttd-max-virtual-seconds must be used together\n");
            return 1;
        }

        try
        {
            auto create_backend = [] { return create_x86_64_emulator_from_environment(); };
            linux_emulator linux_emu(create_backend, opts.emulation_root);
            if (!opts.ttd_replay.empty())
            {
                // Replay restores the recorded clock from the initial checkpoint.
            }
            else if (opts.virtual_clock_rate)
            {
                linux_emu.configure_virtual_clock(opts.virtual_clock_rate, opts.max_virtual_seconds);
            }
            linux_emu.network.configure({.mode = opts.ttd_replay.empty() ? opts.network_mode : network::native_network_mode::offline,
                                         .dns_proxy = opts.ttd_replay.empty() ? opts.dns_proxy : std::nullopt});
            for (const auto& [guest_port, host_port] : opts.port_mappings)
            {
                linux_emu.port_mapper.map_port(guest_port, host_port);
            }
            linux_emu.process.uid = opts.uid;
            linux_emu.process.euid = opts.uid;
            linux_emu.process.gid = opts.gid;
            linux_emu.process.egid = opts.gid;
            linux_emu.load_application(opts.guest_application, opts.argv, opts.envp);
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
#if !defined(OS_EMSCRIPTEN)
            utils::interupt_handler interrupt_guard{[&] { linux_emu.stop(); }};
#endif

            if (opts.use_gdb)
            {
                const auto address = network::address{"127.0.0.1", 28960};
                printf("Waiting for GDB connection on %s...\n", address.to_string().c_str());

                linux_x64_gdb_stub_handler handler{linux_emu};
                gdb_stub::run_gdb_stub(address, handler);
            }
            else if (!opts.ttd_replay.empty())
            {
                run_replay(linux_emu, opts.ttd_replay);
            }
            else if (!opts.ttd_record.empty())
            {
                try
                {
                    const auto network_reporter = opts.network_report.empty()
                                                      ? std::shared_ptr<network::native_network_reporter>{}
                                                      : std::make_shared<network::native_network_reporter>(opts.network_report);
                    const auto network_pcap = opts.network_pcap.empty() ? std::shared_ptr<network::native_pcap_writer>{}
                                                                        : std::make_shared<network::native_pcap_writer>(opts.network_pcap);
                    run_recording(linux_emu, opts, opts.ttd_record, network_reporter, network_pcap);
                }
                catch (...)
                {
                    std::fprintf(stderr, "Emulation stopped at RIP 0x%" PRIx64 " on TID %u (%s)\n",
                                 linux_emu.emu().reg<uint64_t>(x86_register::rip), linux_emu.current_thread_id().value_or(0),
                                 linux_emu.last_stop_detail().c_str());
                    throw;
                }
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
            const auto stopped_without_exit = linux_emu.stop_requested() && !linux_emu.process.exit_status;
            std::printf("\n--- Emulation finished ---\n");
            std::printf("Exit status: %d\n", final_exit_status);
            std::printf("Instructions executed: %" PRIu64 "\n", linux_emu.get_executed_instructions());
            if (stopped_without_exit)
            {
                std::fprintf(stderr, "Emulation stopped before process exit at RIP 0x%" PRIx64 " on TID %u (reason=%u, %s)\n",
                             linux_emu.emu().reg<uint64_t>(x86_register::rip), linux_emu.current_thread_id().value_or(0),
                             static_cast<unsigned>(linux_emu.last_stop_reason()), linux_emu.last_stop_detail().c_str());
            }
            if (!opts.ttd_replay.empty())
            {
                return 0;
            }
            if (opts.ttd_record.empty())
            {
                return final_exit_status;
            }
            return stopped_without_exit ? 1 : 0;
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
