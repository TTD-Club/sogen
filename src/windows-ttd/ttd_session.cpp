#include "ttd_session.hpp"
#include "ttd_index_writer.hpp"
#include "emulator_state.hpp"
#include "ttd_build_info.hpp"

#include <address_utils.hpp>
#include <utils/finally.hpp>
#include <utils/string.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <exception>
#include <fstream>
#include <iomanip>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <thread>
#include <vector>

#define XXH_INLINE_ALL
#include <common/xxhash.h>

namespace sogen::ttd
{
    namespace
    {
        thread_local windows_emulator* active_recording_emulator{};
        thread_local recorder* active_recording{};

        std::string path_text(const std::filesystem::path& path)
        {
            const auto text = path.u8string();
            return {text.begin(), text.end()};
        }

        // XXH64 over each file's name, size, and full contents (about 0.1 s for the hives; replays compute it only
        // when asked or when they diverge). It detects changed files, not deliberate collisions.
        class file_fingerprint
        {
          public:
            file_fingerprint()
            {
                XXH64_reset(&this->state_, 0);
            }

            void add_file(const std::string_view name, const std::filesystem::path& file)
            {
                this->add(name.data(), name.size());
                std::error_code error{};
                const auto size = std::filesystem::file_size(file, error);
                std::ifstream stream(file, std::ios::binary);
                if (error || !stream)
                {
                    constexpr std::string_view missing = "missing";
                    this->add(missing.data(), missing.size());
                    return;
                }
                this->add(&size, sizeof(size));
                std::vector<char> buffer(read_size);
                while (stream)
                {
                    stream.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
                    this->add(buffer.data(), static_cast<size_t>(stream.gcount()));
                }
                if (!stream.eof())
                {
                    constexpr std::string_view unreadable = "unreadable";
                    this->add(unreadable.data(), unreadable.size());
                }
            }

            std::string text() const
            {
                std::ostringstream text;
                text << std::hex << std::setw(16) << std::setfill('0') << XXH64_digest(&this->state_);
                return text.str();
            }

          private:
            static constexpr size_t read_size = 1024 * 1024;
            XXH64_state_t state_{};

            // Not inlined: GCC 13 then reports out-of-bounds accesses inside XXH64_update for small objects passed here.
#if defined(__GNUC__) && !defined(__clang__)
            __attribute__((noinline))
#endif
            void add(const void* data, const size_t size)
            {
                XXH64_update(&this->state_, data, size);
            }
        };

        // The fingerprint of the hive files the emulator's registry comes from: noted in its identity once known (see
        // use_recorded_registry; recorded hives are named by the recording's fingerprint and id), computed otherwise.
        std::string registry_fingerprint(const windows_emulator& win_emu)
        {
            if (const auto& identity = win_emu.registry.get_hive_identity(); !identity.empty())
            {
                return identity.substr(0, identity.find('/'));
            }
            return ttd::registry_fingerprint(win_emu.registry.get_hive_path());
        }

        recorded_hives to_registry_hives(const std::vector<recorded_hive_file>& files)
        {
            recorded_hives hives{};
            for (const auto& file : files)
            {
                auto& hive = hives[file.name];
                hive.size = file.size;
                for (const auto& [offset, bytes] : file.ranges)
                {
                    hive.contents.emplace(offset, bytes);
                }
            }
            return hives;
        }

        // The DLLs every process loads, from the emulation root or, in host mode, the host.
        constexpr std::array<const char*, 3> system_dlls{"ntdll.dll", "kernel32.dll", "kernelbase.dll"};

        std::string system_dll_fingerprint(const file_system& file_sys, const windows_path& system_root)
        {
            if (system_root.is_relative())
            {
                return {};
            }
            // Each file through the file system, which finds it ignoring case on case-sensitive hosts.
            file_fingerprint fingerprint{};
            for (const auto* dll : system_dlls)
            {
                fingerprint.add_file(
                    dll, file_sys.translate(system_root / windows_path{"System32"} / windows_path{dll}).value_or(std::filesystem::path{}));
            }
            return fingerprint.text();
        }

        std::string system_dll_fingerprint(const windows_emulator& win_emu)
        {
            return system_dll_fingerprint(win_emu.file_sys, win_emu.version.get_system_root());
        }

        std::string command_line(windows_emulator& win_emu)
        {
            const auto parameters = win_emu.process.process_params64.read();
            return u16_to_u8(read_unicode_string(win_emu.emu(), parameters.CommandLine));
        }

        std::string windows_version(const windows_emulator& win_emu)
        {
            const auto& version = win_emu.version;
            return std::to_string(version.get_major_version()) + "." + std::to_string(version.get_minor_version()) + "." +
                   std::to_string(version.get_windows_build_number()) + "." + std::to_string(version.get_windows_update_build_revision());
        }

        void append_fake_environment(manifest_entries& manifest, const fake_environment_config& environment)
        {
            manifest.emplace_back("environment_processors", std::to_string(environment.number_of_processors));
            manifest.emplace_back("environment_product_type", std::to_string(environment.nt_product_type));
            manifest.emplace_back("environment_physical_pages", std::to_string(environment.physical_page_count));
            manifest.emplace_back("environment_volume_sector_bytes", std::to_string(environment.volume_bytes_per_sector));
            manifest.emplace_back("environment_volume_sectors_per_unit", std::to_string(environment.volume_sectors_per_allocation_unit));
            manifest.emplace_back("environment_volume_total_units", std::to_string(environment.volume_total_allocation_units));
            manifest.emplace_back("environment_volume_free_units", std::to_string(environment.volume_available_allocation_units));
            manifest.emplace_back("environment_process_count", std::to_string(environment.minimum_process_count));
        }

        template <typename T>
        void read_manifest_integer(const trace& recorded, const std::string_view key, T& value)
        {
            const auto text = recorded.manifest_value(key);
            if (!text)
            {
                return;
            }
            T parsed{};
            const auto [end, error] = std::from_chars(text->data(), text->data() + text->size(), parsed);
            if (error != std::errc{} || end != text->data() + text->size())
            {
                throw std::runtime_error("TTD trace has invalid " + std::string(key));
            }
            value = parsed;
        }

        void use_recorded_fake_environment(windows_emulator& win_emu, const trace& recorded)
        {
            auto environment = win_emu.fake_env;
            read_manifest_integer(recorded, "environment_processors", environment.number_of_processors);
            auto product_type = uint32_t{environment.nt_product_type};
            read_manifest_integer(recorded, "environment_product_type", product_type);
            if (product_type > std::numeric_limits<uint8_t>::max())
            {
                throw std::runtime_error("TTD trace has invalid environment_product_type");
            }
            environment.nt_product_type = static_cast<uint8_t>(product_type);
            read_manifest_integer(recorded, "environment_physical_pages", environment.physical_page_count);
            read_manifest_integer(recorded, "environment_volume_sector_bytes", environment.volume_bytes_per_sector);
            read_manifest_integer(recorded, "environment_volume_sectors_per_unit", environment.volume_sectors_per_allocation_unit);
            read_manifest_integer(recorded, "environment_volume_total_units", environment.volume_total_allocation_units);
            read_manifest_integer(recorded, "environment_volume_free_units", environment.volume_available_allocation_units);
            read_manifest_integer(recorded, "environment_process_count", environment.minimum_process_count);
            win_emu.set_fake_environment(environment);
        }

        uint64_t checkpoint_interval_of(const record_settings& settings)
        {
            return settings.checkpoint_interval.value_or(settings.mode == recording_mode::light ? 5'000'000 : 500'000);
        }

        manifest_entries recording_manifest(windows_emulator& win_emu, const record_settings& settings)
        {
            win_emu.setup_process_if_necessary();
            const auto* executable = win_emu.mod_manager.executable;
            manifest_entries manifest{
                {"build", build_commit},
                {"backend", win_emu.emu().get_name()},
                {"cpuid", std::string(cpuid_scheme)},
                {"ui", dynamic_cast<const recordable_ui_backend*>(&win_emu.ui()) ? "recorded" : "headless"},
                {"emulation_root", path_text(win_emu.emulation_root)},
                {"registry", registry_fingerprint(win_emu)},
                {"system_dlls", system_dll_fingerprint(win_emu)},
                {"windows_version", windows_version(win_emu)},
                {"executable", executable ? path_text(executable->path) : std::string()},
                {"command_line", command_line(win_emu)},
                {"checkpoint_interval", std::to_string(checkpoint_interval_of(settings))},
                {"network_events", "native-network-v1"},
            };
            append_fake_environment(manifest, win_emu.fake_env);
            manifest.insert(manifest.end(), settings.manifest.begin(), settings.manifest.end());
            return manifest;
        }

        std::string difference_suffix(const std::vector<std::string>& differences)
        {
            std::string suffix{};
            for (const auto& difference : differences)
            {
                suffix += "; " + difference;
            }
            return suffix;
        }
    }

    void record_network_event(windows_emulator& win_emu, const network::native_network_event& event)
    {
        if (active_recording_emulator != &win_emu || active_recording == nullptr)
        {
            return;
        }
        active_recording->add_network_event({
            .process_id = win_emu.process.process_id,
            .socket_id = event.socket_id ^ (static_cast<uint64_t>(win_emu.process.process_id) << 32U),
            .action = event.action,
            .protocol = event.protocol,
            .local_address = event.local_address,
            .remote_address = event.remote_address,
            .hostname = event.hostname,
            .byte_count = event.byte_count,
            .error = event.error,
            .blocked = event.blocked,
            .payload = {event.payload.begin(), event.payload.end()},
        });
    }

    void prepare_emulator(windows_emulator& win_emu, const trace& recorded)
    {
        const auto backend = win_emu.emu().get_name();
        if (const auto recorded_backend = recorded.manifest_value("backend"); recorded_backend && *recorded_backend != backend)
        {
            throw std::runtime_error("TTD trace was recorded with the " + std::string(*recorded_backend) + " backend, not " + backend);
        }
        if (const auto cpuid = recorded.manifest_value("cpuid"); cpuid && *cpuid != cpuid_scheme)
        {
            throw std::runtime_error("TTD trace was recorded with CPUID results " + std::string(*cpuid) + "; this build reports " +
                                     std::string(cpuid_scheme));
        }
        if (const auto rate = recorded.manifest_value("virtual_clock_rate");
            rate && *rate != std::to_string(win_emu.virtual_time_frequency()))
        {
            throw std::runtime_error("TTD trace was recorded with a virtual clock rate of " + std::string(*rate) + "; this emulator uses " +
                                     std::to_string(win_emu.virtual_time_frequency()));
        }
        use_recorded_fake_environment(win_emu, recorded);
        use_recorded_registry(win_emu, recorded);
        use_recorded_network(win_emu, recorded);
        use_recorded_processes(win_emu, recorded);
    }

    std::string registry_fingerprint(const std::filesystem::path& hive_directory)
    {
        if (hive_directory.empty())
        {
            return {};
        }
        file_fingerprint fingerprint{};
        for (const auto* hive : {"SYSTEM", "SECURITY", "SAM", "SOFTWARE", "HARDWARE", "NTUSER.DAT"})
        {
            fingerprint.add_file(hive, hive_directory / hive);
        }
        return fingerprint.text();
    }

    std::string system_dll_fingerprint(const std::filesystem::path& system32)
    {
        file_fingerprint fingerprint{};
        for (const auto* dll : system_dlls)
        {
            fingerprint.add_file(dll, system32 / dll);
        }
        return fingerprint.text();
    }

    void use_recorded_registry(windows_emulator& win_emu, const trace& recorded)
    {
        if (!recorded.has_registry_hives())
        {
            return;
        }
        auto& registry = win_emu.registry;
        const std::string fingerprint(recorded.manifest_value("registry").value_or(""));
        const auto identity = fingerprint + "/" + recorded.id();
        if (registry.get_hive_identity() == identity)
        {
            return;
        }
        // The recording's own hive files answer as the recorded parts do, and also beyond them, as a fork may need. A fork
        // hands on the recorded parts with what it read, so that its own replays (also those that set up the process
        // again) need no files either.
        const auto own_files =
            !fingerprint.empty() && !registry.get_hive_path().empty() && ttd::registry_fingerprint(registry.get_hive_path()) == fingerprint;
        registry.use_recorded_hives(to_registry_hives(recorded.registry_hives()), identity, own_files);
    }

    void use_recorded_network(windows_emulator& win_emu, const trace& recorded)
    {
        auto tap = install_network_tap(win_emu);
        if (const auto& inputs = recorded.recorded_network())
        {
            tap.start_replay(inputs);
        }
        else
        {
            tap.go_live();
        }
    }

    void use_recorded_processes(windows_emulator& win_emu, const trace& recorded)
    {
        const auto& inputs = recorded.recorded_processes();
        if (inputs && inputs->managed)
        {
            replay_processes(win_emu, inputs);
        }
        else
        {
            win_emu.intercept_processes({});
        }
    }

    namespace
    {
        using environment = std::array<std::pair<std::string_view, std::string>, 4>;

        std::vector<std::string> differences_from(const trace& recorded, const environment& replayed)
        {
            std::vector<std::string> differences{};
            for (const auto& [key, value] : replayed)
            {
                if (const auto recorded_value = recorded.manifest_value(key); recorded_value && *recorded_value != value)
                {
                    differences.push_back(std::string(key) + " differs: recorded \"" + std::string(*recorded_value) + "\", replay \"" +
                                          value + "\"");
                }
            }
            return differences;
        }
    }

    std::vector<std::string> manifest_differences(const windows_emulator& win_emu, const trace& recorded)
    {
        return differences_from(recorded, {{
                                              {"emulation_root", path_text(win_emu.emulation_root)},
                                              {"registry", registry_fingerprint(win_emu)},
                                              {"system_dlls", system_dll_fingerprint(win_emu)},
                                              {"build", std::string(build_commit)},
                                          }});
    }

    std::optional<PEMachineType> recorded_application_machine(const trace& recorded)
    {
        // The manifest names the application's host file, the modules their guest paths.
        const auto file_name = [](const std::string_view path) { return path.substr(path.find_last_of("/\\") + 1); };
        const auto application = file_name(recorded.manifest_value("executable").value_or(""));
        const auto modules = recorded.modules();
        const auto module = std::ranges::find_if(
            modules, [&](const module_entry& entry) { return utils::string::equals_ignore_case(file_name(entry.path), application); });
        if (module == modules.end() || module->machine == 0)
        {
            return std::nullopt;
        }
        return static_cast<PEMachineType>(module->machine);
    }

    std::vector<std::string> environment_differences(const trace& recorded, const emulator_settings& settings)
    {
        // As windows_emulator sets up its emulation root, hives, and file system.
        const auto root = settings.emulation_root.empty() ? settings.emulation_root : std::filesystem::absolute(settings.emulation_root);
        std::filesystem::path hive_directory{};
        if (settings.load_registry)
        {
            hive_directory = root.empty() ? std::filesystem::absolute(settings.registry_directory) : root / "registry";
        }
        file_system file_sys(root.empty() ? root : root / "filesys", settings.root_mode);
        for (const auto& mount : settings.mounts)
        {
            file_sys.map(mount.guest_path, mount.host_path, mount.mode);
        }

        // A trace that carries its hives replays with them (use_recorded_registry), whatever the settings give.
        const auto carries_hives = recorded.has_registry_hives();
        const auto registry_value =
            carries_hives ? std::string(recorded.manifest_value("registry").value_or("")) : registry_fingerprint(hive_directory);

        // The system root is what the hives name; without readable hives, the emulator would not start either.
        windows_path system_root{};
        if (carries_hives || !hive_directory.empty())
        {
            try
            {
                registry_manager registry{};
                if (carries_hives)
                {
                    registry.use_recorded_hives(to_registry_hives(recorded.registry_hives()), {});
                }
                else
                {
                    registry = registry_manager(hive_directory);
                }
                logger quiet{};
                quiet.set_silent(true);
                windows_version_manager version{};
                version.load_from_registry(registry, quiet);
                system_root = version.get_system_root();
            }
            catch (const std::exception&)
            {
            }
        }

        return differences_from(recorded, {{
                                              {"emulation_root", path_text(root)},
                                              {"registry", registry_value},
                                              {"system_dlls", system_dll_fingerprint(file_sys, system_root)},
                                              {"build", std::string(build_commit)},
                                          }});
    }

    std::optional<cpuid_result> cpuid_override(const uint32_t leaf, const bool hide_rdrand)
    {
        switch (leaf)
        {
        case 1: {
            // SSE4.x and AVX are hidden; see https://github.com/momo5502/sogen/issues/560
            constexpr uint32_t rdrand_feature = 1U << 30;
            constexpr uint32_t features = 0xEFE2F38F;
            return cpuid_result{
                .eax = 0x000906EA, .ebx = 0x00100800, .ecx = hide_rdrand ? features & ~rdrand_feature : features, .edx = 0xBFEBFBFF};
        }
        case 0x40000000:
            // Microsoft Hv vendor string
            return cpuid_result{.eax = 0x40000003, .ebx = 0x7263694d, .ecx = 0x666f736f, .edx = 0x76482074};
        case 0x40000003:
            return cpuid_result{.eax = 0, .ebx = 1, .ecx = 0, .edx = 0};
        default:
            return std::nullopt;
        }
    }

    void install_cpuid_overrides(windows_emulator& win_emu)
    {
        win_emu.x64_emu().hook_instruction(x86_hookable_instructions::cpuid, [&win_emu](cpu_interface& cpu, uint64_t) {
            return win_emu.dispatch_on_cpu(cpu, [&] {
                auto& emu = win_emu.active_x64_cpu();
                const auto result = cpuid_override(emu.reg<uint32_t>(x86_register::eax), true);
                if (!result)
                {
                    return instruction_hook_continuation::run_instruction;
                }
                emu.reg<uint32_t>(x86_register::eax, result->eax);
                emu.reg<uint32_t>(x86_register::ebx, result->ebx);
                emu.reg<uint32_t>(x86_register::ecx, result->ecx);
                emu.reg<uint32_t>(x86_register::edx, result->edx);
                return instruction_hook_continuation::skip_instruction;
            });
        });
    }

    void require_deterministic(const windows_emulator& win_emu)
    {
        if (win_emu.vcpu_count() != 1)
        {
            throw std::runtime_error("TTD requires one vCPU");
        }
        if (!win_emu.uses_instruction_precision())
        {
            throw std::runtime_error("TTD requires instruction precision");
        }
        if (!win_emu.uses_relative_time())
        {
            throw std::runtime_error("TTD requires the relative clock (reproducible mode)");
        }
        if (!dynamic_cast<const null_ui_backend*>(&win_emu.ui()) && !dynamic_cast<const recordable_ui_backend*>(&win_emu.ui()))
        {
            throw std::runtime_error("TTD requires a recordable or headless UI: live window input (focus, mouse, keys) must be "
                                     "recorded to be replayed (use ttd.create_emulator)");
        }
    }

    void record(windows_emulator& win_emu, const record_settings& settings, const std::function<bool()>& interrupted)
    {
        require_deterministic(win_emu);
        if (settings.mode == recording_mode::light && settings.access_mask != all_access_kinds)
        {
            throw std::invalid_argument("Light TTD recordings cannot leave out access kinds");
        }
        const auto checkpoint_interval = checkpoint_interval_of(settings);
        const auto start_ticks = win_emu.virtual_time_ticks();
        const auto end_ticks = settings.virtual_deadline_ticks.value_or(UINT64_MAX);
        const auto stop_requested = [&] {
            return (interrupted && interrupted()) ||
                   (settings.virtual_deadline_ticks.has_value() && win_emu.virtual_time_ticks() >= end_ticks);
        };
        win_emu.set_virtual_time_limit(settings.virtual_deadline_ticks.value_or(0));
        const auto time_limit_guard = utils::finally([&] { win_emu.set_virtual_time_limit(0); });
        win_emu.settle_initial_debugger_state();
        recorder trace_recorder(win_emu, settings.path, settings.access_mask, recording_manifest(win_emu, settings), nullptr,
                                settings.mode);
        auto* previous_emulator = active_recording_emulator;
        auto* previous_recorder = active_recording;
        active_recording_emulator = &win_emu;
        active_recording = &trace_recorder;
        const auto active_recording_guard = utils::finally([&] {
            active_recording_emulator = previous_emulator;
            active_recording = previous_recorder;
        });
        if (!checkpoint_interval && !settings.virtual_deadline_ticks.has_value())
        {
            win_emu.start(static_cast<size_t>(settings.max_instructions));
        }
        else
        {
            const auto start = win_emu.get_executed_instructions();
            const auto end = settings.max_instructions ? start + std::min(settings.max_instructions, UINT64_MAX - start) : UINT64_MAX;
            const auto interval = checkpoint_interval ? checkpoint_interval : 1'000'000;
            while (!win_emu.process.exit_status && !stop_requested())
            {
                const auto before = win_emu.get_executed_instructions();
                if (before >= end)
                {
                    break;
                }
                auto budget = std::min(interval, end - before);
                if (settings.virtual_deadline_ticks.has_value())
                {
                    budget = std::min(budget, end_ticks - win_emu.virtual_time_ticks());
                }
                if (!budget)
                {
                    break;
                }
                win_emu.start(static_cast<size_t>(budget));
                if (win_emu.process.exit_status || stop_requested() || win_emu.get_executed_instructions() - before < budget)
                {
                    break;
                }
                if (checkpoint_interval && win_emu.get_executed_instructions() < end)
                {
                    trace_recorder.checkpoint();
                }
            }
        }
        const auto local_end_ticks = win_emu.virtual_time_ticks();
        const auto global_end_ticks =
            settings.virtual_clock_origin_ticks + std::min(local_end_ticks, UINT64_MAX - settings.virtual_clock_origin_ticks);
        trace_recorder.set_manifest("virtual_clock_end_ticks", std::to_string(global_end_ticks));
        const auto elapsed_ticks = local_end_ticks - start_ticks;
        const auto frequency = win_emu.virtual_time_frequency();
        trace_recorder.set_manifest("virtual_clock_rate", std::to_string(frequency));
        trace_recorder.set_manifest(
            "virtual_clock_elapsed_ns",
            std::to_string(frequency ? (elapsed_ticks / frequency) * 1'000'000'000 + (elapsed_ticks % frequency) * 1'000'000'000 / frequency
                                     : 0));
        trace_recorder.finish();
    }

    std::unique_ptr<recorded_files> use_recorded_files(windows_emulator& win_emu, trace& recorded, const bool strict)
    {
        return strict ? nullptr : std::make_unique<recorded_files>(win_emu, recorded);
    }

    namespace
    {
        // Gives the emulator the state of the checkpoint a replay to `position` starts from, which it returns if the trace
        // stores it by page.
        std::shared_ptr<const checkpoint_pages> restore_checkpoint(windows_emulator& win_emu, trace& recorded, const uint64_t position)
        {
            auto checkpoint = recorded.checkpoint_pages_for_step(position);
            if (checkpoint)
            {
                keyframes(recorded).restore_checkpoint(win_emu, *checkpoint);
            }
            else
            {
                snapshot::load_emulator_state(win_emu, *recorded.checkpoint_for_step(position).state);
            }
            return checkpoint;
        }

        // Runs the emulator to `position` with one start() per checkpoint interval, as the recording ran: window input
        // is pumped at each boundary. Also stops at `keyframe_stops` (sorted) and calls `at_keyframe` there. Returns
        // whether it got there. With `control`, it also stops at every keyframe_interval to check it and report
        // progress; the replay does not depend on where start() calls end (keyframe stops split them the same way).
        bool run_intervals(windows_emulator& win_emu, trace& recorded, const uint64_t position,
                           const std::span<const uint64_t> keyframe_stops = {}, const std::function<void()>& at_keyframe = {},
                           const operation_control& control = {})
        {
            const auto run_to = [&](const uint64_t target) {
                const auto before = win_emu.get_executed_instructions();
                if (target > before)
                {
                    win_emu.start(static_cast<size_t>(target - before));
                }
                return win_emu.get_executed_instructions() == target;
            };

            const auto from = win_emu.get_executed_instructions();
            const auto controlled = control.interrupted || control.progress;
            const auto report = [&] { control.report(win_emu.get_executed_instructions() - from, position > from ? position - from : 0); };
            std::vector<uint64_t> stops{};
            for (const auto& checkpoint : recorded.checkpoints())
            {
                stops.push_back(checkpoint.step);
            }
            stops.insert(stops.end(), keyframe_stops.begin(), keyframe_stops.end());
            if (controlled)
            {
                for (auto stop = (from / keyframe_interval + 1) * keyframe_interval; stop < position; stop += keyframe_interval)
                {
                    stops.push_back(stop);
                }
                report();
            }
            std::erase_if(stops, [&](const uint64_t stop) { return stop <= from || stop >= position; });
            std::ranges::sort(stops);
            stops.erase(std::ranges::unique(stops).begin(), stops.end());

            for (const auto stop : stops)
            {
                if (!run_to(stop))
                {
                    return false;
                }
                if (std::ranges::binary_search(keyframe_stops, stop))
                {
                    at_keyframe();
                }
                if (controlled)
                {
                    report();
                }
            }
            return run_to(position);
        }

        // Where a replay from `from` to `position` keeps keyframes: with `every_interval`, at every checkpoint and
        // keyframe_interval on the way (to prepare a trace); otherwise only at the last keyframe_interval before
        // `position`, so that moving back from there is cheap while a single seek stays about as fast as without.
        std::vector<uint64_t> keyframe_stops(const trace& recorded, const uint64_t from, const uint64_t position, const bool every_interval)
        {
            std::vector<uint64_t> stops{};
            if (!every_interval)
            {
                if (const auto last = (position - 1) / keyframe_interval * keyframe_interval; position && last > from)
                {
                    stops.push_back(last);
                }
                return stops;
            }
            for (auto stop = (from / keyframe_interval + 1) * keyframe_interval; stop < position; stop += keyframe_interval)
            {
                stops.push_back(stop);
            }
            for (const auto& checkpoint : recorded.checkpoints())
            {
                if (checkpoint.step > from && checkpoint.step < position)
                {
                    stops.push_back(checkpoint.step);
                }
            }
            std::ranges::sort(stops);
            stops.erase(std::ranges::unique(stops).begin(), stops.end());
            return stops;
        }

        // Replays from `from`, where the emulator holds the recorded state, to `position`. With `keyframes`, keeps states
        // on the way (see keyframe_stops) and finally notes what the emulator holds (keyframe_store::note_state);
        // `exact_start` tells that the state at `from` was reached without substituting inputs, and `checkpoint` is the
        // state at `from` if it was just restored from the trace.
        seek_result replay_range(windows_emulator& win_emu, trace& recorded, const uint64_t from, const uint64_t position,
                                 const bool strict, const bool from_checkpoint, std::shared_ptr<const checkpoint_pages> checkpoint = {},
                                 keyframe_store* keyframes = nullptr, const bool exact_start = true, const bool every_interval = false,
                                 const operation_control& control = {}, const recorded_files* files = nullptr)
        {
            try
            {
                replay_verifier verifier(win_emu, recorded, from, strict, files);
                const auto clock = [&verifier] { return verifier.position(); };
                std::optional<ui_replay> ui{};
                if (from_checkpoint)
                {
                    ui.emplace(win_emu, recorded.ui_inputs(), recorded.checkpoint_index(from), clock);
                }
                else
                {
                    ui.emplace(win_emu, recorded.ui_inputs(), clock);
                }
                // Keyframes captured on the way read only the memory the replay changed since the previous one.
                std::vector<uint64_t> written_pages{};
                std::vector<std::pair<uint64_t, uint64_t>> remapped{};
                memory_changes before_baseline{};
                auto baseline = from;
                const auto incremental = keyframes && verifier.observes_all_writes();
                if (incremental)
                {
                    verifier.observe_writes([&](const uint64_t address, const size_t size) {
                        for (auto page = page_align_down(address); page < address + size; page += 0x1000)
                        {
                            if (written_pages.empty() || written_pages.back() != page)
                            {
                                written_pages.push_back(page);
                            }
                        }
                    });
                    win_emu.memory.set_mapping_change_callback(
                        [&](const uint64_t address, const uint64_t size) { remapped.emplace_back(address, size); });
                }
                const auto stop_tracking = utils::finally([&] {
                    if (incremental)
                    {
                        win_emu.memory.set_mapping_change_callback({});
                    }
                });
                const auto sort_written_pages = [&] {
                    std::ranges::sort(written_pages);
                    written_pages.erase(std::ranges::unique(written_pages).begin(), written_pages.end());
                };
                const auto changes_since_checkpoint = [&] {
                    before_baseline.written_pages.insert(before_baseline.written_pages.end(), written_pages.begin(), written_pages.end());
                    before_baseline.remapped.insert(before_baseline.remapped.end(), remapped.begin(), remapped.end());
                    return std::move(before_baseline);
                };
                const auto at_stop = [&] {
                    if (verifier.diverged())
                    {
                        return;
                    }
                    const auto exact = exact_start && !verifier.substituted_inputs();
                    if (incremental)
                    {
                        sort_written_pages();
                        keyframes->capture(win_emu, exact, baseline, written_pages, remapped);
                    }
                    else
                    {
                        keyframes->capture(win_emu, exact);
                    }
                    if (checkpoint)
                    {
                        before_baseline = changes_since_checkpoint();
                    }
                    baseline = win_emu.get_executed_instructions();
                    written_pages.clear();
                    remapped.clear();
                };

                const auto stops = keyframes ? keyframe_stops(recorded, from, position, every_interval) : std::vector<uint64_t>{};
                run_intervals(win_emu, recorded, position, stops, at_stop, control);
                verifier.finish();
                if (const auto reached = win_emu.get_executed_instructions(); reached != position)
                {
                    std::ostringstream message;
                    message << "TTD replay reached position " << std::hex << reached << " instead of " << position;
                    throw divergence_error(message.str());
                }
                if (incremental)
                {
                    sort_written_pages();
                    replayed_checkpoint replayed{};
                    if (checkpoint)
                    {
                        replayed = {.pages = std::move(checkpoint), .changes = changes_since_checkpoint()};
                    }
                    keyframes->note_state(win_emu, baseline, {.written_pages = std::move(written_pages), .remapped = std::move(remapped)},
                                          std::move(replayed));
                }
                return {
                    .checkpoint = from, .verified_events = verifier.verified_events(), .substituted_inputs = verifier.substituted_inputs()};
            }
            catch (const divergence_error& e)
            {
                throw divergence_error(e.what() + difference_suffix(manifest_differences(win_emu, recorded)));
            }
        }
    }

    namespace
    {
        // Runs `work` on `workers` threads, which together replay `total` instructions. For each replay it makes, `work`
        // takes a control, which adds the replay's progress to that of the others and passes on a cancellation. Only the
        // calling thread calls `control`.
        void replay_in_parallel(const size_t workers, const uint64_t total, const operation_control& control,
                                const std::function<void(size_t worker, const std::function<operation_control()>& next_control)>& work)
        {
            std::vector<std::exception_ptr> failures(workers);
            std::vector<std::thread> threads{};
            threads.reserve(workers);
            std::atomic<uint64_t> replayed{};
            std::atomic<bool> cancelled{};
            std::atomic<bool> failed{};
            std::atomic<size_t> finished{};
            const auto next_control = [&] {
                return operation_control{
                    .interrupted = [&] { return cancelled || failed; },
                    .progress =
                        [&, reported = uint64_t{}](const uint64_t done, uint64_t) mutable {
                            replayed += done - reported;
                            reported = done;
                        },
                };
            };
            for (size_t worker = 0; worker < workers; ++worker)
            {
                threads.emplace_back([&, worker] {
                    try
                    {
                        work(worker, next_control);
                    }
                    catch (const operation_cancelled&)
                    {
                        // By the calling thread, or because another worker failed.
                    }
                    catch (...)
                    {
                        failures[worker] = std::current_exception();
                        failed = true;
                    }
                    ++finished;
                });
            }
            while ((control.interrupted || control.progress) && finished < workers)
            {
                if (!cancelled)
                {
                    try
                    {
                        control.report(replayed, total);
                    }
                    catch (const operation_cancelled&)
                    {
                        cancelled = true;
                    }
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
            for (auto& thread : threads)
            {
                thread.join();
            }
            if (cancelled)
            {
                throw operation_cancelled();
            }
            for (const auto& failure : failures)
            {
                if (failure)
                {
                    std::rethrow_exception(failure);
                }
            }
            control.report(total, total);
        }
    }

    seek_result seek(windows_emulator& win_emu, trace& recorded, const uint64_t position, const bool strict,
                     const operation_control& control)
    {
        require_deterministic(win_emu);
        prepare_emulator(win_emu, recorded);
        const auto files = use_recorded_files(win_emu, recorded, strict);
        auto& store = keyframes(recorded);
        const auto checkpoint_step = recorded.checkpoint_step_for(position);
        auto from = checkpoint_step;
        auto exact = true;
        std::shared_ptr<const checkpoint_pages> checkpoint{};
        std::optional<event_read_ahead> read_ahead{};
        // A strict seek must check every input from the checkpoint on, so it starts only from exact keyframes.
        if (const auto keyframe = store.restore_latest(win_emu, checkpoint_step, position, strict))
        {
            std::tie(from, exact) = *keyframe;
            read_ahead.emplace(recorded, from, position);
        }
        else
        {
            read_ahead.emplace(recorded, from, position);
            checkpoint = restore_checkpoint(win_emu, recorded, position);
        }
        return replay_range(win_emu, recorded, from, position, strict, from == checkpoint_step, std::move(checkpoint), &store, exact, false,
                            control, files.get());
    }

    void prepare_keyframes(trace& recorded, const std::span<windows_emulator* const> emulators, const operation_control& control)
    {
        for (auto* emulator : emulators)
        {
            require_deterministic(*emulator);
            prepare_emulator(*emulator, recorded);
        }

        const auto end = recorded.metadata().instruction_count;
        std::vector<uint64_t> starts{recorded.start_position()};
        for (const auto& checkpoint : recorded.checkpoints())
        {
            if (checkpoint.step > starts.back() && checkpoint.step < end)
            {
                starts.push_back(checkpoint.step);
            }
        }

        // Each emulator replays a contiguous run of checkpoint intervals, so it decodes one checkpoint and then keeps
        // going forward. Every emulator needs its own reader: a trace is not safe to use from several threads.
        const auto workers = std::min(emulators.size(), starts.size());
        replay_in_parallel(workers, end - recorded.start_position(), control,
                           [&](const size_t worker, const std::function<operation_control()>& next_control) {
                               const auto first = starts[worker * starts.size() / workers];
                               const auto next = (worker + 1) * starts.size() / workers;
                               const auto last = next < starts.size() ? starts[next] : end;
                               auto& emulator = *emulators[worker];
                               trace reader(recorded.path());
                               share_keyframes(reader, recorded);
                               const recorded_files files(emulator, reader);
                               restore_checkpoint(emulator, reader, first);
                               auto& store = keyframes(reader);
                               store.capture(emulator, true);
                               replay_range(emulator, reader, first, last, false, true, {}, &store, true, true, next_control(), &files);
                           });
    }

    seek_result run_to(windows_emulator& win_emu, trace& recorded, const uint64_t position, const bool strict,
                       const operation_control& control)
    {
        require_deterministic(win_emu);
        prepare_emulator(win_emu, recorded);
        const auto from = win_emu.get_executed_instructions();
        if (from < recorded.start_position() || from > recorded.metadata().instruction_count)
        {
            throw std::out_of_range("The emulator is not at a position of the TTD trace");
        }
        if (position < from)
        {
            throw std::out_of_range("TTD run_to cannot move backwards; seek instead");
        }
        if (position > recorded.metadata().instruction_count)
        {
            throw std::out_of_range("TTD position is beyond end of trace");
        }
        const event_read_ahead read_ahead(recorded, from, position);
        const auto files = use_recorded_files(win_emu, recorded, strict);
        return replay_range(win_emu, recorded, from, position, strict, false, {}, nullptr, true, false, control, files.get());
    }

    namespace
    {
        enum class state_comparison : uint8_t
        {
            complete,
            // Registers, memory and section contents. Open files and other host objects, which the events do not show, can
            // differ when an interval is replayed long after the recording.
            guest,
        };

        bool has_recorded_state(const windows_emulator& win_emu, const std::span<const std::byte> expected,
                                const state_comparison comparison)
        {
            windows_emulator::state_layout layout{};
            const auto state = snapshot::create_emulator_state(win_emu, expected.size(), {}, layout);
            if (comparison == state_comparison::complete)
            {
                return std::ranges::equal(state, expected);
            }
            const auto observed = std::span(state);
            const auto memory_end = layout.memory_contents.second;
            const auto section_size = observed.size() - layout.section_views;
            return expected.size() >= memory_end + section_size &&
                   std::ranges::equal(observed.first(memory_end), expected.first(memory_end)) &&
                   std::ranges::equal(observed.last(section_size), expected.last(section_size));
        }

        // Replays from the checkpoint at `from` to `position` beside the recorder that `create_recorder` makes, which
        // gets a checkpoint at each of `checkpoints`. The file at `path`, which it writes, is removed if that fails.
        seek_result record_replay(windows_emulator& win_emu, trace& recorded, const uint64_t from, const uint64_t position,
                                  const std::filesystem::path& path, const std::span<const uint64_t> checkpoints,
                                  const state_comparison comparison, const std::function<std::unique_ptr<recorder>()>& create_recorder,
                                  const operation_control& control = {})
        {
            prepare_emulator(win_emu, recorded);
            const recorded_files files(win_emu, recorded);
            restore_checkpoint(win_emu, recorded, from);
            const event_read_ahead read_ahead(recorded, from, position);
            auto discard = utils::finally([&] {
                std::error_code ignored{};
                std::filesystem::remove(path, ignored);
            });
            try
            {
                replay_verifier verifier(win_emu, recorded, from, false, &files);
                const ui_replay ui(win_emu, recorded.ui_inputs(), recorded.checkpoint_index(from),
                                   [&verifier] { return verifier.position(); });
                const auto replay_recorder = create_recorder();
                verifier.share_with(*replay_recorder);
                const auto at_checkpoint = [&] {
                    if (!verifier.diverged())
                    {
                        replay_recorder->checkpoint();
                    }
                };
                const auto reached = run_intervals(win_emu, recorded, position, checkpoints, at_checkpoint, control);
                verifier.finish();
                if (!reached)
                {
                    std::ostringstream message;
                    message << "TTD replay reached position " << std::hex << win_emu.get_executed_instructions() << " instead of "
                            << position;
                    throw divergence_error(message.str());
                }
                if (recorded.checkpoint_step_for(position) == position &&
                    !has_recorded_state(win_emu, *recorded.checkpoint_for_step(position).state, comparison))
                {
                    std::ostringstream message;
                    message << "TTD replay reached checkpoint " << std::hex << position << " in another state than the recording";
                    throw divergence_error(message.str());
                }
                replay_recorder->finish();
                discard.cancel();
                return {
                    .checkpoint = from, .verified_events = verifier.verified_events(), .substituted_inputs = verifier.substituted_inputs()};
            }
            catch (const divergence_error& e)
            {
                throw divergence_error(e.what() + difference_suffix(manifest_differences(win_emu, recorded)));
            }
        }

        void index_interval(windows_emulator& win_emu, trace& recorded, const size_t interval, index_writer& writer,
                            const operation_control& control)
        {
            const auto checkpoints = recorded.checkpoints();
            const auto from = interval ? checkpoints[interval - 1].step : recorded.start_position();
            auto path = index_path(recorded.path());
            path += "." + std::to_string(interval) + ".tmp";
            segment_recording segment{.bulk_block = checkpoints.size() + 1 + interval,
                                      .recorded_bulk = {.block = interval, .bytes = recorded.large_access_data(interval)}};
            record_replay(
                win_emu, recorded, from, checkpoints[interval].step, path, {}, state_comparison::guest,
                [&] {
                    return std::make_unique<recorder>(win_emu, path, all_access_kinds, manifest_entries{}, &recorded, recording_mode::full,
                                                      std::move(segment));
                },
                control);
            const auto discard = utils::finally([&] {
                std::error_code ignored{};
                std::filesystem::remove(path, ignored);
            });
            {
                std::ifstream file(path, std::ios::binary);
                recorded.check_segment(
                    interval, std::make_shared<const index_segment>(read_index_segment(file, 0, std::filesystem::file_size(path))));
            }
            writer.add(interval, path);
        }
    }

    void index_intervals(trace& recorded, const std::span<windows_emulator* const> emulators, const std::span<const size_t> intervals,
                         const operation_control& control)
    {
        if (!recorded.light())
        {
            throw std::invalid_argument("Only light TTD traces have an index");
        }
        if (emulators.empty())
        {
            throw std::invalid_argument("Indexing a TTD trace needs an emulator");
        }
        for (const auto* emulator : emulators)
        {
            require_deterministic(*emulator);
        }
        const auto checkpoints = recorded.checkpoints();
        uint64_t total = 0;
        for (const auto interval : intervals)
        {
            total += checkpoints[interval].step - (interval ? checkpoints[interval - 1].step : recorded.start_position());
        }
        if (intervals.empty())
        {
            return;
        }

        index_writer writer(recorded);
        std::atomic<size_t> next{};
        replay_in_parallel(std::min(emulators.size(), intervals.size()), total, control,
                           [&](const size_t worker, const std::function<operation_control()>& next_control) {
                               trace reader(recorded.path());
                               for (auto index = next++; index < intervals.size(); index = next++)
                               {
                                   const auto worker_control = next_control();
                                   worker_control.check();
                                   index_interval(*emulators[worker], reader, intervals[index], writer, worker_control);
                               }
                           });
    }

    void build_index(trace& recorded, const std::span<windows_emulator* const> emulators, const uint64_t start, const uint64_t end,
                     const operation_control& control)
    {
        index_intervals(recorded, emulators, recorded.unindexed_intervals(start, end), control);
    }

    seek_result record_range(windows_emulator& win_emu, trace& recorded, const uint64_t from, const uint64_t position,
                             const std::filesystem::path& path, const uint64_t access_mask)
    {
        require_deterministic(win_emu);
        if (!(recorded.access_mask() & static_cast<uint64_t>(access_kind::host_write)))
        {
            throw std::invalid_argument("Recording a replay needs a trace with host writes");
        }
        if (position <= from || position > recorded.metadata().instruction_count || recorded.checkpoint_step_for(from) != from)
        {
            throw std::out_of_range("A replay is recorded from a checkpoint to a later position of its trace");
        }
        if (std::filesystem::exists(path) && std::filesystem::equivalent(path, recorded.path()))
        {
            throw std::invalid_argument("A replay cannot be recorded over its own trace");
        }
        std::vector<uint64_t> checkpoints{};
        for (const auto& checkpoint : recorded.checkpoints())
        {
            if (checkpoint.step > from && checkpoint.step < position)
            {
                checkpoints.push_back(checkpoint.step);
            }
        }
        return record_replay(win_emu, recorded, from, position, path, checkpoints, state_comparison::complete,
                             [&] { return std::make_unique<recorder>(win_emu, path, access_mask, recorded.manifest(), &recorded); });
    }

    seek_result replay_to_end(windows_emulator& win_emu, trace& recorded, const std::function<void()>& attach, const bool strict,
                              const bool restore, const operation_control& control)
    {
        require_deterministic(win_emu);
        const auto start = recorded.start_position();
        const auto end = recorded.metadata().instruction_count;
        const event_read_ahead read_ahead(recorded, start, end);
        const auto files = use_recorded_files(win_emu, recorded, strict);
        if (restore)
        {
            prepare_emulator(win_emu, recorded);
            restore_checkpoint(win_emu, recorded, start);
        }
        else
        {
            if (start || win_emu.get_executed_instructions())
            {
                throw std::runtime_error("A TTD replay from the application's setup needs a trace and an emulator at position 0, "
                                         "not a forked trace");
            }
            prepare_emulator(win_emu, recorded);
            win_emu.setup_process_if_necessary();
        }
        attach();
        try
        {
            replay_verifier verifier(win_emu, recorded, start, strict, files.get());
            const ui_replay ui(win_emu, recorded.ui_inputs(), 0, [&verifier] { return verifier.position(); });
            const auto reached = run_intervals(win_emu, recorded, end, {}, {}, control);
            verifier.finish();
            if (!reached)
            {
                std::ostringstream message;
                message << "TTD replay reached position " << std::hex << win_emu.get_executed_instructions() << " instead of " << end;
                throw divergence_error(message.str());
            }
            return {
                .checkpoint = start, .verified_events = verifier.verified_events(), .substituted_inputs = verifier.substituted_inputs()};
        }
        catch (const divergence_error& e)
        {
            throw divergence_error(e.what() + difference_suffix(manifest_differences(win_emu, recorded)));
        }
    }
}
