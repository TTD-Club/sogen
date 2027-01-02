#include "std_include.hpp"

#include "ttd_cli.hpp"
#include "ttd_buffer_scan.hpp"
#include "ttd_string_scan.hpp"
#include "ttd_playback.hpp"
#include "ttd_scan.hpp"
#include "ttd_selfmod_scan.hpp"
#include "ttd_session.hpp"
#include "ttd_trace.hpp"
#include "emulator_state.hpp"

#include <CLI/CLI.hpp>

#include <charconv>
#include <cinttypes>
#include <fstream>
#include <functional>
#include <optional>
#include <sstream>

namespace sogen::ttd
{
    namespace
    {
        uint64_t query_kinds(const std::string_view access)
        {
            if (access == "read")
            {
                return static_cast<uint64_t>(access_kind::read);
            }
            if (access == "write")
            {
                return static_cast<uint64_t>(access_kind::write) | static_cast<uint64_t>(access_kind::host_write);
            }
            if (access == "host-write")
            {
                return static_cast<uint64_t>(access_kind::host_write);
            }
            if (access == "execute")
            {
                return static_cast<uint64_t>(access_kind::execute);
            }
            return all_access_kinds;
        }

        std::string to_hex(const std::span<const std::byte> bytes, const size_t limit = SIZE_MAX)
        {
            constexpr std::string_view digits = "0123456789abcdef";
            std::string text{};
            for (const auto byte : bytes.first(std::min(bytes.size(), limit)))
            {
                text += digits[static_cast<uint8_t>(byte) >> 4];
                text += digits[static_cast<uint8_t>(byte) & 0xf];
            }
            if (bytes.size() > limit)
            {
                text += "...";
            }
            return text;
        }

        uint64_t recorded_kinds(const cli_options& options)
        {
            const auto writes = static_cast<uint64_t>(access_kind::write) | static_cast<uint64_t>(access_kind::host_write);
            return (options.no_read_trace ? 0 : static_cast<uint64_t>(access_kind::read)) | (options.no_write_trace ? 0 : writes) |
                   (options.no_execute_trace ? 0 : static_cast<uint64_t>(access_kind::execute));
        }

        void print_hit(const self_modifying_hit& hit)
        {
            printf("address=%" PRIx64 " size=%" PRIu64 " write=%" PRIx64 ":0 write_ip=%" PRIx64 " execute=%" PRIx64
                   ":0 execute_ip=%" PRIx64,
                   hit.address, hit.size, hit.write_step, hit.write_ip, hit.execute_step, hit.execute_ip);
        }

        int run_first_selfmod(const cli_options& options)
        {
            trace recorded(options.first_selfmod);
            const auto filter_address = options.address.has_value() || options.size.has_value();
            const auto address = options.address.value_or(0);
            const auto size = options.size.value_or(1);
            std::optional<self_modifying_hit> first{};
            for (const auto& hit : recorded.self_modifying_code())
            {
                if (filter_address && (hit.address < address || hit.address - address >= size))
                {
                    continue;
                }
                if (!first || hit.execute_step < first->execute_step)
                {
                    first = hit;
                }
            }
            if (!first)
            {
                return 2;
            }
            print_hit(*first);
            printf("\n");
            return 0;
        }

        int run_selfmod(const cli_options& options)
        {
            trace recorded(options.selfmod);
            for (const auto& hit : recorded.self_modifying_code())
            {
                print_hit(hit);
                printf(" count=%" PRIu64 "\n", hit.executions);
            }
            return 0;
        }

        int run_query(const cli_options& options)
        {
            if (options.next_access && options.previous_access)
            {
                throw std::runtime_error("Choose only one TTD access direction");
            }
            trace recorded(options.query);
            const auto kinds = query_kinds(options.access);
            const auto address = options.address.value_or(0);
            const auto size = options.size.value_or(1);
            std::vector<access_event> events{};
            if (options.next_access)
            {
                if (const auto event = recorded.next_access(address, size, options.from, kinds))
                {
                    events.push_back(*event);
                }
            }
            else if (options.previous_access)
            {
                if (const auto event = recorded.previous_access(address, size, options.from, kinds))
                {
                    events.push_back(*event);
                }
            }
            else
            {
                events = recorded.accesses(address, size, options.from, options.to, kinds);
            }
            for (const auto& event : events)
            {
                const auto print_kind = options.access != "write" || event.kind != access_kind::write;
                printf("%" PRIx64 ":0 ip=%" PRIx64 " address=%" PRIx64 " size=%" PRIu64 "%s%s", event.step, event.ip, event.address,
                       event.size, print_kind ? " kind=" : "", print_kind ? access_kind_name(event.kind) : "");
                if (recorded.has_instruction_bytes() && event.kind == access_kind::execute && event.size < inline_data_limit)
                {
                    printf(" bytes=%s", to_hex(std::as_bytes(std::span(event.payload)).first(static_cast<size_t>(event.size))).c_str());
                }
                if (recorded.has_access_data() && event.kind != access_kind::execute)
                {
                    printf(" data=%s", to_hex(recorded.access_data(event), 32).c_str());
                }
                printf("\n");
            }
            return 0;
        }

        int run_history(const cli_options& options)
        {
            constexpr uint64_t maximum_size = 256;
            trace recorded(options.history);
            if (!recorded.has_access_data())
            {
                throw std::runtime_error("TTD memory history needs a trace that records access data (format v5)");
            }
            const auto address = options.address.value_or(0);
            const auto size = options.size.value_or(8);
            if (!size || size > maximum_size)
            {
                throw std::runtime_error("TTD memory history size must be 1-256 bytes");
            }
            const auto kinds = static_cast<uint64_t>(access_kind::read) | static_cast<uint64_t>(access_kind::write) |
                               static_cast<uint64_t>(access_kind::host_write);
            std::vector<std::optional<std::byte>> value(static_cast<size_t>(size));
            for (const auto& event : recorded.accesses(address, size, 0, options.to, kinds))
            {
                const auto data = recorded.access_data(event);
                for (size_t i = 0; i < data.size(); ++i)
                {
                    const auto byte_address = event.address + i;
                    if (byte_address >= address && byte_address - address < size)
                    {
                        value[static_cast<size_t>(byte_address - address)] = data[i];
                    }
                }
                if (event.step < options.from)
                {
                    continue;
                }
                std::string current{};
                for (const auto& byte : value)
                {
                    current += byte ? to_hex(std::span(&*byte, 1)) : "??";
                }
                printf("%" PRIx64 ":0 ip=%" PRIx64 " kind=%s address=%" PRIx64 " size=%" PRIu64 " data=%s value=%s\n", event.step, event.ip,
                       access_kind_name(event.kind), event.address, event.size, to_hex(data, 32).c_str(), current.c_str());
            }
            return 0;
        }

        void write_file(const std::filesystem::path& path, const std::span<const uint8_t> data, const char* description)
        {
            std::ofstream file(path, std::ios::binary | std::ios::trunc);
            if (!file)
            {
                throw std::runtime_error(std::string("Cannot open TTD ") + description);
            }
            file.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
            if (!file)
            {
                throw std::runtime_error(std::string("Writing TTD ") + description + " failed");
            }
        }

        int run_playback(const cli_options& options)
        {
            trace recorded(options.playback);
            ttd::playback player(recorded, recorded.start_position());
            size_t mismatches = 0;
            for (const auto& checkpoint : recorded.checkpoints())
            {
                const auto difference = player.run_to_checkpoint(checkpoint.step);
                mismatches += difference ? 1 : 0;
                printf("TTD checkpoint %" PRIx64 ":0 %s%s\n", checkpoint.step, difference ? "differs: " : "matches",
                       difference ? difference->c_str() : "");
            }
            player.run_to(recorded.metadata().instruction_count);
            printf("TTD playback reached position %" PRIx64 ":0 (%" PRIu64 " unexplained section reads, %" PRIu64
                   " unexplained section bytes at checkpoints)\n",
                   player.position(), player.unexplained_section_reads(), player.unexplained_section_bytes());
            return mismatches ? 1 : 0;
        }

        using scan_runner = std::function<void(trace& recorded, const scan_factory& create)>;

        struct memory_range
        {
            uint64_t address{};
            uint64_t size{};
        };

        memory_range dump_range(const cli_options& options, const trace& recorded, const uint64_t maximum_size)
        {
            const auto application = recorded_application(recorded);
            if (!application && !options.dump_address)
            {
                throw std::runtime_error("This TTD trace does not name its application; give --ttd-dump-address and --ttd-dump-size");
            }
            const memory_range range{.address = options.dump_address ? *options.dump_address : application->base,
                                     .size = options.dump_size ? *options.dump_size : application->size};
            if (!range.size || range.size > maximum_size || range.address > UINT64_MAX - range.size)
            {
                throw std::runtime_error("TTD dump size is invalid or exceeds " + std::to_string(maximum_size / (1024 * 1024)) + " MiB");
            }
            return range;
        }

        void scan_strings(trace& recorded, const cli_options& options, const scan_runner& run)
        {
            std::optional<string_scanner> scanner{};
            run(recorded, [&](const scanned_guest& guest) -> replay_observer& {
                scanner.emplace(guest.cpu, options.min_string_length);
                scanner->scan_initial_memory(guest.committed, guest.position);
                return *scanner;
            });
            scanner->save(options.strings);
            printf("TTD recovered %zu strings to %s\n", scanner->count(), options.strings.string().c_str());
        }

        void scan_buffers(trace& recorded, const cli_options& options, const scan_runner& run)
        {
            std::optional<buffer_scanner> scanner{};
            run(recorded, [&](const scanned_guest& guest) -> replay_observer& { return scanner.emplace(guest.cpu, recorded); });
            scanner->save(options.buffers);
            printf("TTD buffer scan verified %" PRIu64 " writes; recovered %zu candidates to %s; skipped %" PRIu64 " unreadable bytes\n",
                   scanner->verified_writes(), scanner->count(), options.buffers.string().c_str(), scanner->skipped_bytes());
        }

        void scan_selfmod(trace& recorded, const cli_options& options, const scan_runner& run)
        {
            const auto capture = options.dump_image.empty() ? memory_range{} : dump_range(options, recorded, 64ull * 1024 * 1024);
            std::optional<replay_selfmod_scanner> selfmod{};
            run(recorded, [&](const scanned_guest& guest) -> replay_observer& {
                return selfmod.emplace(guest.cpu, recorded, capture.address, static_cast<size_t>(capture.size), options.dump_wave);
            });
            const auto& scanner = *selfmod;
            if (!scanner.captured_memory().empty())
            {
                write_file(options.dump_image, scanner.captured_memory(), "first-hit dump");
                printf("TTD wave %zu dump %s base=%" PRIx64 " size=%" PRIx64 " missing_pages=%" PRIu64 "\n", options.dump_wave,
                       options.dump_image.string().c_str(), capture.address, capture.size, scanner.missing_capture_pages());
            }
            for (size_t index = 0; index < scanner.hits().size(); ++index)
            {
                print_hit(scanner.hits()[index]);
                printf(" wave=%zu\n", index + 1);
            }
            if (scanner.hits().size() == 256)
            {
                printf("TTD self-modifying-code report reached its 256-wave limit\n");
            }
            printf("TTD replay verified %" PRIu64 " writes across %" PRIu64 " instructions\n", scanner.verified_writes(),
                   recorded.metadata().instruction_count);
        }

        // Runs the scan the options ask for, if any.
        bool scan(trace& recorded, const cli_options& options, const scan_runner& run)
        {
            if (!options.strings.empty())
            {
                scan_strings(recorded, options, run);
                return true;
            }
            if (!options.buffers.empty())
            {
                scan_buffers(recorded, options, run);
                return true;
            }
            if (options.scan_selfmod)
            {
                scan_selfmod(recorded, options, run);
                return true;
            }
            return false;
        }

        // Where an offset into the serialized state of `win_emu` lies: in which committed guest page, or outside guest memory
        // (emulator state).
        std::string describe_state_offset(const windows_emulator& win_emu, const size_t offset)
        {
            size_t memory_offset{};
            (void)snapshot::create_emulator_state(win_emu, 0, {}, memory_offset);
            utils::buffer_serializer layout{};
            win_emu.memory.serialize_memory_state(layout, true);

            // Each committed region follows the layout, prefixed with one size byte (see write_in_place).
            auto position = memory_offset + layout.get_buffer().size();
            for (const auto& reserved : win_emu.memory.get_reserved_regions() | std::views::values)
            {
                if (reserved.kind == memory_region_kind::mmio)
                {
                    continue;
                }
                for (const auto& [address, region] : reserved.committed_regions)
                {
                    position += 1;
                    if (offset >= position && offset < position + region.length)
                    {
                        std::ostringstream description;
                        description << ", guest memory at " << std::hex << (address + (offset - position));
                        return description.str();
                    }
                    position += region.length;
                }
            }

            return offset < memory_offset ? ", before guest memory" : ", after guest memory (modules, dispatcher or process state)";
        }

        replay_result verify_checkpoints(windows_emulator& win_emu, const cli_options& options)
        {
            trace recorded(options.replay);
            use_recorded_registry(win_emu, recorded);
            use_recorded_network(win_emu, recorded);
            const auto files = use_recorded_files(win_emu, recorded, options.strict);
            size_t mismatches = 0;
            for (const auto& target : recorded.checkpoints())
            {
                const auto origin = recorded.checkpoint_for_step(target.step - 1);
                snapshot::load_emulator_state(win_emu, *origin.state);
                replay_verifier verifier(win_emu, recorded, origin.step, options.strict, files.get());
                const ui_replay ui(win_emu, recorded.ui_inputs(), recorded.checkpoint_index(origin.step),
                                   [&verifier] { return verifier.position(); });
                win_emu.start(static_cast<size_t>(target.step - origin.step));
                try
                {
                    verifier.finish();
                }
                catch (const std::runtime_error& e)
                {
                    ++mismatches;
                    printf("TTD checkpoint %" PRIx64 ":0 not reached: %s\n", target.step, e.what());
                    continue;
                }
                if (win_emu.get_executed_instructions() != target.step)
                {
                    std::ostringstream message;
                    message << "TTD replay from checkpoint " << std::hex << origin.step << " reached position "
                            << win_emu.get_executed_instructions() << " instead of " << target.step;
                    return {.failure = message.str()};
                }
                const auto observed = snapshot::create_emulator_state(win_emu);
                const auto expected_state = recorded.checkpoint_for_step(target.step).state;
                const auto& expected = *expected_state;
                const auto [observed_end, expected_end] = std::ranges::mismatch(observed, expected);
                if (observed_end == observed.end() && expected_end == expected.end())
                {
                    printf("TTD checkpoint %" PRIx64 ":0 matches (%" PRIu64 " events verified, %" PRIu64
                           " inputs taken from the recording)\n",
                           target.step, verifier.verified_events(), verifier.substituted_inputs());
                    continue;
                }
                ++mismatches;
                const auto offset = static_cast<size_t>(observed_end - observed.begin());
                printf("TTD checkpoint %" PRIx64 ":0 differs at state offset %zx (replayed %zu bytes, recorded %zu bytes)%s\n", target.step,
                       offset, observed.size(), expected.size(), describe_state_offset(win_emu, offset).c_str());
            }
            if (mismatches)
            {
                return {.failure = std::to_string(mismatches) + " TTD checkpoints differ from their replay"};
            }
            return {};
        }

        void dump_image(memory_interface& memory, const trace& recorded, const cli_options& options)
        {
            const auto range = dump_range(options, recorded, 512ull * 1024 * 1024);
            std::vector<uint8_t> bytes(static_cast<size_t>(range.size));
            uint64_t missing_pages = 0;
            constexpr size_t page_size = 0x1000;
            for (size_t offset = 0; offset < bytes.size(); offset += page_size)
            {
                const auto page = std::span(bytes).subspan(offset, std::min(page_size, bytes.size() - offset));
                if (!memory.try_read_memory(range.address + offset, page.data(), page.size()))
                {
                    std::ranges::fill(page, uint8_t{0});
                    ++missing_pages;
                }
            }
            write_file(options.dump_image, bytes, "image dump");
            printf("TTD image dump %s base=%" PRIx64 " size=%" PRIx64 " missing_pages=%" PRIu64 "\n", options.dump_image.string().c_str(),
                   range.address, range.size, missing_pages);
        }

        void print_position(x86_64_emulator& cpu, const trace& recorded, const cli_options& options)
        {
            printf("TTD position %" PRIx64 ":0 RIP %" PRIx64 "\n", options.seek, cpu.read_instruction_pointer());
            if (options.read)
            {
                printf("TTD memory %" PRIx64 " = %" PRIx64 "\n", *options.read, cpu.read_memory<uint64_t>(*options.read));
            }
            if (!options.dump_image.empty())
            {
                dump_image(cpu, recorded, options);
            }
        }

        replay_result seek(windows_emulator& win_emu, const cli_options& options)
        {
            trace recorded(options.replay);
            seek_result result{};
            try
            {
                result = ttd::seek(win_emu, recorded, options.seek, options.strict);
            }
            catch (const std::runtime_error& e)
            {
                return {.failure = e.what()};
            }
            win_emu.log.log("TTD replay verified %llu recorded events (%llu inputs taken from the recording)\n",
                            static_cast<unsigned long long>(result.verified_events),
                            static_cast<unsigned long long>(result.substituted_inputs));
            win_emu.log.log("TTD checkpoint %llx:0\n", static_cast<unsigned long long>(result.checkpoint));
            print_position(win_emu.x64_emu(), recorded, options);
            return {};
        }
    }

    void add_options(CLI::App& app, cli_options& options)
    {
        app.add_option("--ttd-record", options.record, "Record a checkpointed TTD trace");
        app.add_option("--ttd-replay", options.replay, "Restore a TTD trace snapshot");
        app.add_option("--ttd-index", options.index,
                       "Replay a light TTD trace (positions --ttd-from to --ttd-to) and keep the guest's accesses in the index file "
                       "beside it, where queries find them");
        app.add_flag("--ttd-scan-selfmod", options.scan_selfmod, "Replay a TTD trace to find written-then-executed code waves");
        app.add_flag("--ttd-verify-checkpoints", options.verify_checkpoints,
                     "Replay each TTD checkpoint interval and compare the reached state with the next checkpoint");
        app.add_flag("--ttd-strict", options.strict,
                     "Fail a TTD replay at syscalls and host writes (statuses, network data, files) whose results differ from "
                     "the recording instead of taking the recorded ones");
        app.add_option("--ttd-seek", options.seek, "Replay through this instruction position");
        app.add_flag("--ttd-light", options.light,
                     "Record only what a replay needs, which is faster; queries for the guest's accesses need a full recording");
        app.add_option("--ttd-checkpoint-interval", options.checkpoint_interval,
                       "Instructions between recording checkpoints (default 500000, or 5000000 with --ttd-light)");
        app.add_option("--ttd-max-instructions", options.max_instructions, "Stop recording after this many instructions");
        app.add_option("--virtual-clock-rate", options.virtual_clock_rate, "Guest instructions per virtual second")->capture_default_str();
        app.add_option("--ttd-max-virtual-seconds", options.max_virtual_seconds, "Stop recording at this virtual time");
        app.add_option("--ttd-virtual-deadline-ticks", options.virtual_deadline_ticks,
                       "Internal local virtual-clock deadline inherited by a managed child");
        app.add_option("--ttd-virtual-clock-origin-ticks", options.virtual_clock_origin_ticks,
                       "Internal process-tree virtual-clock origin inherited by a managed child");
        app.add_option("--ttd-dump-image", options.dump_image, "Dump mapped executable image at replay position");
        app.add_option("--ttd-dump-address", options.dump_address, "Guest base address for a replay memory dump");
        app.add_option("--ttd-dump-size", options.dump_size, "Guest byte length for a replay memory dump");
        app.add_option("--ttd-dump-wave", options.dump_wave, "Code-write wave to capture during a replay scan")->capture_default_str();
        app.add_flag("--ttd-no-checkpoints", options.no_checkpoints, "Record only the initial snapshot (baseline comparison)");
        app.add_flag("--ttd-no-read-trace", options.no_read_trace, "Disable memory-read event recording");
        app.add_flag("--ttd-no-write-trace", options.no_write_trace, "Disable memory-write event recording");
        app.add_flag("--ttd-no-execute-trace", options.no_execute_trace, "Disable instruction-execute event recording");
        app.add_option("--ttd-read", options.read, "Read eight guest bytes at the replay position");
        app.add_option("--ttd-strings", options.strings, "Recover strings during deterministic replay into a TSV file");
        app.add_option("--ttd-buffers", options.buffers, "Recover written buffers during deterministic replay into a TSV file");
        app.add_option("--ttd-min-string-length", options.min_string_length, "Minimum recovered string length")->capture_default_str();

        app.add_option("--ttd-playback", options.playback,
                       "Play a full TTD trace back from the file alone, comparing registers and memory with every checkpoint");
        app.add_option("--ttd-query", options.query, "Query memory accesses in a TTD trace");
        app.add_option("--ttd-history", options.history,
                       "List every read and write of --ttd-address/--ttd-size in a TTD trace with the range's value after each");
        app.add_option("--ttd-selfmod", options.selfmod, "Find executed bytes written earlier in a TTD trace");
        app.add_option("--ttd-first-selfmod", options.first_selfmod,
                       "Find first written-then-executed instruction anywhere, or in an optional address range");
        app.add_option("--ttd-access", options.access, "Access type: read, write (guest and host), host-write, execute, or all")
            ->check(CLI::IsMember({"read", "write", "host-write", "execute", "all"}));
        app.add_option("--ttd-address", options.address, "First address for TTD access query or self-modifying-code filter");
        app.add_option("--ttd-size", options.size, "Byte length for TTD access query or self-modifying-code filter");
        app.add_option("--ttd-from", options.from, "First instruction position for TTD access query or --ttd-index");
        app.add_option("--ttd-to", options.to, "Last instruction position for TTD access query or --ttd-index");
        app.add_flag("--ttd-next-access,--ttd-next-write", options.next_access, "Find the next matching access after --ttd-from");
        app.add_flag("--ttd-prev-access,--ttd-prev-write", options.previous_access, "Find the previous matching access before --ttd-from");
    }

    void validate(const cli_options& options, const analyzer_configuration& configuration)
    {
        const auto active = options.records() || options.replays() || options.indexes();
        if (active && configuration.vcpu_count != 1)
        {
            throw std::runtime_error("TTD POC requires --vcpus 1");
        }
        if (options.records() && options.replays())
        {
            throw std::runtime_error("TTD record and replay cannot be combined");
        }
        if (options.indexes() && (options.records() || options.replays()))
        {
            throw std::runtime_error("--ttd-index cannot be combined with --ttd-record or --ttd-replay");
        }
        if (active && (configuration.gdb || configuration.snapshot_input))
        {
            throw std::runtime_error("TTD POC requires a fresh application run without GDB or snapshot input");
        }
        if (!options.replays() &&
            (options.seek || options.read || !options.dump_image.empty() || options.dump_address || options.dump_size))
        {
            throw std::runtime_error("TTD seek and memory inspection require --ttd-replay");
        }
        if (options.scan_selfmod && (!options.replays() || options.seek))
        {
            throw std::runtime_error("TTD self-modifying-code replay scan requires --ttd-replay from position zero");
        }
        if (options.verify_checkpoints && (!options.replays() || options.seek || options.scan_selfmod || !options.buffers.empty() ||
                                           !options.strings.empty() || options.read || !options.dump_image.empty()))
        {
            throw std::runtime_error("TTD checkpoint verification requires --ttd-replay and no other TTD replay mode");
        }
        if (!options.dump_wave || options.dump_wave > 256 ||
            (options.dump_wave != 1 && (!options.scan_selfmod || options.dump_image.empty())))
        {
            throw std::runtime_error("TTD dump wave must be 1-256 and requires a replay scan with a dump path");
        }
        if (options.dump_address.has_value() != options.dump_size.has_value() || (options.dump_address && options.dump_image.empty()))
        {
            throw std::runtime_error("TTD dump range requires --ttd-dump-image, --ttd-dump-address, and --ttd-dump-size");
        }
        if (!options.records() && options.max_instructions)
        {
            throw std::runtime_error("TTD instruction limit requires --ttd-record");
        }
        if (!options.records() &&
            (options.max_virtual_seconds || options.virtual_deadline_ticks.has_value() || options.virtual_clock_origin_ticks))
        {
            throw std::runtime_error("TTD virtual-time limits require --ttd-record");
        }
        if (options.virtual_clock_rate == 0 || options.virtual_clock_rate > 1'000'000'000)
        {
            throw std::runtime_error("Virtual clock rate must be between 1 and 1000000000 ticks per second");
        }
        if (!options.strings.empty() && (!options.replays() || options.seek))
        {
            throw std::runtime_error("TTD string recovery requires --ttd-replay from position zero");
        }
        if (!options.buffers.empty() && (!options.replays() || options.seek || options.scan_selfmod || !options.strings.empty()))
        {
            throw std::runtime_error("TTD buffer recovery requires a dedicated --ttd-replay from position zero");
        }
        if (options.records() && !options.no_checkpoints && options.checkpoint_interval == 0)
        {
            throw std::runtime_error("TTD checkpoint interval must be positive");
        }
        if (options.light && (!options.records() || options.no_read_trace || options.no_write_trace || options.no_execute_trace))
        {
            throw std::runtime_error("--ttd-light requires --ttd-record without trace toggles");
        }
        if (options.strict && !options.replays())
        {
            throw std::runtime_error("--ttd-strict requires --ttd-replay");
        }
        if ((options.no_read_trace || options.no_write_trace || options.no_execute_trace) && !options.records())
        {
            throw std::runtime_error("TTD trace toggles require --ttd-record");
        }
        if (active && !configuration.instruction_precision)
        {
            throw std::runtime_error("TTD POC requires instruction precision");
        }
        if (active && !configuration.backend_name.empty() && configuration.backend_name != "unicorn")
        {
            throw std::runtime_error("TTD POC supports only the Unicorn backend");
        }
    }

    void apply_recorded_clock_contract(cli_options& options)
    {
        if (options.replayed_trace().empty())
        {
            return;
        }
        trace recorded{options.replayed_trace()};
        const auto value = recorded.manifest_value("virtual_clock_rate");
        if (!value)
        {
            return;
        }
        uint64_t rate{};
        const auto result = std::from_chars(value->data(), value->data() + value->size(), rate);
        if (result.ec != std::errc{} || result.ptr != value->data() + value->size() || rate == 0 || rate > 1'000'000'000)
        {
            throw std::runtime_error("TTD trace has an invalid virtual clock rate");
        }
        options.virtual_clock_rate = rate;
    }

    std::optional<int> run_offline(const cli_options& options)
    {
        if (!options.first_selfmod.empty())
        {
            return run_first_selfmod(options);
        }
        if (!options.selfmod.empty())
        {
            return run_selfmod(options);
        }
        if (!options.playback.empty())
        {
            return run_playback(options);
        }
        if (!options.query.empty())
        {
            return run_query(options);
        }
        if (!options.history.empty())
        {
            return run_history(options);
        }
        return std::nullopt;
    }

    std::optional<int> replay_without_emulator(const cli_options& options)
    {
        if (!options.replays() || options.strict || options.verify_checkpoints)
        {
            return std::nullopt;
        }
        trace recorded(options.replay);
        if (!playback::supports(recorded))
        {
            return std::nullopt;
        }
        if (!scan(recorded, options, scan_playback))
        {
            playback player(recorded, options.seek);
            print_position(player.cpu(), recorded, options);
        }
        return 0;
    }

    bool needs_hive_files(const cli_options& options)
    {
        return options.replayed_trace().empty() || !trace(options.replayed_trace()).has_registry_hives();
    }

    std::optional<PEMachineType> recorded_machine(const cli_options& options)
    {
        return options.replayed_trace().empty() ? std::nullopt : recorded_application_machine(trace(options.replayed_trace()));
    }

    void prepare_replay(windows_emulator& win_emu, const cli_options& options)
    {
        if (options.replayed_trace().empty())
        {
            return;
        }
        // Before anything sets up the process, which reads the registry and
        // exposes system geometry through the PEB and shared user data.
        trace recorded(options.replayed_trace());
        prepare_emulator(win_emu, recorded);
        // Every replay restores its checkpoint itself. Each still needs a process here, which the trace can provide without the
        // application and its DLLs.
        const auto files = use_recorded_files(win_emu, recorded, options.strict);
        snapshot::load_emulator_state(win_emu, *recorded.checkpoint_for_step(recorded.start_position()).state);
    }

    replay_result replay(windows_emulator& win_emu, const cli_options& options)
    {
        trace recorded(options.replay);
        try
        {
            if (scan(recorded, options, [&](trace& scanned, const scan_factory& create) {
                    const auto result = scan_replay(win_emu, scanned, create, options.strict);
                    win_emu.log.log("TTD replay verified %llu recorded events (%llu inputs taken from the recording)\n",
                                    static_cast<unsigned long long>(result.verified_events),
                                    static_cast<unsigned long long>(result.substituted_inputs));
                }))
            {
                return {.exit_status = win_emu.process.exit_status};
            }
        }
        catch (const divergence_error& e)
        {
            return {.failure = e.what()};
        }
        if (options.verify_checkpoints)
        {
            return verify_checkpoints(win_emu, options);
        }
        return seek(win_emu, options);
    }

    void record(windows_emulator& win_emu, const cli_options& options, const std::function<bool()>& interrupted)
    {
        auto virtual_deadline_ticks = options.virtual_deadline_ticks;
        if (!virtual_deadline_ticks.has_value() && options.max_virtual_seconds)
        {
            virtual_deadline_ticks = options.virtual_clock_rate > UINT64_MAX / options.max_virtual_seconds
                                         ? throw std::runtime_error("TTD virtual-time limit overflows the clock")
                                         : options.max_virtual_seconds * options.virtual_clock_rate;
        }
        const auto local_start_ticks = win_emu.virtual_time_ticks();
        const auto global_start_ticks =
            options.virtual_clock_origin_ticks + std::min(local_start_ticks, UINT64_MAX - options.virtual_clock_origin_ticks);
        ttd::record(win_emu,
                    {
                        .path = options.record,
                        .access_mask = recorded_kinds(options),
                        .mode = options.light ? recording_mode::light : recording_mode::full,
                        .checkpoint_interval = options.no_checkpoints ? 0 : options.checkpoint_interval,
                        .max_instructions = options.max_instructions,
                        .virtual_deadline_ticks = virtual_deadline_ticks,
                        .virtual_clock_origin_ticks = options.virtual_clock_origin_ticks,
                        .manifest = {{"tool", "analyzer"},
                                     {"platform", "windows"},
                                     {"architecture", "x86_64"},
                                     {"trace_scope", "process"},
                                     {"process_id", std::to_string(win_emu.process.process_id)},
                                     {"parent_process_id", std::to_string(win_emu.process.parent_process_id)},
                                     {"executable", win_emu.mod_manager.executable ? win_emu.mod_manager.executable->name : std::string{}},
                                     {"network", options.network},
                                     {"process_creation", "managed-process-sidecars"},
                                     {"clock", "instruction-virtual-v1"},
                                     {"virtual_clock_rate", std::to_string(options.virtual_clock_rate)},
                                     {"virtual_clock_limit_seconds", std::to_string(options.max_virtual_seconds)},
                                     {"virtual_clock_start_ticks", std::to_string(global_start_ticks)}},
                    },
                    interrupted);
        win_emu.log.log("TTD recorded %llu instructions\n", static_cast<unsigned long long>(win_emu.get_executed_instructions()));
    }

    replay_result build_index(windows_emulator& win_emu, const cli_options& options, const std::function<bool()>& interrupted)
    {
        trace recorded(options.index);
        auto* const emulator = &win_emu;
        try
        {
            ttd::build_index(recorded, std::span(&emulator, 1), options.from, options.to, {.interrupted = interrupted});
        }
        catch (const operation_cancelled&)
        {
            win_emu.log.warn("TTD indexing was interrupted\n");
        }
        catch (const std::runtime_error& e)
        {
            return {.failure = e.what()};
        }
        for (const auto& [first, last] : recorded.indexed_ranges())
        {
            win_emu.log.log("TTD index holds positions %llx to %llx\n", static_cast<unsigned long long>(first),
                            static_cast<unsigned long long>(last));
        }
        return {};
    }
}
