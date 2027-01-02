#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

#include <windows_emulator.hpp>

namespace CLI
{
    class App;
}

namespace sogen::ttd
{
    struct cli_options
    {
        std::filesystem::path record{};
        std::filesystem::path replay{};
        std::filesystem::path index{};
        bool scan_selfmod{false};
        bool verify_checkpoints{false};
        // Report host writes whose bytes differ from the recording instead of taking the recorded bytes.
        bool strict{false};
        uint64_t seek{};
        bool light{false};
        std::optional<uint64_t> checkpoint_interval{};
        uint64_t max_instructions{};
        uint64_t virtual_clock_rate{100'000'000};
        uint64_t max_virtual_seconds{};
        std::optional<uint64_t> virtual_deadline_ticks{};
        uint64_t virtual_clock_origin_ticks{};
        std::string network{"offline"};
        std::filesystem::path dump_image{};
        std::optional<uint64_t> dump_address{};
        std::optional<uint64_t> dump_size{};
        size_t dump_wave{1};
        bool no_checkpoints{false};
        bool no_read_trace{false};
        bool no_write_trace{false};
        bool no_execute_trace{false};
        std::optional<uint64_t> read{};
        std::filesystem::path strings{};
        std::filesystem::path buffers{};
        size_t min_string_length{6};

        std::filesystem::path playback{};
        std::filesystem::path query{};
        std::filesystem::path history{};
        std::filesystem::path selfmod{};
        std::filesystem::path first_selfmod{};
        std::string access{"write"};
        std::optional<uint64_t> address{};
        std::optional<uint64_t> size{};
        uint64_t from{};
        uint64_t to{UINT64_MAX};
        bool next_access{};
        bool previous_access{};

        bool records() const
        {
            return !this->record.empty();
        }

        bool replays() const
        {
            return !this->replay.empty();
        }

        bool indexes() const
        {
            return !this->index.empty();
        }

        // The trace the emulator replays, if any.
        const std::filesystem::path& replayed_trace() const
        {
            return this->indexes() ? this->index : this->replay;
        }

        bool is_plain_seek() const
        {
            return this->replays() && !this->scan_selfmod && !this->verify_checkpoints && this->strings.empty() && this->buffers.empty();
        }
    };

    struct analyzer_configuration
    {
        uint32_t vcpu_count{};
        bool gdb{};
        bool snapshot_input{};
        bool instruction_precision{};
        std::string_view backend_name{};
    };

    struct replay_result
    {
        std::optional<std::string> failure{};
        std::optional<NTSTATUS> exit_status{};
    };

    void add_options(CLI::App& app, cli_options& options);
    void validate(const cli_options& options, const analyzer_configuration& configuration);
    void apply_recorded_clock_contract(cli_options& options);

    std::optional<int> run_offline(const cli_options& options);
    // Replays a trace that holds all a playback needs, without its program, emulation root or registry. Nothing for other
    // traces, and for the options that check the emulator itself; replay does those.
    std::optional<int> replay_without_emulator(const cli_options& options);

    // Whether the emulator should load hive files: not for replaying a trace that carries its hives.
    bool needs_hive_files(const cli_options& options);
    // The recorded application's machine type when replaying a trace that holds it, which then needs no application file.
    std::optional<PEMachineType> recorded_machine(const cli_options& options);
    void prepare_replay(windows_emulator& win_emu, const cli_options& options);
    replay_result replay(windows_emulator& win_emu, const cli_options& options);
    void record(windows_emulator& win_emu, const cli_options& options, const std::function<bool()>& interrupted);
    replay_result build_index(windows_emulator& win_emu, const cli_options& options, const std::function<bool()>& interrupted);
}
