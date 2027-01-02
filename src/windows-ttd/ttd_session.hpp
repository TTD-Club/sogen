#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <windows_emulator.hpp>
#include <network/native_network.hpp>

#include "ttd_format.hpp"
#include "ttd_record.hpp"
#include "ttd_recorded_files.hpp"
#include "ttd_ui.hpp"

namespace sogen::ttd
{
    struct cpuid_result
    {
        uint32_t eax{};
        uint32_t ebx{};
        uint32_t ecx{};
        uint32_t edx{};
    };

    // The CPUID results Sogen's tools report instead of executing CPUID. A recording depends on them, so every tool that
    // records or replays a trace reports the same ones, with RDRAND hidden: Unicorn serves it from the host's random
    // source outside MSVC builds, which a replay cannot repeat. Guests that execute RDRAND or RDSEED anyway get values
    // the recorder and the replay verifier derive from the position.
    std::optional<cpuid_result> cpuid_override(uint32_t leaf, bool hide_rdrand);

    // Hooks CPUID with the overrides (RDRAND hidden) on an emulator that nothing else hooks CPUID on, for recording or
    // replaying without the analyzer.
    void install_cpuid_overrides(windows_emulator& win_emu);

    // Throws unless the emulator runs the way TTD recording and replay require: one vCPU, instruction precision, the
    // relative clock, and a UI whose input can be recorded and replayed (recordable_ui_backend) or none
    // (null_ui_backend): host window events arrive whenever the desktop delivers them.
    void require_deterministic(const windows_emulator& win_emu);

    struct record_settings
    {
        std::filesystem::path path{};
        // A light recording takes all of them: their replay gives them back.
        uint64_t access_mask{all_access_kinds};
        recording_mode mode{recording_mode::full};
        // Zero records only the initial state, and the final one in a light recording. Unset takes the mode's default, longer
        // for light recordings, where checkpoints are most of the cost.
        std::optional<uint64_t> checkpoint_interval{};
        // Instructions to record from the current position; zero runs until the process exits.
        uint64_t max_instructions{};
        // Absolute local relative-clock deadline; unset does not add a virtual-time limit.
        std::optional<uint64_t> virtual_deadline_ticks{};
        // Process-tree virtual-clock position corresponding to local tick zero.
        uint64_t virtual_clock_origin_ticks{};
        // Front-end entries, stored after the ones record() adds: build, backend, cpuid, emulation_root, registry,
        // system DLL fingerprints, Windows version, executable, command line, checkpoint interval, and the complete
        // guest-visible fake environment.
        manifest_entries manifest{};
    };

    // Identifies the cpuid_override results. Change it whenever they change: replays refuse traces recorded with other
    // results instead of diverging at the first CPUID.
    constexpr std::string_view cpuid_scheme = "1";

    // Records the emulator from its current state until the process exits, the instruction limit is reached, or
    // `interrupted` returns true, and finalizes the trace. Recording after a seek forks the replayed trace into a new
    // one that starts at the seek position.
    void record(windows_emulator& win_emu, const record_settings& settings, const std::function<bool()>& interrupted = {});

    // Adds an analyzer-level semantic network event to the active recording. It is a no-op outside record().
    void record_network_event(windows_emulator& win_emu, const network::native_network_event& event);

    // The recorded inputs that live outside the checkpoints (emulation root, hives, system DLLs, build) and differ for
    // this emulator, one description each; a replay reads them again, so any of them can explain a divergence. Use
    // it on an emulator that holds a restored checkpoint: the system root comes from the emulator state.
    std::vector<std::string> manifest_differences(const windows_emulator& win_emu, const trace& recorded);

    // Applies the backend, CPUID, guest-visible system geometry, registry, and
    // network contract recorded in a trace. Call before process setup or
    // restoring a checkpoint; repeated calls with the same contract are safe.
    void prepare_emulator(windows_emulator& win_emu, const trace& recorded);

    // For a trace that carries its registry hives (trace::has_registry_hives, recordings since 2026-10-21): serves the
    // emulator's registry from what the recording read of them, so hive files are not needed
    // (emulator_settings::load_registry = false). If the emulator's hive files are the recording's own (their fingerprint
    // matches), data beyond that comes from them, as a fork may need; otherwise a run that reads hive data the recording
    // never read throws. Keeps changes made to the registry. A recording made afterwards (a fork) stores the recorded
    // parts and what it read. seek, run_to, replay_to_end and prepare_keyframes call it; call it before restoring a
    // checkpoint any other way.
    void use_recorded_registry(windows_emulator& win_emu, const trace& recorded);

    // For a trace that recorded the host network (trace::recorded_network): has the emulator's network tap answer from
    // the recording instead of the host, so a replay neither needs nor uses the network; for an older trace, the host
    // network answers. seek, run_to, replay_to_end and prepare_keyframes call it; call it before restoring a checkpoint
    // any other way, so that its sockets continue their recorded streams.
    void use_recorded_network(windows_emulator& win_emu, const trace& recorded);

    // For a trace that recorded its process manager (trace::recorded_processes): has the recording answer for the other
    // processes, so a replay starts none and needs no process manager; for an older trace, the emulator's own answers.
    // seek, run_to, replay_to_end and prepare_keyframes call it; call it before restoring a checkpoint any other way.
    void use_recorded_processes(windows_emulator& win_emu, const trace& recorded);

    // For a replay that is not strict (nothing otherwise): has the recording provide the mapped files the emulator does not
    // have, until the result is destroyed. Call it before restoring a checkpoint, which reopens files. seek, run_to,
    // replay_to_end, record_range and prepare_keyframes do it themselves.
    std::unique_ptr<recorded_files> use_recorded_files(windows_emulator& win_emu, trace& recorded, bool strict);

    // The machine type of the recorded application, so that a replay needs no application file. Nothing for a trace that does
    // not hold it (one without the module machines section).
    std::optional<PEMachineType> recorded_application_machine(const trace& recorded);

    // The same check before building an emulator: what an emulator built with `settings` would read differently from
    // the recording, without the cost of an emulator. The system root comes from the hives, as at setup (system_dlls
    // reads empty when they name none); manifest_differences takes it from the restored checkpoint instead.
    std::vector<std::string> environment_differences(const trace& recorded, const emulator_settings& settings);

    // The manifest's "registry" value for a folder of hives (SYSTEM, SECURITY, SAM, SOFTWARE, HARDWARE, NTUSER.DAT; a
    // missing file counts as missing): XXH64 over each file's name, size, and contents. Empty for an empty path.
    std::string registry_fingerprint(const std::filesystem::path& hive_directory);

    // The manifest's "system_dlls" value for a System32 folder as this machine sees it (the host's, or an emulation
    // root's filesys path): the same hash over ntdll.dll, kernel32.dll, and kernelbase.dll, named in that case (on a
    // case-sensitive host the recorder finds them ignoring case).
    std::string system_dll_fingerprint(const std::filesystem::path& system32);

    struct seek_result
    {
        // Where the replay started: the restored checkpoint or keyframe for seek, the emulator's position for run_to.
        uint64_t checkpoint{};
        uint64_t verified_events{};
        // Syscalls whose live writes or result, and host writes outside syscalls whose live bytes, differed from the
        // recording and were replaced by the recorded ones.
        uint64_t substituted_inputs{};
    };

    // Restores the last checkpoint at or before `position`, or a later keyframe (see trace::keyframes) up to it, and
    // replays to `position`, verifying every recorded event and keeping keyframes on the way. Throws divergence_error
    // when the replay diverges from the recording or stops before `position`, naming the manifest settings this replay
    // does not share with the recording, and refuses a trace recorded with another backend or other CPUID results.
    // Unless `strict`, syscalls and host writes with other results than recorded take the recorded ones (see
    // replay_verifier).
    //
    // With `control`, the replay checks it and reports progress (in instructions) at least every keyframe_interval
    // instructions; an interrupted replay throws operation_cancelled and leaves the emulator at an arbitrary position.
    seek_result seek(windows_emulator& win_emu, trace& recorded, uint64_t position, bool strict = false,
                     const operation_control& control = {});

    // Replays the whole trace on `emulators` in parallel (each on its own share of the checkpoint intervals) to fill
    // the trace's keyframes, so that later seeks anywhere restore a nearby state. The emulators are left at arbitrary
    // positions. Throws like seek. `control` is called on the calling thread only (while the workers run), with
    // progress in instructions replayed by all workers together; keyframes kept before an interruption stay.
    void prepare_keyframes(trace& recorded, std::span<windows_emulator* const> emulators, const operation_control& control = {});

    // Replays forward from the emulator's current position to `position` without restoring a checkpoint, verifying
    // like seek. The emulator must hold the recorded state at its position (where a seek or run_to left it, unchanged
    // since); changes the replay does not observe before `position` go unnoticed. Much cheaper than seek for short
    // moves forward.
    seek_result run_to(windows_emulator& win_emu, trace& recorded, uint64_t position, bool strict = false,
                       const operation_control& control = {});

    // Replays from the checkpoint at `from` to `position` like seek and records what the guest does on the way into a new
    // trace at `path`, with a checkpoint wherever `recorded` has one. The access kinds need not be those of `recorded`,
    // which must have its host writes: a trace without guest accesses gets them back this way. If `position` is that of a
    // checkpoint, the state reached must equal it. Throws like seek, and then leaves no file.
    seek_result record_range(windows_emulator& win_emu, trace& recorded, uint64_t from, uint64_t position,
                             const std::filesystem::path& path, uint64_t access_mask = all_access_kinds);

    // Adds the events of `intervals` (between checkpoint i and i + 1) to the index of a light trace, by replaying each like
    // record_range on one of `emulators`, which work in parallel. An interval is added only if its replay ends with the
    // recorded registers and memory. `control` as in prepare_keyframes; what was added before an interruption or a failure stays.
    void index_intervals(trace& recorded, std::span<windows_emulator* const> emulators, std::span<const size_t> intervals,
                         const operation_control& control = {});

    // The same for the intervals holding positions `start` to `end` that the index lacks.
    void build_index(trace& recorded, std::span<windows_emulator* const> emulators, uint64_t start = 0, uint64_t end = UINT64_MAX,
                     const operation_control& control = {});

    // Restores the trace's initial state, calls `attach` (to hook analyses such as the replay scans onto the restored
    // emulator), and replays the whole trace, one checkpoint interval at a time as it was recorded, verifying every
    // recorded event. Throws like seek. Without `restore`, the replay starts from the application's own setup on a
    // fresh emulator instead, which needs a trace that starts at position 0.
    seek_result replay_to_end(windows_emulator& win_emu, trace& recorded, const std::function<void()>& attach, bool strict = false,
                              bool restore = true, const operation_control& control = {});
}
