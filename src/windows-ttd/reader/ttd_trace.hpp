#pragma once

// The trace reader: everything that reads a recording without an emulator. Recording and replaying are in
// ttd_record.hpp and ttd_session.hpp (target windows-ttd); registers at a position are in ttd_view.hpp
// (target windows-ttd-view).

#include <cstdint>
#include <cstddef>
#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <map>
#include <optional>
#include <ranges>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "ttd_chunk.hpp"
#include "ttd_format.hpp"

namespace sogen::ttd
{
    using manifest_entries = std::vector<std::pair<std::string, std::string>>;

    // The manifest entry holding a recording's random id (see trace::id).
    constexpr std::string_view trace_id_key = "trace_id";

    // A replay that does not repeat the recording.
    class divergence_error : public std::runtime_error
    {
      public:
        using std::runtime_error::runtime_error;
    };

    struct trace_metadata
    {
        uint64_t instruction_count{};
        uint64_t event_count{};
    };

    struct module_symbol
    {
        const module_entry* module{};
        const module_export* symbol{};
    };

    struct symbol_location
    {
        const module_entry* module{};
        // Null when no export of the module is at or below the address.
        const module_export* symbol{};
        // From the export, or from the image base without one.
        uint64_t offset{};
    };

    struct checkpoint_state
    {
        uint64_t step{};
        std::shared_ptr<const std::vector<std::byte>> state{};
    };

    // A checkpoint's state without building it: the state serialized without memory contents, and guest memory by page.
    // Checkpoints of one trace share the pages that are the same in them.
    class checkpoint_pages
    {
      public:
        checkpoint_pages() = default;
        virtual ~checkpoint_pages() = default;
        checkpoint_pages(const checkpoint_pages&) = delete;
        checkpoint_pages& operator=(const checkpoint_pages&) = delete;

        virtual std::span<const std::byte> objects() const = 0;
        // The part of objects() that ends with the CPU registers, as the backend's save_registers returned them.
        virtual std::span<const std::byte> objects_through_registers() const = 0;
        // The committed memory with contents, as ascending ranges of address and size.
        virtual std::span<const std::pair<uint64_t, uint64_t>> committed_ranges() const = 0;
        // The 4096 bytes at a page address, null for zeros; nothing where no memory with contents is committed.
        virtual std::optional<const std::byte*> page(uint64_t address) const = 0;
    };

    struct page_chain;
    class chunk_read_ahead;

    struct self_modifying_hit
    {
        uint64_t address{};
        uint64_t size{};
        uint64_t write_step{};
        uint64_t write_ip{};
        uint64_t execute_step{};
        uint64_t execute_ip{};
        uint64_t executions{};
    };

    // Thrown by a query or replay whose `interrupted` callback asked it to stop.
    class operation_cancelled : public std::runtime_error
    {
      public:
        operation_cancelled()
            : std::runtime_error("TTD operation cancelled")
        {
        }
    };

    // Thrown by a query that needs events a light trace does not hold (see trace::light).
    class not_indexed_error : public std::runtime_error
    {
      public:
        explicit not_indexed_error(std::vector<std::pair<uint64_t, uint64_t>> missing);

        // The first and last position of each range whose events are missing.
        const std::vector<std::pair<uint64_t, uint64_t>>& missing() const
        {
            return *missing_;
        }

      private:
        std::shared_ptr<const std::vector<std::pair<uint64_t, uint64_t>>> missing_{};
    };

    // Lets the caller of a long query or replay follow and stop it. Both callbacks run on the calling thread, between
    // units of work (a batch of chunks, a slice of instructions), so they can drive a UI's wait box directly.
    struct operation_control
    {
        // Returning true stops the operation, which then throws operation_cancelled.
        std::function<bool()> interrupted{};
        // The work done so far out of `total`, in units of the operation's own choosing; `total` stays the same over one
        // operation.
        std::function<void(uint64_t done, uint64_t total)> progress{};

        // Throws operation_cancelled when interrupted.
        void check() const
        {
            if (interrupted && interrupted())
            {
                throw operation_cancelled();
            }
        }

        void report(const uint64_t done, const uint64_t total) const
        {
            if (progress)
            {
                progress(done, total);
            }
            check();
        }
    };

    // The trace format versions this library reads; files of other versions are refused. Within a version, sections
    // added later are optional (readers ignore section types they do not know), so newer files of a supported version
    // open, and the accessors for sections a file lacks report that (has_syscalls, has_mapping_changes, ...).
    constexpr uint32_t oldest_trace_version = 1;
    constexpr uint32_t newest_trace_version = 11;
    constexpr uint32_t light_trace_version = 11;

    // Whether the file starts like a Sogen TTD trace of any version, readable or not; reads only its first 8 bytes.
    bool is_trace_file(const std::filesystem::path& path);
    // The format version of a trace file, or nothing if it is not one. Versions this library does not read are returned
    // too: compare with oldest_trace_version/newest_trace_version (or use is_supported_trace_version).
    std::optional<uint32_t> trace_file_version(const std::filesystem::path& path);
    bool is_supported_trace_version(uint32_t version);

    // A function entered at `entry_step` (its first instruction ran there), with what led there and when it returned.
    struct call_event
    {
        // The instruction that transferred control: the call (or jump) at `site`. UINT64_MAX when the thread entered the
        // function without an instruction of its own before it (its first instruction in the trace).
        uint64_t step{UINT64_MAX};
        uint64_t entry_step{};
        // The return instruction that left this invocation (cpu_at there shows the return value), or UINT64_MAX when the
        // trace does not show it: the function had not returned by the end of the trace, unwound without returning,
        // was entered by a jump, or the trace lacks the read and write events that pair calls with returns.
        uint64_t return_step{UINT64_MAX};
        // The address of the instruction at `step`, 0 without one.
        uint64_t site{};
        uint64_t target{};
        uint32_t thread_id{};
        // Whether the instruction at `step` is a call; false for a jump or any other way in.
        bool is_call{};
    };

    // Where an indirect call or jump at `site` went, and how often.
    struct indirect_branch
    {
        uint64_t site{};
        uint64_t target{};
        uint64_t hits{};
        // The first execution of the branch that went to `target`.
        uint64_t first_step{};
        bool is_call{};
    };

    // An exception the system dispatched to user mode (see trace::exceptions).
    struct exception_event
    {
        // The dispatcher's first instruction (ntdll!KiUserExceptionDispatcher).
        uint64_t step{};
        // The instruction that raised it (the faulting one, or the syscall of RaiseException), UINT64_MAX if unknown.
        uint64_t raise_step{UINT64_MAX};
        uint32_t thread_id{};
        uint32_t code{};
        uint32_t flags{};
        uint64_t address{};
        // ExceptionInformation[0..1]: for an access violation, whether it read (0), wrote (1), or executed (8), and
        // the address it accessed.
        std::array<uint64_t, 2> information{};
    };

    class event_reader;
    class trace_index;
    struct index_segment;
    class view_engine;
    class keyframe_store;

    class trace
    {
      public:
        explicit trace(const std::filesystem::path& path);

        const trace_metadata& metadata() const
        {
            return metadata_;
        }

        std::span<const checkpoint_entry> checkpoints() const
        {
            return std::span(checkpoints_).subspan(1);
        }

        // Exact event and memory-map progress in a checkpoint state; absent in legacy traces and for non-checkpoint
        // positions.
        std::optional<checkpoint_state_boundary> checkpoint_boundary(uint64_t step) const;
        // Exact process-manager input counts captured by a checkpoint; absent in legacy traces and at other positions.
        std::optional<windows_checkpoint_input_boundary> checkpoint_windows_input_boundary(uint64_t step) const;

        // The position of the initial state: zero unless the trace was recorded from a forked replay.
        uint64_t start_position() const
        {
            return checkpoints_.empty() ? 0 : checkpoints_.front().step;
        }

        // Empty for traces recorded before the manifest existed.
        const manifest_entries& manifest() const
        {
            return manifest_;
        }

        std::optional<std::string_view> manifest_value(std::string_view key) const;

        // Whether the trace holds what the recording read of its registry hives (registry_hives), so that replays need
        // no hive files.
        bool has_registry_hives() const
        {
            return !registry_hives_.empty();
        }

        // What the recording read of each registry hive file (decoded on each call; empty without has_registry_hives).
        std::vector<recorded_hive_file> registry_hives() const;

        // What the host network answered while recording, for traces that recorded it (since 2026-11-11); a replay takes
        // its answers from them instead of the host. Null for older traces, whose replays use the host network.
        const std::shared_ptr<const network_inputs>& recorded_network() const
        {
            return network_inputs_;
        }

        // What the process manager answered while recording; a replay takes its answers from them and starts no process.
        // Null for traces recorded before 2027, whose replays need the processes themselves, and for native traces.
        const std::shared_ptr<const process_inputs>& recorded_processes() const
        {
            return process_inputs_;
        }

        // Ordered POSIX host-input boundaries. Empty for Windows and older native traces.
        const native_replay_inputs& recorded_native_inputs() const
        {
            return native_replay_inputs_;
        }

        // Complete non-memory states after process-manager mutations. Empty for native and legacy Windows traces.
        const external_states& recorded_external_states() const
        {
            return external_states_;
        }

        // Host-write events explicitly attributed to a process manager or debugger.
        const external_write_events& recorded_external_writes() const
        {
            return external_write_events_;
        }

        // Windows process-manager inputs and their exact checkpoint/state boundaries; null for legacy and native traces.
        const std::optional<windows_replay_inputs>& recorded_windows_inputs() const
        {
            return windows_replay_inputs_;
        }

        const native_network_records& native_network_events() const
        {
            return native_network_events_;
        }

        // Identifies this recording: ASCII that differs between any two recordings (also of the same program) and stays
        // with the file when it is moved or copied, at most 33 characters. Recordings store a random id of 32 hex digits
        // (manifest key "trace_id"); for older ones it is "h" and 32 hex digits of a hash of the file's header and
        // tables, 33 characters.
        const std::string& id() const
        {
            return id_;
        }

        uint32_t version() const
        {
            return version_;
        }

        // Whether this is a light trace: its only events are host writes. Replaying it gives the guest's accesses. Queries
        // take them from the trace's index (see ttd_index.hpp), which an indexer extends by what they miss; without one
        // they throw not_indexed_error. Event numbers count host writes only.
        bool light() const
        {
            return version_ == light_trace_version;
        }

        // Throws not_indexed_error if `kinds` has events this trace, a light one or its indexed_trace, does not hold.
        void require_events(uint64_t kinds, uint64_t first_step = 0, uint64_t last_step = UINT64_MAX) const;
        // The same for the events that give the registers at each of `positions`.
        void require_registers(std::span<const uint64_t> positions) const;

        // Adds the intervals between checkpoints `interval` and `interval` + 1 to the index of a light trace.
        using indexer = std::function<void(std::span<const size_t> intervals)>;

        void set_indexer(indexer add_intervals)
        {
            indexer_ = std::move(add_intervals);
        }

        // For a light trace: a trace of the same recording that has every event of `kinds` in the range. Its events are all
        // those of the indexed intervals, numbered among each other, and host writes elsewhere. It does not change when the
        // index grows.
        std::shared_ptr<trace> indexed_trace(uint64_t kinds, uint64_t first_step = 0, uint64_t last_step = UINT64_MAX);
        // The first and last position of each range that the index of a light trace covers.
        std::vector<std::pair<uint64_t, uint64_t>> indexed_ranges();
        // The intervals holding positions `first_step` to `last_step` that the index of a light trace lacks.
        std::vector<size_t> unindexed_intervals(uint64_t first_step, uint64_t last_step);
        // What the intervals of a light trace become with `segment` as its only index; throws unless they belong together.
        void check_segment(size_t interval, std::shared_ptr<const index_segment> segment) const;

        // Runs `query` on this trace or, where a light trace lacks events, on its indexed_trace, which grows by the
        // intervals the query finds missing.
        template <typename Query>
        auto with_events(const Query& query)
        {
            if (!this->light())
            {
                return query(*this);
            }
            try
            {
                return query(*this);
            }
            catch (const not_indexed_error&)
            {
                this->refresh_indexed_trace();
            }
            while (true)
            {
                const auto events = indexed_;
                try
                {
                    return query(*events);
                }
                catch (const not_indexed_error& error)
                {
                    this->extend_index(error);
                }
            }
        }

        // The numbers of the pages guest instructions wrote to from checkpoint `interval` to the next, ascending. Only
        // light traces have them.
        std::span<const uint64_t> written_pages(size_t interval) const;

        // Only light traces have it, except those recorded before they did.
        const std::optional<recorded_clock>& clock() const
        {
            return clock_;
        }

        // Host window events delivered while recording, in delivery order.
        std::span<const ui_input_entry> ui_inputs() const
        {
            return ui_inputs_;
        }

        // False for traces recorded before syscalls were recorded; their replays verify host writes one by one.
        bool has_syscalls() const
        {
            return syscalls_.has_value();
        }

        // Every dispatched syscall in recording order (empty without has_syscalls()).
        std::span<const syscall_entry> syscalls() const
        {
            return syscalls_ ? std::span<const syscall_entry>(syscalls_->entries) : std::span<const syscall_entry>{};
        }

        // False for traces recorded before syscall registers were recorded.
        bool has_syscall_registers() const
        {
            return syscalls_ && !syscalls_->registers.empty();
        }

        // The registers of each of syscalls(), at the same index (empty without has_syscall_registers()).
        std::span<const syscall_register_entry> syscall_registers() const
        {
            return syscalls_ ? std::span<const syscall_register_entry>(syscalls_->registers) : std::span<const syscall_register_entry>{};
        }

        // The name the recording emulator gave a syscall id, or nothing when the trace does not know it.
        std::optional<std::string_view> syscall_name(uint32_t id) const;

        // The image at trace start and every successful exec transition. Empty for traces without process metadata.
        std::span<const process_image_entry> process_images() const
        {
            return process_images_;
        }

        // Every module mapped while recording, in load order (those mapped before the start first); empty for traces
        // recorded before modules were recorded.
        std::span<const module_entry> modules() const
        {
            return modules_;
        }

        // The module whose image holds `address` at position `step`.
        const module_entry* module_at(uint64_t address, uint64_t step) const;

        // `address` at position `step` as a module and its closest export at or below it, forwarded exports aside.
        std::optional<symbol_location> symbol_at(uint64_t address, uint64_t step) const;

        // The exports called `name`, or "module!name" (the module name ignoring case, ".dll" optional), in module load
        // order. Exports by ordinal only are called "#<ordinal>", and "#<ordinal>" also finds a named export.
        std::vector<module_symbol> find_exports(std::string_view name) const;

        // The execute events of the first instruction of each export find_exports(name) returns, at positions start
        // through end while its module was mapped, in order: the calls of a function, and jumps to it. A forwarded
        // export stands for its target while both modules are mapped, so this includes calls through other names.
        std::vector<access_event> calls(std::string_view name, uint64_t start, uint64_t end, const operation_control& control = {});

        // Every entry into the function at `address` at positions start through end, in order, with the instruction
        // that led there and the matching return (see call_event). Needs execute events; returns also need reads and
        // writes. Progress counts candidate chunks, then entries.
        std::vector<call_event> calls_to(uint64_t address, uint64_t start = 0, uint64_t end = UINT64_MAX,
                                         const operation_control& control = {});

        // The targets of the indirect calls (and, with `jumps`, indirect jumps) whose instruction starts in one of
        // `ranges` (address and size), by site and target. A branch that faulted instead of reaching its target is left
        // out. Needs execute events. Progress counts candidate chunks.
        std::vector<indirect_branch> indirect_branches(std::span<const std::pair<uint64_t, uint64_t>> ranges, bool jumps = false,
                                                       const operation_control& control = {});

        // Every exception the system dispatched to user mode (through ntdll!KiUserExceptionDispatcher), in order, read
        // from the exception records the dispatch wrote to the stack: faults, breakpoints, single steps, and exceptions
        // passed to NtRaiseException. RaiseException's software exceptions (C++ throw) are dispatched by ntdll in user
        // mode and do not appear (find them with calls_to on ntdll!RtlRaiseException). An entry whose record was not
        // found has code 0. Needs execute and host write events and the modules section.
        // Progress counts candidate chunks.
        std::vector<exception_event> exceptions(const operation_control& control = {});

        // The execute event of the instruction thread `thread_id` ran before position `step` (the previous instruction on
        // that thread), or nothing at its first instruction in the trace. Needs execute events.
        std::optional<access_event> previous_instruction(uint64_t step, uint32_t thread_id);
        // The execute event of the instruction thread `thread_id` runs after position `step`, or nothing after its last.
        std::optional<access_event> next_instruction(uint64_t step, uint32_t thread_id);

        // Thread switches and names; empty for traces recorded before threads were recorded.
        const thread_table& threads() const
        {
            return threads_;
        }

        // The thread running instruction `step`, or nothing before the first switch.
        std::optional<uint32_t> thread_at(uint64_t step) const;

        // Empty for traces recorded without register snapshots.
        std::span<const register_snapshot_entry> register_snapshots() const
        {
            return register_snapshots_;
        }

        // The registers of register snapshot `index`, as the backend's save_registers returned them.
        std::vector<std::byte> snapshot_registers(size_t index);

        // Every mapping and unmapping of guest memory, in order; nothing for traces that predate recording them.
        std::span<const mapping_change> mapping_changes() const
        {
            return mapping_changes_;
        }

        // Whether the trace records mapping changes (an empty list then means there were none).
        bool has_mapping_changes() const
        {
            return has_mapping_changes_;
        }

        // The stack of each thread that ran, in the order threads first ran (see thread_stack); empty for traces recorded
        // before stacks were (has_thread_stacks).
        std::span<const thread_stack> thread_stacks() const
        {
            return thread_stacks_;
        }

        bool has_thread_stacks() const
        {
            return has_thread_stacks_;
        }

        // The memory map at the start and every change to it, in order (see memory_region); empty for traces recorded
        // before it was (has_memory_regions).
        const memory_region_table& memory_regions() const
        {
            return memory_regions_;
        }

        bool has_memory_regions() const
        {
            return has_memory_regions_;
        }

        // The section views mapped while recording, in the order they were mapped; empty for traces recorded before they
        // were (has_section_views).
        std::span<const section_view> section_views() const
        {
            return section_views_;
        }

        // Whether the trace records section views. Without them, memory_at cannot tell that a write through one view
        // changed another, and shows bytes from before the write there.
        bool has_section_views() const
        {
            return has_section_views_;
        }

        // Whether the checkpoints' contents of section memory can be read, so memory_at can take bytes of section views that
        // no access shows from them.
        bool has_checkpoint_section_memory() const
        {
            return !checkpoint_section_sizes_.empty();
        }

        // The bytes [offset, offset + size) of section memory `storage` (section_view::storage) at a checkpoint, unset beyond
        // its end, or nothing if the checkpoint does not have it. Needs has_checkpoint_section_memory.
        std::optional<std::vector<std::optional<uint8_t>>> section_memory_at(uint64_t checkpoint_step, uint64_t storage, uint64_t offset,
                                                                             uint64_t size);

        // Whether memory_at can take bytes no access shows from checkpoints (traces recorded with the checkpoint memory
        // section).
        bool has_checkpoint_memory() const
        {
            return !checkpoint_memory_offsets_.empty();
        }

        // The memory map at `position` (after the changes made up to and at it), as NtQueryVirtualMemory would list it:
        // reserved and committed ranges in address order, free memory left out. Empty without has_memory_regions().
        std::vector<memory_region> memory_regions_at(uint64_t position) const;

        // The mapped file of a region, empty for none.
        std::string_view memory_region_name(const memory_region& region) const
        {
            return region.name < memory_regions_.names.size() ? std::string_view(memory_regions_.names[region.name]) : std::string_view{};
        }

        // The stack of thread `thread_id`, or null when the trace does not record it.
        const thread_stack* thread_stack_of(uint32_t thread_id) const
        {
            const auto found = std::ranges::find(thread_stacks_, thread_id, &thread_stack::thread_id);
            return found == thread_stacks_.end() ? nullptr : &*found;
        }

        // The standalone CPU cpu_view replays on (see ttd_view.cpp), created on first use and kept with the reader.
        std::shared_ptr<view_engine>& view_engine_slot()
        {
            return view_engine_;
        }

        // Index of the checkpoint at `step` (0 for the initial state); throws if no checkpoint is there.
        uint64_t checkpoint_index(uint64_t step) const;

        bool has_instruction_bytes() const
        {
            return this->chunked() || version_ >= 4;
        }

        bool has_access_data() const
        {
            return this->chunked();
        }

        // How many decoded checkpoint states the reader keeps, least recently used dropped first (default 4, at least
        // 1). memory_at and cpu_view decode the checkpoint a position replays from, so callers that alternate between
        // a few checkpoint intervals (a call and its return) pay for each once. A state is about the size of the
        // guest's committed memory. Page checkpoints, which seeks restore, are kept by page: as many as fit in the memory
        // `count` such states would take.
        void set_checkpoint_cache_size(size_t count);

        size_t checkpoint_cache_size() const
        {
            return checkpoint_cache_size_;
        }

        // The position of the checkpoint that checkpoint_for_step(step) restores, without decoding it.
        uint64_t checkpoint_step_for(uint64_t step) const;
        checkpoint_state checkpoint_for_step(uint64_t step);
        // The same checkpoint by page; null for a checkpoint that is only stored as a whole state.
        std::shared_ptr<const checkpoint_pages> checkpoint_pages_for_step(uint64_t step);

        // Where windows-ttd keeps the states replays of this trace reached (null until first used): see keyframes() and
        // share_keyframes() in ttd_keyframes.hpp, which need the emulator. The reader only holds the pointer.
        std::shared_ptr<keyframe_store>& keyframes_slot() const
        {
            return keyframes_;
        }

        const std::filesystem::path& path() const
        {
            return path_;
        }

        // Progress counts candidate chunks.
        std::vector<access_event> accesses(uint64_t address, uint64_t size, uint64_t first_step = 0, uint64_t last_step = UINT64_MAX,
                                           uint64_t kind_mask = all_access_kinds, const operation_control& control = {});
        std::optional<access_event> next_access(uint64_t address, uint64_t size, uint64_t step, uint64_t kind_mask = all_access_kinds);
        std::optional<access_event> previous_access(uint64_t address, uint64_t size, uint64_t step, uint64_t kind_mask = all_access_kinds);
        // The bytes of [address, address + size) at `position` (before instruction position + 1 runs, like cpu_view).
        // With has_checkpoint_memory: the latest write or host write since the checkpoint the position replays from,
        // found walking back from the position, else the checkpoint's memory, so the cost follows the writes to the
        // memory, not its reads and executions. Bytes mapped since the checkpoint and not written after are zero while
        // committed (has_memory_regions) and nothing otherwise. MMIO (host-aliased memory included, whose contents
        // checkpoints don't save) is read from accesses as below.
        // Otherwise: each byte from the latest access at or before the position that shows it (a read, a write, a host
        // write, or executed bytes), else from the first later access if that one reads or executes it; an access
        // counts only when the memory was not mapped or unmapped between it and the position. Nothing for the rest.
        // Traces without mapping changes cannot tell remapped memory apart.
        // Section views (has_section_views) are read from the reads and writes through every view of the same section
        // memory, also ones unmapped since. Progress counts candidate chunks, or the parts of a range that views only partly
        // cover.
        std::vector<std::optional<uint8_t>> memory_at(uint64_t position, uint64_t address, uint64_t size,
                                                      const operation_control& control = {});
        // Progress counts events.
        std::vector<self_modifying_hit> self_modifying_code(const operation_control& control = {});
        access_event event_at(uint64_t number);
        size_t read_events(uint64_t first_number, std::span<access_event> output);
        uint64_t first_event_after(uint64_t step);
        // The number of the first event outside the state a replay stands in at `step`. New traces record the exact
        // checkpoint boundary; legacy traces approximate it from event positions, except for window input logged with
        // its checkpoint index.
        uint64_t first_event_after_state(uint64_t step);
        uint64_t access_mask();
        std::vector<std::byte> access_data(const access_event& event);

        // The bytes of the large accesses recorded between checkpoints `interval` and `interval` + 1.
        bulk_block large_access_data(const size_t interval)
        {
            return bulk(interval);
        }

        std::optional<uint64_t> latest_write_to_byte(uint64_t page, uint64_t address, uint64_t first_number, uint64_t last_number);

      private:
        struct number_range
        {
            uint64_t begin{};
            uint64_t end{};
        };

        struct cached_chunk
        {
            uint32_t index{};
            std::shared_ptr<decoded_chunk> chunk{};
        };

        struct cached_page_block
        {
            size_t index{};
            std::vector<page_entry> entries{};
        };

        // The events of ascending ranges, each within one chunk of a chunked trace, a range at a time in either
        // direction. Chunks ahead decode in parallel, more the longer a scan goes on.
        class range_scan
        {
          public:
            range_scan(trace& recorded, std::vector<number_range> ranges, bool backward);

            // In scanning order.
            const std::vector<number_range>& ranges() const
            {
                return ranges_;
            }

            // The events of ranges()[position] in ascending order, valid until the next call.
            std::span<const access_event> events(size_t position);

          private:
            trace& trace_;
            std::vector<number_range> ranges_{};
            std::shared_ptr<const decoded_chunk> chunk_{};
            // For traces without chunks.
            std::vector<access_event> buffer_{};
            size_t read_ahead_{1};
        };

        friend class event_reader;

        // A light trace with the events of its index (indexed_trace).
        trace(const trace& light, const trace_index& index);

        struct cached_bulk
        {
            uint64_t index{};
            bulk_block block{};
        };

        std::ifstream file_;
        trace_metadata metadata_{};
        uint32_t version_{};
        std::optional<uint64_t> access_mask_{};
        std::vector<std::vector<uint64_t>> written_pages_{};

        // Of a light trace: its index, and the trace with the events of it.
        std::shared_ptr<trace_index> index_{};
        std::shared_ptr<trace> indexed_{};
        indexer indexer_{};
        trace_index& index();
        // Returns whether there was something to add.
        bool refresh_indexed_trace();
        void extend_index(const not_indexed_error& error);

        // Of an indexed_trace: which intervals have all their events, the segment that holds each chunk (null for the
        // light trace), and where the page index of each segment and of the light trace is.
        struct event_source
        {
            std::shared_ptr<const index_segment> segment{};
            size_t first_block{};
            size_t end_block{};
            uint64_t first_event{};
            uint64_t end_event{};
            // The chunks that the page index means, UINT32_MAX for those that a segment replaces.
            std::vector<uint32_t> chunks{};
        };

        std::vector<bool> indexed_intervals_{};
        std::vector<std::shared_ptr<const index_segment>> chunk_segments_{};
        std::vector<event_source> event_sources_{};
        std::ifstream index_file_{};

        // Whether some intervals may lack all events but host writes.
        bool partial() const
        {
            return this->light() || !indexed_intervals_.empty();
        }

        // The interval that holds the instruction at `step`; the first one for the start position.
        size_t interval_of(uint64_t step) const;
        // Whether the interval lacks events of `kinds` in pages `first_page` to `last_page`.
        bool lacks_events(size_t interval, uint64_t kinds, uint64_t first_page, uint64_t last_page) const;
        void require_accesses(uint64_t kinds, uint64_t first_page, uint64_t last_page, uint64_t first_step, uint64_t last_step) const;
        std::span<const code_entry> chunk_code(uint32_t index) const;
        std::vector<std::byte> read_chunk(uint32_t index);
        std::vector<checkpoint_entry> checkpoints_{};
        std::vector<checkpoint_state_boundary> checkpoint_state_boundaries_{};
        manifest_entries manifest_{};
        std::vector<ui_input_entry> ui_inputs_{};
        std::optional<syscall_table> syscalls_{};
        std::vector<module_entry> modules_{};
        std::vector<process_image_entry> process_images_{};
        thread_table threads_{};
        std::vector<register_snapshot_entry> register_snapshots_{};
        // Empty for traces recorded before mapping changes were, whose memory_at cannot notice remapped memory.
        std::vector<mapping_change> mapping_changes_{};
        bool has_mapping_changes_{};
        std::vector<thread_stack> thread_stacks_{};
        bool has_thread_stacks_{};
        memory_region_table memory_regions_{};
        bool has_memory_regions_{};
        std::vector<section_view> section_views_{};
        bool has_section_views_{};
        // Per checkpoint, where the memory manager's state begins in its decoded state; empty for traces without it.
        std::vector<uint64_t> checkpoint_memory_offsets_{};
        std::vector<uint64_t> checkpoint_section_sizes_{};
        // Per checkpoint, whether it is a page checkpoint; empty for traces without any.
        std::vector<bool> page_checkpoints_{};
        std::optional<recorded_clock> clock_{};
        // The registry hives section as stored (compressed); empty for traces without it.
        std::vector<std::byte> registry_hives_{};
        // The network inputs section, decoded; null for traces without it.
        std::shared_ptr<const network_inputs> network_inputs_{};
        std::shared_ptr<const process_inputs> process_inputs_{};
        native_replay_inputs native_replay_inputs_{};
        external_states external_states_{};
        external_write_events external_write_events_{};
        std::optional<windows_replay_inputs> windows_replay_inputs_{};
        native_network_records native_network_events_{};

        // Part of the queried memory, [index, index + size), which events first_event to end_event - 1 access at `address`.
        struct memory_alias
        {
            uint64_t address{};
            uint64_t size{};
            uint64_t index{};
            uint64_t first_event{};
            uint64_t end_event{};
        };

        // The events of `kind_mask` in [first_number, end_number) that may access an alias, as ascending ranges apart from
        // each other.
        std::vector<number_range> alias_candidates(std::span<const memory_alias> aliases, uint64_t kind_mask, uint64_t first_number,
                                                   uint64_t end_number);
        // `size` bytes from the accesses of `kind_mask` through `aliases`. With `remappable`, a mapping change at an accessed address
        // ends what the access shows.
        std::vector<std::optional<uint8_t>> memory_from_aliases(uint64_t position, std::span<const memory_alias> aliases, uint64_t size,
                                                                uint64_t kind_mask, bool remappable, const operation_control& control);
        // memory_at for a range inside `view`.
        std::vector<std::optional<uint8_t>> memory_from_section(uint64_t position, const section_view& view, uint64_t address,
                                                                uint64_t size, const operation_control& control);
        // memory_at for a range outside section views.
        std::vector<std::optional<uint8_t>> memory_outside_sections(uint64_t position, uint64_t address, uint64_t size,
                                                                    const operation_control& control);
        // memory_at from the accesses to the memory, then the checkpoint for bytes they don't show.
        std::vector<std::optional<uint8_t>> memory_from_accesses(uint64_t position, uint64_t address, uint64_t size,
                                                                 const operation_control& control);
        // memory_at from the checkpoint and the writes since (has_checkpoint_memory).
        std::vector<std::optional<uint8_t>> memory_from_checkpoint(uint64_t position, uint64_t address, uint64_t size,
                                                                   const operation_control& control);

        // The committed memory of a checkpoint: by address, each range's length and its offset in the state
        // (no_contents for MMIO, whose contents are not saved).
        struct checkpoint_memory
        {
            static constexpr size_t no_contents = SIZE_MAX;

            std::shared_ptr<const std::vector<std::byte>> state{};
            std::map<uint64_t, std::pair<uint64_t, size_t>> ranges{};
        };

        // Least recently used first, at most checkpoint_cache_size_ each (see set_checkpoint_cache_size).
        std::vector<std::pair<uint64_t, std::shared_ptr<const checkpoint_memory>>> checkpoint_memory_cache_{};
        std::shared_ptr<const checkpoint_memory> checkpoint_memory_at(uint64_t index);
        // Fills the bytes of `value` (at `address`, `position`) that no access showed from the memory of the checkpoint
        // the position replays from, where nothing remapped them since.
        void fill_from_checkpoint(uint64_t position, uint64_t address, std::vector<std::optional<uint8_t>>& value);
        // Whether a mapping change covering `address` came after event `after_number` and before event `through_number`.
        bool remapped(uint64_t address, uint64_t after_number, uint64_t through_number) const;
        // The mapping changes after the state of the checkpoint at `checkpoint_step`, up to `position`.
        std::span<const mapping_change> mapping_changes_since(uint64_t checkpoint_step, uint64_t position);
        std::shared_ptr<view_engine> view_engine_{};
        // The last decoded snapshot base: its index and registers.
        std::optional<std::pair<uint64_t, std::vector<std::byte>>> register_base_cache_{};

        std::vector<chunk_entry> chunks_{};
        std::vector<code_entry> code_{};
        std::vector<page_block> page_blocks_{};
        std::vector<bulk_entry> bulk_table_{};
        std::vector<cached_bulk> bulk_cache_{};
        std::vector<cached_chunk> chunk_cache_{};
        std::vector<cached_page_block> page_block_cache_{};
        // Opened with file_, so that both read the same file whatever happens to its path; chunk_read_ahead_ takes it.
        std::ifstream read_ahead_file_;
        std::shared_ptr<chunk_read_ahead> chunk_read_ahead_{};
        std::vector<std::pair<uint64_t, std::shared_ptr<const std::vector<std::byte>>>> state_cache_{};
        std::vector<std::pair<uint64_t, std::shared_ptr<const page_chain>>> page_chain_cache_{};
        // The last used full state that page checkpoints build on, and its index. It costs far more to decode than they
        // do, and its pages are part of theirs.
        std::pair<uint64_t, std::shared_ptr<const page_chain>> page_chain_base_{};
        size_t checkpoint_cache_size_{4};
        std::filesystem::path path_{};
        std::string id_{};
        // Created on first use by keyframes() (windows-ttd), so the reader does not need keyframe_store.
        mutable std::shared_ptr<keyframe_store> keyframes_{};

        uint64_t legacy_event_offset_{};
        uint64_t legacy_event_size_{};
        uint64_t legacy_index_offset_{};
        uint64_t legacy_index_count_{};

        bool chunked() const
        {
            return version_ >= 7;
        }

        void read_chunked_layout(uint64_t length);
        void read_legacy_layout(uint64_t length);
        std::vector<std::byte> read_bytes(uint64_t offset, uint64_t size);
        std::shared_ptr<const decoded_chunk> chunk(uint32_t index);
        // Null when the chunk is not cached.
        std::shared_ptr<const decoded_chunk> cached_chunk_at(uint32_t index);
        // Drops the least recently used chunks until `event_count` more events fit in the cache, and returns the
        // allocation of one of them to decode into.
        decoded_chunk make_chunk_room(uint64_t event_count);
        // Decodes the uncached ones of `indexes` (at most max_read_ahead) into the cache, in parallel. A chunk that cannot
        // be decoded is left out.
        void read_chunks_ahead(std::span<const uint32_t> indexes);
        // The events from `first_number` on that the reader goes through next; `reader` keeps them alive.
        std::span<const access_event> following_events(uint64_t first_number, event_reader& reader);
        const std::vector<page_entry>& page_entries(size_t block, bool indexed = false);
        bulk_block bulk(uint64_t index);
        // The given blocks by index, decoding the uncached ones in parallel.
        std::unordered_map<uint64_t, bulk_block> bulk_blocks(std::span<const uint64_t> indexes);
        void remember_bulk(uint64_t index, bulk_block block);
        uint32_t chunk_of(uint64_t number) const;
        std::shared_ptr<const std::vector<std::byte>> checkpoint_state_at(uint64_t index);
        bool is_page_checkpoint(uint64_t index) const;
        void trim_page_chains();
        // The bulk blocks a checkpoint's delta refers to, besides its base.
        std::ranges::iota_view<uint64_t, uint64_t> checkpoint_bulk_blocks(uint64_t index) const;
        // Null unless the checkpoint is a full state or a page checkpoint built on one through page checkpoints only.
        std::shared_ptr<const page_chain> checkpoint_pages_at(uint64_t index);
        std::vector<number_range> candidates(uint64_t first_page, uint64_t last_page, uint64_t kind_mask, uint64_t first_number,
                                             uint64_t end_number);
        std::vector<number_range> chunked_candidates(uint64_t first_page, uint64_t last_page, uint64_t kind_mask, uint64_t first_number,
                                                     uint64_t end_number);
        // The queries below on the events of this trace alone.
        std::vector<access_event> find_accesses(uint64_t address, uint64_t size, uint64_t first_step, uint64_t last_step,
                                                uint64_t kind_mask, const operation_control& control);
        std::optional<access_event> find_next_access(uint64_t address, uint64_t size, uint64_t step, uint64_t kind_mask);
        std::optional<access_event> find_previous_access(uint64_t address, uint64_t size, uint64_t step, uint64_t kind_mask);
        std::vector<std::optional<uint8_t>> find_memory(uint64_t position, uint64_t address, uint64_t size,
                                                        const operation_control& control);
        std::vector<self_modifying_hit> find_self_modifying_code(const operation_control& control);
        std::vector<access_event> find_calls(std::string_view name, uint64_t start, uint64_t end, const operation_control& control);
        std::vector<call_event> find_calls_to(uint64_t address, uint64_t start, uint64_t end, const operation_control& control);
        std::vector<indirect_branch> find_indirect_branches(std::span<const std::pair<uint64_t, uint64_t>> ranges, bool jumps,
                                                            const operation_control& control);
        std::vector<exception_event> find_exceptions(const operation_control& control);
        std::optional<access_event> find_previous_instruction(uint64_t step, uint32_t thread_id);
        std::optional<access_event> find_next_instruction(uint64_t step, uint32_t thread_id);
        // The events of `ranges` (in order, each within one chunk) that match `filter`, in order. Uncached chunks decode on
        // worker threads; without `with_data`, reads and writes come without their bytes (see decode_chunk).
        // `control` is checked and told about progress (in ranges) as they finish.
        std::vector<access_event> matching_events(std::span<const number_range> ranges, const event_filter& filter, bool with_data,
                                                  const operation_control& control = {});
        friend class event_read_ahead;
        // Decodes the chunks holding the events of the steps after `first` to `last` on worker threads, a few ahead of the
        // last one used, until stop_reading_ahead.
        void read_ahead(uint64_t first, uint64_t last);
        void advance_read_ahead(uint32_t next);
        void stop_reading_ahead();
        void compute_id();
        // The execute event of instruction `position`, if the trace has one.
        std::optional<access_event> execute_at(uint64_t position);
        std::optional<uint64_t> return_of_call(const access_event& call, uint64_t entry_step, uint32_t thread_id);
        std::vector<number_range> legacy_candidates(uint64_t first_page, uint64_t last_page, uint64_t kind_mask, uint64_t first_number,
                                                    uint64_t end_number);
        uint64_t first_event_at_or_after(uint64_t step);
    };

    struct trace_difference
    {
        // The differing events and their numbers in each trace. An absent event means that trace has no further event up
        // to the end both share; its number is then meaningless.
        uint64_t first_number{};
        std::optional<access_event> first{};
        uint64_t second_number{};
        std::optional<access_event> second{};
    };

    // The first event two traces record differently, comparing the kinds both recorded (with their data) from the
    // later start position to the earlier end; nothing when they agree. For a fork and its parent this is where the
    // change first shows.
    std::optional<trace_difference> first_difference(trace& first, trace& second);

    // While it lives, the trace decodes the events of a replay from position `first` to `last` ahead of their use.
    class event_read_ahead
    {
      public:
        event_read_ahead(trace& recorded, uint64_t first, uint64_t last);
        ~event_read_ahead();
        event_read_ahead(const event_read_ahead&) = delete;
        event_read_ahead& operator=(const event_read_ahead&) = delete;

      private:
        trace& trace_;
    };

    class event_reader
    {
      public:
        explicit event_reader(trace& recorded, uint64_t first_number = 0);
        event_reader(event_reader&&) = default;
        event_reader& operator=(event_reader&&) = delete;
        event_reader(const event_reader&) = delete;
        event_reader& operator=(const event_reader&) = delete;
        ~event_reader() = default;

        std::optional<access_event> next(uint64_t kind_mask = all_access_kinds);

        uint64_t last_number() const
        {
            return last_number_;
        }

      private:
        friend class trace;

        trace& trace_;
        // The events being read, from event events_first_ on, in chunk_ or, for traces without chunks, in buffer_.
        std::span<const access_event> events_{};
        uint64_t events_first_{};
        std::shared_ptr<const decoded_chunk> chunk_{};
        std::vector<access_event> buffer_{};
        size_t read_ahead_{1};
        size_t position_{};
        uint64_t last_number_{};
    };

}
