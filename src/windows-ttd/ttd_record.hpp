#pragma once

// Recording and replay verification: the parts of windows-ttd that run an emulator. The reader is ttd_trace.hpp.

#include <cstdint>
#include <cstddef>
#include <array>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include <windows_emulator.hpp>
#include <emulator/scoped_hook.hpp>

#include "ttd_compressor.hpp"
#include "ttd_network.hpp"
#include "ttd_processes.hpp"
#include "ttd_keyframes.hpp"
#include "ttd_trace.hpp"
#include "ttd_ui.hpp"

namespace sogen::ttd
{
    // Keeps a callback in one of the emulator's callback lists until destroyed or reset.
    template <typename Signature>
    class scoped_callback
    {
      public:
        scoped_callback() = default;

        scoped_callback(utils::callback_list<Signature>& list, std::function<Signature> callback)
            : list_(&list),
              id_(list.add(std::move(callback)))
        {
        }

        ~scoped_callback()
        {
            reset();
        }

        scoped_callback(const scoped_callback&) = delete;
        scoped_callback& operator=(const scoped_callback&) = delete;

        scoped_callback(scoped_callback&& other) noexcept
        {
            *this = std::move(other);
        }

        scoped_callback& operator=(scoped_callback&& other) noexcept
        {
            if (this != &other)
            {
                reset();
                list_ = std::exchange(other.list_, nullptr);
                id_ = other.id_;
            }
            return *this;
        }

        void reset()
        {
            if (list_)
            {
                list_->remove(id_);
                list_ = nullptr;
            }
        }

      private:
        utils::callback_list<Signature>* list_{};
        utils::callback_id_type id_{};
    };

    using syscall_callback = scoped_callback<void(uint32_t syscall_id)>;
    using module_callback = scoped_callback<void(mapped_module& mod)>;
    using instruction_callback = scoped_callback<void(uint64_t address, size_t size)>;
    using region_callback = scoped_callback<void(uint64_t address, uint64_t size)>;

    // A run of instructions the backend translated, as the workers that encode events see it.
    struct executed_block
    {
        std::vector<uint64_t> addresses{};
        std::vector<uint8_t> sizes{};
        std::vector<uint8_t> bytes{};
        // Assigned in the order of first execution, which is why only the first ones may be there yet.
        std::vector<uint64_t> code_ids{};
        size_t known_code_ids{};
    };

    // Where in the instruction stream a position in the execution log is.
    struct log_position
    {
        const executed_block* block{};
        // How many instructions of the block have passed.
        uint32_t instructions{};
        uint64_t step{};
        uint64_t ip{};
    };

    enum class recording_mode : uint8_t
    {
        full,
        // Only what a replay needs, which rebuilds the guest's accesses (see trace::light).
        light,
    };

    // For the recorder of an index segment (see ttd_index.hpp).
    struct segment_recording
    {
        // The number of the bulk block for the large guest accesses.
        uint64_t bulk_block{};
        // The block of the light trace that large host writes refer to.
        chunk_bulk_bytes recorded_bulk{};
    };

    class recorder
    {
      public:
        // With `replayed`, the emulator replays that trace: the host's answers stay the recorded ones, and host writes
        // come from append_host_write. With `segment` too, it writes an index segment of everything up to finish().
        recorder(windows_emulator& emu, const std::filesystem::path& path, uint64_t requested_kinds = all_access_kinds,
                 manifest_entries manifest = {}, const trace* replayed = nullptr, recording_mode mode = recording_mode::full,
                 std::optional<segment_recording> segment = {});
        ~recorder();
        recorder(const recorder&) = delete;
        recorder& operator=(const recorder&) = delete;
        void checkpoint();
        void finish();
        void add_network_event(native_network_record event);

        // What the replay takes from the recording, for a recorder with `replayed`.
        void append_host_write(const access_event& event, std::span<const std::byte> data);
        void record_external_state();
        void record_external_write();

        void set_manifest(std::string key, std::string value);

      private:
        static constexpr size_t events_per_chunk = 65536;
        static constexpr size_t checkpoints_per_level = 16;
        static constexpr size_t checkpoint_levels = 8;
        // Chunks and bulk blocks compress on background threads, yet those still slow the emulation thread down. Level
        // 19 chunks made a beacon recording's emulation about 25% slower than level 3, for traces 9% smaller; the bulk
        // block level made no measurable difference.
        static constexpr int chunk_compression_level = 3;
        static constexpr int bulk_compression_level = 19;
        // A light recording or an index segment is done long before blocks of mapped images compress at level 19.
        static constexpr int fast_bulk_compression_level = 3;
        static constexpr size_t bulk_workers = 4;
        static constexpr size_t max_pending_compressions = 16;
        // A state delta takes about 120 ms at full size, longer than recording the 500,000 instructions between
        // checkpoints once events are cheap, so several compress at once. Each pending one holds a full emulator state.
        static constexpr size_t checkpoint_workers = 4;
        static constexpr size_t max_pending_checkpoints = 2;

        windows_emulator& emu_;
        bool light_{};
        std::optional<segment_recording> segment_{};
        std::filesystem::path path_;
        std::ofstream file_;
        file_header header_{};
        std::vector<chunk_entry> chunks_{};
        std::vector<page_entry> pages_{};
        std::vector<checkpoint_entry> checkpoints_{};
        code_table code_{};
        std::vector<bulk_entry> bulk_table_{};
        manifest_entries manifest_{};
        std::shared_ptr<std::vector<std::byte>> current_bulk_{std::make_shared<std::vector<std::byte>>()};
        // Size of current_bulk_ when the open chunk started.
        uint64_t chunk_bulk_start_{};
        // The last bulk_reference_span closed blocks, oldest first.
        std::deque<bulk_block> recent_bulk_{};
        background_compressor bulk_compressor_{[level = light_ || segment_ ? fast_bulk_compression_level : bulk_compression_level](
                                                   const std::span<const std::byte> data) { return encode_bulk_block(data, level, 0); },
                                               bulk_workers, max_pending_compressions};
        // Encodes and compresses chunks (see flush_chunk).
        background_compressor chunk_compressor_{{}, chunk_workers(), 2 * chunk_workers()};
        background_compressor checkpoint_compressor_{{}, checkpoint_workers, max_pending_checkpoints};

        // Register snapshots (see register_snapshot_entry), taken when every access kind is recorded and the backend
        // reports host register changes.
        static constexpr uint64_t register_snapshot_interval = 25000;
        static constexpr size_t register_snapshots_per_base = 64;
        static constexpr size_t max_pending_register_snapshots = 64;
        bool snapshots_registers_{};
        std::vector<register_snapshot_entry> register_snapshots_{};
        std::optional<uint64_t> snapshot_register_generation_{};
        bool host_changed_memory_{};
        std::shared_ptr<const std::vector<std::byte>> register_base_{};
        static constexpr size_t register_workers = 4;
        background_compressor register_compressor_{{}, register_workers, max_pending_register_snapshots};
        bool at_block_start_{};
        scoped_hook block_hook_{};
        std::vector<mapping_change> mapping_changes_{};
        void snapshot_registers(uint64_t position);
        static constexpr uint64_t no_recent_page = UINT64_MAX;
        // Each chunk's entries for pages_, filled in by the worker that encodes it.
        std::vector<std::shared_ptr<std::vector<page_entry>>> chunk_pages_{};
        // With page checkpoints, the pages guest and host writes changed, each at least once per page_checkpoint_base.
        std::vector<uint64_t> written_pages_{};
        flat_map written_page_index_{};
        std::array<uint64_t, 64> recent_written_pages_{};
        void note_written_pages(uint64_t address, uint64_t size);
        // In a light recording, per interval between checkpoints, the pages guest instructions wrote to.
        std::vector<std::vector<uint64_t>> interval_written_pages_{};
        // Those that failed, which full recordings have as events too.
        std::vector<uint64_t> write_fault_pages_{};
        scoped_callback<void(uint64_t address, size_t size)> write_fault_callback_{};
        void take_written_pages();
        // With execute events recorded, the address of the instruction running now, which guest accesses share.
        bool tracks_instructions_{};
        uint64_t instruction_ip_{};

        // Executed instruction bytes by address, so most execute events skip reading guest memory. Only kept while
        // every way code can change is observed: guest and host writes are recorded and mapping changes reported.
        struct cached_instruction
        {
            uint64_t address{};
            uint64_t size{};
            std::array<uint8_t, inline_data_limit> bytes{};
            // The instruction's id in code_.
            uint64_t code_id{};
            // Index in cached_instructions_ of the instruction that ran after this one last time.
            size_t next{SIZE_MAX};
        };

        // Host window events, when the emulator has a recordable UI backend.
        recordable_ui_backend* ui_{};
        std::vector<ui_input_entry> ui_inputs_{};
        network_inputs network_inputs_{};
        native_network_records network_events_{};

        // Stops the tap logging into network_inputs_ before that goes away.
        struct network_recording
        {
            std::optional<network_tap> tap{};
            network_recording() = default;
            network_recording(const network_recording&) = delete;
            network_recording& operator=(const network_recording&) = delete;

            ~network_recording()
            {
                if (tap)
                {
                    tap->stop_recording();
                }
            }
        } network_recording_{};

        process_inputs process_inputs_{};
        process_recording process_recording_{};

        syscall_table syscalls_{};

        // The syscall whose handler is running: its step and the event count when the handler started, the registers it
        // was dispatched with, and its thread.
        struct open_syscall
        {
            syscall_entry entry{};
            syscall_register_entry registers{};
            std::optional<uint32_t> thread_id{};
        };

        std::optional<open_syscall> open_syscall_{};
        syscall_callback syscall_enter_{};
        syscall_callback syscall_exit_{};
        void close_syscall(uint32_t id);
        // The index in syscalls_ of the syscall that returned last and its thread, until the next instruction runs.
        std::optional<std::pair<size_t, uint32_t>> returned_syscall_{};
        // By thread, the index of the syscall a thread that switched away on return made, until the thread runs again.
        std::unordered_map<uint32_t, size_t> suspended_syscalls_{};
        void note_syscall_resume(bool thread_switched);

        std::vector<module_entry> modules_{};
        // Index in modules_ of each loaded module by image base.
        std::unordered_map<uint64_t, size_t> loaded_modules_{};
        module_callback module_load_{};
        module_callback module_unload_{};
        void add_module(const mapped_module& mod);

        thread_table threads_{};
        std::optional<uint32_t> running_thread_{};
        // The stack of each thread that ran, taken from its TEB when it first ran.
        std::vector<thread_stack> thread_stacks_{};
        // Per checkpoint, where the memory manager's state begins in it (the checkpoint memory section).
        std::vector<uint64_t> checkpoint_memory_offsets_{};
        // Per checkpoint of a light recording, the size of the section view manager's state (the section memory section).
        std::vector<uint64_t> checkpoint_section_sizes_{};
        // Exact event and memory-map progress captured in each checkpoint state.
        std::vector<checkpoint_state_boundary> checkpoint_state_boundaries_{};
        external_states external_states_{};
        external_write_events external_write_events_{};
        windows_replay_inputs windows_replay_inputs_{};
        size_t external_state_size_{};
        void record_thread_id(uint32_t id);
        // The memory map at the start and its changes, and the index of each mapped file's name.
        memory_region_table memory_regions_{};
        std::unordered_map<std::string, uint32_t> memory_region_names_{};
        uint32_t memory_region_name(uint64_t address);
        void name_mapped_files(uint64_t first_event);
        // Lists the regions in [address, address + size) as they are now; at the start (`initial`), only reserved ones.
        void note_memory_regions(uint64_t address, uint64_t size, bool initial);
        std::vector<section_view> section_views_{};
        // Index in section_views_ of each mapped view by address.
        std::unordered_map<uint64_t, size_t> mapped_section_views_{};
        void note_section_view(const section_view_manager::mapped_view& view, section_view_manager::view_change change);
        // Returns whether another thread runs than at the previous call.
        bool note_thread(uint64_t step, uint64_t event_number);
        void note_thread_stack(const emulator_thread& thread, uint64_t step, uint64_t event_number);

        bool caches_instructions_{};
        // Index in cached_instructions_ by address; a forgotten instruction keeps its entry with size 0.
        flat_map instruction_cache_{};
        std::vector<cached_instruction> cached_instructions_{};
        size_t previous_instruction_{SIZE_MAX};
        const cached_instruction* find_cached_instruction(uint64_t address, size_t size);
        // Index in cached_pages_ by page number: the cached instruction addresses in each page.
        flat_map cached_instructions_by_page_{};
        std::vector<std::vector<uint64_t>> cached_pages_{};
        // The last page a write found without cached instructions, so writes to it skip the lookup.
        uint64_t code_free_page_{no_recent_page};
        void forget_instructions(uint64_t address, uint64_t size);
        // Entry k: the state of the latest checkpoint whose index is a multiple of checkpoints_per_level^k.
        std::vector<std::shared_ptr<const std::vector<std::byte>>> base_states_{};

        // Checkpoints after the first are page checkpoints when the trace records every change to guest memory (guest
        // and host writes, and mapping changes). Compressing a full state at every checkpoint, even on other threads,
        // made recording about 30% slower; a page checkpoint holds only the pages changed since its base.
        bool page_checkpoints_{};
        std::vector<uint64_t> page_checkpoint_indices_{};

        // A checkpoint that page checkpoints are based on: its state without memory contents, and the sizes of written_pages_
        // and mapping_changes_ when it was taken.
        struct page_checkpoint_base
        {
            std::shared_ptr<const std::vector<std::byte>> objects{};
            size_t written_pages{};
            size_t mapping_changes{};
        };

        // Entry k: as base_states_.
        std::vector<page_checkpoint_base> page_bases_{};
        page_checkpoint_base current_page_base(windows_emulator::state_layout& layout, const std::function<void()>& capture_memory = {});
        // The size of written_pages_, after which every page is entered again.
        size_t begin_written_pages();
        // The addresses of the committed pages that guest or host writes or mapping changes touched since `base`.
        std::vector<uint64_t> changed_pages(const page_checkpoint_base& base) const;
        void write_page_checkpoint(uint64_t step);

        // Allocations of released checkpoint states, reused for later ones: a fresh allocation of a whole state costs
        // a page fault per page while serializing.
        struct state_pool
        {
            std::mutex mutex{};
            std::vector<std::vector<std::byte>> free{};
        };

        std::shared_ptr<state_pool> state_pool_{std::make_shared<state_pool>()};
        scoped_hook write_hook_{};
        scoped_hook read_hook_{};
        scoped_hook execute_hook_{};
        instruction_callback instruction_callback_{};
        scoped_hook host_write_hook_{};
        region_callback region_callback_{};
        bool finished_{};

        // Events reach the workers that encode them as the log of the backend, which holds the events of the host and of
        // backends without a log as records of their own. Here they are only counted.
        static constexpr size_t event_memory_size = size_t{1536} * 1024;
        using event_memory = std::unique_ptr<std::array<uint64_t, (event_memory_size + execution_log::reserve) / sizeof(uint64_t)>>;

        struct event_memory_pool
        {
            std::mutex mutex{};
            std::vector<event_memory> free{};
        };

        std::shared_ptr<event_memory_pool> event_memory_pool_{std::make_shared<event_memory_pool>()};
        std::shared_ptr<event_memory> event_memory_{};
        execution_log host_log_{};
        execution_log* log_{&host_log_};
        bool logs_execution_{};
        // Up to where the events are counted, and where those of the open chunk begin.
        std::byte* counted_{};
        const std::byte* chunk_begin_{};
        log_position log_position_{};
        log_position chunk_position_{};
        uint64_t chunk_event_count_{};
        uint64_t chunk_first_step_{};
        uint64_t last_event_step_{};
        std::deque<executed_block> executed_blocks_{};
        std::unordered_map<uint64_t, std::vector<executed_block*>> executed_blocks_at_{};
        executed_block* current_block_{};

        void record_instruction(uint64_t address, size_t reported_size);
        void start_execution_log();
        void start_light_recording();
        void use_new_event_memory();
        void make_event_room();
        // Counts what was logged since the last call.
        void count_events();
        void count_event(uint64_t step);
        void count_instructions(uint32_t end);
        void enter_block(log_record& record, uint32_t counted);
        executed_block* executed_block_of(const logged_block& block);
        void assign_code_ids(executed_block& block, uint32_t end);
        // Of everything that executed so far.
        uint64_t event_count();

        std::array<uint8_t, inline_data_limit> append_event(access_kind kind, uint64_t address, size_t size);
        // `payload` is how the event of a large access refers to its data, if the data is in a block already.
        void append_data_event(access_kind kind, uint64_t address, std::span<const std::byte> data, std::optional<uint64_t> ip = {},
                               const std::optional<std::array<uint8_t, inline_data_limit>>& payload = {});
        void push_event(const access_event& event, uint64_t code_id = 0);
        void flush_chunk();
        static size_t chunk_workers();
        void close_bulk_block();
        void write_compressed(bool wait);
        void write_checkpoint(uint64_t step);
        void close_interval(uint64_t step);
        uint64_t append_to_file(std::span<const std::byte> bytes);

        uint64_t open_bulk_block() const
        {
            return segment_ ? segment_->bulk_block : bulk_table_.size();
        }

        std::vector<page_block> write_page_index();
        void finish_segment(std::span<const page_block> page_blocks);
        void write_sections(std::span<const section_entry> sections);
    };

    class recorded_files;

    // Checks every event a replay produces against the recording and stops the emulator at the first difference.
    //
    // Syscalls and host writes are the environment's input to the guest (statuses, network data, file contents). When
    // the trace records syscalls, each one is checked as a unit: its id, its events (host writes), and the result it
    // leaves in RAX. Unless `strict`, a syscall whose live events or result differ (a live network answer, a file that is gone)
    // has its live writes undone and the recorded writes and result applied, so the guest sees what it saw while
    // recording; emulator state outside guest memory and registers keeps the live outcome. A live host write outside a
    // syscall (or in a trace without syscalls) that matches its recorded event in position, address, and size but
    // carries other bytes takes the recorded bytes. When the recording's process manager changed memory while guest
    // code ran, a non-strict standalone replay also applies the recorded mapping changes and host writes at their
    // positions. substituted_inputs() counts all such substitutions. Strict replays report differing live inputs as
    // divergences instead, which also exposes emulator bugs such as uninitialized host bytes copied into the guest.
    class replay_verifier
    {
      public:
        // `files` are the recorded files the emulator was given, whose use counts as inputs taken from the recording.
        replay_verifier(windows_emulator& emu, trace& recorded, uint64_t from_step, bool strict = false,
                        const recorded_files* files = nullptr);
        ~replay_verifier();
        replay_verifier(const replay_verifier&) = delete;
        replay_verifier& operator=(const replay_verifier&) = delete;
        void finish();

        uint64_t verified_events() const
        {
            return verified_events_;
        }

        // The number of the next recorded event the replay should produce.
        uint64_t next_event_number() const
        {
            return first_number_ + verified_events_;
        }

        recordable_ui_backend::replay_position position() const
        {
            return {.step = emu_.get_executed_instructions(), .event_number = next_event_number()};
        }

        uint64_t substituted_inputs() const;

        // Whether the replay differed from the recording; finish() then throws.
        bool diverged() const
        {
            const auto tap = find_network_tap(emu_);
            return error_.has_value() || (tap && tap->error());
        }

        // Whether `observe_writes` sees every change to guest memory: the trace records guest and host writes.
        bool observes_all_writes() const
        {
            constexpr auto writes = static_cast<uint64_t>(access_kind::write) | static_cast<uint64_t>(access_kind::host_write);
            return (access_mask_ & writes) == writes;
        }

        // Called with the range of every replayed guest or host write (and so of every substitution).
        void observe_writes(std::function<void(uint64_t address, size_t size)> observer)
        {
            write_observer_ = std::move(observer);
        }

        // For a recorder that runs beside the replay, until either ends. It gets each host write as the recording has it:
        // those of a syscall when it returns, after its live ones were replaced. RDRAND and RDSEED are left to it.
        void share_with(recorder& replay_recorder);

      private:
        windows_emulator& emu_;
        trace& trace_;
        uint64_t first_number_{};
        event_reader reader_;
        uint64_t access_mask_{};
        scoped_hook write_hook_{};
        scoped_hook read_hook_{};
        scoped_hook execute_hook_{};
        instruction_callback instruction_callback_{};
        // The address of the instruction the replay runs now, which guest accesses share.
        uint64_t instruction_ip_{};

        // Executed instruction bytes by address, so most executes skip reading guest memory. An entry holds while no
        // write touched its page (page_epochs_) and no mapping changed (layout_epoch_, advanced as the replay passes the
        // trace's recorded mapping changes); traces without recorded mapping changes read every time.
        struct cached_code
        {
            uint64_t size{};
            std::array<uint8_t, inline_data_limit> bytes{};
            uint64_t page_epoch{};
            uint64_t layout_epoch{};
        };

        bool caches_code_{};
        flat_map code_index_{};
        std::vector<cached_code> code_cache_{};
        flat_map page_epochs_{};
        uint64_t write_epoch_{};
        uint64_t layout_epoch_{};
        std::span<const mapping_change> pending_mapping_changes_{};
        std::span<const memory_region> pending_memory_regions_{};
        std::span<const external_state_entry> pending_external_states_{};
        size_t next_external_write_{};
        size_t next_thread_id_input_{};
        bool apply_external_inputs_at_boundary(bool run_ends);
        bool apply_external_states(uint64_t step, uint64_t through_event, size_t limit);
        bool apply_external_write(uint64_t event_number);
        bool is_external_write(uint64_t event_number) const;
        bool apply_memory_regions(uint64_t step, uint64_t through_event);
        bool apply_memory_regions_through_count(uint64_t count);
        bool advance_mapping_changes_through_count(uint64_t count);
        bool apply_memory_region(const memory_region& region);
        // Drops the recorded changes the replay just made itself. Applying them later, to memory that has changed again
        // since, could release or recreate it.
        void match_memory_regions(uint64_t address, uint64_t size);
        bool applying_memory_region_{};
        region_callback region_callback_{};
        uint32_t replay_thread_id();
        std::array<uint8_t, inline_data_limit> instruction_bytes(uint64_t address, size_t size);
        // The bytes verify() read for the execute event it checked last.
        std::optional<std::array<uint8_t, inline_data_limit>> verified_instruction_{};
        uint64_t page_epoch(uint64_t address, size_t size) const;
        void note_write(uint64_t address, uint64_t size);

        scoped_hook host_write_hook_{};
        std::optional<std::string> error_{};
        uint64_t verified_events_{};
        // Zero for none.
        uint64_t time_limit_{};
        bool strict_{};
        // Set while writing recorded bytes, whose own host-write notification is not an event.
        bool substituting_{};
        uint64_t substituted_inputs_{};
        const recorded_files* files_{};
        uint64_t earlier_file_uses_{};

        struct live_event
        {
            access_event event{};
            // For a host write, the bytes it replaced; empty when they could not be read.
            std::vector<std::byte> previous{};
            std::vector<std::byte> data{};
        };

        // The recorded syscalls from the replay's start and the next one the replay should dispatch.
        std::span<const syscall_entry> syscalls_{};
        size_t next_syscall_{};
        // While a syscall's handler runs: its events, checked when it returns.
        bool in_syscall_{};
        std::function<void(uint64_t, size_t)> write_observer_{};
        recorder* recorder_{};
        void report_host_write(const access_event& event, std::span<const std::byte> data) const;
        std::vector<live_event> syscall_events_{};
        std::vector<std::byte> previous_bytes_{};
        scoped_hook host_write_before_hook_{};
        syscall_callback syscall_enter_{};
        syscall_callback syscall_exit_{};

        void verify(access_kind kind, uint64_t address, size_t size, std::span<const std::byte> data = {});
        bool matches(const access_event& expected, const access_event& observed, std::span<const std::byte> data, bool compare_data = true);
        void enter_syscall(uint32_t id);
        void exit_syscall();
        void diverge(const std::string& message);
        std::string syscall_description(const syscall_entry& entry) const;
    };

    class replay_selfmod_scanner
    {
      public:
        replay_selfmod_scanner(windows_emulator& emu, trace& recorded_writes, uint64_t capture_address = 0, size_t capture_size = 0,
                               size_t capture_wave = 1);
        ~replay_selfmod_scanner();
        void finish();

        const std::vector<self_modifying_hit>& hits() const
        {
            return hits_;
        }

        const std::vector<uint8_t>& captured_memory() const
        {
            return captured_memory_;
        }

        uint64_t missing_capture_pages() const
        {
            return missing_capture_pages_;
        }

        const std::optional<self_modifying_hit>& first_hit() const
        {
            return first_hit_;
        }

        uint64_t verified_writes() const
        {
            return verified_writes_;
        }

      private:
        windows_emulator& emu_;
        trace& recorded_writes_;
        event_reader expected_writes_;

        struct written_page
        {
            std::array<uint64_t, 64> bytes{};
            uint64_t first_number{};
        };

        std::unordered_map<uint64_t, written_page> writers_{};
        std::unordered_map<uint64_t, uint64_t> page_latest_write_{};
        scoped_hook write_hook_{};
        scoped_hook execute_hook_{};
        std::optional<self_modifying_hit> first_hit_{};
        std::vector<self_modifying_hit> hits_{};
        std::unordered_map<uint64_t, uint64_t> reported_page_writes_{};
        std::optional<std::string> error_{};
        uint64_t verified_writes_{};
        uint64_t last_write_number_{};
        uint64_t capture_address_{};
        size_t capture_size_{};
        size_t capture_wave_{1};
        std::vector<uint8_t> captured_memory_{};
        uint64_t missing_capture_pages_{};
    };
}
