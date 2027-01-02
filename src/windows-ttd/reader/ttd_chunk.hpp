#pragma once

#include "ttd_format.hpp"

#include <algorithm>
#include <bit>
#include <functional>
#include <map>
#include <memory>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

namespace sogen::ttd
{
    struct decoded_chunk
    {
        std::vector<access_event> events{};
    };

    using bulk_block = std::shared_ptr<const std::vector<std::byte>>;
    using bulk_resolver = std::function<bulk_block(uint64_t index)>;

    // A map from uint64 keys to uint64 values that only grows: open addressing with linear probing. The recorder and the
    // chunk codec look keys up for every event, where std::unordered_map's node allocations and pointer chasing dominated.
    class flat_map
    {
      public:
        const uint64_t* find(const uint64_t key) const
        {
            if (key == empty_key)
            {
                return this->has_empty_key_ ? &this->empty_key_value_ : nullptr;
            }
            if (this->slots_.empty())
            {
                return nullptr;
            }
            for (auto index = this->home(key);; index = (index + 1) & this->mask_)
            {
                const auto& slot = this->slots_[index];
                if (slot.key == key)
                {
                    return &slot.value;
                }
                if (slot.key == empty_key)
                {
                    return nullptr;
                }
            }
        }

        void set(const uint64_t key, const uint64_t value)
        {
            if (key == empty_key)
            {
                this->has_empty_key_ = true;
                this->empty_key_value_ = value;
                return;
            }
            if ((this->size_ + 1) * 2 > this->slots_.size())
            {
                this->grow();
            }
            for (auto index = this->home(key);; index = (index + 1) & this->mask_)
            {
                auto& slot = this->slots_[index];
                if (slot.key == key)
                {
                    slot.value = value;
                    return;
                }
                if (slot.key == empty_key)
                {
                    slot = {.key = key, .value = value};
                    ++this->size_;
                    return;
                }
            }
        }

        // The value of the key, which is `value` for a new one. Valid until the next key is added.
        uint64_t& at_or_insert(const uint64_t key, const uint64_t value)
        {
            if (key == empty_key)
            {
                if (!this->has_empty_key_)
                {
                    this->set(key, value);
                }
                return this->empty_key_value_;
            }
            if ((this->size_ + 1) * 2 > this->slots_.size())
            {
                this->grow();
            }
            auto index = this->home(key);
            for (; this->slots_[index].key != key; index = (index + 1) & this->mask_)
            {
                if (this->slots_[index].key == empty_key)
                {
                    this->slots_[index] = {.key = key, .value = value};
                    ++this->size_;
                    break;
                }
            }
            return this->slots_[index].value;
        }

        // Removes every key and keeps the allocation.
        void clear()
        {
            std::ranges::fill(this->slots_, slot{});
            this->size_ = 0;
            this->has_empty_key_ = false;
        }

      private:
        static constexpr uint64_t empty_key = UINT64_MAX;

        struct slot
        {
            uint64_t key{empty_key};
            uint64_t value{};
        };

        std::vector<slot> slots_{};
        size_t mask_{};
        size_t shift_{};
        size_t size_{};
        bool has_empty_key_{};
        uint64_t empty_key_value_{};

        size_t home(const uint64_t key) const
        {
            return static_cast<size_t>((key * 0x9E3779B97F4A7C15ULL) >> this->shift_);
        }

        void grow()
        {
            const auto old = std::move(this->slots_);
            const size_t capacity = old.empty() ? 1024 : old.size() * 2;
            this->slots_.assign(capacity, {});
            this->mask_ = capacity - 1;
            this->shift_ = 64 - static_cast<size_t>(std::countr_zero(capacity));
            this->size_ = 0;
            for (const auto& entry : old)
            {
                if (entry.key != empty_key)
                {
                    this->set(entry.key, entry.value);
                }
            }
        }
    };

    // Distinct executed instructions of a whole recording, in order of first execution.
    class code_table
    {
      public:
        uint64_t id_of(const access_event& execute);

        const std::vector<code_entry>& entries() const
        {
            return entries_;
        }

      private:
        std::vector<code_entry> entries_{};
        std::vector<uint64_t> previous_version_{};
        flat_map latest_version_{};
    };

    // A chunk is a zstd frame of a header and eight streams: one tag byte per event (kind, irregular step, and new code
    // or known value flags), then varint steps, instruction pointers, code ids, addresses, sizes, access data, and bulk
    // references. Each stream predicts from earlier events of the same chunk only, so chunks decode independently given
    // the code table and the bulk blocks. Accesses larger than an event payload keep their bytes in a bulk block; their
    // payload holds the offset and block index, which `bulk` resolves. encode_chunk returns the frame's content; the
    // caller compresses it.
    //
    // Encoding needs no shared recorder state, so it can run on a worker: `code_ids` holds the code table id of each
    // execute event in order, and `bulk` the bytes of every large access in the chunk, which all lie in one block. In the
    // segments of a trace index, the large host writes lie in a block of their own, `recorded_bulk`.
    struct chunk_bulk_bytes
    {
        uint64_t block{};
        // Offset of bytes->front() within the block.
        uint64_t offset{};
        bulk_block bytes{};
    };

    // Instructions at consecutive addresses that the encoder may be given repeatedly. Their code ids never change once used.
    struct code_run
    {
        std::span<const uint64_t> addresses{};
        std::span<const uint8_t> sizes{};
        std::span<const uint64_t> code_ids{};
    };

    // Encodes the events of a chunk one after another, as encode_chunk does.
    class chunk_encoder
    {
      public:
        explicit chunk_encoder(chunk_bulk_bytes bulk = {}, chunk_bulk_bytes recorded_bulk = {});
        ~chunk_encoder();
        chunk_encoder(const chunk_encoder&) = delete;
        chunk_encoder& operator=(const chunk_encoder&) = delete;
        chunk_encoder(chunk_encoder&&) = delete;
        chunk_encoder& operator=(chunk_encoder&&) = delete;

        void execute(const access_event& event, uint64_t code_id);
        // The instructions `first` to `end` - 1 of the run, the first one at position `step`. The run outlives the encoder.
        void execute(const code_run& run, size_t first, size_t end, uint64_t step);
        void access(const access_event& event);
        std::vector<std::byte> finish();

      private:
        struct state;
        std::unique_ptr<state> state_{};
    };

    std::vector<std::byte> encode_chunk(std::span<const access_event> events, std::span<const uint64_t> code_ids,
                                        const chunk_bulk_bytes& bulk);
    // Without `with_data`, reads and writes keep their positions, addresses, and sizes but not their bytes: no bulk block
    // is resolved, and reads predicted from known memory come out as zeros. Execute events are complete either way.
    // The events take over the allocation of `reuse`.
    decoded_chunk decode_chunk(std::span<const std::byte> compressed, std::span<const code_entry> code, const bulk_resolver& bulk,
                               bool with_data = true, decoded_chunk reuse = {});

    struct event_filter
    {
        uint64_t kind_mask{};
        // The memory an event must overlap, both ends included.
        uint64_t first_address{};
        uint64_t last_address{UINT64_MAX};
        // An additional condition, unless empty.
        std::function<bool(const access_event&)> condition{};

        bool matches(const access_event& event) const
        {
            return (this->kind_mask & static_cast<uint64_t>(event.kind)) && event.size && event.address <= this->last_address &&
                   this->first_address <= event.address + std::min(event.size - 1, UINT64_MAX - event.address) &&
                   (!this->condition || this->condition(event));
        }
    };

    // The events `first` to `end` - 1 of a chunk of `event_count` events that match `filter`, without storing the others;
    // the whole chunk is checked as decode_chunk does.
    std::vector<access_event> decode_matching_events(std::span<const std::byte> compressed, std::span<const code_entry> code,
                                                     const bulk_resolver& bulk, bool with_data, uint64_t event_count, uint64_t first,
                                                     uint64_t end, const event_filter& filter);

    // A page block stores page deltas, chunks (as deltas while the page repeats), and kinds as three streams.
    std::vector<std::byte> encode_page_block(std::span<const page_entry> entries);
    std::vector<page_entry> decode_page_block(std::span<const std::byte> compressed, const page_block& block);

    struct syscall_table
    {
        std::vector<syscall_entry> entries{};
        // The names of the ids that occur, as the recording emulator's ntdll and win32u export them.
        std::map<uint32_t, std::string> names{};
        // One per entry, or none when the trace has no syscall registers section.
        std::vector<syscall_register_entry> registers{};
    };

    // The syscalls section is a zstd frame of the entry and name counts, six stream sizes, and six streams: step deltas,
    // event_number gaps (to the end of the previous entry's events), ids, and event counts as varints, results as
    // little-endian uint64 values, and the names as varint id, varint length, and bytes.
    std::vector<std::byte> encode_syscalls(const syscall_table& table);
    syscall_table decode_syscalls(std::span<const std::byte> compressed);

    // The syscall registers section is a zstd frame of the entry count, seven stream sizes, and seven streams: the four
    // arguments and the stack pointer as little-endian uint64 values, a byte per entry saying where its resume result is
    // (resume_unknown, resume_is_result, or resume_stored: the next value of the last stream), and those stored results
    // as little-endian uint64 values. `registers` has an element for each of `entries`.
    std::vector<std::byte> encode_syscall_registers(std::span<const syscall_entry> entries,
                                                    std::span<const syscall_register_entry> registers);
    std::vector<syscall_register_entry> decode_syscall_registers(std::span<const std::byte> compressed,
                                                                 std::span<const syscall_entry> entries);

    // The process-images section is a zstd frame of varints and length-prefixed bytes: count, then per entry the
    // position and event-number deltas, executable, argv count and strings, and environment count and strings.
    std::vector<std::byte> encode_process_images(std::span<const process_image_entry> images);
    std::vector<process_image_entry> decode_process_images(std::span<const std::byte> compressed);

    // A symbol a module's export directory lists; `name` is "#<ordinal>" for one exported by ordinal only.
    struct module_export
    {
        uint64_t rva{};
        uint64_t ordinal{};
        std::string name{};
        // For an export the loader resolves in another module, that export as "module.dll!name" or
        // "module.dll!#<ordinal>", with an API set name already resolved to its host module; then `rva` points at the
        // forwarder string. Empty otherwise.
        std::string forwarder{};
    };

    // A module mapped into the process: present from load_step (after load_event_number events; the start of the trace
    // for modules mapped before it) until unload_step, if it was unmapped while recording.
    struct module_entry
    {
        uint64_t base{};
        uint64_t size{};
        uint64_t load_step{};
        uint64_t load_event_number{};
        std::optional<uint64_t> unload_step{};
        std::optional<uint64_t> unload_event_number{};
        std::string name{};
        std::string path{};
        // Sorted by RVA, then name; null for traces without the exports section. Shared, so copies stay cheap.
        std::shared_ptr<const std::vector<module_export>> exports{};
        // The PE header's machine (0x8664 for x64 code, 0x14c for 32-bit code in a WoW64 process); 0 for traces without
        // the module machines section.
        uint16_t machine{};
    };

    // From event `event_number` (at step `step`) on, thread `thread_id` runs: with execute events recorded, the event is
    // the thread's first instruction after the switch.
    struct thread_switch
    {
        uint64_t step{};
        uint64_t event_number{};
        uint32_t thread_id{};
    };

    struct thread_table
    {
        std::vector<thread_switch> switches{};
        // UTF-8 names of the threads that ran, empty for unnamed ones.
        std::map<uint32_t, std::string> names{};
    };

    // The modules section is a zstd frame of a varint count and per module, as varints: base, size, load step, load
    // event number, unload step + 1 (0 while loaded at the end), unload event number, then the name and the path as a
    // varint length and UTF-8 bytes.
    std::vector<std::byte> encode_modules(std::span<const module_entry> modules);
    std::vector<module_entry> decode_modules(std::span<const std::byte> compressed);

    // The exports section is a zstd frame of the module count (that of the modules section, whose order it follows) and
    // three stream sizes as little-endian uint64 values, then three streams over each module's exports in ordinal
    // order: per module the export count and per export the ordinal delta as varints; the RVAs as little-endian uint32
    // values; and the names as the varint length of the prefix shared with the previous name of the module, then the
    // rest as a varint length and UTF-8 bytes (empty for an export by ordinal only). decode_exports fills in the exports
    // of the decoded modules.
    std::vector<std::byte> encode_exports(std::span<const module_entry> modules);
    void decode_exports(std::span<const std::byte> compressed, std::span<module_entry> modules);

    // The export forwarders section is a zstd frame of varints: the module count (that of the modules section), then
    // per module the number of forwarded exports and per forwarded export, in ordinal order, the ordinal delta and the
    // forwarder as a length and UTF-8 bytes. decode_export_forwarders fills them into the decoded exports.
    std::vector<std::byte> encode_export_forwarders(std::span<const module_entry> modules);
    void decode_export_forwarders(std::span<const std::byte> compressed, std::span<module_entry> modules);

    // The module machines section is a zstd frame of varints: the module count (that of the modules section), then
    // each module's PE machine. decode_module_machines fills them into the decoded modules.
    std::vector<std::byte> encode_module_machines(std::span<const module_entry> modules);
    void decode_module_machines(std::span<const std::byte> compressed, std::span<module_entry> modules);

    // The thread stacks section is a zstd frame of varints: the entry count, then per thread (in the order they first
    // ran) its id, the step and event number deltas, and its TEB, stack base, stack limit, 32-bit TEB, 32-bit stack base
    // and 32-bit stack limit.
    std::vector<std::byte> encode_thread_stacks(std::span<const thread_stack> stacks);
    std::vector<thread_stack> decode_thread_stacks(std::span<const std::byte> compressed);

    // The memory regions section is a zstd frame of varints: the name count and the names, then the region count and
    // per region the step and event number deltas, the address relative to the previous region's (zigzag), the size,
    // the distance from the allocation base plus one (0: no base), the allocation protection, state, type, protection,
    // kind, and the name index plus one (0: none).
    std::vector<std::byte> encode_memory_regions(const memory_region_table& table);
    memory_region_table decode_memory_regions(std::span<const std::byte> compressed);

    // The checkpoint memory section is a zstd frame of varints: the checkpoint count, then each checkpoint's offset.
    std::vector<std::byte> encode_checkpoint_memory_offsets(std::span<const uint64_t> offsets);
    std::vector<uint64_t> decode_checkpoint_memory_offsets(std::span<const std::byte> compressed);

    // A checkpoint's state relative to its base's: `objects`, the state without guest memory contents
    // (windows_emulator::serialize_without_memory_contents), and the contents of each committed page that may differ
    // from the base's, by ascending address. Every other committed page holds the base's bytes, or zeros where the base
    // had none.
    struct checkpoint_page_contents
    {
        std::vector<uint64_t> pages{};
        // The decoded frame, whose last 4096 bytes per page are the contents.
        std::vector<std::byte> frame{};

        const std::byte* contents(const size_t index) const
        {
            return frame.data() + frame.size() - ((pages.size() - index) * 4096);
        }
    };

    // A page checkpoint is the size of its objects frame as a little-endian uint64, the objects as a zstd delta against
    // the base's objects, then a zstd frame of the page count and the page number deltas as varints followed by the
    // contents. That frame is a delta against `bulk_reference`, the bulk blocks recorded between the base and the
    // checkpoint (as for state deltas: when the base is at most bulk_reference_span back), unless they are empty.
    std::vector<std::byte> encode_page_checkpoint(std::span<const std::byte> objects, std::span<const uint64_t> pages,
                                                  std::span<const std::byte> contents, std::span<const std::byte> base_objects,
                                                  std::span<const std::byte> bulk_reference, int level,
                                                  unsigned workers = std::numeric_limits<unsigned>::max());
    std::vector<std::byte> decode_page_checkpoint_objects(std::span<const std::byte> encoded, std::span<const std::byte> base_objects);
    checkpoint_page_contents decode_page_checkpoint_contents(std::span<const std::byte> encoded, std::span<const std::byte> bulk_reference);

    // The page checkpoints section is a zstd frame of varints: the count, then the checkpoint index deltas.
    std::vector<std::byte> encode_page_checkpoint_indices(std::span<const uint64_t> indices);
    std::vector<uint64_t> decode_page_checkpoint_indices(std::span<const std::byte> compressed);

    // The written pages section is a zstd frame of varints: the interval count, then per interval the page count and the
    // page number deltas.
    std::vector<std::byte> encode_written_pages(std::span<const std::vector<uint64_t>> intervals);
    std::vector<std::vector<uint64_t>> decode_written_pages(std::span<const std::byte> compressed);

    // The clock section is a zstd frame: the frequency, the zigzag encoded system start, the idle time count, then per entry
    // the step delta and the zigzag encoded tick delta, all as varints, followed by the shared data.
    std::vector<std::byte> encode_clock(const recorded_clock& clock);
    recorded_clock decode_clock(std::span<const std::byte> compressed);

    // The registry hives section is a zstd frame: the hive count as a varint, then per hive its name as a varint length
    // and UTF-8 bytes, the file size and the range count as varints, and per range the gap from the end of the previous
    // range (from 0 for the first), the length, and the bytes.
    std::vector<std::byte> encode_registry_hives(std::span<const recorded_hive_file> hives);
    std::vector<recorded_hive_file> decode_registry_hives(std::span<const std::byte> compressed);

    // The network_inputs section: zstd over the first position and the input count, then per input its call (one
    // byte), stream, argument, zigzagged value and data size as varints, and the data.
    std::vector<std::byte> encode_network_inputs(const network_inputs& inputs);
    network_inputs decode_network_inputs(std::span<const std::byte> compressed);

    // The process_inputs section: zstd over a flag byte (1 managed, 2 child processes allowed) and the input count, then
    // per input its tick delta, call (one byte), process and data size, and the data; numbers are varints.
    std::vector<std::byte> encode_process_inputs(const process_inputs& inputs);
    process_inputs decode_process_inputs(std::span<const std::byte> compressed);

    // The native_replay_inputs section: zstd over the input count, then per input its step delta, kind, call, argument,
    // continuation, ordered effects, and opaque platform control state.
    std::vector<std::byte> encode_native_replay_inputs(const native_replay_inputs& inputs);
    native_replay_inputs decode_native_replay_inputs(std::span<const std::byte> compressed);
    // The native_replay_delta_inputs section has the same fields, but each state is a zstd frame referencing the
    // preceding decompressed state and the section itself is not compressed.
    std::vector<std::byte> encode_native_replay_delta_inputs(const native_replay_inputs& inputs);
    native_replay_inputs decode_native_replay_delta_inputs(std::span<const std::byte> bytes);

    // The external_states section: zstd over an entry count, monotonic step and event-number deltas, and each opaque
    // non-memory emulator state.
    std::vector<std::byte> encode_external_states(const external_states& states);
    external_states decode_external_states(std::span<const std::byte> compressed);

    // The external_write_events section: zstd over an entry count and monotonic event-number deltas.
    std::vector<std::byte> encode_external_write_events(const external_write_events& events);
    external_write_events decode_external_write_events(std::span<const std::byte> compressed);

    // The windows_replay_inputs section: zstd over checkpoint external-state/thread-ID counts, per-external-state
    // memory-map counts, and the exact position and value of every noninitial thread ID allocation.
    std::vector<std::byte> encode_windows_replay_inputs(const windows_replay_inputs& inputs);
    windows_replay_inputs decode_windows_replay_inputs(std::span<const std::byte> compressed);

    // The native network events section: zstd over an event count and monotonic step deltas, followed by process/socket
    // identity, text fields, byte/error/outcome fields and complete guest-visible payload bytes.
    std::vector<std::byte> encode_native_network_records(const native_network_records& records);
    native_network_records decode_native_network_records(std::span<const std::byte> compressed);

    // The threads section is a zstd frame of varints: the switch count, per switch the step and event number deltas
    // and the thread id; then the name count, per name the thread id and the name as a length and UTF-8 bytes.
    // The register snapshots section is a zstd frame of varints: the entry count, then per entry the step and
    // event_number deltas, the offset relative to the end of the previous entry's bytes (zigzag), the size, and the
    // distance back to the base entry (0 for an entry without a base).
    std::vector<std::byte> encode_register_snapshots(std::span<const register_snapshot_entry> entries);
    std::vector<register_snapshot_entry> decode_register_snapshots(std::span<const std::byte> compressed);

    // The mapping changes section is a zstd frame of varints: the count, then per change the step and event_number
    // deltas, the address relative to the previous change's (zigzag), and the size.
    std::vector<std::byte> encode_mapping_changes(std::span<const mapping_change> changes);
    std::vector<mapping_change> decode_mapping_changes(std::span<const std::byte> compressed);

    // The section views section is a zstd frame of varints: the count, then per view in mapping order its storage,
    // offset, address and size, the step and event_number deltas to the previous view's mapping, and 0 for a view never
    // unmapped, or else the distance from its mapping to its unmapping in steps plus one and in events.
    std::vector<std::byte> encode_section_views(std::span<const section_view> views);
    std::vector<section_view> decode_section_views(std::span<const std::byte> compressed);

    std::vector<std::byte> encode_threads(const thread_table& threads);
    thread_table decode_threads(std::span<const std::byte> compressed);

    // A bulk block is a zstd frame of its bytes after an x86-64 filter that turns branch and RIP-relative
    // displacements into absolute block offsets (`filtered`; version 7 traces store the bytes unfiltered). An empty
    // result means compression or decompression failed.
    std::vector<std::byte> encode_bulk_block(std::span<const std::byte> data, int level,
                                             unsigned workers = std::numeric_limits<unsigned>::max());
    std::vector<std::byte> decode_bulk_block(std::span<const std::byte> compressed, bool filtered);
}
