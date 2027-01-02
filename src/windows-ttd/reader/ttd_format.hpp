#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace sogen::ttd
{
    enum class access_kind : uint64_t
    {
        read = 1,
        write = 2,
        execute = 4,
        host_write = 8,
    };

    constexpr uint64_t all_access_kinds = 15;

    constexpr const char* access_kind_name(const access_kind kind)
    {
        switch (kind)
        {
        case access_kind::read:
            return "read";
        case access_kind::write:
            return "write";
        case access_kind::execute:
            return "execute";
        case access_kind::host_write:
            return "host-write";
        }
        return "unknown";
    }

    struct access_event
    {
        // Emulator instruction counter while the access happens, i.e. the 1-based number of the instruction performing
        // it. The execute event fires before that instruction runs, but the emulator's counting hook is registered
        // first, so it carries the same step as the instruction's reads and writes. Seeking to position N yields the
        // state after instruction N.
        uint64_t step{};
        uint64_t ip{};
        uint64_t address{};
        uint64_t size{};
        // A bit set of access kinds: zero is none of them.
        // NOLINTNEXTLINE(bugprone-invalid-enum-default-initialization)
        access_kind kind{};
        // Execute: the instruction bytes just before execution. Reads and writes: the accessed bytes when size <= 16,
        // otherwise their offset within a bulk block (bytes 0-7) and the block's index (bytes 8-15).
        std::array<uint8_t, 16> payload{};
    };

    static_assert(sizeof(access_event) == 56);

    constexpr size_t inline_data_limit = sizeof(access_event::payload);

    // Version 10 layout: a fixed header, then event chunks and checkpoints in recording order, then the tables the
    // section table points to. Unknown section types are ignored, so sections can be added without a new version.
    // Version 9 differs only in having no page checkpoints (section page_checkpoints), version 8 also in its checkpoint
    // states storing each character of a string as a field of its own, and version 7 also in storing bulk blocks
    // without the x86-64 filter.
    // Version 11 is version 10 for a light trace (see trace::light).
    struct file_header
    {
        // NOLINTNEXTLINE(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
        char magic[8]{'S', 'O', 'G', 'T', 'T', 'D', '1', '0'};
        uint64_t instruction_count{};
        uint64_t event_count{};
        uint64_t access_mask{};
        uint64_t section_count{};
        uint64_t section_table_offset{};
    };

    enum class section_type : uint64_t
    {
        chunk_table = 1,
        checkpoint_table = 2,
        page_index = 3,
        // zstd-compressed code_entry array; the section size is the compressed byte count.
        code_table = 4,
        bulk_table = 5,
        // How the trace was recorded, as UTF-8 key/value pairs; the section size is the byte count. Each pair is a
        // uint32 key length and a uint32 value length followed by the key and value bytes.
        manifest = 6,
        // ui_input_entry array (size = entry count): host window events delivered to the guest while recording.
        ui_inputs = 7,
        // Every dispatched syscall (see syscall_entry), encoded as described at encode_syscalls; the section size is the
        // compressed byte count.
        syscalls = 8,
        // The modules mapped while recording, encoded as described at encode_modules; size = compressed bytes.
        modules = 9,
        // The running thread over the recording, encoded as described at encode_threads; size = compressed bytes.
        threads = 10,
        // The export directories of the modules in the modules section, encoded as described at encode_exports;
        // size = compressed bytes.
        exports = 11,
        // The targets of the forwarded exports in the exports section, encoded as described at
        // encode_export_forwarders; size = compressed bytes.
        export_forwarders = 12,
        // The register snapshots (see register_snapshot_entry), encoded as described at encode_register_snapshots;
        // size = compressed bytes.
        register_snapshots = 13,
        // Every mapping and unmapping of guest memory (see mapping_change), encoded as described at
        // encode_mapping_changes; size = compressed bytes.
        mapping_changes = 14,
        // The PE machine of each module in the modules section, encoded as described at encode_module_machines;
        // size = compressed bytes.
        module_machines = 15,
        // The stack of each thread that ran (see thread_stack), encoded as described at encode_thread_stacks;
        // size = compressed bytes.
        thread_stacks = 16,
        // The memory map at the start and its changes (see memory_region), encoded as described at
        // encode_memory_regions; size = compressed bytes.
        memory_regions = 17,
        // Per checkpoint, the offset in its decoded state at which the memory manager's state begins, so a reader can
        // take memory contents from checkpoints without parsing the rest; encoded as described at
        // encode_checkpoint_memory_offsets; size = compressed bytes.
        checkpoint_memory = 18,
        // The parts of the registry hive files the recording read (see recorded_hive_file), encoded as described at
        // encode_registry_hives; size = compressed bytes. A replay serves the registry from them instead of from files.
        registry_hives = 19,
        // What the host network answered the emulator (see network_inputs), encoded as described at
        // encode_network_inputs; size = compressed bytes. A replay takes the answers from it instead of the host.
        network_inputs = 20,
        // The checkpoints stored as page checkpoints (see checkpoint_entry), encoded as described at
        // encode_page_checkpoint_indices; size = compressed bytes. Requires the checkpoint memory section.
        page_checkpoints = 21,
        // Per entry of the syscalls section, the registers its instruction ran with and the rax its thread resumed with
        // (see syscall_register_entry), encoded as described at encode_syscall_registers; size = compressed bytes.
        syscall_registers = 22,
        // Process image transitions with exact executable, argv, and environment bytes; encoded as described at
        // encode_process_images. Native POSIX recorders use this instead of reconstructing execve from module loads.
        process_images = 23,
        // Ordered guest-visible effects of POSIX syscalls and other host-input boundaries (see native_replay_inputs),
        // encoded as described at encode_native_replay_inputs. A native replay consumes these instead of consulting
        // host files, clocks, entropy, or networking.
        native_replay_inputs = 24,
        // Platform-neutral guest-visible socket and DNS observations. Native POSIX recorders populate this independently
        // of the replay transcript so offline tools can query network intent without JSONL or PCAP sidecars.
        native_network_events = 25,
        // Per checkpoint, the exact event and memory-map boundaries captured in its state (see checkpoint_state_boundary);
        // size = entry count. Traces without this section use the legacy position-only approximation.
        checkpoint_state_boundaries = 26,
        // Complete non-memory emulator state after process-manager mutations that a standalone replay cannot repeat;
        // encoded as described at encode_external_states.
        external_states = 27,
        // Exact event numbers of host writes made by a process manager or debugger. Replay may substitute only these
        // writes when no live peer repeats them; encoded as described at encode_external_write_events.
        external_write_events = 28,
        // Native replay inputs whose opaque states are zstd deltas against the preceding state. The section itself is
        // uncompressed so readers retain only the bounded deltas.
        native_replay_delta_inputs = 29,
        // Windows-only replay provenance: exact process-manager input counts at checkpoints and external-state
        // boundaries, plus thread IDs allocated by the manager. Encoded by encode_windows_replay_inputs.
        windows_replay_inputs = 30,
        // The views of sections that share memory between guest addresses (see section_view), encoded as described at
        // encode_section_views; size = compressed bytes.
        section_views = 31,
        // The pages guest instructions wrote to between two checkpoints each, in light traces; encoded as described at
        // encode_written_pages; size = compressed bytes.
        written_pages = 32,
        // Per checkpoint, the size of the section view manager's state, with which its decoded state ends;
        // encoded like checkpoint_memory; size = compressed bytes.
        checkpoint_section_memory = 33,
        // What the process manager answered the emulator about other processes (see process_inputs), encoded as described
        // at encode_process_inputs; size = compressed bytes. A replay takes the answers from it and starts no process.
        process_inputs = 34,
        // What the guest's reads of KUSER_SHARED_DATA follow from, in light traces (see recorded_clock); encoded as described
        // at encode_clock; size = compressed bytes.
        clock = 35,
    };

    // A question the emulator asked the host network: its socket factory, one of its sockets, or its DNS lookup.
    enum class network_call : uint8_t
    {
        create_socket = 1,
        poll = 2,
        local_addresses = 3,
        resolve_host = 4,
        last_error = 5,
        socket_error = 6,
        is_ready = 7,
        is_listening = 8,
        local_address = 9,
        remote_address = 10,
        bind = 11,
        connect = 12,
        listen = 13,
        accept = 14,
        send = 15,
        sendto = 16,
        recv = 17,
        recvfrom = 18,
        peek = 19,
    };

    // One answer of the host network, in the order the emulator asked for them.
    struct network_input
    {
        // NOLINTNEXTLINE(bugprone-invalid-enum-default-initialization)
        network_call call{};
        // The socket asked (its stream: the input position at which it was made); 0 for the factory and the DNS lookup.
        uint64_t stream{};
        // What was asked, so that a replay asking something else stops (a size, a flag, or a hash of an address).
        uint64_t argument{};
        // The answer: a count, a size, a flag, an error, or -1.
        int64_t value{};
        // Received bytes, addresses, or poll results.
        std::vector<std::byte> data{};
    };

    // The host network's answers to one recording. The emulator's input position counts them, together with the sockets
    // it made while nothing recorded them; `first_position` is the position at which the recording began.
    struct network_inputs
    {
        uint64_t first_position{};
        std::vector<network_input> inputs{};
    };

    // A question the emulator asked its process manager about another process.
    enum class process_call : uint8_t
    {
        exit_status = 1,
        next_debug_event = 2,
        create_process = 3,
        open_process = 4,
        resume_process = 5,
        terminate_process = 6,
        allocate_memory = 7,
        free_memory = 8,
        protect_memory = 9,
        read_memory = 10,
        write_memory = 11,
        query_memory = 12,
        continue_debug_event = 13,
        detach_debugger = 14,
        install_object = 15,
        export_object = 16,
        close_handle = 17,
        set_thread_token = 18,
        get_thread_token = 19,
        cycle_time = 20,
        get_thread_context = 21,
        set_thread_context = 22,
        thread_information = 23,
        suspend_thread = 24,
        queue_user_apc = 25,
    };

    struct process_input
    {
        // The emulator's virtual time (windows_emulator::virtual_time_ticks), which also passes while every thread waits.
        uint64_t tick{};
        // NOLINTNEXTLINE(bugprone-invalid-enum-default-initialization)
        process_call call{};
        // The process manager's handle of the process asked about; 0 for the calls that create or open one.
        uint64_t process{};
        // The answer, serialized by ttd_processes.cpp.
        std::vector<std::byte> data{};
    };

    // The process manager's answers to one recording, in the order they were given. Waits ask for a process's exit status
    // over and over, so that is an entry only where it changed: it holds from its tick until the process's next one. A
    // debug event is an entry only if there was one. Every other call has its entry at the tick it was made.
    struct process_inputs
    {
        // Whether the recorded emulator had a process manager.
        bool managed{};
        bool child_processes_allowed{};
        std::vector<process_input> inputs{};
    };

    enum class native_replay_input_kind : uint8_t
    {
        syscall = 1,
        shared_memory_fault = 2,
        timestamp_counter = 3,
    };

    enum class native_replay_effect_kind : uint8_t
    {
        host_write = 1,
        map = 2,
        protect = 3,
        unmap = 4,
    };

    struct native_replay_effect
    {
        // NOLINTNEXTLINE(bugprone-invalid-enum-default-initialization)
        native_replay_effect_kind kind{};
        uint64_t address{};
        uint64_t size{};
        uint32_t protection{};
        std::vector<std::byte> data{};
    };

    // One host-input boundary. `argument` fingerprints the guest request; state is the platform adapter's complete
    // post-boundary control state (CPU registers and kernel objects, excluding guest memory). Effects are ordered and
    // contain every mapping change and host write made while servicing the boundary.
    struct native_replay_input
    {
        uint64_t step{};
        // NOLINTNEXTLINE(bugprone-invalid-enum-default-initialization)
        native_replay_input_kind kind{};
        uint64_t call{};
        uint64_t argument{};
        uint8_t continuation{};
        std::vector<native_replay_effect> effects{};
        std::vector<std::byte> state{};
    };

    struct native_replay_inputs
    {
        std::vector<native_replay_input> inputs{};
        // When true, each input state is a zstd delta against the preceding input's decompressed state.
        bool delta_states{};
    };

    // A process manager or debugger changed non-memory emulator state between guest instructions. Memory writes and
    // mappings remain in their ordinary event streams; `state` preserves registers, dispatcher and process objects.
    struct external_state_entry
    {
        uint64_t step{};
        uint64_t event_number{};
        std::vector<std::byte> state{};
    };

    struct external_write_events
    {
        std::vector<uint64_t> events{};
    };

    struct external_states
    {
        std::vector<external_state_entry> entries{};
    };

    struct windows_checkpoint_input_boundary
    {
        uint64_t external_state_count{};
        uint64_t thread_id_count{};
    };

    struct external_state_boundary
    {
        uint64_t mapping_change_count{};
        uint64_t memory_region_count{};
    };

    struct thread_id_input
    {
        uint64_t step{};
        uint64_t event_number{};
        uint32_t id{};
    };

    struct windows_replay_inputs
    {
        std::vector<windows_checkpoint_input_boundary> checkpoints{};
        std::vector<external_state_boundary> external_states{};
        std::vector<thread_id_input> thread_ids{};
    };

    struct native_network_record
    {
        uint64_t step{};
        uint32_t process_id{};
        uint64_t socket_id{};
        std::string action{};
        std::string protocol{};
        std::string local_address{};
        std::string remote_address{};
        std::string hostname{};
        uint64_t byte_count{};
        int32_t error{};
        bool blocked{};
        std::vector<std::byte> payload{};
    };

    struct native_network_records
    {
        std::vector<native_network_record> events{};
    };

    // What a recording read of one registry hive file, from the emulator's start: every byte a replay of the recording
    // reads from the hive lies in one of the ranges.
    struct recorded_hive_file
    {
        // SYSTEM, SECURITY, SAM, SOFTWARE, HARDWARE or NTUSER.DAT.
        std::string name{};
        uint64_t size{};
        // Starting offset and bytes, ascending, neither overlapping nor touching.
        std::vector<std::pair<uint64_t, std::vector<std::byte>>> ranges{};
    };

    // What NtQueryVirtualMemory showed for [address, address + size) from position `step` on (after `event_number`
    // events), until a later entry covers the range again. The entries at the trace's start position with event number
    // 0 are the memory that existed when recording began (free memory then is not listed); later ones describe a range
    // whose reservation, commit, protection or mapping changed, free memory included. The values are Windows' own:
    // MEM_* states and types, PAGE_* protections (PAGE_GUARD included).
    struct memory_region
    {
        uint64_t step{};
        uint64_t event_number{};
        uint64_t address{};
        uint64_t size{};
        // The reservation's base and its protection when reserved (AllocationProtect); 0 for free memory.
        uint64_t allocation_base{};
        uint32_t allocation_protection{};
        // MEM_COMMIT, MEM_RESERVE or MEM_FREE.
        uint32_t state{};
        // MEM_PRIVATE, MEM_MAPPED or MEM_IMAGE; 0 for free memory.
        uint32_t type{};
        // The protection of committed memory; 0 otherwise.
        uint32_t protection{};
        // Sogen's finer kind: 0 free, 1 private, 2 file view, 3 pagefile-backed view, 4 image, 5 MMIO or host-aliased
        // memory, 6 reserved for the host.
        uint32_t kind{};
        // The mapped file of a file view, as an index into memory_region_table::names; UINT32_MAX for none. Images have
        // none: the modules section names them (trace::module_at).
        uint32_t name{UINT32_MAX};
    };

    struct memory_region_table
    {
        std::vector<memory_region> regions{};
        std::vector<std::string> names{};
    };

    // A thread's stack as its TEB (NT_TIB StackBase and StackLimit) described it when the thread first ran in the trace:
    // at its creation, or at the trace's start for a thread that already existed. Sogen commits a thread's whole stack
    // when it creates it, so these hold for the thread's life unless the guest rewrites its TEB itself (fibers, which
    // memory_at at the TEB shows).
    struct thread_stack
    {
        uint32_t thread_id{};
        // The thread's first instruction in the trace, and the number of events recorded before it.
        uint64_t step{};
        uint64_t event_number{};
        uint64_t teb{};
        // The stack's high end (StackBase) and low end (StackLimit): it holds [stack_limit, stack_base).
        uint64_t stack_base{};
        uint64_t stack_limit{};
        // For a WoW64 thread, its 32-bit TEB and the 32-bit stack; 0 otherwise.
        uint64_t teb32{};
        uint64_t stack32_base{};
        uint64_t stack32_limit{};
    };

    // Guest memory [address, address + size) was mapped or unmapped at position `step`, after `event_number` events,
    // so its bytes no longer hold what earlier accesses showed.
    struct mapping_change
    {
        uint64_t step{};
        uint64_t event_number{};
        uint64_t address{};
        uint64_t size{};
    };

    // While mapped, guest memory [address, address + size) was the bytes of section memory `storage` from `offset` on. A
    // write through one view shows in every view of the same bytes, but its event only has the address written through.
    // The section memory keeps its bytes while no view maps it, and its id is never reused.
    struct section_view
    {
        uint64_t storage{};
        uint64_t offset{};
        uint64_t address{};
        uint64_t size{};
        // Mapped at position `step`, after `event_number` events; the start position and 0 for a view that existed when
        // recording began.
        uint64_t step{};
        uint64_t event_number{};
        // Where it was unmapped, UINT64_MAX for a view still mapped at the end.
        uint64_t unmap_step{UINT64_MAX};
        uint64_t unmap_event_number{UINT64_MAX};
    };

    // The CPU registers (the backend's save_registers, zstd-compressed) at position `step`, after `event_number` events.
    // The recorder takes one before the first instruction, after anything but a guest instruction changed registers or
    // memory (syscalls, thread switches, exception dispatch, instruction hooks, host writes), and at least every so many
    // instructions, so the instructions up to the next snapshot depend only on these registers and the bytes the trace
    // records for them. In a light trace, only changed registers cause one, and its event number counts host writes. A
    // snapshot with a base is a zstd delta against the base's registers; a base has none.
    struct register_snapshot_entry
    {
        uint64_t step{};
        uint64_t event_number{};
        uint64_t offset{};
        uint64_t size{};
        uint64_t base{UINT64_MAX};
    };

    // From position `step` on, the virtual time was `ticks` ahead of the instruction count, as it passes while every thread
    // waits.
    struct idle_time
    {
        uint64_t step{};
        uint64_t ticks{};
    };

    // The virtual time of a recording, whose reads of KUSER_SHARED_DATA leave no events in a light trace.
    struct recorded_clock
    {
        // Ticks per second; an instruction takes one.
        uint64_t frequency{};
        // The system time at tick 0, in nanoseconds since 1970.
        int64_t system_start{};
        std::vector<idle_time> idle_times{};
        // KUSER_SHARED_DATA. Its time fields are out of date.
        std::vector<std::byte> shared_data{};
    };

    // A syscall instruction the emulator dispatched: its handler ran after `event_number` events had been recorded,
    // produced the next `event_count` events (its host writes, and the descriptor table reads of segment registers it
    // loads), and left `result` in RAX. A replay checks the syscall as one unit and, unless strict, gives the guest the
    // recorded host writes and result when the live ones differ.
    struct syscall_entry
    {
        uint64_t step{};
        uint64_t event_number{};
        uint64_t event_count{};
        uint64_t result{};
        uint32_t id{};
    };

    // The registers a syscall_entry's instruction ran with, and what its thread saw on return.
    struct syscall_register_entry
    {
        // r10 (where the stub moved rcx), rdx, r8 and r9: the first four arguments.
        std::array<uint64_t, 4> arguments{};
        // rsp at the syscall instruction; the fifth argument is at rsp + 0x28.
        uint64_t stack_pointer{};
        // rax at the thread's next instruction. For a syscall that blocked this is the status the thread woke with
        // (STATUS_TIMEOUT for an expired wait), where the entry's result is the one the handler left at once. Nothing
        // when the thread ran no further instruction or the trace has no execute events.
        std::optional<uint64_t> resume_result{};
    };

    // A process image from `step` and `event_number` onward. The first entry is the image at trace start; later entries
    // are successful exec transitions. Strings are the exact bytes supplied by the guest, excluding NUL terminators.
    struct process_image_entry
    {
        uint64_t step{};
        uint64_t event_number{};
        std::string executable{};
        std::vector<std::string> arguments{};
        std::vector<std::string> environment{};
    };

    // A window event the host UI delivered between instruction slices. It reached the guest after `event_number`
    // events had been recorded, after checkpoint `checkpoint` was taken; a replay delivers it at that point instead
    // of taking live input.
    struct ui_input_entry
    {
        uint64_t checkpoint{};
        uint64_t event_number{};
        uint64_t step{};
        uint64_t window{};
        uint32_t message{};
        uint32_t reserved{};
        uint64_t wparam{};
        uint64_t lparam{};
    };

    struct section_entry
    {
        // NOLINTNEXTLINE(bugprone-invalid-enum-default-initialization)
        section_type type{};
        uint64_t offset{};
        uint64_t size{};
    };

    struct chunk_entry
    {
        uint64_t first_event{};
        uint64_t event_count{};
        uint64_t first_step{};
        uint64_t last_step{};
        uint64_t offset{};
        uint64_t size{};
    };

    constexpr uint64_t no_base_checkpoint = UINT64_MAX;

    // A checkpoint delta whose base is at most this many checkpoints back references the base's state followed by
    // the bulk blocks recorded between the two checkpoints, so data written by large accesses is stored only once.
    constexpr uint64_t bulk_reference_span = 16;

    // Checkpoint 0 is the initial state; its step is the first position of the trace, which is not zero for a trace
    // recorded from a forked replay. A checkpoint with a base is a zstd delta against the base's state or, if the page
    // checkpoints section lists it, a page checkpoint: what changed since the base (see encode_page_checkpoint).
    struct checkpoint_entry
    {
        uint64_t step{};
        uint64_t offset{};
        uint64_t size{};
        uint64_t base{no_base_checkpoint};
    };

    // The recorder's exact progress when it captured one checkpoint. Changes made later at the same instruction
    // position are outside that state and must be replayed after restoring it.
    struct checkpoint_state_boundary
    {
        uint64_t event_number{};
        uint64_t mapping_change_count{};
        uint64_t memory_region_count{};
    };

    struct page_entry
    {
        uint64_t page{};
        uint32_t chunk{};
        uint32_t kinds{};
    };

    constexpr uint64_t page_block_entries = 4096;

    // The page index is a directory of blocks, each a zstd frame holding up to page_block_entries consecutive
    // page_entry values (sorted by page and chunk) as varint columns.
    struct page_block
    {
        uint64_t first_page{};
        uint64_t entry_count{};
        uint64_t offset{};
        uint64_t size{};
    };

    // Bulk block i is one zstd frame (or nothing, when size is zero) holding, in recording order, the bytes of every
    // access larger than inline_data_limit that was recorded after checkpoint i and before checkpoint i + 1, filtered
    // as described at encode_bulk_block.
    struct bulk_entry
    {
        uint64_t offset{};
        uint64_t size{};
    };

    // One distinct executed instruction: its address, length, and bytes. Execute events refer to entries by index.
    struct code_entry
    {
        uint64_t address{};
        uint64_t size{};
        std::array<uint8_t, 16> bytes{};
    };

    static_assert(sizeof(file_header) == 48);
    static_assert(sizeof(code_entry) == 32);
    static_assert(sizeof(bulk_entry) == 16);
    static_assert(sizeof(section_entry) == 24);
    static_assert(sizeof(chunk_entry) == 48);
    static_assert(sizeof(checkpoint_entry) == 32);
    static_assert(sizeof(checkpoint_state_boundary) == 24);
    static_assert(sizeof(page_entry) == 16);
    static_assert(sizeof(page_block) == 32);
    static_assert(sizeof(ui_input_entry) == 56);
    static_assert(sizeof(register_snapshot_entry) == 40);
}
