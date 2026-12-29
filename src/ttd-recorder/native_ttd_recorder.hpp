#pragma once

#include <arch_emulator.hpp>
#include <emulator/scoped_hook.hpp>
#include <ttd_chunk.hpp>
#include <ttd_trace.hpp>

#include "ttd_compressor.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace sogen::ttd
{
    struct native_thread_info
    {
        uint32_t id{};
        std::string name{};
        uint64_t stack_base{};
        uint64_t stack_limit{};
    };

    struct native_module_info
    {
        uint64_t base{};
        uint64_t size{};
        std::string name{};
        std::string path{};
        uint16_t machine{};
        std::vector<module_export> exports{};
    };

    struct native_memory_region
    {
        uint64_t address{};
        uint64_t size{};
        uint32_t protection{};
        bool mapped{true};
        std::string name{};
        native_replay_effect_kind change{native_replay_effect_kind::map};
    };

    struct native_process_image_info
    {
        std::string executable{};
        std::vector<std::string> arguments{};
        std::vector<std::string> environment{};
    };

    struct native_recorder_settings
    {
        uint64_t access_mask{all_access_kinds};
        manifest_entries manifest{};
        std::function<std::vector<std::byte>()> save_state{};
        std::function<std::optional<native_thread_info>()> current_thread{};
    };

    // Platform-neutral recorder for Sogen emulators. It captures architectural accesses and optional POSIX semantic
    // observations into the ordinary SOGTTD10 container. Checkpoint bytes are owned by the platform adapter and are
    // intentionally opaque to the Windows replay engine; offline access, register, module, thread and syscall queries
    // do not execute or interpret them.
    class native_recorder
    {
      public:
        native_recorder(x86_64_emulator& cpu, const std::filesystem::path& path, native_recorder_settings settings);
        ~native_recorder();

        native_recorder(const native_recorder&) = delete;
        native_recorder& operator=(const native_recorder&) = delete;

        uint64_t position() const
        {
            return position_;
        }

        uint64_t event_count() const
        {
            return header_.event_count;
        }

        void checkpoint();
        void begin_input(native_replay_input_kind kind, uint64_t call, uint64_t argument);
        void finish_input(uint8_t continuation, std::vector<std::byte> state);
        void cancel_input();
        void finish();
        void set_manifest(std::string key, std::string value);

        void enter_syscall(uint32_t id, std::string_view name, std::array<uint64_t, 4> arguments, uint64_t stack_pointer);
        void leave_syscall(uint64_t result);
        void add_module(const native_module_info& module);
        void remove_module(uint64_t base);
        void memory_changed(const native_memory_region& region);
        void add_initial_memory_region(const native_memory_region& region);
        void add_process_image(native_process_image_info image);
        void add_network_event(native_network_record event);

      private:
        static constexpr size_t events_per_chunk = 65536;
        static constexpr size_t checkpoints_per_level = 16;
        static constexpr size_t checkpoint_levels = 8;
        static constexpr int chunk_compression_level = 3;
        static constexpr int bulk_compression_level = 19;
        static constexpr int checkpoint_compression_level = 3;
        static constexpr int code_table_compression_level = 9;
        static constexpr size_t chunk_workers = 4;
        static constexpr size_t bulk_workers = 4;
        static constexpr size_t max_pending_compressions = 16;
        static constexpr size_t checkpoint_workers = 2;
        static constexpr size_t max_pending_checkpoints = 2;
        static constexpr uint64_t register_snapshot_interval = 25000;
        static constexpr size_t register_snapshots_per_base = 64;
        static constexpr size_t max_pending_register_snapshots = 64;
        static constexpr uint64_t page_size = 4096;
        static constexpr uint64_t no_recent_page = UINT64_MAX;

        x86_64_emulator& cpu_;
        std::filesystem::path path_{};
        std::ofstream file_{};
        native_recorder_settings settings_{};
        file_header header_{};
        uint64_t position_{};
        uint64_t instruction_ip_{};
        bool tracks_instructions_{};
        bool caches_instructions_{};
        bool snapshots_registers_{};
        bool at_block_start_{};
        bool host_changed_memory_{};
        bool finished_{};

        std::vector<chunk_entry> chunks_{};
        std::vector<page_entry> pages_{};
        std::vector<checkpoint_entry> checkpoints_{};
        code_table code_{};
        std::vector<access_event> chunk_events_{};
        std::vector<uint64_t> chunk_code_ids_{};
        flat_map chunk_pages_{};
        std::vector<uint64_t> chunk_page_list_{};
        std::array<uint64_t, 16> recent_page_of_kind_{};

        std::vector<bulk_entry> bulk_table_{};
        std::shared_ptr<std::vector<std::byte>> current_bulk_{std::make_shared<std::vector<std::byte>>()};
        uint64_t chunk_bulk_start_{};
        std::deque<bulk_block> recent_bulk_{};

        background_compressor bulk_compressor_{
            [](const std::span<const std::byte> data) { return encode_bulk_block(data, bulk_compression_level, 0); }, bulk_workers,
            max_pending_compressions};
        background_compressor chunk_compressor_{{}, chunk_workers, max_pending_compressions};
        background_compressor checkpoint_compressor_{{}, checkpoint_workers, max_pending_checkpoints};
        background_compressor register_compressor_{{}, 1, max_pending_register_snapshots};

        std::vector<std::shared_ptr<const std::vector<std::byte>>> base_states_{};
        std::vector<register_snapshot_entry> register_snapshots_{};
        std::optional<uint64_t> snapshot_register_generation_{};
        std::shared_ptr<const std::vector<std::byte>> register_base_{};

        syscall_table syscalls_{};
        std::optional<std::pair<syscall_entry, syscall_register_entry>> open_syscall_{};
        std::vector<module_entry> modules_{};
        std::unordered_map<uint64_t, size_t> loaded_modules_{};
        std::vector<process_image_entry> process_images_{};
        thread_table threads_{};
        std::optional<uint32_t> running_thread_{};
        std::vector<thread_stack> thread_stacks_{};
        std::vector<mapping_change> mapping_changes_{};
        memory_region_table memory_regions_{};
        std::unordered_map<std::string, uint32_t> memory_region_names_{};
        native_replay_inputs replay_inputs_{.delta_states = true};
        native_network_records network_events_{};
        std::optional<native_replay_input> open_input_{};
        // The only full replay state retained; recorded inputs keep deltas against it.
        std::vector<std::byte> replay_state_reference_{};

        struct cached_instruction
        {
            uint64_t size{};
            std::array<uint8_t, inline_data_limit> bytes{};
            uint64_t code_id{};
        };

        flat_map instruction_cache_{};
        std::vector<cached_instruction> cached_instructions_{};
        flat_map cached_instructions_by_page_{};
        std::vector<std::vector<uint64_t>> cached_pages_{};
        uint64_t code_free_page_{no_recent_page};

        scoped_hook write_hook_{};
        scoped_hook read_hook_{};
        scoped_hook execute_hook_{};
        scoped_hook host_write_hook_{};
        scoped_hook block_hook_{};

        std::array<uint8_t, inline_data_limit> append_execute(uint64_t address, size_t size);
        void append_data(access_kind kind, uint64_t address, std::span<const std::byte> data);
        void push_event(const access_event& event);
        void flush_chunk();
        void close_bulk_block();
        void write_compressed(bool wait);
        void write_checkpoint(uint64_t step);
        void snapshot_registers(uint64_t position);
        void note_thread(const access_event& event);
        void forget_instructions(uint64_t address, uint64_t size);
        uint64_t append_to_file(std::span<const std::byte> bytes);
    };
}
