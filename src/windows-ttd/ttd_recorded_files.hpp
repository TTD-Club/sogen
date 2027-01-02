#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <unordered_map>
#include <vector>

#include <windows_emulator.hpp>

#include "ttd_record.hpp"
#include "ttd_trace.hpp"

namespace sogen::ttd
{
    struct mapped_bytes
    {
        uint64_t address{};
        std::vector<std::byte> data{};
    };

    // The file an image was mapped from, from the host writes that mapped it at `base`: its headers and the section data
    // the mapping used. Empty if the writes hold no valid image.
    std::vector<std::byte> rebuild_image_file(uint64_t base, std::span<const mapped_bytes> writes);

    // While it exists, the files the recording mapped into the guest (images, file views and NLS tables) are opened with
    // their recorded contents where the emulator's own file is missing or another one. Other files and folders the
    // recording opened get a stand-in where the emulator cannot open them, and those it failed to open fail again where the
    // emulator has them. Create it before restoring a checkpoint, which reopens the guest's files, and keep it until the
    // replay ends.
    class recorded_files
    {
      public:
        recorded_files(windows_emulator& win_emu, trace& recorded);
        ~recorded_files();
        recorded_files(const recorded_files&) = delete;
        recorded_files& operator=(const recorded_files&) = delete;

        // How many syscalls and restored handles got recorded contents, and how many syscalls a stand-in.
        uint64_t uses() const
        {
            return uses_;
        }

      private:
        struct mapping
        {
            const syscall_entry* syscall{};
            const module_entry* image{};
        };

        struct view_contents
        {
            uint64_t offset{};
            std::vector<std::byte> data{};
        };

        // What is known about a path, for the mapping it was last asked for.
        struct compared_file
        {
            const syscall_entry* syscall{};
            int64_t size{};
            timespec modified{};
            bool is_recorded{};
        };

        struct rebuilt_file
        {
            const syscall_entry* syscall{};
            bool whole{};
            file_contents contents{};
        };

        windows_emulator& emu_;
        trace& trace_;
        std::optional<std::unordered_map<windows_path, std::vector<mapping>>> mappings_{};
        std::unordered_map<windows_path, compared_file> compared_{};
        std::unordered_map<windows_path, rebuilt_file> rebuilt_{};
        // The recorded syscall whose handler runs, and whether it may open recorded files.
        const syscall_entry* syscall_{};
        bool in_syscall_{};
        bool opens_files_{};
        bool opens_path_{};
        bool fails_open_{};
        bool maps_files_{};
        bool counted_{};
        bool reading_own_file_{};
        uint64_t uses_{};
        syscall_callback syscall_enter_{};
        syscall_callback syscall_exit_{};
        // The emulator's own callback, which this replaces.
        std::optional<decltype(emulator_callbacks::on_syscall)> observer_{};

        void enter_syscall(uint32_t id);
        instruction_hook_continuation dispatch_syscall(uint32_t id, std::string_view name) const;
        bool provides_open();
        file_contents find(const windows_path& path);
        std::span<const mapping> mappings_of(const windows_path& path);
        mapping next_mapping(std::span<const mapping> mappings) const;
        mapping mapping_by(const syscall_entry& syscall) const;
        const syscall_entry* syscall_at(uint64_t step) const;
        void index_mappings();
        std::vector<mapped_bytes> host_writes(const syscall_entry& syscall, size_t limit = SIZE_MAX);
        std::optional<view_contents> read_view(const syscall_entry& syscall);
        file_contents rebuild_image(const mapping& mapped);
        file_contents rebuild_data_file(const mapping& mapped, std::span<const mapping> others);
        bool is_recorded_file(const windows_path& path, const mapping& mapped);
        bool holds_recorded_bytes(i_file& file, const mapping& mapped);
    };
}
