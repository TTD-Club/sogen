#pragma once
#include "std_include.hpp"
#include "windows_path.hpp"
#include "filesystem/filesystem_mode.hpp"
#include "filesystem/memory_file.hpp"
#include "filesystem/mount_provider.hpp"

namespace sogen
{

    struct file_system_test_access;

    struct file_state
    {
        bool delete_pending{false};
        uint64_t posix_owner{0};
        uint64_t posix_owners_issued{0};

        uint64_t mark_delete_pending(const bool posix_semantics)
        {
            this->delete_pending = true;
            this->posix_owner = posix_semantics ? ++this->posix_owners_issued : 0;
            return this->posix_owner;
        }

        void cancel_delete()
        {
            this->delete_pending = false;
            this->posix_owner = 0;
        }
    };

    struct file_identity
    {
        std::u16string mount{};
        file_number number{};

        auto operator<=>(const file_identity&) const = default;

        void serialize(utils::buffer_serializer& buffer) const
        {
            buffer.write(this->mount);
            buffer.write(this->number);
        }

        void deserialize(utils::buffer_deserializer& buffer)
        {
            buffer.read(this->mount);
            buffer.read(this->number);
        }
    };

    using file_contents = memory_file::contents;

    class file_system
    {
      public:
        // A copy-on-write root keeps each drive's writes in its own layer below root_layer, named after the lowercase drive letter.
        explicit file_system(const std::filesystem::path& root, filesystem_mode root_mode = default_root_mode,
                             const std::filesystem::path& root_layer = {});

        void mount(const windows_path& guest_path, std::unique_ptr<mount_provider> provider, filesystem_mode mode = default_mount_mode);
        void map(const windows_path& guest_path, std::filesystem::path host_path, filesystem_mode mode = default_mount_mode);

        // While set, a file it returns contents for is described and opened for reading with them, whether the file exists
        // or not. Opens for writing still reach the file itself.
        void set_file_replacement(std::function<file_contents(const windows_path&)> replacement);

        // While set, a guest's open of a path it accepts succeeds even if it fails here: with a stand-in, which nothing can be
        // written to.
        void set_open_fallback(std::function<bool(const windows_path&)> fallback);
        bool has_open_fallback(const windows_path& path) const;
        // The contents that can be read from the path, or none.
        std::unique_ptr<i_file> open_stand_in(const windows_path& path) const;

        std::set<char> list_drives() const;
        uint8_t drive_type(char drive) const;

        std::optional<struct compat_stat> stat(const windows_path& path) const;
        std::optional<file_identity> get_file_identity(const windows_path& path, i_file& file) const;
        std::optional<windows_path> find_by_file_id(char drive, uint64_t file_id) const;
        std::vector<directory_entry> list_directory(const windows_path& path) const;
        std::vector<std::u16string> list_directory_names(const windows_path& path) const;
        bool is_writable(const windows_path& path) const;

        // `spelled` is the guest's spelling of the path (or of its last component): a new entry keeps it.
        open_result open(const windows_path& path, const std::u16string& mode, std::u16string_view spelled = {});
        open_result open_read(const windows_path& path) const;
        NTSTATUS create_directory(const windows_path& path, std::u16string_view spelled = {});
        NTSTATUS create_directories(const windows_path& path);
        NTSTATUS rename(const windows_path& from, const windows_path& to, std::u16string_view spelled = {});
        NTSTATUS remove(const windows_path& path);

        std::shared_ptr<file_state> open_file_state(const windows_path& path);
        bool is_delete_pending(const windows_path& path) const;
        bool close_file_state(const windows_path& path, const std::shared_ptr<file_state>& state, uint64_t posix_owner);

        bool read_file(const windows_path& path, std::vector<std::byte>* data) const;
        std::vector<std::byte> read_file(const windows_path& path) const;
        static bool read_file(i_file& file, std::vector<std::byte>* data);
        std::optional<std::filesystem::path> translate(const windows_path& path) const;

        friend struct file_system_test_access;

        // The host path at which to create `win_path`, a new entry the guest named `spelled` (see spell_created_leaf).
        std::filesystem::path translate_for_creation(const windows_path& win_path, std::u16string_view spelled, bool renamed = false) const;

        // The part of a guest path after its drive ("\Users\x"), its components in the case the file system keeps for
        // them, as Windows reports names (GetFinalPathNameByHandle): the host's case of each existing component (the
        // guest's spelling of components the host lacks or reaches through a link).
        std::u16string true_case(std::u16string_view spelled) const;

        // Host mode: guest paths are host paths (apart from mappings), with no emulation root.
        // This is instance-dependent in Windows builds; non-Windows builds always emulate a root.
        // NOLINTNEXTLINE(readability-convert-member-functions-to-static)
        bool is_host_mode() const
        {
#ifdef OS_WINDOWS
            return this->host_passthrough_;
#else
            return false;
#endif
        }

      private:
        struct mount_entry
        {
            std::unique_ptr<mount_provider> provider{};
            filesystem_mode mode{};
        };

        struct resolved_path
        {
            mount_provider* provider{};
            filesystem_mode mode{};
            windows_path mount_point{};
            windows_path relative{};
        };

        std::optional<resolved_path> resolve(const windows_path& path) const;
        std::optional<struct compat_stat> stat_mounted(const windows_path& path) const;
        file_contents find_replacement(const windows_path& path) const;
        struct compat_stat describe_replacement(const windows_path& path, const file_contents& contents) const;
        std::map<std::u16string, struct compat_stat> folders_above_mounts(const windows_path& directory) const;

        std::unordered_map<windows_path, mount_entry> mounts_{};
        std::unordered_map<windows_path, std::weak_ptr<file_state>> open_files_{};
        std::function<file_contents(const windows_path&)> replacement_{};
        std::function<bool(const windows_path&)> open_fallback_{};
#ifdef OS_WINDOWS
        bool host_passthrough_{false};
#endif
    };

} // namespace sogen
