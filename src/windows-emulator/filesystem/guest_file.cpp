#include "guest_file.hpp"

#include "../emulator_utils.hpp"
#include "../file_system.hpp"
#include "host_directory_provider.hpp"

#include <utils/string.hpp>

namespace sogen
{

    // Without the times, which the host changes between otherwise equal runs: deserialize() reads them again.
    static void serialize(utils::buffer_serializer& buffer, const struct compat_stat& value)
    {
        buffer.write(value.st_dev);
        buffer.write(value.st_mode);
        buffer.write(value.st_nlink);
        buffer.write(value.st_uid);
        buffer.write(value.st_gid);
        buffer.write(value.st_rdev);
        buffer.write(value.st_ino);
        buffer.write(value.st_size);
    }

    static void deserialize(utils::buffer_deserializer& buffer, struct compat_stat& value)
    {
        buffer.read(value.st_dev);
        buffer.read(value.st_mode);
        buffer.read(value.st_nlink);
        buffer.read(value.st_uid);
        buffer.read(value.st_gid);
        buffer.read(value.st_rdev);
        buffer.read(value.st_ino);
        buffer.read(value.st_size);
    }

    namespace
    {
        std::u16string get_reopen_mode(const std::u16string& mode)
        {
            if (mode.starts_with(u'w'))
            {
                return u"r+b";
            }

            return mode;
        }

        void validate_writable_after_restore(const file_system& file_sys, const windows_path& path, const std::string_view saved_state)
        {
            if (!file_sys.is_writable(path) && !file_sys.has_open_fallback(path))
            {
                throw std::runtime_error(path.string() + " was saved " + std::string(saved_state) + ", but its mount is not writable now");
            }
        }

        void recreate_folder(file_system& file_sys, const windows_path& folder)
        {
            const auto parent = folder.parent();
            if (parent == folder || file_sys.stat(folder))
            {
                return;
            }

            recreate_folder(file_sys, parent);
            (void)file_sys.create_directory(folder);
        }

        bool recreate_file(file_system& file_sys, const windows_path& path)
        {
            recreate_folder(file_sys, path.parent());
            return file_sys.open(path, u"ab").file != nullptr;
        }

        // Without the host's size and link count, which change whenever another program adds entries to the directory.
        std::optional<struct compat_stat> stat_directory(const file_system& file_sys, const windows_path& path)
        {
            auto result = file_sys.stat(path);
            if (result)
            {
                result->st_size = 0;
                result->st_nlink = 1;
            }
            return result;
        }
    }

    guest_file::guest_file(file_system& file_sys, const windows_path& path, std::u16string mode, std::unique_ptr<i_file> io,
                           const bool host_reparse_point)
        : file_sys_(&file_sys),
          path_(path.lexically_normal()),
          mode_(std::move(mode)),
          io_(std::move(io)),
          identity_(this->io_ ? file_sys.get_file_identity(this->path_, *this->io_) : std::nullopt),
          host_reparse_point_(host_reparse_point),
          state_(file_sys.open_file_state(path_))
    {
        if (!this->io_)
        {
            this->opened_stat_ = stat_directory(file_sys, this->path_);
        }
    }

    guest_file::~guest_file()
    {
        this->release();
    }

    guest_file::guest_file(guest_file&& obj) noexcept
    {
        this->operator=(std::move(obj));
    }

    guest_file& guest_file::operator=(guest_file&& obj) noexcept
    {
        if (this != &obj)
        {
            this->release();
            this->file_sys_ = std::exchange(obj.file_sys_, nullptr);
            this->path_ = std::move(obj.path_);
            this->mode_ = std::move(obj.mode_);
            this->io_ = std::move(obj.io_);
            this->identity_ = std::exchange(obj.identity_, std::nullopt);
            this->rename_target_ = std::exchange(obj.rename_target_, std::nullopt);
            this->rename_spelling_ = std::move(obj.rename_spelling_);
            this->delete_on_close_ = std::exchange(obj.delete_on_close_, false);
            this->host_reparse_point_ = std::exchange(obj.host_reparse_point_, false);
            this->state_ = std::move(obj.state_);
            this->opened_stat_ = std::exchange(obj.opened_stat_, std::nullopt);
            this->posix_owner_ = std::exchange(obj.posix_owner_, 0);
        }

        return *this;
    }

    size_t guest_file::read(const std::span<std::byte> buffer) const
    {
        return this->io_->read(buffer);
    }

    size_t guest_file::write(const std::span<const std::byte> buffer) const
    {
        return this->io_->write(buffer);
    }

    bool guest_file::flush() const
    {
        return this->io_->flush();
    }

    bool guest_file::seek_to(const int64_t position, const int origin) const
    {
        return this->io_->seek(position, origin);
    }

    int64_t guest_file::tell() const
    {
        return this->io_->tell();
    }

    int64_t guest_file::size() const
    {
        return this->io_->size();
    }

    bool guest_file::resize(const uint64_t size) const
    {
        return this->io_->resize(size);
    }

    std::optional<struct compat_stat> guest_file::stat() const
    {
        if (!this->io_)
        {
            return this->opened_stat_;
        }

        return this->io_->stat();
    }

    std::filesystem::path guest_file::find_host_path() const
    {
        return this->file_sys_->translate(this->path_).value_or(std::filesystem::path{});
    }

    std::optional<file_identity> guest_file::get_identity() const
    {
        return this->identity_;
    }

    void guest_file::defer_rename(const windows_path& new_path, std::u16string spelled)
    {
        this->rename_target_ = new_path.lexically_normal();
        this->rename_spelling_ = std::move(spelled);
    }

    void guest_file::set_delete_on_close(const bool delete_on_close)
    {
        this->delete_on_close_ = delete_on_close;
    }

    void guest_file::mark_delete_pending(const bool posix_semantics)
    {
        if (this->state_)
        {
            this->posix_owner_ = this->state_->mark_delete_pending(posix_semantics);
        }
    }

    void guest_file::cancel_delete()
    {
        if (this->state_)
        {
            this->state_->cancel_delete();
        }
    }

    bool guest_file::is_delete_pending() const
    {
        return this->state_ && this->state_->delete_pending;
    }

    bool guest_file::owns_posix_unlink() const
    {
        return this->state_ && this->posix_owner_ != 0 && this->state_->posix_owner == this->posix_owner_;
    }

    void guest_file::serialize(utils::buffer_serializer& buffer) const
    {
        buffer.write(this->path_);
        buffer.write(this->mode_);
        buffer.write_optional(this->rename_target_);
        buffer.write(this->rename_spelling_);
        buffer.write(this->delete_on_close_);
        buffer.write(this->host_reparse_point_);
        buffer.write(this->is_delete_pending());
        buffer.write(this->owns_posix_unlink());

        const auto has_io = this->io_ != nullptr;
        buffer.write(has_io);

        if (has_io)
        {
            buffer.write(this->io_->tell());
        }
        else
        {
            buffer.write_optional(this->opened_stat_);
        }
    }

    void guest_file::deserialize(utils::buffer_deserializer& buffer)
    {
        this->io_.reset();
        this->identity_.reset();
        this->rename_target_.reset();
        this->delete_on_close_ = false;
        this->state_.reset();
        this->opened_stat_.reset();
        this->posix_owner_ = 0;

        this->file_sys_ = &buffer.read<file_system_wrapper>().get();

        buffer.read(this->path_);
        buffer.read(this->mode_);
        buffer.read_optional(this->rename_target_);
        buffer.read(this->rename_spelling_);
        buffer.read(this->delete_on_close_);
        buffer.read(this->host_reparse_point_);

        if (this->delete_on_close_)
        {
            validate_writable_after_restore(*this->file_sys_, this->path_, "with delete-on-close set");
        }

        const auto delete_pending = buffer.read<bool>();
        const auto owns_posix_unlink = buffer.read<bool>();

        this->state_ = this->file_sys_->open_file_state(this->path_);

        if (delete_pending)
        {
            validate_writable_after_restore(*this->file_sys_, this->path_, "with a pending delete");

            if (owns_posix_unlink || !this->state_->delete_pending)
            {
                this->mark_delete_pending(owns_posix_unlink);
            }
        }

        if (this->rename_target_)
        {
            validate_writable_after_restore(*this->file_sys_, this->path_, "with a pending rename");
            validate_writable_after_restore(*this->file_sys_, *this->rename_target_, "as a pending rename target");
        }

        if (!buffer.read<bool>())
        {
            buffer.read_optional(this->opened_stat_);
            const auto current = this->opened_stat_ ? this->file_sys_->stat(this->path_) : std::nullopt;
            if (current && current->st_ino == this->opened_stat_->st_ino && current->st_dev == this->opened_stat_->st_dev)
            {
                this->opened_stat_->st_atimespec = current->st_atimespec;
                this->opened_stat_->st_mtimespec = current->st_mtimespec;
                this->opened_stat_->st_ctimespec = current->st_ctimespec;
            }
            return;
        }

        const auto position = buffer.read<int64_t>();

        if (is_write_open_mode(this->mode_))
        {
            validate_writable_after_restore(*this->file_sys_, this->path_, "with a writable handle");
        }

        auto file = this->reopen();
        if (!file->seek(position, SEEK_SET))
        {
            throw std::runtime_error("Failed to seek to serialized file position");
        }

        this->io_ = std::move(file);
        this->identity_ = this->file_sys_->get_file_identity(this->path_, *this->io_);
    }

    std::unique_ptr<i_file> guest_file::reopen() const
    {
        const auto mode = get_reopen_mode(this->mode_);

        if (this->host_reparse_point_)
        {
            FILE* native_file = compat_open_reparse_point(this->file_sys_->translate(this->path_).value_or(std::filesystem::path{}),
                                                          is_write_open_mode(mode));
            if (!native_file)
            {
                throw std::runtime_error("Failed to reopen reparse point " + this->path_.string());
            }

            return std::make_unique<host_file>(native_file);
        }

        auto result = this->file_sys_->open(this->path_, mode);

        // A later part of the run may have deleted the file or its folders (a replay seeking backwards); the handle then
        // sees the host file as it is now.
        const auto missing = result.status == STATUS_OBJECT_NAME_NOT_FOUND || result.status == STATUS_OBJECT_PATH_NOT_FOUND;
        if (!result.file && missing && recreate_file(*this->file_sys_, this->path_))
        {
            result = this->file_sys_->open(this->path_, mode);
        }

        if (!result.file && this->file_sys_->has_open_fallback(this->path_))
        {
            return this->file_sys_->open_stand_in(this->path_);
        }

        if (!result.file)
        {
            throw std::runtime_error("Failed to reopen file " + this->path_.string() + ": status 0x" +
                                     utils::string::to_hex_number(static_cast<uint32_t>(result.status)));
        }

        return std::move(result.file);
    }

    void guest_file::release()
    {
        this->io_.reset();

        if (this->file_sys_)
        {
            const auto unlink = this->file_sys_->close_file_state(this->path_, this->state_, this->posix_owner_);
            this->state_.reset();

            if (this->delete_on_close_ || unlink)
            {
                (void)this->file_sys_->remove(this->path_);
            }
            else if (this->rename_target_)
            {
                (void)this->file_sys_->rename(this->path_, *this->rename_target_, this->rename_spelling_);
            }
        }

        this->rename_target_.reset();
        this->rename_spelling_.clear();
        this->delete_on_close_ = false;
        this->posix_owner_ = 0;
    }

} // namespace sogen
