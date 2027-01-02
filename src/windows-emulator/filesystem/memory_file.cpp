#include "../std_include.hpp"
#include "memory_file.hpp"

namespace sogen
{

    memory_file::memory_file(contents data, const struct compat_stat& info)
        : data_(std::move(data)),
          info_(info)
    {
    }

    size_t memory_file::read(const std::span<std::byte> buffer)
    {
        const auto position = static_cast<size_t>(std::min(this->position_, this->size()));
        const auto count = std::min(buffer.size(), this->data_->size() - position);
        std::ranges::copy(std::span(*this->data_).subspan(position, count), buffer.begin());
        this->position_ += static_cast<int64_t>(count);
        return count;
    }

    size_t memory_file::write(const std::span<const std::byte> /*buffer*/)
    {
        return 0;
    }

    bool memory_file::flush()
    {
        return true;
    }

    bool memory_file::seek(const int64_t offset, const int origin)
    {
        int64_t base = 0;
        if (origin == SEEK_CUR)
        {
            base = this->position_;
        }
        else if (origin == SEEK_END)
        {
            base = this->size();
        }

        if (offset < -base || offset > std::numeric_limits<int64_t>::max() - base)
        {
            return false;
        }

        this->position_ = base + offset;
        return true;
    }

    int64_t memory_file::tell()
    {
        return this->position_;
    }

    int64_t memory_file::size()
    {
        return static_cast<int64_t>(this->data_->size());
    }

    bool memory_file::resize(const uint64_t /*size*/)
    {
        return false;
    }

    std::optional<struct compat_stat> memory_file::stat()
    {
        return this->info_;
    }

} // namespace sogen
