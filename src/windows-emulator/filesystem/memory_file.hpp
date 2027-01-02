#pragma once

#include "i_file.hpp"

namespace sogen
{

    class memory_file final : public i_file
    {
      public:
        using contents = std::shared_ptr<const std::vector<std::byte>>;

        memory_file(contents data, const struct compat_stat& info);

        size_t read(std::span<std::byte> buffer) override;
        size_t write(std::span<const std::byte> buffer) override;
        bool flush() override;

        bool seek(int64_t offset, int origin) override;
        int64_t tell() override;
        int64_t size() override;
        bool resize(uint64_t size) override;

        std::optional<struct compat_stat> stat() override;

      private:
        contents data_{};
        struct compat_stat info_{};
        int64_t position_{};
    };

} // namespace sogen
