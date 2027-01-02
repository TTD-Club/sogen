#pragma once

#include "ttd_index.hpp"
#include "ttd_trace.hpp"

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <mutex>

namespace sogen::ttd
{
    // Adds records to the index file of a light trace, which it creates if needed. Only one may have the file open, in any
    // process; readers can use the file meanwhile.
    class index_writer
    {
      public:
        explicit index_writer(const trace& recorded);

        // Adds the segment in the file at `segment_path`. Can be called from several threads.
        void add(uint64_t interval, const std::filesystem::path& segment_path);

      private:
        struct file_closer
        {
            void operator()(FILE* file) const
            {
                // NOLINTNEXTLINE(cppcoreguidelines-owning-memory)
                (void)fclose(file);
            }
        };

        std::mutex mutex_{};
        std::unique_ptr<FILE, file_closer> file_{};
        uint64_t end_{};

        void write(uint64_t offset, std::span<const std::byte> bytes);
    };
}
