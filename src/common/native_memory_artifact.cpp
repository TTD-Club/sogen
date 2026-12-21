#include "native_memory_artifact.hpp"

#include <algorithm>
#include <array>
#include <fstream>
#include <iomanip>
#include <limits>
#include <sstream>
#include <stdexcept>

namespace sogen
{
    namespace
    {
        constexpr size_t io_chunk_size = 1 << 20;

        std::string json_string(const std::string& value)
        {
            std::ostringstream output{};
            output << '"';
            for (const unsigned char character : value)
            {
                switch (character)
                {
                case '"':
                    output << "\\\"";
                    break;
                case '\\':
                    output << "\\\\";
                    break;
                case '\b':
                    output << "\\b";
                    break;
                case '\f':
                    output << "\\f";
                    break;
                case '\n':
                    output << "\\n";
                    break;
                case '\r':
                    output << "\\r";
                    break;
                case '\t':
                    output << "\\t";
                    break;
                default:
                    if (character < 0x20)
                    {
                        output << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<unsigned>(character)
                               << std::dec;
                    }
                    else
                    {
                        output << static_cast<char>(character);
                    }
                }
            }
            output << '"';
            return output.str();
        }

        std::string hex_address(const uint64_t value)
        {
            std::ostringstream output{};
            output << "0x" << std::hex << value;
            return output.str();
        }
    } // namespace

    native_memory_artifact_writer::native_memory_artifact_writer(native_memory_artifact_options options, read_callback read)
        : options_(std::move(options)),
          read_(std::move(read))
    {
        if (this->options_.output_directory.empty() || !this->read_)
        {
            throw std::invalid_argument("Native memory capture needs an output directory and memory reader");
        }
        std::filesystem::create_directories(this->options_.output_directory);
        this->refresh_captured_bytes();
        this->mark_directory_seen();
    }

    void native_memory_artifact_writer::refresh_captured_bytes(const bool force)
    {
        std::error_code error{};
        const auto write_time = std::filesystem::last_write_time(this->options_.output_directory, error);
        if (!force && !error && this->directory_write_time_ && write_time == *this->directory_write_time_)
        {
            return;
        }

        uint64_t total{};
        for (std::filesystem::directory_iterator it(this->options_.output_directory, error), end; !error && it != end;
             it.increment(error))
        {
            if (!it->is_regular_file(error) || error || it->path().extension() != ".bin")
            {
                continue;
            }
            const auto size = it->file_size(error);
            if (error)
            {
                break;
            }
            total = size > std::numeric_limits<uint64_t>::max() - total ? std::numeric_limits<uint64_t>::max()
                                                                        : total + size;
        }
        if (!error)
        {
            this->captured_bytes_ = total;
            this->directory_write_time_ = write_time;
        }
    }

    void native_memory_artifact_writer::mark_directory_seen()
    {
        std::error_code error{};
        const auto write_time = std::filesystem::last_write_time(this->options_.output_directory, error);
        if (!error)
        {
            this->directory_write_time_ = write_time;
        }
    }

    bool native_memory_artifact_writer::same_content(const std::filesystem::path& path, const std::span<const std::byte> data) const
    {
        std::error_code error{};
        if (std::filesystem::file_size(path, error) != data.size() || error)
        {
            return false;
        }
        std::ifstream input(path, std::ios::binary);
        std::array<std::byte, io_chunk_size> buffer{};
        size_t offset{};
        while (input && offset < data.size())
        {
            const auto size = std::min(buffer.size(), data.size() - offset);
            input.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(size));
            if (input.gcount() != static_cast<std::streamsize>(size) ||
                !std::equal(buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(size), data.begin() + offset))
            {
                return false;
            }
            offset += size;
        }
        return offset == data.size();
    }

    bool native_memory_artifact_writer::write_atomic(const std::filesystem::path& path, const std::span<const std::byte> data) const
    {
        auto temporary = path;
        temporary += ".part";
        {
            std::ofstream output(temporary, std::ios::binary | std::ios::trunc);
            output.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
            if (!output)
            {
                std::error_code ignored{};
                std::filesystem::remove(temporary, ignored);
                return false;
            }
        }
        std::error_code error{};
        std::filesystem::rename(temporary, path, error);
        if (error)
        {
            std::filesystem::remove(temporary, error);
            return false;
        }
        return true;
    }

    void native_memory_artifact_writer::write_region_metadata(const std::filesystem::path& binary,
                                                               const native_memory_region& region,
                                                               const std::string& trigger, const uint64_t position,
                                                               const uint64_t trigger_address, const uint64_t trigger_size,
                                                               const uint64_t original_size) const
    {
        auto metadata = binary;
        metadata.replace_extension(".json");
        std::ofstream output(metadata, std::ios::trunc);
        output << "{\n"
               << "  \"schema\": 1,\n"
               << "  \"producer\": \"sogen\",\n"
               << "  \"capture_scope\": \"allocation\",\n"
               << "  \"platform\": " << json_string(this->options_.platform) << ",\n"
               << "  \"pid\": " << this->options_.process_id << ",\n"
               << "  \"position\": " << position << ",\n"
               << "  \"trigger_reason\": " << json_string(trigger) << ",\n"
               << "  \"address\": " << json_string(hex_address(region.address)) << ",\n"
               << "  \"size\": " << original_size << ",\n"
               << "  \"bytes_captured\": " << region.size << ",\n"
               << "  \"truncated\": " << (region.size < original_size ? "true" : "false") << ",\n"
               << "  \"protection\": " << region.protection << ",\n"
               << "  \"trigger_address\": " << json_string(hex_address(trigger_address)) << ",\n"
               << "  \"trigger_size\": " << trigger_size << ",\n"
               << "  \"dump_file\": " << json_string(binary.filename().string()) << "\n"
               << "}\n";
    }

    bool native_memory_artifact_writer::capture_region(const native_memory_region& source_region, std::string trigger,
                                                        const uint64_t position, const uint64_t trigger_address,
                                                        const uint64_t trigger_size)
    {
        this->refresh_captured_bytes();
        if (!source_region.size || this->captured_bytes_ >= this->options_.max_total_bytes)
        {
            return false;
        }
        const auto available = this->options_.max_total_bytes - this->captured_bytes_;
        const auto size = std::min({source_region.size, this->options_.max_dump_bytes, available,
                                   static_cast<uint64_t>(std::numeric_limits<size_t>::max())});
        if (!size)
        {
            return false;
        }
        std::vector<std::byte> data(static_cast<size_t>(size));
        if (!this->read_(source_region.address, data.data(), data.size()))
        {
            return false;
        }
        const auto key = std::pair{source_region.address, source_region.size};
        if (const auto previous = this->last_region_capture_.find(key);
            previous != this->last_region_capture_.end() && this->same_content(previous->second, data))
        {
            return false;
        }

        std::ostringstream name{};
        name << "unpack_" << std::setw(4) << std::setfill('0') << this->next_index_++ << "_pid" << this->options_.process_id
             << '_' << std::hex << std::setw(16) << std::setfill('0') << source_region.address << ".bin";
        const auto path = this->options_.output_directory / name.str();
        if (!this->write_atomic(path, data))
        {
            return false;
        }
        this->captured_bytes_ += size;
        ++this->artifact_count_;
        this->last_region_capture_[key] = path;
        auto captured = source_region;
        captured.size = size;
        this->write_region_metadata(path, captured, trigger, position, trigger_address, trigger_size, source_region.size);
        this->mark_directory_seen();
        return true;
    }

    bool native_memory_artifact_writer::capture_process(const std::span<const native_memory_region> regions, std::string trigger,
                                                         const uint64_t position)
    {
        this->refresh_captured_bytes(true);
        if (regions.empty() || this->captured_bytes_ >= this->options_.max_total_bytes)
        {
            return false;
        }
        const auto binary = this->options_.output_directory / ("memdump_pid" + std::to_string(this->options_.process_id) + ".bin");
        auto temporary = binary;
        temporary += ".part";
        std::ofstream output(temporary, std::ios::binary | std::ios::trunc);
        if (!output)
        {
            return false;
        }

        struct captured_range
        {
            native_memory_region region{};
            uint64_t file_offset{};
            uint64_t captured{};
        };
        std::vector<captured_range> captured{};
        uint64_t written{};
        std::vector<std::byte> buffer(io_chunk_size);
        const auto limit = std::min(this->options_.max_process_bytes, this->options_.max_total_bytes - this->captured_bytes_);
        for (const auto& region : regions)
        {
            if (!region.size || written >= limit)
            {
                continue;
            }
            captured_range range{.region = region, .file_offset = written};
            const auto region_limit = std::min(region.size, limit - written);
            while (range.captured < region_limit)
            {
                const auto size = static_cast<size_t>(std::min<uint64_t>(buffer.size(), region_limit - range.captured));
                if (!this->read_(region.address + range.captured, buffer.data(), size))
                {
                    break;
                }
                output.write(reinterpret_cast<const char*>(buffer.data()), static_cast<std::streamsize>(size));
                if (!output)
                {
                    break;
                }
                range.captured += size;
                written += size;
            }
            if (range.captured)
            {
                captured.push_back(range);
            }
        }
        output.close();
        if (!written || !output)
        {
            std::error_code ignored{};
            std::filesystem::remove(temporary, ignored);
            return false;
        }
        std::error_code error{};
        std::filesystem::rename(temporary, binary, error);
        if (error)
        {
            std::filesystem::remove(temporary, error);
            return false;
        }

        auto metadata = binary;
        metadata.replace_extension(".json");
        std::ofstream manifest(metadata, std::ios::trunc);
        manifest << "{\n"
                 << "  \"schema\": 1,\n"
                 << "  \"producer\": \"sogen\",\n"
                 << "  \"capture_scope\": \"process\",\n"
                 << "  \"platform\": " << json_string(this->options_.platform) << ",\n"
                 << "  \"pid\": " << this->options_.process_id << ",\n"
                 << "  \"position\": " << position << ",\n"
                 << "  \"trigger_reason\": " << json_string(trigger) << ",\n"
                 << "  \"bytes_captured\": " << written << ",\n"
                 << "  \"truncated\": " << (written == limit ? "true" : "false") << ",\n"
                 << "  \"dump_file\": " << json_string(binary.filename().string()) << ",\n"
                 << "  \"regions\": [\n";
        for (size_t index = 0; index < captured.size(); ++index)
        {
            const auto& range = captured[index];
            manifest << "    {\"address\": " << json_string(hex_address(range.region.address)) << ", \"size\": "
                     << range.region.size << ", \"captured\": " << range.captured << ", \"file_offset\": "
                     << range.file_offset << ", \"protection\": " << range.region.protection << "}"
                     << (index + 1 == captured.size() ? "\n" : ",\n");
        }
        manifest << "  ]\n}\n";
        this->captured_bytes_ += written;
        ++this->artifact_count_;
        this->mark_directory_seen();
        return true;
    }
} // namespace sogen
