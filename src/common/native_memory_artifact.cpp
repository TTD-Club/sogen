#include "native_memory_artifact.hpp"

#include <platform/compiler.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <fstream>
#include <iomanip>
#include <limits>
#include <sstream>
#include <stdexcept>

#ifdef OS_WINDOWS
#include <utils/win.hpp>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#endif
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

        class capture_budget_lock
        {
          public:
            explicit capture_budget_lock(const std::filesystem::path& path)
            {
#ifdef OS_WINDOWS
                this->handle_ = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE,
                                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_ALWAYS,
                                            FILE_ATTRIBUTE_NORMAL, nullptr);
                if (this->handle_ == INVALID_HANDLE_VALUE)
                {
                    throw std::runtime_error("Cannot open native memory budget lock");
                }
                OVERLAPPED overlapped{};
                if (!LockFileEx(this->handle_, LOCKFILE_EXCLUSIVE_LOCK, 0, MAXDWORD, MAXDWORD, &overlapped))
                {
                    CloseHandle(this->handle_);
                    this->handle_ = INVALID_HANDLE_VALUE;
                    throw std::runtime_error("Cannot lock native memory budget");
                }
#else
                this->fd_ = ::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
                if (this->fd_ < 0)
                {
                    throw std::runtime_error("Cannot open native memory budget lock");
                }
                while (::flock(this->fd_, LOCK_EX) != 0)
                {
                    if (errno != EINTR)
                    {
                        ::close(this->fd_);
                        this->fd_ = -1;
                        throw std::runtime_error("Cannot lock native memory budget");
                    }
                }
#endif
            }

            capture_budget_lock(const capture_budget_lock&) = delete;
            capture_budget_lock& operator=(const capture_budget_lock&) = delete;

            ~capture_budget_lock()
            {
#ifdef OS_WINDOWS
                if (this->handle_ != INVALID_HANDLE_VALUE)
                {
                    OVERLAPPED overlapped{};
                    UnlockFileEx(this->handle_, 0, MAXDWORD, MAXDWORD, &overlapped);
                    CloseHandle(this->handle_);
                }
#else
                if (this->fd_ >= 0)
                {
                    ::flock(this->fd_, LOCK_UN);
                    ::close(this->fd_);
                }
#endif
            }

          private:
#ifdef OS_WINDOWS
            HANDLE handle_{INVALID_HANDLE_VALUE};
#else
            int fd_{-1};
#endif
        };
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
        capture_budget_lock lock(this->options_.output_directory / ".capture-budget.lock");
        this->captured_bytes_ = this->accounted_bytes_locked();
    }

    uint64_t native_memory_artifact_writer::accounted_bytes_locked() const
    {
        uint64_t total{};
        std::error_code error{};
        for (std::filesystem::directory_iterator it(this->options_.output_directory, error), end; !error && it != end;
             it.increment(error))
        {
            const auto extension = it->path().extension();
            if (!it->is_regular_file(error) || error || (extension != ".bin" && extension != ".reserve"))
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
        return error ? std::numeric_limits<uint64_t>::max() : total;
    }

    std::optional<native_memory_artifact_writer::budget_reservation>
    native_memory_artifact_writer::reserve_bytes(const uint64_t requested)
    {
        capture_budget_lock lock(this->options_.output_directory / ".capture-budget.lock");
        const auto accounted = this->accounted_bytes_locked();
        if (!requested || accounted >= this->options_.max_total_bytes)
        {
            this->captured_bytes_ = accounted;
            return std::nullopt;
        }
        const auto size = std::min(requested, this->options_.max_total_bytes - accounted);
        std::filesystem::path path{};
        std::error_code error{};
        do
        {
            path = this->options_.output_directory /
                   (".memory-pid" + std::to_string(this->options_.process_id) + "-" +
                    std::to_string(this->next_reservation_++) + ".reserve");
        } while (std::filesystem::exists(path, error) && !error);
        if (error)
        {
            return std::nullopt;
        }
        {
            std::ofstream reservation(path, std::ios::binary | std::ios::trunc);
            if (!reservation)
            {
                return std::nullopt;
            }
        }
        std::filesystem::resize_file(path, size, error);
        if (error)
        {
            std::filesystem::remove(path, error);
            return std::nullopt;
        }
        this->captured_bytes_ = accounted + size;
        return budget_reservation{.path = std::move(path), .size = size};
    }

    bool native_memory_artifact_writer::commit_reservation(const budget_reservation& reservation,
                                                            const std::filesystem::path& destination)
    {
        capture_budget_lock lock(this->options_.output_directory / ".capture-budget.lock");
        std::error_code error{};
        std::filesystem::rename(reservation.path, destination, error);
        this->captured_bytes_ = this->accounted_bytes_locked();
        return !error;
    }

    void native_memory_artifact_writer::release_reservation(const budget_reservation& reservation)
    {
        std::error_code ignored{};
        std::filesystem::remove(reservation.path, ignored);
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

    bool native_memory_artifact_writer::write_reservation(const budget_reservation& reservation,
                                                           const std::span<const std::byte> data) const
    {
        if (data.size() != reservation.size)
        {
            return false;
        }
        std::fstream output(reservation.path, std::ios::binary | std::ios::in | std::ios::out);
        output.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
        return static_cast<bool>(output);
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
        std::ostringstream output{};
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
        auto metadata = binary;
        metadata.replace_extension(".json");
        const auto text = output.str();
        (void)this->write_atomic(metadata, std::as_bytes(std::span(text)));
    }

    bool native_memory_artifact_writer::capture_region(const native_memory_region& source_region, std::string trigger,
                                                        const uint64_t position, const uint64_t trigger_address,
                                                        const uint64_t trigger_size)
    {
        const auto requested = std::min(
            {source_region.size, this->options_.max_dump_bytes, static_cast<uint64_t>(std::numeric_limits<size_t>::max())});
        auto reservation = this->reserve_bytes(requested);
        if (!reservation)
        {
            return false;
        }
        std::vector<std::byte> data(static_cast<size_t>(reservation->size));
        if (!this->read_(source_region.address, data.data(), data.size()))
        {
            this->release_reservation(*reservation);
            return false;
        }
        const auto key = std::pair{source_region.address, source_region.size};
        if (const auto previous = this->last_region_capture_.find(key);
            previous != this->last_region_capture_.end() && this->same_content(previous->second, data))
        {
            this->release_reservation(*reservation);
            return false;
        }

        std::ostringstream name{};
        name << "unpack_" << std::setw(4) << std::setfill('0') << this->next_index_++ << "_pid" << this->options_.process_id
             << '_' << std::hex << std::setw(16) << std::setfill('0') << source_region.address << ".bin";
        const auto path = this->options_.output_directory / name.str();
        if (!this->write_reservation(*reservation, data) || !this->commit_reservation(*reservation, path))
        {
            this->release_reservation(*reservation);
            return false;
        }
        ++this->artifact_count_;
        this->last_region_capture_[key] = path;
        auto captured = source_region;
        captured.size = reservation->size;
        this->write_region_metadata(path, captured, trigger, position, trigger_address, trigger_size, source_region.size);
        return true;
    }

    bool native_memory_artifact_writer::capture_process(const std::span<const native_memory_region> regions, std::string trigger,
                                                         const uint64_t position)
    {
        uint64_t requested{};
        for (const auto& region : regions)
        {
            requested = region.size > std::numeric_limits<uint64_t>::max() - requested
                            ? std::numeric_limits<uint64_t>::max()
                            : requested + region.size;
        }
        auto reservation = this->reserve_bytes(std::min(requested, this->options_.max_process_bytes));
        if (!reservation)
        {
            return false;
        }
        std::fstream output(reservation->path, std::ios::binary | std::ios::in | std::ios::out);
        if (!output)
        {
            this->release_reservation(*reservation);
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
        for (const auto& region : regions)
        {
            if (!region.size || written >= reservation->size)
            {
                continue;
            }
            captured_range range{.region = region, .file_offset = written};
            const auto region_limit = std::min(region.size, reservation->size - written);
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
            this->release_reservation(*reservation);
            return false;
        }
        std::error_code error{};
        std::filesystem::resize_file(reservation->path, written, error);
        if (error)
        {
            this->release_reservation(*reservation);
            return false;
        }
        reservation->size = written;
        const auto binary = this->options_.output_directory / ("memdump_pid" + std::to_string(this->options_.process_id) + ".bin");
        if (!this->commit_reservation(*reservation, binary))
        {
            this->release_reservation(*reservation);
            return false;
        }

        std::ostringstream manifest{};
        manifest << "{\n"
                 << "  \"schema\": 1,\n"
                 << "  \"producer\": \"sogen\",\n"
                 << "  \"capture_scope\": \"process\",\n"
                 << "  \"platform\": " << json_string(this->options_.platform) << ",\n"
                 << "  \"pid\": " << this->options_.process_id << ",\n"
                 << "  \"position\": " << position << ",\n"
                 << "  \"trigger_reason\": " << json_string(trigger) << ",\n"
                 << "  \"bytes_captured\": " << written << ",\n"
                 << "  \"truncated\": " << (written < requested ? "true" : "false") << ",\n"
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
        auto metadata = binary;
        metadata.replace_extension(".json");
        const auto text = manifest.str();
        (void)this->write_atomic(metadata, std::as_bytes(std::span(text)));
        ++this->artifact_count_;
        return true;
    }
} // namespace sogen
