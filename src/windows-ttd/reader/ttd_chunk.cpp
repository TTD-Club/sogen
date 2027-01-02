#include "ttd_chunk.hpp"

#include <utils/compression.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <cstring>
#include <optional>
#include <ranges>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace sogen::ttd
{
    namespace
    {
        constexpr int page_block_compression_level = 6;
        // Syscall, module, and thread tables.
        constexpr int syscall_compression_level = 19;
        constexpr size_t syscall_stream_count = 6;

        constexpr size_t stack_pointer_stream = 4;
        constexpr size_t resume_kind_stream = 5;
        constexpr size_t resume_value_stream = 6;
        constexpr size_t syscall_register_stream_count = 7;
        constexpr uint8_t resume_unknown = 0;
        constexpr uint8_t resume_is_result = 1;
        constexpr uint8_t resume_stored = 2;
        constexpr uint64_t no_previous_version = UINT64_MAX;

        constexpr uint8_t tag_kind_mask = 0x0F;
        constexpr uint8_t tag_irregular_step = 0x10;
        // Execute: a code id follows. Read: the value equals the bytes earlier events of the chunk left there.
        constexpr uint8_t tag_extra = 0x20;

        constexpr size_t tag_stream = 0;
        constexpr size_t step_stream = 1;
        constexpr size_t ip_stream = 2;
        constexpr size_t code_stream = 3;
        constexpr size_t address_stream = 4;
        constexpr size_t size_stream = 5;
        constexpr size_t data_stream = 6;
        constexpr size_t bulk_stream = 7;
        constexpr size_t stream_count = 8;

        struct chunk_header
        {
            uint64_t event_count{};
            std::array<uint64_t, stream_count> stream_sizes{};
        };

        enum class displacement_opcode : uint8_t
        {
            none,
            relative_branch,
            indirect_branch,
            rex_w,
        };

        constexpr auto displacement_opcodes = [] {
            std::array<displacement_opcode, 256> table{};
            table[0xE8] = table[0xE9] = displacement_opcode::relative_branch;
            table[0xFF] = displacement_opcode::indirect_branch;
            table[0x48] = table[0x4C] = displacement_opcode::rex_w;
            return table;
        }();

        // Distance from `p` to the 32-bit displacement of a call/jmp rel32, call/jmp [rip+disp32], or 64-bit mov/lea
        // with a RIP-relative operand starting there, or 0. Only opcode bytes before the displacement are inspected.
        size_t displacement_at(const uint8_t* p)
        {
            switch (displacement_opcodes[p[0]])
            {
            case displacement_opcode::relative_branch:
                return 1;
            case displacement_opcode::indirect_branch:
                return p[1] == 0x15 || p[1] == 0x25 ? 2 : 0;
            case displacement_opcode::rex_w:
                return (p[1] == 0x89 || p[1] == 0x8B || p[1] == 0x8D) && (p[2] & 0xC7) == 0x05 ? 3 : 0;
            case displacement_opcode::none:
                break;
            }
            return 0;
        }

        // The first position from `position` on whose byte is in displacement_opcodes; it may lie beyond `end`. Needs 8
        // readable bytes from every position before `end`.
        size_t find_displacement_opcode(const uint8_t* bytes, size_t position, const size_t end)
        {
            constexpr uint64_t each_byte = 0x0101010101010101;
            // Marks zero bytes. Only marks above the lowest one can be wrong.
            const auto zero_bytes = [](const uint64_t value) { return (value - each_byte) & ~value & (each_byte * 0x80); };
            for (; position < end; position += sizeof(uint64_t))
            {
                uint64_t value{};
                memcpy(&value, bytes + position, sizeof(value));
                const auto found = zero_bytes((value | each_byte) ^ (each_byte * 0xE9)) |
                                   zero_bytes((value | (each_byte * 0x04)) ^ (each_byte * 0x4C)) | zero_bytes(~value);
                if (found)
                {
                    return position + static_cast<size_t>(std::countr_zero(found)) / 8;
                }
            }
            return position;
        }

        // Turns relative displacements into block offsets (or back), so repeated targets become repeated bytes. Only
        // displacements in [-2^24, 2^24) are converted, into the same range, so the decoder finds the same ones. A
        // rejected candidate skips to its displacement's last byte, so no later conversion changes a byte the
        // rejection looked at.
        void convert_displacements(const std::span<std::byte> data, const bool encode)
        {
            constexpr size_t lookahead = 8;
            if (data.size() <= lookahead)
            {
                return;
            }
            auto* bytes = reinterpret_cast<uint8_t*>(data.data());
            const auto end = data.size() - lookahead;
            for (auto i = find_displacement_opcode(bytes, 0, end); i < end; i = find_displacement_opcode(bytes, i, end))
            {
                const auto distance = displacement_at(bytes + i);
                if (!distance)
                {
                    ++i;
                    continue;
                }
                const auto field = i + distance;
                const auto high = bytes[field + 3];
                if (high != 0x00 && high != 0xFF)
                {
                    i = field + 3;
                    continue;
                }
                uint32_t value{};
                memcpy(&value, bytes + field, sizeof(value));
                const auto position = static_cast<uint32_t>(field);
                value = (encode ? value + position : value - position) & 0x1FFFFFF;
                if (value & 0x1000000)
                {
                    value |= 0xFE000000;
                }
                memcpy(bytes + field, &value, sizeof(value));
                i = field + sizeof(value);
            }
        }

        uint64_t zigzag(const uint64_t delta)
        {
            return (delta << 1) ^ (0 - (delta >> 63));
        }

        uint64_t unzigzag(const uint64_t value)
        {
            return (value >> 1) ^ (0 - (value & 1));
        }

        void put_varint(std::vector<std::byte>& output, uint64_t value)
        {
            while (value >= 0x80)
            {
                output.push_back(static_cast<std::byte>((value & 0x7F) | 0x80));
                value >>= 7;
            }
            output.push_back(static_cast<std::byte>(value));
        }

        // Grows like a vector, but checks for room once per value.
        class encoded_stream
        {
          public:
            void put(const uint8_t byte)
            {
                this->make_room(1);
                this->bytes_[this->size_++] = static_cast<std::byte>(byte);
            }

            void put(const std::span<const std::byte> data)
            {
                this->make_room(data.size());
                memcpy(this->bytes_.data() + this->size_, data.data(), data.size());
                this->size_ += data.size();
            }

            void fill(const uint8_t byte, const size_t count)
            {
                this->make_room(count);
                memset(this->bytes_.data() + this->size_, byte, count);
                this->size_ += count;
            }

            void put_varint(uint64_t value)
            {
                constexpr size_t max_varint_size = 10;
                this->make_room(max_varint_size);
                while (value >= 0x80)
                {
                    this->bytes_[this->size_++] = static_cast<std::byte>((value & 0x7F) | 0x80);
                    value >>= 7;
                }
                this->bytes_[this->size_++] = static_cast<std::byte>(value);
            }

            const std::byte* data() const
            {
                return this->bytes_.data();
            }

            size_t size() const
            {
                return this->size_;
            }

          private:
            std::vector<std::byte> bytes_{};
            size_t size_{};

            void make_room(const size_t count)
            {
                if (this->bytes_.size() - this->size_ < count)
                {
                    this->grow(count);
                }
            }

            void grow(const size_t count)
            {
                this->bytes_.resize(std::max({size_t{4096}, this->bytes_.size() * 2, this->size_ + count}));
            }
        };

        class stream_reader
        {
          public:
            stream_reader() = default;

            explicit stream_reader(const std::span<const std::byte> data)
                : data_(data)
            {
            }

            uint8_t byte()
            {
                if (this->done())
                {
                    throw std::runtime_error("Truncated TTD event chunk");
                }
                return static_cast<uint8_t>(this->data_[this->offset_++]);
            }

            uint64_t varint()
            {
                if (this->offset_ < this->data_.size())
                {
                    if (const auto first = static_cast<uint8_t>(this->data_[this->offset_]); first < 0x80)
                    {
                        ++this->offset_;
                        return first;
                    }
                }
                return this->long_varint();
            }

            std::span<const std::byte> bytes(const uint64_t count)
            {
                if (count > this->data_.size() - this->offset_)
                {
                    throw std::runtime_error("Truncated TTD event chunk");
                }
                const auto result = this->data_.subspan(this->offset_, static_cast<size_t>(count));
                this->offset_ += static_cast<size_t>(count);
                return result;
            }

            size_t offset() const
            {
                return this->offset_;
            }

            bool done() const
            {
                return this->offset_ == this->data_.size();
            }

            size_t size() const
            {
                return this->data_.size();
            }

          private:
            static constexpr size_t max_varint_size = 10;

            std::span<const std::byte> data_{};
            size_t offset_{};

            uint64_t long_varint()
            {
                if (this->data_.size() - this->offset_ < max_varint_size)
                {
                    return read_varint([this] { return this->byte(); });
                }
                const auto* next = this->data_.data() + this->offset_;
                const auto value = read_varint([&next] { return static_cast<uint8_t>(*next++); });
                this->offset_ = static_cast<size_t>(next - this->data_.data());
                return value;
            }

            template <typename NextByte>
            static uint64_t read_varint(const NextByte& next_byte)
            {
                uint64_t value = 0;
                for (unsigned shift = 0; shift < 64; shift += 7)
                {
                    const auto next = next_byte();
                    value |= static_cast<uint64_t>(next & 0x7F) << shift;
                    if (!(next & 0x80))
                    {
                        return value;
                    }
                }
                throw std::runtime_error("Invalid TTD event chunk varint");
            }
        };

        void put_text(std::vector<std::byte>& output, const std::string_view text)
        {
            put_varint(output, text.size());
            const auto* bytes = reinterpret_cast<const std::byte*>(text.data());
            output.insert(output.end(), bytes, bytes + text.size());
        }

        std::string read_text(stream_reader& reader)
        {
            const auto bytes = reader.bytes(reader.varint());
            return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
        }

        // `prefix`, the stream sizes as little-endian uint64 values, and the streams, as one buffer. It is sized up front
        // and filled with memcpy: GCC 13 misreads appending byte ranges to a vector as writing past its end.
        std::vector<std::byte> join_streams(const std::span<const std::byte> prefix, const std::span<const std::vector<std::byte>> streams)
        {
            size_t total = prefix.size() + streams.size() * sizeof(uint64_t);
            for (const auto& stream : streams)
            {
                total += stream.size();
            }
            std::vector<std::byte> raw(total);
            size_t offset = 0;
            const auto append = [&](const void* data, const size_t size) {
                if (size)
                {
                    memcpy(raw.data() + offset, data, size);
                    offset += size;
                }
            };
            append(prefix.data(), prefix.size());
            for (const auto& stream : streams)
            {
                const uint64_t size = stream.size();
                append(&size, sizeof(size));
            }
            for (const auto& stream : streams)
            {
                append(stream.data(), stream.size());
            }
            return raw;
        }

        // The streams join_streams wrote after a `prefix_size`-byte prefix; the streams must take up the rest of `raw`.
        template <size_t Count>
        std::array<stream_reader, Count> split_streams(const std::span<const std::byte> raw, const size_t prefix_size,
                                                       const std::string_view name)
        {
            const auto invalid = [&] { return std::runtime_error("Invalid TTD " + std::string(name)); };
            std::array<uint64_t, Count> sizes{};
            if (raw.size() < prefix_size + sizeof(sizes))
            {
                throw invalid();
            }
            memcpy(sizes.data(), raw.data() + prefix_size, sizeof(sizes));
            auto rest = raw.subspan(prefix_size + sizeof(sizes));
            std::array<stream_reader, Count> streams{};
            for (size_t i = 0; i < Count; ++i)
            {
                if (sizes[i] > rest.size())
                {
                    throw invalid();
                }
                streams[i] = stream_reader(rest.first(static_cast<size_t>(sizes[i])));
                rest = rest.subspan(static_cast<size_t>(sizes[i]));
            }
            if (!rest.empty())
            {
                throw invalid();
            }
            return streams;
        }

        void put_uint64(std::vector<std::byte>& output, const uint64_t value)
        {
            const auto* bytes = reinterpret_cast<const std::byte*>(&value);
            output.insert(output.end(), bytes, bytes + sizeof(value));
        }

        uint64_t read_uint64(stream_reader& reader)
        {
            uint64_t value{};
            memcpy(&value, reader.bytes(sizeof(value)).data(), sizeof(value));
            return value;
        }

        std::vector<std::byte> compress_table(const std::span<const std::byte> raw, const std::string_view name)
        {
            auto compressed = utils::compression::zstd::compress(raw, syscall_compression_level);
            if (compressed.empty())
            {
                throw std::runtime_error("Cannot compress TTD " + std::string(name));
            }
            return compressed;
        }

        struct bulk_reference
        {
            uint64_t offset{};
            uint64_t block{};
        };

        // memcpy, inlined for the sizes most accesses have.
        void copy_small(std::byte* target, const std::byte* source, const size_t size)
        {
            switch (size)
            {
            case 1:
                *target = *source;
                break;
            case 4:
                memcpy(target, source, 4);
                break;
            case 8:
                memcpy(target, source, 8);
                break;
            default:
                if (size)
                {
                    memcpy(target, source, size);
                }
            }
        }

        // Resolves `size` bytes of a bulk block.
        using bulk_bytes = std::function<std::span<const std::byte>(const bulk_reference& reference, uint64_t size)>;

        // Guest memory as far as the chunk's own accesses have shown it, in pages with one validity bit per byte. Large
        // accesses can be stored as deferred ranges, whose bytes come from their bulk block only if a load needs them.
        class known_memory
        {
          public:
            void store(uint64_t address, std::span<const std::byte> data)
            {
                while (!data.empty())
                {
                    auto& page = this->page_at(address);
                    const auto offset = static_cast<size_t>(address % known_page_size);
                    const auto count = std::min(data.size(), known_page_size - offset);
                    copy_small(page.bytes.data() + offset, data.data(), count);
                    page.mark_valid(offset, count);
                    address += count;
                    data = data.subspan(count);
                }
            }

            // Like store() of the bulk bytes `reference` names, which load() resolves through `resolve` when it needs
            // them: decoding a chunk then only decompresses bulk blocks whose bytes a later known-value read uses.
            void store_deferred(const uint64_t address, const uint64_t size, const bulk_reference& reference)
            {
                const auto last = address + size - 1;
                for (auto number = address / known_page_size; number <= last / known_page_size; ++number)
                {
                    if (auto* page = this->find_page(number * known_page_size))
                    {
                        const auto first_byte = std::max(address, number * known_page_size);
                        const auto end_byte = std::min(address + size, (number + 1) * known_page_size);
                        page->mark_invalid(static_cast<size_t>(first_byte % known_page_size), static_cast<size_t>(end_byte - first_byte));
                    }
                }
                this->deferred_.push_back({.address = address, .size = size, .reference = reference});
            }

            bool load(uint64_t address, std::span<std::byte> output, const bulk_bytes* resolve = nullptr)
            {
                while (!output.empty())
                {
                    const auto* page = this->find_page(address);
                    const auto offset = static_cast<size_t>(address % known_page_size);
                    const auto count = std::min(output.size(), known_page_size - offset);
                    if (!page || !page->all_valid(offset, count))
                    {
                        return this->load_slow(address, output, resolve);
                    }
                    copy_small(output.data(), page->bytes.data() + offset, count);
                    address += count;
                    output = output.subspan(count);
                }
                return true;
            }

          private:
            struct deferred_range
            {
                uint64_t address{};
                uint64_t size{};
                bulk_reference reference{};
            };

            // In storing order: a later range covers earlier ones.
            std::vector<deferred_range> deferred_{};

            // Byte by byte: from the pages where valid, else from the latest deferred range holding it.
            bool load_slow(const uint64_t address, const std::span<std::byte> output, const bulk_bytes* resolve)
            {
                for (size_t i = 0; i < output.size(); ++i)
                {
                    const auto byte = address + i;
                    const auto* page = this->find_page(byte);
                    const auto offset = static_cast<size_t>(byte % known_page_size);
                    if (page && page->all_valid(offset, 1))
                    {
                        output[i] = page->bytes[offset];
                        continue;
                    }
                    const auto range = std::ranges::find_if(std::views::reverse(this->deferred_),
                                                            [&](const deferred_range& r) { return byte - r.address < r.size; });
                    if (!resolve || range == std::views::reverse(this->deferred_).end())
                    {
                        return false;
                    }
                    const auto bytes = (*resolve)(range->reference, range->size);
                    output[i] = bytes[static_cast<size_t>(byte - range->address)];
                }
                return true;
            }

            static constexpr size_t known_page_size = 4096;

            struct page
            {
                // Only bytes marked valid are ever read, so the bytes need no initialization.
                std::array<std::byte, known_page_size> bytes;
                std::array<uint64_t, known_page_size / 64> valid{};

                void mark_valid(size_t offset, const size_t count)
                {
                    const auto end = offset + count;
                    while (offset < end)
                    {
                        const auto bits = std::min<size_t>(64 - offset % 64, end - offset);
                        this->valid[offset / 64] |= (bits == 64 ? ~uint64_t{0} : ((uint64_t{1} << bits) - 1)) << (offset % 64);
                        offset += bits;
                    }
                }

                void mark_invalid(size_t offset, const size_t count)
                {
                    const auto end = offset + count;
                    while (offset < end)
                    {
                        const auto bits = std::min<size_t>(64 - offset % 64, end - offset);
                        this->valid[offset / 64] &= ~((bits == 64 ? ~uint64_t{0} : ((uint64_t{1} << bits) - 1)) << (offset % 64));
                        offset += bits;
                    }
                }

                bool all_valid(size_t offset, const size_t count) const
                {
                    const auto end = offset + count;
                    while (offset < end)
                    {
                        const auto bits = std::min<size_t>(64 - offset % 64, end - offset);
                        const auto mask = (bits == 64 ? ~uint64_t{0} : ((uint64_t{1} << bits) - 1)) << (offset % 64);
                        if ((this->valid[offset / 64] & mask) != mask)
                        {
                            return false;
                        }
                        offset += bits;
                    }
                    return true;
                }
            };

            std::vector<std::unique_ptr<page>> pages_{};
            // Index in pages_ by page number.
            flat_map page_index_{};

            struct recent_page
            {
                uint64_t number{UINT64_MAX};
                page* memory{};
            };

            // The last page found for each value of the low bits of the page number.
            std::array<recent_page, 64> recent_pages_{};

            recent_page& recent(const uint64_t number)
            {
                return this->recent_pages_[static_cast<size_t>(number % 64)];
            }

            page* find_page(const uint64_t address)
            {
                const auto number = address / known_page_size;
                auto& recent = this->recent(number);
                if (number != recent.number)
                {
                    const auto* index = this->page_index_.find(number);
                    if (!index)
                    {
                        return nullptr;
                    }
                    recent = {.number = number, .memory = this->pages_[static_cast<size_t>(*index)].get()};
                }
                return recent.memory;
            }

            page& page_at(const uint64_t address)
            {
                if (auto* existing = this->find_page(address))
                {
                    return *existing;
                }
                const auto number = address / known_page_size;
                this->page_index_.set(number, this->pages_.size());
                auto& added = *this->pages_.emplace_back(std::make_unique_for_overwrite<page>());
                this->recent(number) = {.number = number, .memory = &added};
                return added;
            }
        };

        bulk_reference bulk_reference_of(const access_event& event)
        {
            bulk_reference reference{};
            memcpy(&reference.offset, event.payload.data(), sizeof(reference.offset));
            memcpy(&reference.block, event.payload.data() + sizeof(reference.offset), sizeof(reference.block));
            return reference;
        }

        // Prediction state; the encoder and the decoder update it identically after every event.
        struct predictor
        {
            uint64_t step{};
            uint64_t ip{};
            uint64_t next_ip{};
            uint64_t next_code{};
            flat_map code_at{};
            std::array<uint64_t, 16> last_address_of_kind{};
            flat_map last_address_at{};
            known_memory memory{};
            uint64_t bulk_block_index{};
            uint64_t bulk_next_offset{};

            uint64_t bulk_offset_base(const uint64_t block) const
            {
                return block == this->bulk_block_index ? this->bulk_next_offset : 0;
            }

            void remember_bulk(const bulk_reference& reference, const uint64_t size)
            {
                this->bulk_block_index = reference.block;
                this->bulk_next_offset = reference.offset + size;
            }

            static uint64_t site(const access_event& event)
            {
                return (event.ip << 4) | static_cast<uint64_t>(event.kind);
            }
        };

        uint64_t regular_step_delta(const access_kind kind)
        {
            return kind == access_kind::execute ? 1 : 0;
        }

        bool valid_kind(const uint8_t kind)
        {
            return kind == static_cast<uint8_t>(access_kind::read) || kind == static_cast<uint8_t>(access_kind::write) ||
                   kind == static_cast<uint8_t>(access_kind::execute) || kind == static_cast<uint8_t>(access_kind::host_write);
        }

        // Keeps the most recently used bulk block alive while a chunk refers to it.
        class bulk_cursor
        {
          public:
            explicit bulk_cursor(const bulk_resolver& resolve)
                : resolve_(resolve)
            {
            }

            std::span<const std::byte> data(const bulk_reference& reference, const uint64_t size)
            {
                if (!this->block_ || reference.block != this->index_)
                {
                    this->block_ = this->resolve_(reference.block);
                    this->index_ = reference.block;
                    if (!this->block_)
                    {
                        throw std::runtime_error("Missing TTD bulk block");
                    }
                }
                const auto& bytes = *this->block_;
                if (reference.offset > bytes.size() || size > bytes.size() - reference.offset)
                {
                    throw std::runtime_error("Invalid TTD bulk data reference");
                }
                return std::span(bytes).subspan(static_cast<size_t>(reference.offset), static_cast<size_t>(size));
            }

          private:
            const bulk_resolver& resolve_;
            bulk_block block_{};
            uint64_t index_{};
        };
    }

    uint64_t code_table::id_of(const access_event& execute)
    {
        const auto* latest = this->latest_version_.find(execute.address);
        if (latest)
        {
            for (auto id = *latest; id != no_previous_version; id = this->previous_version_[static_cast<size_t>(id)])
            {
                const auto& entry = this->entries_[static_cast<size_t>(id)];
                if (entry.size == execute.size && entry.bytes == execute.payload)
                {
                    return id;
                }
            }
        }
        const auto id = static_cast<uint64_t>(this->entries_.size());
        this->entries_.push_back({.address = execute.address, .size = execute.size, .bytes = execute.payload});
        this->previous_version_.push_back(latest ? *latest : no_previous_version);
        this->latest_version_.set(execute.address, id);
        return id;
    }

    struct chunk_encoder::state
    {
        struct known_run
        {
            const uint64_t* addresses{};
            size_t end{};
            uint64_t code_changes{};
        };

        std::array<chunk_bulk_bytes, 2> bulk{};
        std::array<encoded_stream, stream_count> streams{};
        predictor known{};
        uint64_t event_count{};
        // How often another instruction replaced one at its address.
        uint64_t code_changes{};
        // Runs whose first instructions the decoder knows.
        std::array<known_run, 512> known_runs{};

        uint8_t begin_event(const access_kind kind, const uint64_t step)
        {
            ++this->event_count;
            auto tag = static_cast<uint8_t>(kind);
            const auto step_delta = step - this->known.step;
            if (step_delta != regular_step_delta(kind))
            {
                tag |= tag_irregular_step;
                this->streams[step_stream].put_varint(step_delta);
            }
            this->known.step = step;
            return tag;
        }

        void execute(const uint64_t step, const uint64_t ip, const uint64_t address, const uint64_t size, const uint64_t code_id)
        {
            auto tag = this->begin_event(access_kind::execute, step);
            this->streams[ip_stream].put_varint(zigzag(ip - this->known.next_ip));
            this->streams[address_stream].put_varint(zigzag(address - ip));
            const auto* previous = this->known.code_at.find(address);
            if (!previous || *previous != code_id)
            {
                this->code_changes += previous != nullptr;
                tag |= tag_extra;
                this->streams[code_stream].put_varint(zigzag(code_id - this->known.next_code));
                this->known.code_at.set(address, code_id);
                this->known.next_code = code_id + 1;
            }
            this->known.next_ip = ip + size;
            this->known.ip = ip;
            this->streams[tag_stream].put(tag);
        }

        std::span<const std::byte> bulk_data(const bulk_reference& reference, const uint64_t size) const
        {
            for (const auto& [block, offset, bytes] : this->bulk)
            {
                const auto available = bytes ? bytes->size() : 0;
                if (reference.block == block && reference.offset >= offset && size <= available &&
                    reference.offset - offset <= available - size)
                {
                    return std::span(*bytes).subspan(static_cast<size_t>(reference.offset - offset), static_cast<size_t>(size));
                }
            }
            throw std::runtime_error("Invalid TTD bulk data reference");
        }
    };

    chunk_encoder::chunk_encoder(chunk_bulk_bytes bulk, chunk_bulk_bytes recorded_bulk)
        : state_(std::make_unique<state>())
    {
        this->state_->bulk = {std::move(bulk), std::move(recorded_bulk)};
    }

    chunk_encoder::~chunk_encoder() = default;

    void chunk_encoder::execute(const access_event& event, const uint64_t code_id)
    {
        this->state_->execute(event.step, event.ip, event.address, event.size, code_id);
    }

    void chunk_encoder::execute(const code_run& run, const size_t first, const size_t end, const uint64_t step)
    {
        if (first >= end)
        {
            return;
        }
        auto& state = *this->state_;
        auto& known = state.known;
        const auto* const addresses = run.addresses.data();
        const auto hash = reinterpret_cast<uintptr_t>(addresses) * 0x9E3779B97F4A7C15ULL;
        auto& entry = state.known_runs[static_cast<size_t>(hash >> 32) % state.known_runs.size()];
        const auto is_known = entry.addresses == addresses && entry.code_changes == state.code_changes;
        if (!is_known || entry.end < end || step != known.step + 1)
        {
            for (auto i = first; i < end; ++i)
            {
                state.execute(step + (i - first), addresses[i], addresses[i], run.sizes[i], run.code_ids[i]);
            }
            const auto known_end = is_known ? entry.end : 0;
            if (first <= known_end)
            {
                entry = {.addresses = addresses, .end = std::max(known_end, end), .code_changes = state.code_changes};
            }
            return;
        }

        const auto count = end - first;
        state.streams[ip_stream].put_varint(zigzag(addresses[first] - known.next_ip));
        state.streams[ip_stream].fill(0, count - 1);
        state.streams[address_stream].fill(0, count);
        state.streams[tag_stream].fill(static_cast<uint8_t>(access_kind::execute), count);
        state.event_count += count;
        known.step += count;
        known.ip = addresses[end - 1];
        known.next_ip = known.ip + run.sizes[end - 1];
    }

    void chunk_encoder::access(const access_event& event)
    {
        auto& state = *this->state_;
        auto& known = state.known;
        auto tag = state.begin_event(event.kind, event.step);
        auto& last_address =
            known.last_address_at.at_or_insert(predictor::site(event), known.last_address_of_kind[static_cast<size_t>(event.kind)]);
        state.streams[ip_stream].put_varint(zigzag(event.ip - known.ip));
        state.streams[address_stream].put_varint(zigzag(event.address - last_address));
        state.streams[size_stream].put_varint(event.size);
        last_address = event.address;
        known.last_address_of_kind[static_cast<size_t>(event.kind)] = event.address;
        if (event.size > inline_data_limit)
        {
            const auto reference = bulk_reference_of(event);
            const auto data = state.bulk_data(reference, event.size);
            state.streams[bulk_stream].put_varint(zigzag(reference.block - known.bulk_block_index));
            state.streams[bulk_stream].put_varint(zigzag(reference.offset - known.bulk_offset_base(reference.block)));
            known.remember_bulk(reference, event.size);
            known.memory.store(event.address, data);
        }
        else
        {
            const auto data = std::as_bytes(std::span(event.payload)).first(static_cast<size_t>(event.size));
            std::array<std::byte, inline_data_limit> stored{};
            if (event.kind == access_kind::read && known.memory.load(event.address, std::span(stored).first(data.size())) &&
                std::memcmp(stored.data(), data.data(), data.size()) == 0)
            {
                tag |= tag_extra;
            }
            else
            {
                state.streams[data_stream].put(data);
                known.memory.store(event.address, data);
            }
        }
        known.ip = event.ip;
        state.streams[tag_stream].put(tag);
    }

    std::vector<std::byte> chunk_encoder::finish()
    {
        const auto& streams = this->state_->streams;
        chunk_header header{.event_count = this->state_->event_count};
        size_t raw_size = sizeof(header);
        for (size_t i = 0; i < stream_count; ++i)
        {
            header.stream_sizes[i] = streams[i].size();
            raw_size += streams[i].size();
        }
        std::vector<std::byte> raw{};
        raw.reserve(raw_size);
        const auto* header_bytes = reinterpret_cast<const std::byte*>(&header);
        raw.insert(raw.end(), header_bytes, header_bytes + sizeof(header));
        for (const auto& stream : streams)
        {
            raw.insert(raw.end(), stream.data(), stream.data() + stream.size());
        }
        return raw;
    }

    std::vector<std::byte> encode_chunk(const std::span<const access_event> events, const std::span<const uint64_t> code_ids,
                                        const chunk_bulk_bytes& bulk)
    {
        chunk_encoder encoder(bulk);
        size_t next_code_id = 0;
        for (const auto& event : events)
        {
            if (event.kind != access_kind::execute)
            {
                encoder.access(event);
                continue;
            }
            if (next_code_id == code_ids.size())
            {
                throw std::runtime_error("Missing TTD code id");
            }
            encoder.execute(event, code_ids[next_code_id++]);
        }
        return encoder.finish();
    }

    namespace
    {
        // What the decoder knows about an instruction address: its latest code entry and the latest address each kind of
        // access from there had. This is the predictor's code_at and last_address_at, keyed so that most events need no
        // hash lookup: execution mostly continues where it did the last time, and accesses belong to the last execution.
        struct known_instruction
        {
            uint64_t address{};
            uint64_t size{};
            std::array<uint8_t, inline_data_limit> bytes{};
            std::array<uint64_t, 4> last_addresses{};
            size_t next{};
            uint32_t accessed_kinds{};
            bool has_code{};
        };

        class instruction_table
        {
          public:
            instruction_table()
            {
                this->add(0);
            }

            known_instruction& execute(const uint64_t address)
            {
                const auto expected = this->entries_[this->current_].next;
                if (this->entries_[expected].address == address)
                {
                    this->current_ = expected;
                }
                else
                {
                    const auto index = this->index_of(address);
                    this->entries_[this->current_].next = index;
                    this->current_ = index;
                }
                return this->entries_[this->current_];
            }

            known_instruction& at(const uint64_t address)
            {
                auto& current = this->entries_[this->current_];
                return current.address == address ? current : this->entries_[this->index_of(address)];
            }

          private:
            std::vector<known_instruction> entries_{};
            flat_map index_{};
            size_t current_{};

            size_t add(const uint64_t address)
            {
                const auto index = this->entries_.size();
                this->entries_.push_back({.address = address});
                this->index_.set(address, index);
                return index;
            }

            size_t index_of(const uint64_t address)
            {
                const auto* index = this->index_.find(address);
                return index ? static_cast<size_t>(*index) : this->add(address);
            }
        };

        std::array<stream_reader, stream_count> open_chunk(const std::span<const std::byte> raw)
        {
            chunk_header header{};
            if (raw.size() < sizeof(header))
            {
                throw std::runtime_error("Truncated TTD event chunk");
            }
            memcpy(&header, raw.data(), sizeof(header));
            auto rest = raw.subspan(sizeof(header));
            std::array<stream_reader, stream_count> streams{};
            for (size_t i = 0; i < stream_count; ++i)
            {
                if (header.stream_sizes[i] > rest.size())
                {
                    throw std::runtime_error("Invalid TTD event chunk");
                }
                streams[i] = stream_reader(rest.first(static_cast<size_t>(header.stream_sizes[i])));
                rest = rest.subspan(static_cast<size_t>(header.stream_sizes[i]));
            }
            if (!rest.empty() || header.event_count != header.stream_sizes[tag_stream])
            {
                throw std::runtime_error("Invalid TTD event chunk");
            }
            return streams;
        }

        // Decodes every event into the element `output.next()` returns, then calls `output.done()`.
        template <typename Output>
        void decode_events(std::array<stream_reader, stream_count>& streams, const std::span<const code_entry> code,
                           const bulk_resolver& bulk, const bool with_data, Output& output)
        {
            bulk_cursor cursor(bulk);
            const bulk_bytes resolve_bulk = [&cursor](const bulk_reference& reference, const uint64_t size) {
                return cursor.data(reference, size);
            };
            instruction_table instructions{};
            predictor state{};
            for (auto remaining = streams[tag_stream].size(); remaining; --remaining)
            {
                access_event& event = output.next();
                const auto tag = streams[tag_stream].byte();
                const auto kind = static_cast<uint8_t>(tag & tag_kind_mask);
                if (!valid_kind(kind) || (tag & ~(tag_kind_mask | tag_irregular_step | tag_extra)))
                {
                    throw std::runtime_error("Invalid TTD event tag");
                }
                event.kind = static_cast<access_kind>(kind);
                const auto execute = event.kind == access_kind::execute;
                state.step += (tag & tag_irregular_step) ? streams[step_stream].varint() : regular_step_delta(event.kind);
                event.step = state.step;

                if (execute)
                {
                    event.ip = state.next_ip + unzigzag(streams[ip_stream].varint());
                    event.address = event.ip + unzigzag(streams[address_stream].varint());
                    auto& instruction = instructions.execute(event.address);
                    if (tag & tag_extra)
                    {
                        const auto id = state.next_code + unzigzag(streams[code_stream].varint());
                        state.next_code = id + 1;
                        if (id >= code.size() || code[static_cast<size_t>(id)].address != event.address)
                        {
                            throw std::runtime_error("Invalid TTD code entry reference");
                        }
                        instruction.size = code[static_cast<size_t>(id)].size;
                        instruction.bytes = code[static_cast<size_t>(id)].bytes;
                        instruction.has_code = true;
                    }
                    else if (!instruction.has_code)
                    {
                        throw std::runtime_error("TTD execute event has no code entry");
                    }
                    event.size = instruction.size;
                    event.payload = instruction.bytes;
                    state.next_ip = event.ip + event.size;
                    state.ip = event.ip;
                    output.done();
                    continue;
                }

                event.ip = state.ip + unzigzag(streams[ip_stream].varint());
                state.ip = event.ip;
                auto& instruction = instructions.at(event.ip);
                auto& last_address_of_kind = state.last_address_of_kind[kind];
                auto& last_address_here = instruction.last_addresses[static_cast<size_t>(std::countr_zero(kind))];
                const auto address_base = (instruction.accessed_kinds & kind) ? last_address_here : last_address_of_kind;
                event.address = address_base + unzigzag(streams[address_stream].varint());
                instruction.accessed_kinds |= kind;
                last_address_here = event.address;
                last_address_of_kind = event.address;
                event.size = streams[size_stream].varint();
                event.payload = {};
                if (event.size > inline_data_limit)
                {
                    if (tag & tag_extra)
                    {
                        throw std::runtime_error("Invalid TTD known-value read");
                    }
                    bulk_reference reference{};
                    reference.block = state.bulk_block_index + unzigzag(streams[bulk_stream].varint());
                    reference.offset = state.bulk_offset_base(reference.block) + unzigzag(streams[bulk_stream].varint());
                    state.remember_bulk(reference, event.size);
                    memcpy(event.payload.data(), &reference.offset, sizeof(reference.offset));
                    memcpy(event.payload.data() + sizeof(reference.offset), &reference.block, sizeof(reference.block));
                    if (with_data)
                    {
                        state.memory.store_deferred(event.address, event.size, reference);
                    }
                    output.done();
                    continue;
                }

                const auto data = std::as_writable_bytes(std::span(event.payload)).first(static_cast<size_t>(event.size));
                if (tag & tag_extra)
                {
                    if (event.kind != access_kind::read || (with_data && !state.memory.load(event.address, data, &resolve_bulk)))
                    {
                        throw std::runtime_error("Invalid TTD known-value read");
                    }
                }
                else
                {
                    copy_small(data.data(), streams[data_stream].bytes(event.size).data(), data.size());
                }
                if (with_data)
                {
                    state.memory.store(event.address, data);
                }
                output.done();
            }
            for (const auto& reader : streams)
            {
                if (!reader.done())
                {
                    throw std::runtime_error("Invalid TTD event chunk");
                }
            }
        }
    }

    decoded_chunk decode_chunk(const std::span<const std::byte> compressed, const std::span<const code_entry> code,
                               const bulk_resolver& bulk, const bool with_data, decoded_chunk reuse)
    {
        const auto raw = utils::compression::zstd::decompress(compressed);
        auto streams = open_chunk(raw);
        reuse.events.resize(streams[tag_stream].size());

        struct
        {
            access_event* event{};

            access_event& next() const
            {
                return *this->event;
            }

            void done()
            {
                ++this->event;
            }
        } output{.event = reuse.events.data()};

        decode_events(streams, code, bulk, with_data, output);
        return reuse;
    }

    std::vector<access_event> decode_matching_events(const std::span<const std::byte> compressed, const std::span<const code_entry> code,
                                                     const bulk_resolver& bulk, const bool with_data, const uint64_t event_count,
                                                     const uint64_t first, const uint64_t end, const event_filter& filter)
    {
        const auto raw = utils::compression::zstd::decompress(compressed);
        auto streams = open_chunk(raw);

        struct
        {
            const event_filter& filter;
            uint64_t first{};
            uint64_t end{};
            uint64_t index{};
            access_event event{};
            std::vector<access_event> found{};

            access_event& next()
            {
                return this->event;
            }

            void done()
            {
                if (this->index >= this->first && this->index < this->end && this->filter.matches(this->event))
                {
                    this->found.push_back(this->event);
                }
                ++this->index;
            }
        } output{.filter = filter, .first = first, .end = end};

        decode_events(streams, code, bulk, with_data, output);
        if (output.index != event_count)
        {
            throw std::runtime_error("Invalid TTD event chunk");
        }
        return std::move(output.found);
    }

    std::vector<std::byte> encode_page_block(const std::span<const page_entry> entries)
    {
        std::array<std::vector<std::byte>, 3> streams{};
        uint64_t page = entries.empty() ? 0 : entries.front().page;
        uint32_t chunk = 0;
        for (const auto& entry : entries)
        {
            const auto same_page = entry.page == page;
            put_varint(streams[0], entry.page - page);
            put_varint(streams[1], same_page ? entry.chunk - chunk : entry.chunk);
            streams[2].push_back(static_cast<std::byte>(entry.kinds));
            page = entry.page;
            chunk = entry.chunk;
        }

        const auto raw = join_streams({}, streams);
        auto compressed = utils::compression::zstd::compress(raw, page_block_compression_level);
        if (compressed.empty())
        {
            throw std::runtime_error("Cannot compress TTD page index");
        }
        return compressed;
    }

    std::vector<page_entry> decode_page_block(const std::span<const std::byte> compressed, const page_block& block)
    {
        const auto raw = utils::compression::zstd::decompress(compressed);
        std::array<uint64_t, 3> sizes{};
        if (raw.size() < sizeof(sizes))
        {
            throw std::runtime_error("Invalid TTD page index block");
        }
        memcpy(sizes.data(), raw.data(), sizeof(sizes));
        auto rest = std::span(raw).subspan(sizeof(sizes));
        std::array<stream_reader, 3> streams{};
        for (size_t i = 0; i < streams.size(); ++i)
        {
            if (sizes[i] > rest.size())
            {
                throw std::runtime_error("Invalid TTD page index block");
            }
            streams[i] = stream_reader(rest.first(static_cast<size_t>(sizes[i])));
            rest = rest.subspan(static_cast<size_t>(sizes[i]));
        }
        if (!rest.empty() || sizes[2] != block.entry_count)
        {
            throw std::runtime_error("Invalid TTD page index block");
        }

        std::vector<page_entry> entries(static_cast<size_t>(block.entry_count));
        uint64_t page = block.first_page;
        uint32_t chunk = 0;
        for (auto& entry : entries)
        {
            const auto delta = streams[0].varint();
            const auto value = streams[1].varint();
            if (delta > UINT64_MAX - page || value > (delta ? UINT32_MAX : UINT32_MAX - chunk))
            {
                throw std::runtime_error("Invalid TTD page index entry");
            }
            entry.page = page + delta;
            entry.chunk = delta ? static_cast<uint32_t>(value) : chunk + static_cast<uint32_t>(value);
            entry.kinds = streams[2].byte();
            page = entry.page;
            chunk = entry.chunk;
        }
        if (!streams[0].done() || !streams[1].done())
        {
            throw std::runtime_error("Invalid TTD page index block");
        }
        return entries;
    }

    std::vector<std::byte> encode_syscalls(const syscall_table& table)
    {
        std::array<std::vector<std::byte>, syscall_stream_count> streams{};
        uint64_t step = 0;
        uint64_t next_event = 0;
        for (const auto& entry : table.entries)
        {
            if (entry.step < step || entry.event_number < next_event)
            {
                throw std::runtime_error("TTD syscalls must be in recording order");
            }
            put_varint(streams[0], entry.step - step);
            put_varint(streams[1], entry.event_number - next_event);
            put_varint(streams[2], entry.id);
            put_varint(streams[3], entry.event_count);
            put_uint64(streams[4], entry.result);
            step = entry.step;
            next_event = entry.event_number + entry.event_count;
        }
        for (const auto& [id, name] : table.names)
        {
            put_varint(streams[5], id);
            put_text(streams[5], name);
        }

        const std::array<uint64_t, 2> counts{table.entries.size(), table.names.size()};
        return compress_table(join_streams(std::as_bytes(std::span(counts)), streams), "syscalls");
    }

    syscall_table decode_syscalls(const std::span<const std::byte> compressed)
    {
        const auto raw = utils::compression::zstd::decompress(compressed);
        std::array<uint64_t, 2> counts{};
        auto streams = split_streams<syscall_stream_count>(raw, sizeof(counts), "syscalls");
        memcpy(counts.data(), raw.data(), sizeof(counts));
        // Every entry takes at least one byte of the step stream and every name one of the name stream.
        if (counts[0] > streams[0].size() || counts[1] > streams[5].size())
        {
            throw std::runtime_error("Invalid TTD syscalls");
        }

        syscall_table table{};
        table.entries.resize(static_cast<size_t>(counts[0]));
        uint64_t step = 0;
        uint64_t next_event = 0;
        for (auto& entry : table.entries)
        {
            const auto step_delta = streams[0].varint();
            const auto event_gap = streams[1].varint();
            const auto id = streams[2].varint();
            entry.event_count = streams[3].varint();
            if (step_delta > UINT64_MAX - step || event_gap > UINT64_MAX - next_event || id > UINT32_MAX ||
                entry.event_count > UINT64_MAX - next_event - event_gap)
            {
                throw std::runtime_error("Invalid TTD syscall entry");
            }
            entry.step = step + step_delta;
            entry.event_number = next_event + event_gap;
            entry.id = static_cast<uint32_t>(id);
            entry.result = read_uint64(streams[4]);
            step = entry.step;
            next_event = entry.event_number + entry.event_count;
        }
        for (uint64_t i = 0; i < counts[1]; ++i)
        {
            const auto id = streams[5].varint();
            if (id > UINT32_MAX)
            {
                throw std::runtime_error("Invalid TTD syscall name");
            }
            table.names[static_cast<uint32_t>(id)] = read_text(streams[5]);
        }
        if (!std::ranges::all_of(streams, [](const stream_reader& stream) { return stream.done(); }))
        {
            throw std::runtime_error("Invalid TTD syscalls");
        }
        return table;
    }

    std::vector<std::byte> encode_syscall_registers(const std::span<const syscall_entry> entries,
                                                    const std::span<const syscall_register_entry> registers)
    {
        if (registers.size() != entries.size())
        {
            throw std::runtime_error("TTD syscall registers must match the syscalls");
        }
        std::array<std::vector<std::byte>, syscall_register_stream_count> streams{};
        for (size_t i = 0; i < entries.size(); ++i)
        {
            const auto& entry = registers[i];
            for (size_t argument = 0; argument < entry.arguments.size(); ++argument)
            {
                put_uint64(streams[argument], entry.arguments[argument]);
            }
            put_uint64(streams[stack_pointer_stream], entry.stack_pointer);
            if (!entry.resume_result)
            {
                streams[resume_kind_stream].push_back(std::byte{resume_unknown});
            }
            else if (*entry.resume_result == entries[i].result)
            {
                streams[resume_kind_stream].push_back(std::byte{resume_is_result});
            }
            else
            {
                streams[resume_kind_stream].push_back(std::byte{resume_stored});
                put_uint64(streams[resume_value_stream], *entry.resume_result);
            }
        }
        const uint64_t count = entries.size();
        return compress_table(join_streams(std::as_bytes(std::span(&count, 1)), streams), "syscall registers");
    }

    std::vector<syscall_register_entry> decode_syscall_registers(const std::span<const std::byte> compressed,
                                                                 const std::span<const syscall_entry> entries)
    {
        const auto raw = utils::compression::zstd::decompress(compressed);
        uint64_t count{};
        auto streams = split_streams<syscall_register_stream_count>(raw, sizeof(count), "syscall registers");
        memcpy(&count, raw.data(), sizeof(count));
        if (count != entries.size())
        {
            throw std::runtime_error("Invalid TTD syscall registers");
        }

        std::vector<syscall_register_entry> registers(entries.size());
        for (size_t i = 0; i < registers.size(); ++i)
        {
            auto& entry = registers[i];
            for (size_t argument = 0; argument < entry.arguments.size(); ++argument)
            {
                entry.arguments[argument] = read_uint64(streams[argument]);
            }
            entry.stack_pointer = read_uint64(streams[stack_pointer_stream]);
            switch (streams[resume_kind_stream].byte())
            {
            case resume_unknown:
                break;
            case resume_is_result:
                entry.resume_result = entries[i].result;
                break;
            case resume_stored:
                entry.resume_result = read_uint64(streams[resume_value_stream]);
                break;
            default:
                throw std::runtime_error("Invalid TTD syscall registers");
            }
        }
        if (!std::ranges::all_of(streams, [](const stream_reader& stream) { return stream.done(); }))
        {
            throw std::runtime_error("Invalid TTD syscall registers");
        }
        return registers;
    }

    std::vector<std::byte> encode_process_images(const std::span<const process_image_entry> images)
    {
        std::vector<std::byte> raw{};
        put_varint(raw, images.size());
        uint64_t previous_step{};
        uint64_t previous_event{};
        for (const auto& image : images)
        {
            if (image.step < previous_step || image.event_number < previous_event)
            {
                throw std::runtime_error("TTD process images must be in recording order");
            }
            put_varint(raw, image.step - previous_step);
            put_varint(raw, image.event_number - previous_event);
            put_text(raw, image.executable);
            put_varint(raw, image.arguments.size());
            for (const auto& argument : image.arguments)
            {
                put_text(raw, argument);
            }
            put_varint(raw, image.environment.size());
            for (const auto& variable : image.environment)
            {
                put_text(raw, variable);
            }
            previous_step = image.step;
            previous_event = image.event_number;
        }
        return compress_table(raw, "process images");
    }

    std::vector<process_image_entry> decode_process_images(const std::span<const std::byte> compressed)
    {
        const auto raw = utils::compression::zstd::decompress(compressed);
        stream_reader reader(raw);
        const auto count = reader.varint();
        if (count > raw.size() / 5)
        {
            throw std::runtime_error("Invalid TTD process images");
        }
        std::vector<process_image_entry> images(static_cast<size_t>(count));
        uint64_t previous_step{};
        uint64_t previous_event{};
        for (auto& image : images)
        {
            const auto step_delta = reader.varint();
            const auto event_delta = reader.varint();
            if (step_delta > UINT64_MAX - previous_step || event_delta > UINT64_MAX - previous_event)
            {
                throw std::runtime_error("Invalid TTD process image position");
            }
            image.step = previous_step + step_delta;
            image.event_number = previous_event + event_delta;
            image.executable = read_text(reader);
            const auto argument_count = reader.varint();
            if (argument_count > reader.size() - reader.offset())
            {
                throw std::runtime_error("Invalid TTD process image arguments");
            }
            image.arguments.resize(static_cast<size_t>(argument_count));
            for (auto& argument : image.arguments)
            {
                argument = read_text(reader);
            }
            const auto environment_count = reader.varint();
            if (environment_count > reader.size() - reader.offset())
            {
                throw std::runtime_error("Invalid TTD process image environment");
            }
            image.environment.resize(static_cast<size_t>(environment_count));
            for (auto& variable : image.environment)
            {
                variable = read_text(reader);
            }
            previous_step = image.step;
            previous_event = image.event_number;
        }
        if (!reader.done())
        {
            throw std::runtime_error("Invalid TTD process images");
        }
        return images;
    }

    std::vector<std::byte> encode_modules(const std::span<const module_entry> modules)
    {
        std::vector<std::byte> raw{};
        put_varint(raw, modules.size());
        for (const auto& mod : modules)
        {
            put_varint(raw, mod.base);
            put_varint(raw, mod.size);
            put_varint(raw, mod.load_step);
            put_varint(raw, mod.load_event_number);
            put_varint(raw, mod.unload_step ? *mod.unload_step + 1 : 0);
            put_varint(raw, mod.unload_event_number.value_or(0));
            put_text(raw, mod.name);
            put_text(raw, mod.path);
        }
        return compress_table(raw, "modules");
    }

    std::vector<module_entry> decode_modules(const std::span<const std::byte> compressed)
    {
        const auto raw = utils::compression::zstd::decompress(compressed);
        stream_reader reader(raw);
        const auto count = reader.varint();
        // Every module takes at least eight bytes.
        if (count > raw.size() / 8)
        {
            throw std::runtime_error("Invalid TTD modules");
        }
        std::vector<module_entry> modules(static_cast<size_t>(count));
        for (auto& mod : modules)
        {
            mod.base = reader.varint();
            mod.size = reader.varint();
            mod.load_step = reader.varint();
            mod.load_event_number = reader.varint();
            const auto unload_step = reader.varint();
            const auto unload_event_number = reader.varint();
            if (unload_step)
            {
                mod.unload_step = unload_step - 1;
                mod.unload_event_number = unload_event_number;
            }
            mod.name = read_text(reader);
            mod.path = read_text(reader);
        }
        if (!reader.done())
        {
            throw std::runtime_error("Invalid TTD modules");
        }
        return modules;
    }

    namespace
    {
        constexpr size_t export_stream_count = 3;

        std::string ordinal_name(const uint64_t ordinal)
        {
            return "#" + std::to_string(ordinal);
        }
    }

    std::vector<std::byte> encode_exports(const std::span<const module_entry> modules)
    {
        std::array<std::vector<std::byte>, export_stream_count> streams{};
        for (const auto& mod : modules)
        {
            std::vector<const module_export*> exports{};
            if (mod.exports)
            {
                for (const auto& symbol : *mod.exports)
                {
                    exports.push_back(&symbol);
                }
            }
            std::ranges::sort(exports, {}, &module_export::ordinal);
            put_varint(streams[0], exports.size());
            uint64_t ordinal = 0;
            std::string_view previous{};
            for (const auto* symbol : exports)
            {
                if (symbol->ordinal < ordinal || symbol->rva > UINT32_MAX)
                {
                    throw std::runtime_error("Invalid TTD module export");
                }
                put_varint(streams[0], symbol->ordinal - ordinal);
                const auto rva = static_cast<uint32_t>(symbol->rva);
                const auto* rva_bytes = reinterpret_cast<const std::byte*>(&rva);
                streams[1].insert(streams[1].end(), rva_bytes, rva_bytes + sizeof(rva));
                const auto name = symbol->name == ordinal_name(symbol->ordinal) ? std::string_view{} : std::string_view(symbol->name);
                const auto shared = static_cast<size_t>(std::ranges::mismatch(previous, name).in2 - name.begin());
                put_varint(streams[2], shared);
                put_text(streams[2], name.substr(shared));
                ordinal = symbol->ordinal;
                previous = name;
            }
        }

        const uint64_t count = modules.size();
        return compress_table(join_streams(std::as_bytes(std::span(&count, 1)), streams), "exports");
    }

    void decode_exports(const std::span<const std::byte> compressed, const std::span<module_entry> modules)
    {
        const auto raw = utils::compression::zstd::decompress(compressed);
        uint64_t count{};
        std::array<uint64_t, export_stream_count> sizes{};
        if (raw.size() < sizeof(count) + sizeof(sizes))
        {
            throw std::runtime_error("Invalid TTD exports");
        }
        memcpy(&count, raw.data(), sizeof(count));
        memcpy(sizes.data(), raw.data() + sizeof(count), sizeof(sizes));
        if (count != modules.size())
        {
            throw std::runtime_error("TTD exports do not match the modules");
        }
        auto rest = std::span(raw).subspan(sizeof(count) + sizeof(sizes));
        std::array<stream_reader, export_stream_count> streams{};
        for (size_t i = 0; i < streams.size(); ++i)
        {
            if (sizes[i] > rest.size())
            {
                throw std::runtime_error("Invalid TTD exports");
            }
            streams[i] = stream_reader(rest.first(static_cast<size_t>(sizes[i])));
            rest = rest.subspan(static_cast<size_t>(sizes[i]));
        }

        for (auto& mod : modules)
        {
            const auto export_count = streams[0].varint();
            // Every export takes four bytes of the RVA stream.
            if (export_count > sizes[1] / sizeof(uint32_t))
            {
                throw std::runtime_error("Invalid TTD exports");
            }
            auto exports = std::make_shared<std::vector<module_export>>(static_cast<size_t>(export_count));
            uint64_t ordinal = 0;
            std::string previous{};
            for (auto& symbol : *exports)
            {
                const auto delta = streams[0].varint();
                if (delta > UINT64_MAX - ordinal)
                {
                    throw std::runtime_error("Invalid TTD export");
                }
                ordinal += delta;
                uint32_t rva{};
                memcpy(&rva, streams[1].bytes(sizeof(rva)).data(), sizeof(rva));
                const auto shared = streams[2].varint();
                if (shared > previous.size())
                {
                    throw std::runtime_error("Invalid TTD export");
                }
                auto name = previous.substr(0, static_cast<size_t>(shared)) + read_text(streams[2]);
                symbol = {.rva = rva, .ordinal = ordinal, .name = name.empty() ? ordinal_name(ordinal) : name};
                previous = std::move(name);
            }
            std::ranges::sort(*exports, {}, [](const module_export& symbol) { return std::tie(symbol.rva, symbol.name); });
            mod.exports = std::move(exports);
        }
        if (!rest.empty() || !std::ranges::all_of(streams, [](const stream_reader& stream) { return stream.done(); }))
        {
            throw std::runtime_error("Invalid TTD exports");
        }
    }

    std::vector<std::byte> encode_export_forwarders(const std::span<const module_entry> modules)
    {
        std::vector<std::byte> raw{};
        put_varint(raw, modules.size());
        for (const auto& mod : modules)
        {
            std::vector<const module_export*> forwarded{};
            if (mod.exports)
            {
                for (const auto& symbol : *mod.exports)
                {
                    if (!symbol.forwarder.empty())
                    {
                        forwarded.push_back(&symbol);
                    }
                }
            }
            std::ranges::sort(forwarded, {}, &module_export::ordinal);
            put_varint(raw, forwarded.size());
            uint64_t ordinal = 0;
            for (const auto* symbol : forwarded)
            {
                put_varint(raw, symbol->ordinal - ordinal);
                put_text(raw, symbol->forwarder);
                ordinal = symbol->ordinal;
            }
        }
        return compress_table(raw, "export forwarders");
    }

    void decode_export_forwarders(const std::span<const std::byte> compressed, const std::span<module_entry> modules)
    {
        const auto raw = utils::compression::zstd::decompress(compressed);
        stream_reader reader(raw);
        if (reader.varint() != modules.size())
        {
            throw std::runtime_error("TTD export forwarders do not match the modules");
        }
        for (auto& mod : modules)
        {
            const auto count = reader.varint();
            if (count == 0)
            {
                continue;
            }
            if (!mod.exports || count > mod.exports->size())
            {
                throw std::runtime_error("Invalid TTD export forwarders");
            }
            auto exports = std::make_shared<std::vector<module_export>>(*mod.exports);
            uint64_t ordinal = 0;
            for (uint64_t i = 0; i < count; ++i)
            {
                const auto delta = reader.varint();
                if (delta > UINT64_MAX - ordinal)
                {
                    throw std::runtime_error("Invalid TTD export forwarders");
                }
                ordinal += delta;
                const auto symbol = std::ranges::find(*exports, ordinal, &module_export::ordinal);
                if (symbol == exports->end())
                {
                    throw std::runtime_error("TTD export forwarder for an unknown ordinal");
                }
                symbol->forwarder = read_text(reader);
            }
            mod.exports = std::move(exports);
        }
        if (!reader.done())
        {
            throw std::runtime_error("Invalid TTD export forwarders");
        }
    }

    std::vector<std::byte> encode_threads(const thread_table& threads)
    {
        std::vector<std::byte> raw{};
        put_varint(raw, threads.switches.size());
        uint64_t step = 0;
        uint64_t event_number = 0;
        for (const auto& entry : threads.switches)
        {
            if (entry.step < step || entry.event_number < event_number)
            {
                throw std::runtime_error("TTD thread switches must be in recording order");
            }
            put_varint(raw, entry.step - step);
            put_varint(raw, entry.event_number - event_number);
            put_varint(raw, entry.thread_id);
            step = entry.step;
            event_number = entry.event_number;
        }
        put_varint(raw, threads.names.size());
        for (const auto& [id, name] : threads.names)
        {
            put_varint(raw, id);
            put_text(raw, name);
        }
        return compress_table(raw, "threads");
    }

    thread_table decode_threads(const std::span<const std::byte> compressed)
    {
        const auto raw = utils::compression::zstd::decompress(compressed);
        stream_reader reader(raw);
        const auto count = reader.varint();
        // Every switch takes at least three bytes.
        if (count > raw.size() / 3)
        {
            throw std::runtime_error("Invalid TTD threads");
        }
        thread_table threads{};
        threads.switches.resize(static_cast<size_t>(count));
        uint64_t step = 0;
        uint64_t event_number = 0;
        for (auto& entry : threads.switches)
        {
            const auto step_delta = reader.varint();
            const auto event_delta = reader.varint();
            const auto id = reader.varint();
            if (step_delta > UINT64_MAX - step || event_delta > UINT64_MAX - event_number || id > UINT32_MAX)
            {
                throw std::runtime_error("Invalid TTD thread switch");
            }
            step += step_delta;
            event_number += event_delta;
            entry = {.step = step, .event_number = event_number, .thread_id = static_cast<uint32_t>(id)};
        }
        const auto names = reader.varint();
        for (uint64_t i = 0; i < names; ++i)
        {
            const auto id = reader.varint();
            if (id > UINT32_MAX)
            {
                throw std::runtime_error("Invalid TTD thread name");
            }
            threads.names[static_cast<uint32_t>(id)] = read_text(reader);
        }
        if (!reader.done())
        {
            throw std::runtime_error("Invalid TTD threads");
        }
        return threads;
    }

    std::vector<std::byte> encode_register_snapshots(const std::span<const register_snapshot_entry> entries)
    {
        std::vector<std::byte> raw{};
        put_varint(raw, entries.size());
        register_snapshot_entry previous{};
        for (size_t i = 0; i < entries.size(); ++i)
        {
            const auto& entry = entries[i];
            if (entry.step < previous.step || entry.event_number < previous.event_number || (entry.base != UINT64_MAX && entry.base >= i))
            {
                throw std::runtime_error("Invalid TTD register snapshot");
            }
            put_varint(raw, entry.step - previous.step);
            put_varint(raw, entry.event_number - previous.event_number);
            put_varint(raw, zigzag(entry.offset - (previous.offset + previous.size)));
            put_varint(raw, entry.size);
            put_varint(raw, entry.base == UINT64_MAX ? 0 : i - entry.base);
            previous = entry;
        }
        return compress_table(raw, "register snapshots");
    }

    std::vector<register_snapshot_entry> decode_register_snapshots(const std::span<const std::byte> compressed)
    {
        const auto raw = utils::compression::zstd::decompress(compressed);
        stream_reader reader(raw);
        const auto count = reader.varint();
        // Every entry takes at least five bytes.
        if (count > raw.size() / 5)
        {
            throw std::runtime_error("Invalid TTD register snapshots");
        }
        std::vector<register_snapshot_entry> entries(static_cast<size_t>(count));
        register_snapshot_entry previous{};
        for (size_t i = 0; i < entries.size(); ++i)
        {
            const auto step_delta = reader.varint();
            const auto event_delta = reader.varint();
            const auto offset_delta = unzigzag(reader.varint());
            const auto size = reader.varint();
            const auto base_distance = reader.varint();
            if (step_delta > UINT64_MAX - previous.step || event_delta > UINT64_MAX - previous.event_number || base_distance > i)
            {
                throw std::runtime_error("Invalid TTD register snapshot");
            }
            auto& entry = entries[i];
            entry = {.step = previous.step + step_delta,
                     .event_number = previous.event_number + event_delta,
                     .offset = previous.offset + previous.size + offset_delta,
                     .size = size,
                     .base = base_distance ? i - base_distance : UINT64_MAX};
            previous = entry;
        }
        if (!reader.done())
        {
            throw std::runtime_error("Invalid TTD register snapshots");
        }
        return entries;
    }

    std::vector<std::byte> encode_mapping_changes(const std::span<const mapping_change> changes)
    {
        std::vector<std::byte> raw{};
        put_varint(raw, changes.size());
        mapping_change previous{};
        for (const auto& change : changes)
        {
            if (change.step < previous.step || change.event_number < previous.event_number)
            {
                throw std::runtime_error("Invalid TTD mapping change");
            }
            put_varint(raw, change.step - previous.step);
            put_varint(raw, change.event_number - previous.event_number);
            put_varint(raw, zigzag(change.address - previous.address));
            put_varint(raw, change.size);
            previous = change;
        }
        return compress_table(raw, "mapping changes");
    }

    std::vector<mapping_change> decode_mapping_changes(const std::span<const std::byte> compressed)
    {
        const auto raw = utils::compression::zstd::decompress(compressed);
        stream_reader reader(raw);
        const auto count = reader.varint();
        // Every change takes at least four bytes.
        if (count > raw.size() / 4)
        {
            throw std::runtime_error("Invalid TTD mapping changes");
        }
        std::vector<mapping_change> changes(static_cast<size_t>(count));
        mapping_change previous{};
        for (auto& change : changes)
        {
            const auto step_delta = reader.varint();
            const auto event_delta = reader.varint();
            if (step_delta > UINT64_MAX - previous.step || event_delta > UINT64_MAX - previous.event_number)
            {
                throw std::runtime_error("Invalid TTD mapping change");
            }
            change.step = previous.step + step_delta;
            change.event_number = previous.event_number + event_delta;
            change.address = previous.address + unzigzag(reader.varint());
            change.size = reader.varint();
            previous = change;
        }
        if (!reader.done())
        {
            throw std::runtime_error("Invalid TTD mapping changes");
        }
        return changes;
    }

    std::vector<std::byte> encode_section_views(const std::span<const section_view> views)
    {
        std::vector<std::byte> raw{};
        put_varint(raw, views.size());
        section_view previous{};
        for (const auto& view : views)
        {
            const auto unmapped = view.unmap_step != UINT64_MAX;
            if (view.step < previous.step || view.event_number < previous.event_number ||
                (unmapped && (view.unmap_step < view.step || view.unmap_event_number < view.event_number)))
            {
                throw std::runtime_error("Invalid TTD section view");
            }
            for (const auto value : {view.storage, view.offset, view.address, view.size, view.step - previous.step,
                                     view.event_number - previous.event_number, unmapped ? view.unmap_step - view.step + 1 : 0})
            {
                put_varint(raw, value);
            }
            if (unmapped)
            {
                put_varint(raw, view.unmap_event_number - view.event_number);
            }
            previous = view;
        }
        return compress_table(raw, "section views");
    }

    std::vector<section_view> decode_section_views(const std::span<const std::byte> compressed)
    {
        const auto raw = utils::compression::zstd::decompress(compressed);
        stream_reader reader(raw);
        const auto count = reader.varint();
        // Every view takes at least seven bytes.
        if (count > raw.size() / 7)
        {
            throw std::runtime_error("Invalid TTD section views");
        }
        const auto advance = [](const uint64_t value, const uint64_t delta) {
            if (delta > UINT64_MAX - value)
            {
                throw std::runtime_error("Invalid TTD section view");
            }
            return value + delta;
        };
        std::vector<section_view> views(static_cast<size_t>(count));
        section_view previous{};
        for (auto& view : views)
        {
            for (auto* value : {&view.storage, &view.offset, &view.address, &view.size})
            {
                *value = reader.varint();
            }
            view.step = advance(previous.step, reader.varint());
            view.event_number = advance(previous.event_number, reader.varint());
            if (const auto steps = reader.varint())
            {
                view.unmap_step = advance(view.step, steps - 1);
                view.unmap_event_number = advance(view.event_number, reader.varint());
            }
            if (!view.size || view.size > UINT64_MAX - view.offset || view.size > UINT64_MAX - view.address)
            {
                throw std::runtime_error("Invalid TTD section view");
            }
            previous = view;
        }
        if (!reader.done())
        {
            throw std::runtime_error("Invalid TTD section views");
        }
        return views;
    }

    std::vector<std::byte> encode_module_machines(const std::span<const module_entry> modules)
    {
        std::vector<std::byte> raw{};
        put_varint(raw, modules.size());
        for (const auto& mod : modules)
        {
            put_varint(raw, mod.machine);
        }
        return compress_table(raw, "module machines");
    }

    void decode_module_machines(const std::span<const std::byte> compressed, const std::span<module_entry> modules)
    {
        const auto raw = utils::compression::zstd::decompress(compressed);
        stream_reader reader(raw);
        if (reader.varint() != modules.size())
        {
            throw std::runtime_error("Invalid TTD module machines");
        }
        for (auto& mod : modules)
        {
            const auto machine = reader.varint();
            if (machine > UINT16_MAX)
            {
                throw std::runtime_error("Invalid TTD module machines");
            }
            mod.machine = static_cast<uint16_t>(machine);
        }
        if (!reader.done())
        {
            throw std::runtime_error("Invalid TTD module machines");
        }
    }

    std::vector<std::byte> encode_thread_stacks(const std::span<const thread_stack> stacks)
    {
        std::vector<std::byte> raw{};
        put_varint(raw, stacks.size());
        thread_stack previous{};
        for (const auto& stack : stacks)
        {
            if (stack.step < previous.step || stack.event_number < previous.event_number)
            {
                throw std::runtime_error("Invalid TTD thread stack");
            }
            put_varint(raw, stack.thread_id);
            put_varint(raw, stack.step - previous.step);
            put_varint(raw, stack.event_number - previous.event_number);
            for (const auto value : {stack.teb, stack.stack_base, stack.stack_limit, stack.teb32, stack.stack32_base, stack.stack32_limit})
            {
                put_varint(raw, value);
            }
            previous = stack;
        }
        return compress_table(raw, "thread stacks");
    }

    std::vector<thread_stack> decode_thread_stacks(const std::span<const std::byte> compressed)
    {
        const auto raw = utils::compression::zstd::decompress(compressed);
        stream_reader reader(raw);
        const auto count = reader.varint();
        // Every entry takes at least nine bytes.
        if (count > raw.size() / 9)
        {
            throw std::runtime_error("Invalid TTD thread stacks");
        }
        std::vector<thread_stack> stacks(static_cast<size_t>(count));
        thread_stack previous{};
        for (auto& stack : stacks)
        {
            const auto id = reader.varint();
            const auto step_delta = reader.varint();
            const auto event_delta = reader.varint();
            if (id > UINT32_MAX || step_delta > UINT64_MAX - previous.step || event_delta > UINT64_MAX - previous.event_number)
            {
                throw std::runtime_error("Invalid TTD thread stack");
            }
            stack.thread_id = static_cast<uint32_t>(id);
            stack.step = previous.step + step_delta;
            stack.event_number = previous.event_number + event_delta;
            for (auto* value : {&stack.teb, &stack.stack_base, &stack.stack_limit, &stack.teb32, &stack.stack32_base, &stack.stack32_limit})
            {
                *value = reader.varint();
            }
            previous = stack;
        }
        if (!reader.done())
        {
            throw std::runtime_error("Invalid TTD thread stacks");
        }
        return stacks;
    }

    std::vector<std::byte> encode_memory_regions(const memory_region_table& table)
    {
        std::vector<std::byte> raw{};
        put_varint(raw, table.names.size());
        for (const auto& name : table.names)
        {
            put_text(raw, name);
        }
        put_varint(raw, table.regions.size());
        memory_region previous{};
        for (const auto& region : table.regions)
        {
            if (region.step < previous.step || region.event_number < previous.event_number ||
                (region.name != UINT32_MAX && region.name >= table.names.size()))
            {
                throw std::runtime_error("Invalid TTD memory region");
            }
            put_varint(raw, region.step - previous.step);
            put_varint(raw, region.event_number - previous.event_number);
            put_varint(raw, zigzag(region.address - previous.address));
            put_varint(raw, region.size);
            // The base relative to the address: 0 for free memory, small for the parts of one reservation.
            put_varint(raw, region.allocation_base ? region.address - region.allocation_base + 1 : 0);
            for (const auto value : {region.allocation_protection, region.state, region.type, region.protection, region.kind})
            {
                put_varint(raw, value);
            }
            put_varint(raw, region.name == UINT32_MAX ? 0 : uint64_t{region.name} + 1);
            previous = region;
        }
        return compress_table(raw, "memory regions");
    }

    memory_region_table decode_memory_regions(const std::span<const std::byte> compressed)
    {
        const auto raw = utils::compression::zstd::decompress(compressed);
        stream_reader reader(raw);
        memory_region_table table{};
        const auto name_count = reader.varint();
        if (name_count > raw.size())
        {
            throw std::runtime_error("Invalid TTD memory regions");
        }
        table.names.resize(static_cast<size_t>(name_count));
        for (auto& name : table.names)
        {
            name = read_text(reader);
        }
        const auto count = reader.varint();
        // Every region takes at least eleven bytes.
        if (count > raw.size() / 11)
        {
            throw std::runtime_error("Invalid TTD memory regions");
        }
        table.regions.resize(static_cast<size_t>(count));
        memory_region previous{};
        for (auto& region : table.regions)
        {
            const auto step_delta = reader.varint();
            const auto event_delta = reader.varint();
            if (step_delta > UINT64_MAX - previous.step || event_delta > UINT64_MAX - previous.event_number)
            {
                throw std::runtime_error("Invalid TTD memory region");
            }
            region.step = previous.step + step_delta;
            region.event_number = previous.event_number + event_delta;
            region.address = previous.address + unzigzag(reader.varint());
            region.size = reader.varint();
            const auto base_distance = reader.varint();
            region.allocation_base = base_distance ? region.address - (base_distance - 1) : 0;
            for (auto* value : {&region.allocation_protection, &region.state, &region.type, &region.protection, &region.kind})
            {
                const auto read = reader.varint();
                if (read > UINT32_MAX)
                {
                    throw std::runtime_error("Invalid TTD memory region");
                }
                *value = static_cast<uint32_t>(read);
            }
            const auto name = reader.varint();
            if (name > table.names.size())
            {
                throw std::runtime_error("Invalid TTD memory region");
            }
            region.name = name ? static_cast<uint32_t>(name - 1) : UINT32_MAX;
            previous = region;
        }
        if (!reader.done())
        {
            throw std::runtime_error("Invalid TTD memory regions");
        }
        return table;
    }

    std::vector<std::byte> encode_checkpoint_memory_offsets(const std::span<const uint64_t> offsets)
    {
        std::vector<std::byte> raw{};
        put_varint(raw, offsets.size());
        for (const auto offset : offsets)
        {
            put_varint(raw, offset);
        }
        return compress_table(raw, "checkpoint memory offsets");
    }

    std::vector<uint64_t> decode_checkpoint_memory_offsets(const std::span<const std::byte> compressed)
    {
        const auto raw = utils::compression::zstd::decompress(compressed);
        stream_reader reader(raw);
        const auto count = reader.varint();
        if (count > raw.size())
        {
            throw std::runtime_error("Invalid TTD checkpoint memory offsets");
        }
        std::vector<uint64_t> offsets(static_cast<size_t>(count));
        for (auto& offset : offsets)
        {
            offset = reader.varint();
        }
        if (!reader.done())
        {
            throw std::runtime_error("Invalid TTD checkpoint memory offsets");
        }
        return offsets;
    }

    std::vector<std::byte> encode_page_checkpoint(const std::span<const std::byte> objects, const std::span<const uint64_t> pages,
                                                  const std::span<const std::byte> contents, const std::span<const std::byte> base_objects,
                                                  const std::span<const std::byte> bulk_reference, const int level, const unsigned workers)
    {
        constexpr size_t checkpoint_page_size = 4096;
        if (contents.size() != pages.size() * checkpoint_page_size)
        {
            throw std::invalid_argument("A TTD page checkpoint needs one page of contents per page");
        }
        const auto objects_frame = utils::compression::zstd::compress_with_reference(objects, base_objects, level);

        std::vector<std::byte> raw{};
        put_varint(raw, pages.size());
        uint64_t previous = 0;
        for (const auto page : pages)
        {
            put_varint(raw, (page - previous) / checkpoint_page_size);
            previous = page;
        }
        raw.insert(raw.end(), contents.begin(), contents.end());
        const auto pages_frame = bulk_reference.empty() ? utils::compression::zstd::compress(raw, level, workers)
                                                        : utils::compression::zstd::compress_with_reference(raw, bulk_reference, level);
        if (objects_frame.empty() || pages_frame.empty())
        {
            return {};
        }

        const uint64_t objects_size = objects_frame.size();
        std::vector<std::byte> encoded(sizeof(objects_size) + objects_frame.size() + pages_frame.size());
        memcpy(encoded.data(), &objects_size, sizeof(objects_size));
        memcpy(encoded.data() + sizeof(objects_size), objects_frame.data(), objects_frame.size());
        memcpy(encoded.data() + sizeof(objects_size) + objects_frame.size(), pages_frame.data(), pages_frame.size());
        return encoded;
    }

    namespace
    {
        // The objects frame and the pages frame of a page checkpoint.
        std::pair<std::span<const std::byte>, std::span<const std::byte>> page_checkpoint_frames(const std::span<const std::byte> encoded)
        {
            uint64_t objects_size{};
            if (encoded.size() < sizeof(objects_size))
            {
                throw std::runtime_error("Invalid TTD page checkpoint");
            }
            memcpy(&objects_size, encoded.data(), sizeof(objects_size));
            const auto frames = encoded.subspan(sizeof(objects_size));
            if (objects_size > frames.size())
            {
                throw std::runtime_error("Invalid TTD page checkpoint");
            }
            return {frames.first(static_cast<size_t>(objects_size)), frames.subspan(static_cast<size_t>(objects_size))};
        }
    }

    std::vector<std::byte> decode_page_checkpoint_objects(const std::span<const std::byte> encoded,
                                                          const std::span<const std::byte> base_objects)
    {
        auto objects = utils::compression::zstd::decompress_with_reference(page_checkpoint_frames(encoded).first, base_objects);
        if (objects.empty())
        {
            throw std::runtime_error("Cannot decompress TTD page checkpoint");
        }
        return objects;
    }

    checkpoint_page_contents decode_page_checkpoint_contents(const std::span<const std::byte> encoded,
                                                             const std::span<const std::byte> bulk_reference)
    {
        constexpr size_t checkpoint_page_size = 4096;
        const auto compressed = page_checkpoint_frames(encoded).second;
        checkpoint_page_contents decoded{.frame = bulk_reference.empty()
                                                      ? utils::compression::zstd::decompress(compressed)
                                                      : utils::compression::zstd::decompress_with_reference(compressed, bulk_reference)};
        if (decoded.frame.empty())
        {
            throw std::runtime_error("Cannot decompress TTD page checkpoint");
        }
        stream_reader reader(decoded.frame);
        const auto count = reader.varint();
        if (count > decoded.frame.size() / checkpoint_page_size)
        {
            throw std::runtime_error("Invalid TTD page checkpoint");
        }
        decoded.pages.resize(static_cast<size_t>(count));
        uint64_t previous = 0;
        for (auto& page : decoded.pages)
        {
            page = previous + (reader.varint() * checkpoint_page_size);
            previous = page;
        }
        (void)reader.bytes(count * checkpoint_page_size);
        if (!reader.done())
        {
            throw std::runtime_error("Invalid TTD page checkpoint");
        }
        return decoded;
    }

    std::vector<std::byte> encode_page_checkpoint_indices(const std::span<const uint64_t> indices)
    {
        std::vector<std::byte> raw{};
        put_varint(raw, indices.size());
        uint64_t previous = 0;
        for (const auto index : indices)
        {
            put_varint(raw, index - previous);
            previous = index;
        }
        return compress_table(raw, "page checkpoints");
    }

    std::vector<uint64_t> decode_page_checkpoint_indices(const std::span<const std::byte> compressed)
    {
        const auto raw = utils::compression::zstd::decompress(compressed);
        stream_reader reader(raw);
        const auto count = reader.varint();
        if (count > raw.size())
        {
            throw std::runtime_error("Invalid TTD page checkpoints");
        }
        std::vector<uint64_t> indices(static_cast<size_t>(count));
        uint64_t previous = 0;
        for (auto& index : indices)
        {
            index = previous + reader.varint();
            previous = index;
        }
        if (!reader.done())
        {
            throw std::runtime_error("Invalid TTD page checkpoints");
        }
        return indices;
    }

    std::vector<std::byte> encode_clock(const recorded_clock& clock)
    {
        std::vector<std::byte> raw{};
        put_varint(raw, clock.frequency);
        put_varint(raw, zigzag(static_cast<uint64_t>(clock.system_start)));
        put_varint(raw, clock.idle_times.size());
        idle_time previous{};
        for (const auto& entry : clock.idle_times)
        {
            put_varint(raw, entry.step - previous.step);
            put_varint(raw, zigzag(entry.ticks - previous.ticks));
            previous = entry;
        }
        raw.insert(raw.end(), clock.shared_data.begin(), clock.shared_data.end());
        return compress_table(raw, "clock");
    }

    recorded_clock decode_clock(const std::span<const std::byte> compressed)
    {
        const auto raw = utils::compression::zstd::decompress(compressed);
        stream_reader reader(raw);
        recorded_clock clock{.frequency = reader.varint(), .system_start = static_cast<int64_t>(unzigzag(reader.varint()))};
        const auto count = reader.varint();
        if (!clock.frequency || count > raw.size())
        {
            throw std::runtime_error("Invalid TTD clock");
        }
        clock.idle_times.resize(static_cast<size_t>(count));
        idle_time previous{};
        for (auto& entry : clock.idle_times)
        {
            entry.step = previous.step + reader.varint();
            entry.ticks = previous.ticks + unzigzag(reader.varint());
            previous = entry;
        }
        const auto shared_data = reader.bytes(raw.size() - reader.offset());
        clock.shared_data.assign(shared_data.begin(), shared_data.end());
        return clock;
    }

    std::vector<std::byte> encode_written_pages(const std::span<const std::vector<uint64_t>> intervals)
    {
        std::vector<std::byte> raw{};
        put_varint(raw, intervals.size());
        for (const auto& pages : intervals)
        {
            put_varint(raw, pages.size());
            uint64_t previous = 0;
            for (const auto page : pages)
            {
                put_varint(raw, page - previous);
                previous = page;
            }
        }
        return compress_table(raw, "written pages");
    }

    std::vector<std::vector<uint64_t>> decode_written_pages(const std::span<const std::byte> compressed)
    {
        const auto raw = utils::compression::zstd::decompress(compressed);
        stream_reader reader(raw);
        const auto count = reader.varint();
        if (count > raw.size())
        {
            throw std::runtime_error("Invalid TTD written pages");
        }
        std::vector<std::vector<uint64_t>> intervals(static_cast<size_t>(count));
        for (auto& pages : intervals)
        {
            const auto page_count = reader.varint();
            if (page_count > raw.size())
            {
                throw std::runtime_error("Invalid TTD written pages");
            }
            pages.resize(static_cast<size_t>(page_count));
            uint64_t previous = 0;
            for (auto& page : pages)
            {
                page = previous + reader.varint();
                previous = page;
            }
        }
        if (!reader.done())
        {
            throw std::runtime_error("Invalid TTD written pages");
        }
        return intervals;
    }

    std::vector<std::byte> encode_registry_hives(const std::span<const recorded_hive_file> hives)
    {
        std::vector<std::byte> raw{};
        put_varint(raw, hives.size());
        for (const auto& hive : hives)
        {
            put_varint(raw, hive.name.size());
            const auto name = std::as_bytes(std::span(hive.name));
            raw.insert(raw.end(), name.begin(), name.end());
            put_varint(raw, hive.size);
            put_varint(raw, hive.ranges.size());
            uint64_t end = 0;
            for (const auto& [offset, bytes] : hive.ranges)
            {
                put_varint(raw, offset - end);
                put_varint(raw, bytes.size());
                raw.insert(raw.end(), bytes.begin(), bytes.end());
                end = offset + bytes.size();
            }
        }
        return compress_table(raw, "registry hives");
    }

    std::vector<recorded_hive_file> decode_registry_hives(const std::span<const std::byte> compressed)
    {
        const auto raw = utils::compression::zstd::decompress(compressed);
        stream_reader reader(raw);
        const auto invalid = [] { return std::runtime_error("Invalid TTD registry hives"); };
        const auto count = reader.varint();
        if (count > raw.size())
        {
            throw invalid();
        }
        std::vector<recorded_hive_file> hives(static_cast<size_t>(count));
        for (auto& hive : hives)
        {
            const auto name = reader.bytes(reader.varint());
            hive.name.assign(reinterpret_cast<const char*>(name.data()), name.size());
            hive.size = reader.varint();
            const auto ranges = reader.varint();
            if (ranges > raw.size())
            {
                throw invalid();
            }
            uint64_t end = 0;
            for (uint64_t i = 0; i < ranges; ++i)
            {
                const auto gap = reader.varint();
                const auto length = reader.varint();
                // Ranges ascend without touching (only the first may start at the previous end, 0) and lie in the file.
                if ((i && !gap) || gap > hive.size - end || !length || length > hive.size - end - gap)
                {
                    throw invalid();
                }
                const auto bytes = reader.bytes(length);
                hive.ranges.emplace_back(end + gap, std::vector<std::byte>(bytes.begin(), bytes.end()));
                end += gap + length;
            }
        }
        if (!reader.done())
        {
            throw invalid();
        }
        return hives;
    }

    std::vector<std::byte> encode_network_inputs(const network_inputs& inputs)
    {
        std::vector<std::byte> raw{};
        put_varint(raw, inputs.first_position);
        put_varint(raw, inputs.inputs.size());
        for (const auto& input : inputs.inputs)
        {
            raw.push_back(static_cast<std::byte>(input.call));
            put_varint(raw, input.stream);
            put_varint(raw, input.argument);
            put_varint(raw, zigzag(static_cast<uint64_t>(input.value)));
            put_varint(raw, input.data.size());
            raw.insert(raw.end(), input.data.begin(), input.data.end());
        }
        return compress_table(raw, "network inputs");
    }

    network_inputs decode_network_inputs(const std::span<const std::byte> compressed)
    {
        const auto raw = utils::compression::zstd::decompress(compressed);
        stream_reader reader(raw);
        network_inputs result{};
        result.first_position = reader.varint();
        const auto count = reader.varint();
        if (count > raw.size())
        {
            throw std::runtime_error("Invalid TTD network inputs");
        }
        result.inputs.resize(static_cast<size_t>(count));
        for (auto& input : result.inputs)
        {
            const auto call = reader.bytes(1);
            input.call = static_cast<network_call>(call[0]);
            input.stream = reader.varint();
            input.argument = reader.varint();
            input.value = static_cast<int64_t>(unzigzag(reader.varint()));
            const auto data = reader.bytes(reader.varint());
            input.data.assign(data.begin(), data.end());
        }
        if (!reader.done())
        {
            throw std::runtime_error("Invalid TTD network inputs");
        }
        return result;
    }

    std::vector<std::byte> encode_process_inputs(const process_inputs& inputs)
    {
        std::vector<std::byte> raw{};
        raw.push_back(static_cast<std::byte>((inputs.managed ? 1 : 0) | (inputs.child_processes_allowed ? 2 : 0)));
        put_varint(raw, inputs.inputs.size());
        uint64_t previous_tick = 0;
        for (const auto& input : inputs.inputs)
        {
            if (input.tick < previous_tick)
            {
                throw std::runtime_error("TTD process inputs are not monotonic");
            }
            put_varint(raw, input.tick - previous_tick);
            previous_tick = input.tick;
            raw.push_back(static_cast<std::byte>(input.call));
            put_varint(raw, input.process);
            put_varint(raw, input.data.size());
            raw.insert(raw.end(), input.data.begin(), input.data.end());
        }
        return compress_table(raw, "process inputs");
    }

    process_inputs decode_process_inputs(const std::span<const std::byte> compressed)
    {
        const auto raw = utils::compression::zstd::decompress(compressed);
        stream_reader reader(raw);
        process_inputs result{};
        const auto flags = std::to_integer<uint8_t>(reader.bytes(1)[0]);
        result.managed = (flags & 1) != 0;
        result.child_processes_allowed = (flags & 2) != 0;
        const auto count = reader.varint();
        if (count > raw.size())
        {
            throw std::runtime_error("Invalid TTD process inputs");
        }
        result.inputs.resize(static_cast<size_t>(count));
        uint64_t tick = 0;
        for (auto& input : result.inputs)
        {
            const auto delta = reader.varint();
            if (delta > UINT64_MAX - tick)
            {
                throw std::runtime_error("Invalid TTD process inputs");
            }
            tick += delta;
            input.tick = tick;
            input.call = static_cast<process_call>(reader.bytes(1)[0]);
            input.process = reader.varint();
            const auto data = reader.bytes(reader.varint());
            input.data.assign(data.begin(), data.end());
        }
        if (!reader.done())
        {
            throw std::runtime_error("Invalid TTD process inputs");
        }
        return result;
    }

    std::vector<std::byte> encode_native_replay_inputs(const native_replay_inputs& inputs)
    {
        std::vector<std::byte> raw{};
        put_varint(raw, inputs.inputs.size());
        uint64_t previous_step = 0;
        for (const auto& input : inputs.inputs)
        {
            if (input.step < previous_step)
            {
                throw std::runtime_error("Native replay inputs are not monotonic");
            }
            put_varint(raw, input.step - previous_step);
            previous_step = input.step;
            raw.push_back(static_cast<std::byte>(input.kind));
            put_varint(raw, input.call);
            put_varint(raw, input.argument);
            raw.push_back(static_cast<std::byte>(input.continuation));
            put_varint(raw, input.effects.size());
            for (const auto& effect : input.effects)
            {
                raw.push_back(static_cast<std::byte>(effect.kind));
                put_varint(raw, effect.address);
                put_varint(raw, effect.size);
                put_varint(raw, effect.protection);
                put_varint(raw, effect.data.size());
                raw.insert(raw.end(), effect.data.begin(), effect.data.end());
            }
            put_varint(raw, input.state.size());
            raw.insert(raw.end(), input.state.begin(), input.state.end());
        }
        return compress_table(raw, "native replay inputs");
    }

    native_replay_inputs decode_native_replay_inputs(const std::span<const std::byte> compressed)
    {
        const auto raw = utils::compression::zstd::decompress(compressed);
        stream_reader reader(raw);
        native_replay_inputs result{};
        const auto count = reader.varint();
        if (count > raw.size())
        {
            throw std::runtime_error("Invalid TTD native replay inputs");
        }
        result.inputs.reserve(static_cast<size_t>(count));
        uint64_t step = 0;
        for (uint64_t i = 0; i < count; ++i)
        {
            const auto delta = reader.varint();
            if (delta > UINT64_MAX - step)
            {
                throw std::runtime_error("Invalid TTD native replay input step");
            }
            step += delta;
            native_replay_input input{.step = step};
            input.kind = static_cast<native_replay_input_kind>(reader.bytes(1)[0]);
            if (input.kind < native_replay_input_kind::syscall || input.kind > native_replay_input_kind::timestamp_counter)
            {
                throw std::runtime_error("Invalid TTD native replay input kind");
            }
            input.call = reader.varint();
            input.argument = reader.varint();
            input.continuation = static_cast<uint8_t>(reader.bytes(1)[0]);
            const auto effect_count = reader.varint();
            if (effect_count > raw.size())
            {
                throw std::runtime_error("Invalid TTD native replay effects");
            }
            input.effects.reserve(static_cast<size_t>(effect_count));
            for (uint64_t effect_index = 0; effect_index < effect_count; ++effect_index)
            {
                native_replay_effect effect{};
                effect.kind = static_cast<native_replay_effect_kind>(reader.bytes(1)[0]);
                if (effect.kind < native_replay_effect_kind::host_write || effect.kind > native_replay_effect_kind::unmap)
                {
                    throw std::runtime_error("Invalid TTD native replay effect kind");
                }
                effect.address = reader.varint();
                effect.size = reader.varint();
                const auto protection = reader.varint();
                if (protection > UINT32_MAX)
                {
                    throw std::runtime_error("Invalid TTD native replay protection");
                }
                effect.protection = static_cast<uint32_t>(protection);
                const auto data = reader.bytes(reader.varint());
                effect.data.assign(data.begin(), data.end());
                if ((effect.kind == native_replay_effect_kind::host_write) != (effect.data.size() == effect.size))
                {
                    throw std::runtime_error("Invalid TTD native replay effect data");
                }
                input.effects.push_back(std::move(effect));
            }
            const auto state = reader.bytes(reader.varint());
            input.state.assign(state.begin(), state.end());
            result.inputs.push_back(std::move(input));
        }
        if (!reader.done())
        {
            throw std::runtime_error("Invalid TTD native replay inputs");
        }
        return result;
    }

    std::vector<std::byte> encode_native_replay_delta_inputs(const native_replay_inputs& inputs)
    {
        if (!inputs.delta_states)
        {
            throw std::runtime_error("Native replay delta inputs need delta-compressed states");
        }
        std::vector<std::byte> raw{};
        put_varint(raw, inputs.inputs.size());
        uint64_t previous_step{};
        for (const auto& input : inputs.inputs)
        {
            if (input.step < previous_step)
            {
                throw std::runtime_error("Native replay inputs are not monotonic");
            }
            put_varint(raw, input.step - previous_step);
            previous_step = input.step;
            raw.push_back(static_cast<std::byte>(input.kind));
            put_varint(raw, input.call);
            put_varint(raw, input.argument);
            raw.push_back(static_cast<std::byte>(input.continuation));
            put_varint(raw, input.effects.size());
            for (const auto& effect : input.effects)
            {
                raw.push_back(static_cast<std::byte>(effect.kind));
                put_varint(raw, effect.address);
                put_varint(raw, effect.size);
                put_varint(raw, effect.protection);
                put_varint(raw, effect.data.size());
                raw.insert(raw.end(), effect.data.begin(), effect.data.end());
            }
            put_varint(raw, input.state.size());
            raw.insert(raw.end(), input.state.begin(), input.state.end());
        }
        return raw;
    }

    native_replay_inputs decode_native_replay_delta_inputs(const std::span<const std::byte> bytes)
    {
        stream_reader reader(bytes);
        native_replay_inputs result{.delta_states = true};
        const auto count = reader.varint();
        if (count > bytes.size())
        {
            throw std::runtime_error("Invalid TTD native replay delta inputs");
        }
        result.inputs.reserve(static_cast<size_t>(count));
        uint64_t step{};
        for (uint64_t i = 0; i < count; ++i)
        {
            const auto delta = reader.varint();
            if (delta > UINT64_MAX - step)
            {
                throw std::runtime_error("Invalid TTD native replay input step");
            }
            step += delta;
            native_replay_input input{.step = step};
            input.kind = static_cast<native_replay_input_kind>(reader.bytes(1)[0]);
            if (input.kind < native_replay_input_kind::syscall || input.kind > native_replay_input_kind::timestamp_counter)
            {
                throw std::runtime_error("Invalid TTD native replay input kind");
            }
            input.call = reader.varint();
            input.argument = reader.varint();
            input.continuation = static_cast<uint8_t>(reader.bytes(1)[0]);
            const auto effect_count = reader.varint();
            if (effect_count > bytes.size())
            {
                throw std::runtime_error("Invalid TTD native replay effects");
            }
            input.effects.reserve(static_cast<size_t>(effect_count));
            for (uint64_t effect_index = 0; effect_index < effect_count; ++effect_index)
            {
                native_replay_effect effect{};
                effect.kind = static_cast<native_replay_effect_kind>(reader.bytes(1)[0]);
                if (effect.kind < native_replay_effect_kind::host_write || effect.kind > native_replay_effect_kind::unmap)
                {
                    throw std::runtime_error("Invalid TTD native replay effect kind");
                }
                effect.address = reader.varint();
                effect.size = reader.varint();
                const auto protection = reader.varint();
                if (protection > UINT32_MAX)
                {
                    throw std::runtime_error("Invalid TTD native replay protection");
                }
                effect.protection = static_cast<uint32_t>(protection);
                const auto data = reader.bytes(reader.varint());
                effect.data.assign(data.begin(), data.end());
                if ((effect.kind == native_replay_effect_kind::host_write) != (effect.data.size() == effect.size))
                {
                    throw std::runtime_error("Invalid TTD native replay effect data");
                }
                input.effects.push_back(std::move(effect));
            }
            const auto state = reader.bytes(reader.varint());
            input.state.assign(state.begin(), state.end());
            result.inputs.push_back(std::move(input));
        }
        if (!reader.done())
        {
            throw std::runtime_error("Invalid TTD native replay delta inputs");
        }
        return result;
    }

    std::vector<std::byte> encode_external_write_events(const external_write_events& events)
    {
        std::vector<std::byte> raw{};
        put_varint(raw, events.events.size());
        uint64_t previous{};
        for (const auto event : events.events)
        {
            if (event < previous)
            {
                throw std::runtime_error("External write events are not monotonic");
            }
            put_varint(raw, event - previous);
            previous = event;
        }
        return compress_table(raw, "external write events");
    }

    external_write_events decode_external_write_events(const std::span<const std::byte> compressed)
    {
        const auto raw = utils::compression::zstd::decompress(compressed);
        stream_reader reader(raw);
        external_write_events result{};
        const auto count = reader.varint();
        if (count > raw.size())
        {
            throw std::runtime_error("Invalid TTD external write events");
        }
        result.events.reserve(static_cast<size_t>(count));
        uint64_t event{};
        for (uint64_t i = 0; i < count; ++i)
        {
            const auto delta = reader.varint();
            if (delta > UINT64_MAX - event)
            {
                throw std::runtime_error("Invalid TTD external write event");
            }
            event += delta;
            result.events.push_back(event);
        }
        if (!reader.done())
        {
            throw std::runtime_error("Invalid TTD external write events");
        }
        return result;
    }

    std::vector<std::byte> encode_external_states(const external_states& states)
    {
        std::vector<std::byte> raw{};
        put_varint(raw, states.entries.size());
        uint64_t previous_step{};
        uint64_t previous_event{};
        for (const auto& entry : states.entries)
        {
            if (entry.step < previous_step || entry.event_number < previous_event)
            {
                throw std::runtime_error("External states are not monotonic");
            }
            put_varint(raw, entry.step - previous_step);
            put_varint(raw, entry.event_number - previous_event);
            previous_step = entry.step;
            previous_event = entry.event_number;
            put_varint(raw, entry.state.size());
            raw.insert(raw.end(), entry.state.begin(), entry.state.end());
        }
        return compress_table(raw, "external states");
    }

    external_states decode_external_states(const std::span<const std::byte> compressed)
    {
        const auto raw = utils::compression::zstd::decompress(compressed);
        stream_reader reader(raw);
        external_states result{};
        const auto count = reader.varint();
        if (count > raw.size())
        {
            throw std::runtime_error("Invalid TTD external states");
        }
        result.entries.reserve(static_cast<size_t>(count));
        uint64_t step{};
        uint64_t event_number{};
        for (uint64_t i = 0; i < count; ++i)
        {
            const auto step_delta = reader.varint();
            if (step_delta > UINT64_MAX - step)
            {
                throw std::runtime_error("Invalid TTD external state position");
            }
            step += step_delta;
            const auto event_delta = reader.varint();
            if (event_delta > UINT64_MAX - event_number)
            {
                throw std::runtime_error("Invalid TTD external state event number");
            }
            event_number += event_delta;
            const auto state = reader.bytes(reader.varint());
            result.entries.push_back({
                .step = step,
                .event_number = event_number,
                .state = {state.begin(), state.end()},
            });
        }
        if (!reader.done())
        {
            throw std::runtime_error("Invalid TTD external states");
        }
        return result;
    }

    std::vector<std::byte> encode_windows_replay_inputs(const windows_replay_inputs& inputs)
    {
        std::vector<std::byte> raw{};
        put_varint(raw, inputs.checkpoints.size());
        windows_checkpoint_input_boundary previous_checkpoint{};
        for (const auto& checkpoint : inputs.checkpoints)
        {
            if (checkpoint.external_state_count < previous_checkpoint.external_state_count ||
                checkpoint.thread_id_count < previous_checkpoint.thread_id_count)
            {
                throw std::runtime_error("Windows replay checkpoint inputs are not monotonic");
            }
            put_varint(raw, checkpoint.external_state_count - previous_checkpoint.external_state_count);
            put_varint(raw, checkpoint.thread_id_count - previous_checkpoint.thread_id_count);
            previous_checkpoint = checkpoint;
        }

        put_varint(raw, inputs.external_states.size());
        external_state_boundary previous_state{};
        for (const auto& state : inputs.external_states)
        {
            if (state.mapping_change_count < previous_state.mapping_change_count ||
                state.memory_region_count < previous_state.memory_region_count)
            {
                throw std::runtime_error("Windows replay external-state boundaries are not monotonic");
            }
            put_varint(raw, state.mapping_change_count - previous_state.mapping_change_count);
            put_varint(raw, state.memory_region_count - previous_state.memory_region_count);
            previous_state = state;
        }

        put_varint(raw, inputs.thread_ids.size());
        uint64_t previous_step{};
        uint64_t previous_event{};
        for (const auto& input : inputs.thread_ids)
        {
            if (!input.id || input.step < previous_step || input.event_number < previous_event)
            {
                throw std::runtime_error("Windows replay thread-ID inputs are invalid");
            }
            put_varint(raw, input.step - previous_step);
            put_varint(raw, input.event_number - previous_event);
            put_varint(raw, input.id);
            previous_step = input.step;
            previous_event = input.event_number;
        }
        return compress_table(raw, "Windows replay inputs");
    }

    windows_replay_inputs decode_windows_replay_inputs(const std::span<const std::byte> compressed)
    {
        const auto raw = utils::compression::zstd::decompress(compressed);
        stream_reader reader(raw);
        windows_replay_inputs result{};

        const auto checkpoint_count = reader.varint();
        if (checkpoint_count > raw.size())
        {
            throw std::runtime_error("Invalid TTD Windows replay checkpoint inputs");
        }
        result.checkpoints.reserve(static_cast<size_t>(checkpoint_count));
        windows_checkpoint_input_boundary checkpoint{};
        for (uint64_t i = 0; i < checkpoint_count; ++i)
        {
            const auto external_delta = reader.varint();
            const auto thread_delta = reader.varint();
            if (external_delta > UINT64_MAX - checkpoint.external_state_count || thread_delta > UINT64_MAX - checkpoint.thread_id_count)
            {
                throw std::runtime_error("Invalid TTD Windows replay checkpoint input");
            }
            checkpoint.external_state_count += external_delta;
            checkpoint.thread_id_count += thread_delta;
            result.checkpoints.push_back(checkpoint);
        }

        const auto state_count = reader.varint();
        if (state_count > raw.size())
        {
            throw std::runtime_error("Invalid TTD Windows replay external-state boundaries");
        }
        result.external_states.reserve(static_cast<size_t>(state_count));
        external_state_boundary state{};
        for (uint64_t i = 0; i < state_count; ++i)
        {
            const auto mapping_delta = reader.varint();
            const auto region_delta = reader.varint();
            if (mapping_delta > UINT64_MAX - state.mapping_change_count || region_delta > UINT64_MAX - state.memory_region_count)
            {
                throw std::runtime_error("Invalid TTD Windows replay external-state boundary");
            }
            state.mapping_change_count += mapping_delta;
            state.memory_region_count += region_delta;
            result.external_states.push_back(state);
        }

        const auto thread_count = reader.varint();
        if (thread_count > raw.size())
        {
            throw std::runtime_error("Invalid TTD Windows replay thread-ID inputs");
        }
        result.thread_ids.reserve(static_cast<size_t>(thread_count));
        uint64_t step{};
        uint64_t event_number{};
        for (uint64_t i = 0; i < thread_count; ++i)
        {
            const auto step_delta = reader.varint();
            const auto event_delta = reader.varint();
            const auto id = reader.varint();
            if (step_delta > UINT64_MAX - step || event_delta > UINT64_MAX - event_number || !id || id > UINT32_MAX)
            {
                throw std::runtime_error("Invalid TTD Windows replay thread-ID input");
            }
            step += step_delta;
            event_number += event_delta;
            result.thread_ids.push_back({.step = step, .event_number = event_number, .id = static_cast<uint32_t>(id)});
        }
        if (!reader.done())
        {
            throw std::runtime_error("Invalid TTD Windows replay inputs");
        }
        return result;
    }

    std::vector<std::byte> encode_native_network_records(const native_network_records& records)
    {
        std::vector<std::byte> raw{};
        put_varint(raw, records.events.size());
        uint64_t previous_step{};
        for (const auto& event : records.events)
        {
            if (event.step < previous_step)
            {
                throw std::runtime_error("Native network events are not monotonic");
            }
            put_varint(raw, event.step - previous_step);
            previous_step = event.step;
            put_varint(raw, event.process_id);
            put_varint(raw, event.socket_id);
            put_text(raw, event.action);
            put_text(raw, event.protocol);
            put_text(raw, event.local_address);
            put_text(raw, event.remote_address);
            put_text(raw, event.hostname);
            put_varint(raw, event.byte_count);
            put_varint(raw, zigzag(static_cast<uint64_t>(static_cast<int64_t>(event.error))));
            raw.push_back(static_cast<std::byte>(event.blocked));
            put_varint(raw, event.payload.size());
            raw.insert(raw.end(), event.payload.begin(), event.payload.end());
        }
        return compress_table(raw, "native network events");
    }

    native_network_records decode_native_network_records(const std::span<const std::byte> compressed)
    {
        const auto raw = utils::compression::zstd::decompress(compressed);
        stream_reader reader(raw);
        native_network_records records{};
        const auto count = reader.varint();
        if (count > raw.size())
        {
            throw std::runtime_error("Invalid TTD native network events");
        }
        records.events.reserve(static_cast<size_t>(count));
        uint64_t step{};
        for (uint64_t index = 0; index < count; ++index)
        {
            const auto delta = reader.varint();
            if (delta > UINT64_MAX - step)
            {
                throw std::runtime_error("Invalid TTD native network event step");
            }
            step += delta;
            native_network_record event{.step = step};
            const auto process_id = reader.varint();
            if (process_id > UINT32_MAX)
            {
                throw std::runtime_error("Invalid TTD native network process ID");
            }
            event.process_id = static_cast<uint32_t>(process_id);
            event.socket_id = reader.varint();
            event.action = read_text(reader);
            event.protocol = read_text(reader);
            event.local_address = read_text(reader);
            event.remote_address = read_text(reader);
            event.hostname = read_text(reader);
            event.byte_count = reader.varint();
            const auto error = static_cast<int64_t>(unzigzag(reader.varint()));
            if (!std::in_range<int32_t>(error))
            {
                throw std::runtime_error("Invalid TTD native network error");
            }
            event.error = static_cast<int32_t>(error);
            const auto blocked = reader.byte();
            if (blocked > 1)
            {
                throw std::runtime_error("Invalid TTD native network blocked flag");
            }
            event.blocked = blocked != 0;
            const auto payload = reader.bytes(reader.varint());
            event.payload.assign(payload.begin(), payload.end());
            records.events.push_back(std::move(event));
        }
        if (!reader.done())
        {
            throw std::runtime_error("Invalid TTD native network events");
        }
        return records;
    }

    std::vector<std::byte> encode_bulk_block(const std::span<const std::byte> data, const int level, const unsigned workers)
    {
        std::vector<std::byte> filtered(data.begin(), data.end());
        convert_displacements(filtered, true);
        return utils::compression::zstd::compress(filtered, level, workers);
    }

    std::vector<std::byte> decode_bulk_block(const std::span<const std::byte> compressed, const bool filtered)
    {
        auto data = utils::compression::zstd::decompress(compressed);
        if (filtered)
        {
            convert_displacements(data, false);
        }
        return data;
    }
}
