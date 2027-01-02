#include "ttd_record.hpp"
#include "ttd_recorded_files.hpp"
#include "emulator_state.hpp"

#include <disassembler.hpp>
#include <memory_utils.hpp>

#include <utils/background_task.hpp>
#include <utils/compression.hpp>
#include <utils/finally.hpp>

#include <algorithm>
#include <numeric>
#include <array>
#include <bit>
#include <cctype>
#include <charconv>
#include <cstring>
#include <iomanip>
#include <mutex>
#include <random>
#include <ranges>
#include <sstream>
#include <stdexcept>
#include <thread>

namespace sogen::ttd
{
    static_assert(std::endian::native == std::endian::little, "TTD trace requires a little-endian host");

    namespace
    {
        constexpr uint64_t page_size = 4096;
        constexpr int checkpoint_compression_level = 3;
        constexpr int code_table_compression_level = 9;
        constexpr size_t max_instruction_size = 15;
        constexpr uint32_t mem_commit = 0x1000;
        constexpr uint32_t mem_reserve = 0x2000;
        constexpr uint32_t mem_free = 0x10000;
        constexpr uint64_t code_change_kinds = static_cast<uint64_t>(access_kind::execute) | static_cast<uint64_t>(access_kind::write) |
                                               static_cast<uint64_t>(access_kind::host_write);

        // Without their event numbers and file names.
        std::vector<memory_region> current_memory_regions(windows_emulator& emu, const uint64_t address, const uint64_t size)
        {
            constexpr uint32_t page_guard = 0x100;
            const auto protection_of = [](const nt_memory_permission permission) {
                return map_emulator_to_nt_protection(permission.common) | (permission.is_guarded() ? page_guard : 0);
            };

            std::vector<memory_region> regions{};
            const auto step = emu.get_executed_instructions();
            auto cursor = address & ~(page_size - 1);
            const auto end = address + size;
            while (cursor < end)
            {
                const auto info = emu.memory.get_region_info(cursor);
                const auto region_end = std::min<uint64_t>(info.start + info.length, end);
                if (region_end <= cursor)
                {
                    break;
                }

                auto& region = regions.emplace_back(memory_region{.step = step, .address = cursor, .size = region_end - cursor});
                if (info.is_reserved)
                {
                    region.allocation_base = info.allocation_base;
                    region.allocation_protection = protection_of(info.initial_permissions);
                    region.state = info.is_committed ? mem_commit : mem_reserve;
                    region.type = memory_region_policy::to_memory_basic_information_type(info.kind);
                    region.protection = info.is_committed ? protection_of(info.permissions) : 0;
                    region.kind = static_cast<uint32_t>(info.kind);
                }
                else
                {
                    region.state = mem_free;
                }
                cursor = region_end;
            }
            return regions;
        }

        bool is_same_region_change(const memory_region& left, const memory_region& right)
        {
            const auto key = [](const memory_region& region) {
                return std::tie(region.step, region.address, region.size, region.allocation_base, region.allocation_protection,
                                region.state, region.type, region.protection, region.kind);
            };
            return key(left) == key(right);
        }

        size_t decoded_size(windows_emulator& emu, const uint64_t address)
        {
            auto& cpu = emu.active_x64_cpu();
            std::array<uint8_t, max_instruction_size> bytes{};
            size_t readable = 0;
            while (readable < bytes.size() && cpu.try_read_memory(address + readable, bytes.data() + readable, 1))
            {
                ++readable;
            }
            const disassembler decoder{};
            const auto decoded =
                decoder.disassemble(cpu, cpu.reg<uint16_t>(x86_register::cs), std::span(bytes).first(readable), 1, address);
            return decoded.empty() ? 1 : static_cast<size_t>(decoded[0].size);
        }

        // The length of an instruction the backend executed without decoding it (size 0: it raises an exception), as
        // capstone decodes it, or 1 when capstone cannot decode it either. Recording and replay both use this, so the
        // execute event matches.
        size_t executed_size(windows_emulator& emu, const uint64_t address, const size_t reported)
        {
            return reported ? reported : decoded_size(emu, address);
        }

        uint64_t mix_position(uint64_t position)
        {
            position += 0x9E3779B97F4A7C15;
            position = (position ^ (position >> 30)) * 0xBF58476D1CE4E5B9;
            position = (position ^ (position >> 27)) * 0x94D049BB133111EB;
            return position ^ (position >> 31);
        }

        // TTD's CPUID hides RDRAND (cpuid_override), yet the backend runs RDRAND and RDSEED for a guest that executes
        // them anyway, and Unicorn's helper returns host randomness outside MSVC builds (a constant in them). Recordings
        // and replays run them here instead, before the backend does: the result derives from the position, with the
        // flags of a successful call. Both only exist with a register operand (0F C7 /6 and /7); with a LOCK or REP
        // prefix the backend raises #UD.
        void run_random_candidate(windows_emulator& emu, const uint64_t address, const std::span<const uint8_t> instruction)
        {
            constexpr std::array<uint8_t, 6> segment_prefixes{0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65};
            size_t offset = 0;
            size_t operand_size = 4;
            for (; offset < instruction.size(); ++offset)
            {
                if (instruction[offset] == 0x66)
                {
                    operand_size = 2;
                }
                else if (std::ranges::find(segment_prefixes, instruction[offset]) == segment_prefixes.end())
                {
                    break;
                }
            }
            uint8_t rex = 0;
            if (offset < instruction.size() && (instruction[offset] & 0xF0) == 0x40)
            {
                rex = instruction[offset++];
            }
            if (instruction.size() - offset != 3 || instruction[offset] != 0x0F || instruction[offset + 1] != 0xC7)
            {
                return;
            }
            const auto modrm = instruction[offset + 2];
            const auto operation = (modrm >> 3) & 7;
            if ((modrm >> 6) != 3 || (operation != 6 && operation != 7))
            {
                return;
            }

            constexpr std::array registers{x86_register::rax, x86_register::rcx, x86_register::rdx, x86_register::rbx,
                                           x86_register::rsp, x86_register::rbp, x86_register::rsi, x86_register::rdi,
                                           x86_register::r8,  x86_register::r9,  x86_register::r10, x86_register::r11,
                                           x86_register::r12, x86_register::r13, x86_register::r14, x86_register::r15};
            const auto destination = registers[(modrm & 7) | ((rex & 1) << 3)];
            if (rex & 8)
            {
                operand_size = 8;
            }

            auto& cpu = emu.active_x64_cpu();
            const auto value = mix_position(emu.get_executed_instructions());
            auto result = value;
            if (operand_size == 4)
            {
                result = static_cast<uint32_t>(value);
            }
            else if (operand_size == 2)
            {
                result = (cpu.reg<uint64_t>(destination) & ~0xFFFFULL) | (value & 0xFFFF);
            }
            cpu.reg<uint64_t>(destination, result);

            constexpr uint32_t carry_flag = 0x1;
            constexpr uint32_t status_flags = 0x8D5;
            cpu.reg<uint32_t>(x86_register::eflags, (cpu.reg<uint32_t>(x86_register::eflags) & ~status_flags) | carry_flag);
            cpu.reg<uint64_t>(x86_register::rip, address + instruction.size());
        }

        bool may_be_random_instruction(windows_emulator& emu, const uint64_t address)
        {
            std::array<uint8_t, max_instruction_size> bytes{};
            for (size_t size = 0; size < bytes.size() && emu.emu().try_read_memory(address + size, &bytes[size], 1); ++size)
            {
                if (size > 0 && bytes[size - 1] == 0x0F)
                {
                    return bytes[size] == 0xC7;
                }
            }
            return false;
        }

        void run_random_instruction(windows_emulator& emu, const uint64_t address, const std::span<const uint8_t> instruction)
        {
            if (instruction.size() >= 3 && instruction[instruction.size() - 3] == 0x0F && instruction[instruction.size() - 2] == 0xC7)
            {
                run_random_candidate(emu, address, instruction);
            }
        }

        void run_random_instruction(windows_emulator& emu, const uint64_t address, const size_t size)
        {
            std::array<uint8_t, max_instruction_size> instruction{};
            const auto length = std::min(size, instruction.size());
            if (emu.emu().try_read_memory(address, instruction.data(), length))
            {
                run_random_instruction(emu, address, std::span(instruction).first(length));
            }
        }

        template <typename T>
        std::optional<PEDirectory_t2> read_export_directory(const memory_manager& memory, const uint64_t base, const uint64_t offset)
        {
            PENTHeaders_t<T> headers{};
            if (!memory.try_read_memory(base + offset, &headers, sizeof(headers)) ||
                headers.OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT)
            {
                return std::nullopt;
            }
            return headers.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        }

        // The export directory of a mapped image, which holds the forwarder strings of its forwarded exports.
        std::optional<PEDirectory_t2> export_directory(const memory_manager& memory, const mapped_module& mod)
        {
            PEDosHeader_t dos{};
            uint16_t magic{};
            const auto magic_offset = sizeof(uint32_t) + sizeof(PEFileHeader_t);
            if (!memory.try_read_memory(mod.image_base, &dos, sizeof(dos)) ||
                !memory.try_read_memory(mod.image_base + dos.e_lfanew + magic_offset, &magic, sizeof(magic)))
            {
                return std::nullopt;
            }
            if (magic == PEOptionalHeader_t<uint64_t>::k_Magic)
            {
                return read_export_directory<uint64_t>(memory, mod.image_base, dos.e_lfanew);
            }
            if (magic == PEOptionalHeader_t<uint32_t>::k_Magic)
            {
                return read_export_directory<uint32_t>(memory, mod.image_base, dos.e_lfanew);
            }
            return std::nullopt;
        }

        std::string read_c_string(const memory_manager& memory, const uint64_t address, const uint64_t end)
        {
            std::string text{};
            char c{};
            while (address + text.size() < end && memory.try_read_memory(address + text.size(), &c, 1) && c)
            {
                text.push_back(c);
            }
            return text;
        }

        // "MODULE.name" or "MODULE.#ordinal" as "module.dll!name", with an API set name resolved to its host module.
        std::string resolve_forwarder(const std::string_view forwarder, const apiset_map& apiset)
        {
            const auto dot = forwarder.rfind('.');
            if (dot == std::string_view::npos || dot == 0 || dot + 1 == forwarder.size())
            {
                return std::string(forwarder);
            }
            std::u16string module_name{};
            for (const auto c : forwarder.substr(0, dot))
            {
                module_name.push_back(static_cast<char16_t>(std::tolower(static_cast<unsigned char>(c))));
            }
            module_name += u".dll";
            if (module_name.starts_with(u"api-") || module_name.starts_with(u"ext-"))
            {
                auto host = apiset.find(module_name);
                if (host == apiset.end())
                {
                    // The loader ignores the last version number: "-l1-1-0" also finds the contract the schema lists as
                    // "-l1-1-1".
                    const auto prefix = module_name.substr(0, module_name.rfind(u'-') + 1);
                    host = apiset.lower_bound(prefix);
                    if (host != apiset.end() && !host->first.starts_with(prefix))
                    {
                        host = apiset.end();
                    }
                }
                if (host != apiset.end() && !host->second.empty())
                {
                    module_name = host->second;
                }
            }
            for (auto& c : module_name)
            {
                c = static_cast<char16_t>(c < 0x80 ? std::tolower(static_cast<int>(c)) : c);
            }
            return u16_to_u8(module_name) + "!" + std::string(forwarder.substr(dot + 1));
        }

        // A checkpoint delta's zstd reference is its base state followed by the bulk blocks recorded in between. This
        // returns that concatenation, or nothing when those blocks are empty and the base state alone is the reference.
        std::vector<std::byte> extended_reference(const std::span<const std::byte> base, const std::span<const bulk_block> between)
        {
            size_t bulk_size = 0;
            for (const auto& block : between)
            {
                bulk_size += block->size();
            }
            if (!bulk_size)
            {
                return {};
            }
            std::vector<std::byte> reference{};
            reference.reserve(base.size() + bulk_size);
            reference.insert(reference.end(), base.begin(), base.end());
            for (const auto& block : between)
            {
                reference.insert(reference.end(), block->begin(), block->end());
            }
            return reference;
        }

        void describe_event(std::ostream& stream, const access_event& event)
        {
            stream << access_kind_name(event.kind) << " step=" << std::hex << event.step << " ip=" << event.ip
                   << " address=" << event.address << std::dec << " size=" << event.size;
        }

        template <typename T>
        void write_object(std::ostream& stream, const T& object)
        {
            stream.write(reinterpret_cast<const char*>(&object), sizeof(object));
            if (!stream)
            {
                throw std::runtime_error("TTD trace write failed");
            }
        }

        template <typename T>
        std::span<const std::byte> bytes_of(const std::vector<T>& values)
        {
            return std::as_bytes(std::span(values));
        }

        constexpr auto writes_required = "TTD replay scans require a trace recorded with write events";

        // 128 random bits as 32 hex digits: the recording's trace::id().
        std::string random_trace_id()
        {
            std::random_device source{};
            std::ostringstream id{};
            id << std::hex << std::setfill('0');
            for (int i = 0; i < 4; ++i)
            {
                id << std::setw(8) << static_cast<uint32_t>(source());
            }
            return id.str();
        }

        uint64_t last_byte(const uint64_t address, const uint64_t size)
        {
            return address + std::min<uint64_t>(size - 1, UINT64_MAX - address);
        }

        constexpr uint64_t max_manifest_size = 1024 * 1024;

        std::vector<std::byte> encode_manifest(const manifest_entries& manifest)
        {
            std::vector<std::byte> encoded{};
            const auto append = [&](const void* data, const size_t size) {
                const auto* bytes = static_cast<const std::byte*>(data);
                encoded.insert(encoded.end(), bytes, bytes + size);
            };
            for (const auto& [key, value] : manifest)
            {
                const auto key_size = static_cast<uint32_t>(key.size());
                const auto value_size = static_cast<uint32_t>(value.size());
                append(&key_size, sizeof(key_size));
                append(&value_size, sizeof(value_size));
                append(key.data(), key.size());
                append(value.data(), value.size());
            }
            if (encoded.size() > max_manifest_size)
            {
                throw std::invalid_argument("TTD manifest exceeds 1 MiB");
            }
            return encoded;
        }
    }

    namespace
    {
        size_t padded_size(const size_t size)
        {
            return (size + 7) & ~size_t{7};
        }

        // The records of a chunk, and where in the instruction stream they begin. `end_instructions` instructions of the
        // last block belong to the chunk.
        struct logged_chunk
        {
            std::span<const std::byte> records{};
            log_position begin{};
            uint32_t end_instructions{};
            chunk_bulk_bytes bulk{};
            chunk_bulk_bytes recorded_bulk{};
            uint32_t index{};
        };

        // The access kinds of each page a chunk touches.
        class chunk_page_set
        {
          public:
            chunk_page_set()
            {
                this->recent_.fill(UINT64_MAX);
            }

            void note(const access_kind kind, const uint64_t address, const uint64_t size)
            {
                const auto last = last_byte(address, size) / page_size;
                for (auto page = address / page_size; page <= last; ++page)
                {
                    // The last page of each kind, so repeated accesses skip the map.
                    auto& recent = this->recent_[static_cast<size_t>(kind)];
                    if (recent == page)
                    {
                        continue;
                    }
                    recent = page;
                    this->kinds_.at_or_insert(page, 0) |= static_cast<uint64_t>(kind);
                    this->pages_.push_back(page);
                }
            }

            std::vector<page_entry> entries(const uint32_t chunk)
            {
                std::ranges::sort(this->pages_);
                const auto repeated = std::ranges::unique(this->pages_);
                this->pages_.erase(repeated.begin(), repeated.end());
                std::vector<page_entry> result{};
                result.reserve(this->pages_.size());
                for (const auto page : this->pages_)
                {
                    result.push_back({.page = page, .chunk = chunk, .kinds = static_cast<uint32_t>(*this->kinds_.find(page))});
                }
                return result;
            }

          private:
            flat_map kinds_{};
            std::vector<uint64_t> pages_{};
            std::array<uint64_t, 16> recent_{};
        };

        class logged_chunk_encoder
        {
          public:
            explicit logged_chunk_encoder(const logged_chunk& chunk)
                : encoder_(chunk.bulk, chunk.recorded_bulk),
                  position_(chunk.begin)
            {
                const auto* const end = chunk.records.data() + chunk.records.size();
                for (const auto* next = chunk.records.data(); next != end;)
                {
                    next = this->encode_record(next);
                }
                this->execute(chunk.end_instructions);
            }

            std::vector<std::byte> finish(const uint32_t chunk, std::vector<page_entry>& pages)
            {
                pages = this->pages_.entries(chunk);
                return this->encoder_.finish();
            }

          private:
            chunk_encoder encoder_;
            chunk_page_set pages_{};
            log_position position_{};

            void execute(const uint32_t end)
            {
                auto& position = this->position_;
                if (position.instructions >= end)
                {
                    return;
                }
                const auto& block = *position.block;
                this->encoder_.execute({.addresses = block.addresses, .sizes = block.sizes, .code_ids = block.code_ids},
                                       position.instructions, end, position.step + 1);
                const auto first = block.addresses[position.instructions];
                position.step += end - position.instructions;
                position.instructions = end;
                position.ip = block.addresses[end - 1];
                this->pages_.note(access_kind::execute, first, position.ip + block.sizes[end - 1] - first);
            }

            void access(const access_kind kind, const uint64_t address, const uint64_t value, const size_t size)
            {
                access_event event{.step = this->position_.step, .ip = this->position_.ip, .address = address, .size = size, .kind = kind};
                const auto unused_bits = 64 - size * 8;
                const auto bytes = value << unused_bits >> unused_bits;
                memcpy(event.payload.data(), &bytes, sizeof(bytes));
                this->encoder_.access(event);
                this->pages_.note(kind, address, size);
            }

            void enter_block(const log_record& record, const uint32_t instructions)
            {
                this->execute(record.count);
                this->position_.block = reinterpret_cast<const executed_block*>(static_cast<uintptr_t>(record.address));
                this->position_.instructions = instructions;
            }

            // Returns what follows the record.
            const std::byte* encode_record(const std::byte* const data)
            {
                const auto& record = *reinterpret_cast<const log_record*>(data);
                const auto* const next = data + sizeof(record);
                switch (record.type())
                {
                case log_record_type::read:
                case log_record_type::write: {
                    if (record.instruction_index() != log_record::last_index)
                    {
                        this->execute(record.instruction_index() + 1);
                    }
                    const auto size = record.access_size();
                    auto value = record.value;
                    if (record.is_big_endian())
                    {
                        std::ranges::reverse(std::as_writable_bytes(std::span(&value, 1)).first(size));
                    }
                    this->access(record.type() == log_record_type::read ? access_kind::read : access_kind::write, record.address, value,
                                 size);
                    return next;
                }
                case log_record_type::block:
                    this->enter_block(record, 0);
                    return next;
                case log_record_type::reported:
                    this->enter_block(record, static_cast<uint32_t>(record.value) + 1);
                    return next;
                case log_record_type::fill:
                    this->iterate(record, nullptr);
                    return next;
                case log_record_type::copy:
                    this->iterate(record, next);
                    return next + padded_size(record.count * record.access_size());
                case log_record_type::reader:
                    break;
                }

                this->execute(record.count);
                access_event event{};
                memcpy(&event, next, sizeof(event));
                this->position_.step = event.step;
                if (event.kind == access_kind::execute)
                {
                    this->position_.ip = event.address;
                    this->encoder_.execute(event, record.value);
                }
                else
                {
                    this->encoder_.access(event);
                }
                this->pages_.note(event.kind, event.address, event.size);
                return next + sizeof(event);
            }

            void iterate(const log_record& record, const std::byte* const copied)
            {
                this->execute(1);
                const auto size = record.access_size();
                for (size_t offset = 0; offset != record.count * size; offset += size)
                {
                    auto value = record.value;
                    if (copied)
                    {
                        memcpy(&value, copied + offset, size);
                        this->access(access_kind::read, record.value + offset, value, size);
                    }
                    this->access(access_kind::write, record.address + offset, value, size);
                    this->position_.instructions = 0;
                    this->execute(1);
                }
            }
        };

        std::vector<std::byte> encode_logged_chunk(const logged_chunk& chunk, std::vector<page_entry>& pages)
        {
            logged_chunk_encoder encoder(chunk);
            return encoder.finish(chunk.index, pages);
        }
    }

    recorder::recorder(windows_emulator& emu, const std::filesystem::path& path, const uint64_t requested_kinds, manifest_entries manifest,
                       const trace* replayed, const recording_mode mode, std::optional<segment_recording> segment)
        : emu_(emu),
          light_(mode == recording_mode::light),
          segment_(std::move(segment)),
          path_(path),
          file_(path, std::ios::binary | std::ios::trunc),
          manifest_(std::move(manifest))
    {
        // Every recording gets its own id, also one forked from a replay of another.
        std::erase_if(manifest_, [](const auto& entry) { return entry.first == trace_id_key; });
        manifest_.emplace_back(trace_id_key, random_trace_id());
        encode_manifest(manifest_);
        const auto access_mask = light_ ? static_cast<uint64_t>(access_kind::host_write) : requested_kinds;
        if (!(access_mask & all_access_kinds))
        {
            throw std::invalid_argument("A TTD recording needs at least one access kind");
        }
        if (!file_)
        {
            throw std::runtime_error("Cannot create TTD trace: " + path.string());
        }
        header_.access_mask = access_mask & all_access_kinds;
        if (light_)
        {
            header_.magic[7] = '1';
        }
        write_object(file_, header_);
        recent_written_pages_.fill(no_recent_page);
        tracks_instructions_ = (access_mask & static_cast<uint64_t>(access_kind::execute)) != 0;
        caches_instructions_ = (access_mask & code_change_kinds) == code_change_kinds;
        constexpr auto memory_changes = static_cast<uint64_t>(access_kind::write) | static_cast<uint64_t>(access_kind::host_write);
        page_checkpoints_ = !segment_ && (light_ || (access_mask & memory_changes) == memory_changes);

        // This also makes the initial process/thread state explicit in the snapshot.
        emu_.setup_process_if_necessary();
        emu_.process.copies_file_views = true;
        log_position_.step = emu_.get_executed_instructions();
        use_new_event_memory();
        instruction_ip_ = emu_.active_cpu().read_instruction_pointer();
        // Before the first checkpoint, whose sockets are then recorded ones.
        if (!replayed)
        {
            network_recording_.tap = install_network_tap(emu_);
            network_recording_.tap->start_recording(network_inputs_);
            process_recording_.start(emu_, process_inputs_);
        }
        else if (!segment_)
        {
            if (const auto& recorded = replayed->recorded_network())
            {
                network_inputs_ = *recorded;
            }
            if (const auto& recorded = replayed->recorded_processes())
            {
                process_inputs_ = *recorded;
            }
        }

        auto& cpu = emu_.emu();
        snapshots_registers_ = header_.access_mask == all_access_kinds && cpu.get_register_generation().has_value();
        if (snapshots_registers_)
        {
            start_execution_log();
        }
        if (!logs_execution_ && access_mask & static_cast<uint64_t>(access_kind::write))
        {
            auto* hook =
                cpu.hook_memory_write_data(0, UINT64_MAX, [this](cpu_interface&, uint64_t address, std::span<const std::byte> data) {
                    append_data_event(access_kind::write, address, data);
                });
            write_hook_ = scoped_hook(cpu, hook);
            cpu.hook_reads_no_cpu_state(hook);
        }
        if (!logs_execution_ && access_mask & static_cast<uint64_t>(access_kind::read))
        {
            auto* hook =
                cpu.hook_memory_read_data(0, UINT64_MAX, [this](cpu_interface&, uint64_t address, std::span<const std::byte> data) {
                    append_data_event(access_kind::read, address, data);
                });
            read_hook_ = scoped_hook(cpu, hook);
            cpu.hook_reads_no_cpu_state(hook);
        }
        const auto record_execute = [this](const uint64_t address, const size_t size) { record_instruction(address, size); };
        // With instruction precision the emulator already handles every instruction; its callback saves the backend a
        // second hook call per instruction.
        if (logs_execution_)
        {
            caches_instructions_ = false;
        }
        else if (light_)
        {
            start_light_recording();
        }
        else if (emu_.uses_instruction_precision())
        {
            instruction_callback_ = instruction_callback(emu_.callbacks.on_instruction_executed, record_execute);
        }
        else
        {
            execute_hook_ = scoped_hook(
                cpu, cpu.hook_memory_execution_metadata(
                         [record_execute](cpu_interface&, const uint64_t address, const size_t size) { record_execute(address, size); }));
        }
        if (!replayed && access_mask & static_cast<uint64_t>(access_kind::host_write))
        {
            host_write_hook_ =
                scoped_hook(cpu, cpu.hook_host_memory_write([this](cpu_interface&, uint64_t address, std::span<const std::byte> data) {
                    append_data_event(access_kind::host_write, address, data);
                }));
        }
        if (snapshots_registers_ && !logs_execution_)
        {
            // Within a translated block the backend may keep part of the CPU state (such as how to compute the flags)
            // outside the registers it saves, so snapshots are only taken where a block starts.
            block_hook_ = scoped_hook(cpu, cpu.hook_basic_block([this](cpu_interface&, const basic_block&) { at_block_start_ = true; }));
        }
        // The memory map at the start; its changes follow from the callback below.
        note_memory_regions(0, MAX_ALLOCATION_END_EXCL, true);
        // Last, so a constructor that throws never leaves a callback behind.
        emu_.memory.set_mapping_change_callback([this](const uint64_t address, const uint64_t size) {
            mapping_changes_.push_back(
                {.step = emu_.get_executed_instructions(), .event_number = event_count(), .address = address, .size = size});
            forget_instructions(address, size);
        });
        region_callback_ = region_callback(emu_.memory.on_region_change, [this](const uint64_t address, const uint64_t size) {
            note_memory_regions(address, size, false);
        });
        for (const auto& view : emu_.process.section_views.mapped_views())
        {
            note_section_view(view, section_view_manager::view_change::mapped);
        }
        emu_.process.section_views.set_view_change_callback(
            [this](const section_view_manager::mapped_view& view, const section_view_manager::view_change change) {
                note_section_view(view, change);
            });
        emu_.set_external_state_change_callback([this] { record_external_state(); });
        emu_.set_external_memory_write_callback([this] { record_external_write(); });
        emu_.process.set_thread_id_observer([this](const uint32_t id) { record_thread_id(id); });
        ui_ = dynamic_cast<recordable_ui_backend*>(&emu_.ui());
        if (ui_)
        {
            const auto record_input = [this](const ui_event& event) {
                if (checkpoints_.empty())
                {
                    return;
                }
                ui_inputs_.push_back({.checkpoint = checkpoints_.size() - 1,
                                      .event_number = event_count(),
                                      .step = emu_.get_executed_instructions(),
                                      .window = static_cast<uint64_t>(event.window),
                                      .message = event.message,
                                      .wparam = event.wParam,
                                      .lparam = event.lParam});
            };
            if (replayed)
            {
                ui_->record_replay(record_input);
            }
            else
            {
                ui_->start_recording(record_input);
            }
        }
        syscall_enter_ = syscall_callback(emu_.callbacks.on_syscall_enter, [this](uint32_t) {
            auto& cpu = emu_.active_x64_cpu();
            const auto* thread = emu_.vcpu(0).active_thread;
            open_syscall_ = open_syscall{
                .entry = {.step = emu_.get_executed_instructions(), .event_number = event_count()},
                .registers = {.arguments = {cpu.reg<uint64_t>(x86_register::r10), cpu.reg<uint64_t>(x86_register::rdx),
                                            cpu.reg<uint64_t>(x86_register::r8), cpu.reg<uint64_t>(x86_register::r9)},
                              .stack_pointer = cpu.reg<uint64_t>(x86_register::rsp)},
                .thread_id = thread ? std::optional(thread->id) : std::nullopt,
            };
        });
        syscall_exit_ = syscall_callback(emu_.callbacks.on_syscall_exit, [this](const uint32_t id) { close_syscall(id); });

        for (const auto& mod : emu_.mod_manager.modules() | std::views::values)
        {
            add_module(mod);
        }
        module_load_ = module_callback(emu_.callbacks.on_module_load, [this](const mapped_module& mod) { add_module(mod); });
        module_unload_ = module_callback(emu_.callbacks.on_module_unload, [this](const mapped_module& mod) {
            const auto loaded = loaded_modules_.find(mod.image_base);
            if (loaded == loaded_modules_.end())
            {
                return;
            }
            auto& entry = modules_[loaded->second];
            entry.unload_step = emu_.get_executed_instructions();
            entry.unload_event_number = event_count();
            loaded_modules_.erase(loaded);
        });
        const auto first_step = emu_.get_executed_instructions();
        if (first_step)
        {
            emu_.synchronize([this, first_step] { write_checkpoint(first_step); });
        }
        else
        {
            emu_.before_next_instruction([this] { write_checkpoint(0); });
        }
    }

    void recorder::record_instruction(const uint64_t address, const size_t reported_size)
    {
        if (light_)
        {
            const auto step = emu_.get_executed_instructions();
            note_syscall_resume(note_thread(step, event_count()));
        }
        const auto length = executed_size(emu_, address, reported_size);
        // Without execute events, instructions are still looked at for RDRAND and RDSEED.
        if (!tracks_instructions_)
        {
            run_random_instruction(emu_, address, length);
            return;
        }
        const auto instruction = append_event(access_kind::execute, address, length);
        run_random_instruction(emu_, address, std::span(instruction).first(std::min(length, instruction.size())));
    }

    void recorder::start_execution_log()
    {
        auto* log = emu_.start_execution_log({
            .on_log =
                [this] {
                    count_events();
                    make_event_room();
                },
            .on_instruction = [this](const uint64_t address, const size_t size) { record_instruction(address, size); },
            .reports = [this](const uint64_t address) { return may_be_random_instruction(emu_, address); },
        });
        if (log)
        {
            *log = host_log_;
            log_ = log;
            logs_execution_ = true;
        }
    }

    void recorder::start_light_recording()
    {
        if (!emu_.emu().track_written_pages(true) ||
            !emu_.start_instruction_reports({
                .on_instruction = [this](const uint64_t address, const size_t size) { record_instruction(address, size); },
                .reports = [this](const uint64_t address) { return may_be_random_instruction(emu_, address); },
            }))
        {
            throw std::runtime_error("Light TTD recordings need the Unicorn backend");
        }
        write_fault_callback_ = {emu_.callbacks.on_write_fault, [this](const uint64_t address, const size_t size) {
                                     const auto last = last_byte(address, std::max<uint64_t>(size, 1)) / page_size;
                                     for (auto page = address / page_size; page <= last; ++page)
                                     {
                                         write_fault_pages_.push_back(page);
                                     }
                                 }};
    }

    void recorder::record_external_state()
    {
        auto state = snapshot::create_emulator_state_without_memory_contents(emu_, external_state_size_);
        external_state_size_ = state.size();
        external_states_.entries.push_back({
            .step = emu_.get_executed_instructions(),
            .event_number = event_count(),
            .state = std::move(state),
        });
        windows_replay_inputs_.external_states.push_back(
            {.mapping_change_count = mapping_changes_.size(), .memory_region_count = memory_regions_.regions.size()});
    }

    void recorder::record_external_write()
    {
        if (!(header_.access_mask & static_cast<uint64_t>(access_kind::host_write)) || !event_count())
        {
            return;
        }
        const auto event = event_count() - 1;
        if (!external_write_events_.events.empty() && external_write_events_.events.back() >= event)
        {
            throw std::runtime_error("External host-write events must be recorded once in order");
        }
        external_write_events_.events.push_back(event);
    }

    void recorder::record_thread_id(const uint32_t id)
    {
        windows_replay_inputs_.thread_ids.push_back({.step = emu_.get_executed_instructions(), .event_number = event_count(), .id = id});
    }

    void recorder::add_module(const mapped_module& mod)
    {
        auto exports = std::make_shared<std::vector<module_export>>();
        const auto symbols = segment_ ? std::span<const exported_symbol>{} : std::span<const exported_symbol>(mod.exports);
        exports->reserve(symbols.size());
        const auto directory = export_directory(emu_.memory, mod);
        for (const auto& symbol : symbols)
        {
            auto& entry = exports->emplace_back(module_export{.rva = symbol.rva, .ordinal = symbol.ordinal, .name = symbol.name});
            if (directory && symbol.rva - directory->VirtualAddress < directory->Size)
            {
                const auto end = mod.image_base + directory->VirtualAddress + directory->Size;
                entry.forwarder = resolve_forwarder(read_c_string(emu_.memory, mod.image_base + symbol.rva, end), emu_.process.apiset);
            }
        }
        std::ranges::sort(*exports, {}, [](const module_export& symbol) { return std::tie(symbol.rva, symbol.name); });
        loaded_modules_[mod.image_base] = modules_.size();
        modules_.push_back({.base = mod.image_base,
                            .size = mod.size_of_image,
                            .load_step = emu_.get_executed_instructions(),
                            .load_event_number = event_count(),
                            .name = mod.name,
                            .path = mod.module_path.string(),
                            .exports = std::move(exports),
                            .machine = mod.machine});
    }

    bool recorder::note_thread(const uint64_t step, const uint64_t event_number)
    {
        const auto* thread = emu_.vcpu(0).active_thread;
        if (!thread || running_thread_ == thread->id)
        {
            return false;
        }
        running_thread_ = thread->id;
        threads_.switches.push_back({.step = step, .event_number = event_number, .thread_id = thread->id});
        threads_.names[thread->id] = u16_to_u8(thread->name);
        if (std::ranges::find(thread_stacks_, thread->id, &thread_stack::thread_id) == thread_stacks_.end())
        {
            note_thread_stack(*thread, step, event_number);
        }
        return true;
    }

    // Called at each instruction before it runs. A syscall that blocks returns at once and leaves its thread's status
    // for when the thread runs again, so the result a thread sees is rax at its next instruction.
    void recorder::note_syscall_resume(const bool thread_switched)
    {
        if (!returned_syscall_ && (!thread_switched || suspended_syscalls_.empty()))
        {
            return;
        }
        const auto* thread = emu_.vcpu(0).active_thread;
        if (!thread)
        {
            return;
        }
        const auto resume = [this](const size_t index) {
            syscalls_.registers[index].resume_result = emu_.active_x64_cpu().reg<uint64_t>(x86_register::rax);
        };
        if (thread_switched)
        {
            if (const auto suspended = suspended_syscalls_.find(thread->id); suspended != suspended_syscalls_.end())
            {
                resume(suspended->second);
                suspended_syscalls_.erase(suspended);
            }
        }
        if (returned_syscall_)
        {
            const auto [index, thread_id] = *returned_syscall_;
            returned_syscall_.reset();
            if (thread_id == thread->id)
            {
                resume(index);
            }
            else
            {
                suspended_syscalls_[thread_id] = index;
            }
        }
    }

    uint32_t recorder::memory_region_name(const uint64_t address)
    {
        const auto file = emu_.memory.get_region_mapped_filename(address);
        if (!file)
        {
            return UINT32_MAX;
        }
        const auto name = u16_to_u8(*file);
        const auto known = memory_region_names_.try_emplace(name, static_cast<uint32_t>(memory_regions_.names.size()));
        if (known.second)
        {
            memory_regions_.names.push_back(name);
        }
        return known.first->second;
    }

    // A view's memory is reported when it is allocated, before the syscall that maps it names its file.
    void recorder::name_mapped_files(const uint64_t first_event)
    {
        const auto step = emu_.get_executed_instructions();
        for (auto& region : memory_regions_.regions | std::views::reverse)
        {
            if (region.step != step || region.event_number < first_event)
            {
                return;
            }
            if (region.state != mem_free && region.name == UINT32_MAX)
            {
                region.name = memory_region_name(region.address);
            }
        }
    }

    void recorder::note_memory_regions(const uint64_t address, const uint64_t size, const bool initial)
    {
        const auto events = event_count();
        for (auto region : current_memory_regions(emu_, address, size))
        {
            const auto is_reserved = region.state != mem_free;
            region.event_number = events;
            if (is_reserved)
            {
                region.name = memory_region_name(region.address);
            }

            // At the start, free memory is what is not listed.
            if (!initial || is_reserved)
            {
                memory_regions_.regions.push_back(region);
            }
        }
    }

    void recorder::note_section_view(const section_view_manager::mapped_view& view, const section_view_manager::view_change change)
    {
        const auto step = emu_.get_executed_instructions();
        if (change == section_view_manager::view_change::mapped)
        {
            mapped_section_views_[view.address] = section_views_.size();
            section_views_.push_back({.storage = view.storage_id,
                                      .offset = view.offset,
                                      .address = view.address,
                                      .size = view.size,
                                      .step = step,
                                      .event_number = event_count()});
            return;
        }

        const auto mapped = mapped_section_views_.find(view.address);
        if (mapped == mapped_section_views_.end())
        {
            throw std::runtime_error("Unmapped a section view the TTD recording does not know");
        }
        auto& entry = section_views_[mapped->second];
        entry.unmap_step = step;
        entry.unmap_event_number = event_count();
        mapped_section_views_.erase(mapped);
    }

    void recorder::note_thread_stack(const emulator_thread& thread, const uint64_t step, const uint64_t event_number)
    {
        thread_stack stack{.thread_id = thread.id, .step = step, .event_number = event_number};
        // Read as the guest sees them (the TEB, not the emulator's bookkeeping), without recording the reads.
        if (thread.teb64)
        {
            const auto teb = thread.teb64->read();
            stack.teb = thread.teb64->value();
            stack.stack_base = teb.NtTib.StackBase;
            stack.stack_limit = teb.NtTib.StackLimit;
        }
        if (thread.teb32)
        {
            const auto teb = thread.teb32->read();
            stack.teb32 = thread.teb32->value();
            stack.stack32_base = teb.NtTib.StackBase;
            stack.stack32_limit = teb.NtTib.StackLimit;
        }
        thread_stacks_.push_back(stack);
    }

    void recorder::close_syscall(const uint32_t id)
    {
        if (!open_syscall_)
        {
            return;
        }
        auto [entry, registers, thread_id] = *open_syscall_;
        open_syscall_.reset();
        entry.id = id;
        entry.event_count = event_count() - entry.event_number;
        entry.result = emu_.active_x64_cpu().reg<uint64_t>(x86_register::rax);
        name_mapped_files(entry.event_number);
        if (!syscalls_.names.contains(id))
        {
            try
            {
                syscalls_.names[id] = emu_.dispatcher.get_syscall_name(id);
            }
            catch (const std::out_of_range&)
            {
                // An unknown syscall: the emulator stops at it.
            }
        }
        syscalls_.entries.push_back(entry);
        syscalls_.registers.push_back(registers);
        if ((tracks_instructions_ || light_) && thread_id)
        {
            returned_syscall_ = std::pair(syscalls_.entries.size() - 1, *thread_id);
        }
        if (light_)
        {
            emu_.report_next_block();
        }
    }

    recorder::~recorder()
    {
        try
        {
            finish();
        }
        catch (const std::exception& e)
        {
            emu_.log.error("TTD trace %s was not finalized: %s\n", path_.string().c_str(), e.what());
        }
        catch (...)
        {
            emu_.log.error("TTD trace %s was not finalized\n", path_.string().c_str());
        }
    }

    std::array<uint8_t, inline_data_limit> recorder::append_event(access_kind kind, uint64_t address, size_t size)
    {
        if (!size)
        {
            return {};
        }
        count_events();
        make_event_room();
        // The backend reports an instruction before running it, with the instruction pointer at its address.
        instruction_ip_ = address;
        access_event event{.step = emu_.get_executed_instructions(), .ip = address, .address = address, .size = size, .kind = kind};
        if (snapshots_registers_)
        {
            // Anything but a guest instruction that changed registers or memory ends the snapshot interval right away.
            // Those changes come from backend helpers (syscalls, CPUID, RDTSC) that bring the CPU state up to date first,
            // so the snapshot is complete even inside a translated block. A periodic snapshot waits for a block start,
            // where the backend has the whole state in its registers.
            const auto at_block_start = logs_execution_ ? emu_.reports_block_start() : at_block_start_;
            const auto changed = register_snapshots_.empty() || host_changed_memory_ ||
                                 emu_.emu().get_register_generation() != snapshot_register_generation_;
            const auto due = !register_snapshots_.empty() && event.step - 1 - register_snapshots_.back().step >= register_snapshot_interval;
            if (changed || (due && at_block_start))
            {
                // The instruction is about to run, so the registers are those of the position before it.
                snapshot_registers(event.step - 1);
                if (logs_execution_)
                {
                    emu_.report_instruction(event.step + register_snapshot_interval);
                }
            }
            else if (due && logs_execution_)
            {
                emu_.report_instruction(std::numeric_limits<uint64_t>::max());
                emu_.report_next_block();
            }
            at_block_start_ = false;
        }
        uint64_t code_id{};
        if (size < inline_data_limit)
        {
            if (const auto* entry = caches_instructions_ ? find_cached_instruction(address, size) : nullptr)
            {
                event.payload = entry->bytes;
                code_id = entry->code_id;
            }
            else
            {
                if (!emu_.emu().try_read_memory(address, event.payload.data(), size))
                {
                    throw std::runtime_error("Cannot read executed instruction bytes");
                }
                // Code ids follow the order of first execution across the whole trace.
                code_id = code_.id_of(event);
                if (caches_instructions_)
                {
                    // Forgetting an address only reaches its latest entry.
                    if (const auto* replaced = instruction_cache_.find(address))
                    {
                        cached_instructions_[static_cast<size_t>(*replaced)].size = 0;
                    }
                    instruction_cache_.set(address, cached_instructions_.size());
                    cached_instructions_.push_back({.address = address, .size = size, .bytes = event.payload, .code_id = code_id});
                    previous_instruction_ = cached_instructions_.size() - 1;
                    const auto last = last_byte(address, size);
                    for (auto page = address / page_size; page <= last / page_size; ++page)
                    {
                        if (page == code_free_page_)
                        {
                            code_free_page_ = no_recent_page;
                        }
                        const auto* list = cached_instructions_by_page_.find(page);
                        if (!list)
                        {
                            cached_instructions_by_page_.set(page, cached_pages_.size());
                            cached_pages_.emplace_back();
                            list = cached_instructions_by_page_.find(page);
                        }
                        cached_pages_[static_cast<size_t>(*list)].push_back(address);
                    }
                }
            }
        }
        else
        {
            code_id = code_.id_of(event);
        }
        push_event(event, code_id);
        return event.payload;
    }

    const recorder::cached_instruction* recorder::find_cached_instruction(const uint64_t address, const size_t size)
    {
        const auto matches = [&](const size_t index) {
            return index < cached_instructions_.size() && cached_instructions_[index].address == address &&
                   cached_instructions_[index].size == size;
        };
        auto* previous = previous_instruction_ < cached_instructions_.size() ? &cached_instructions_[previous_instruction_] : nullptr;
        if (previous && matches(previous->next))
        {
            previous_instruction_ = previous->next;
            return &cached_instructions_[previous_instruction_];
        }

        const auto* latest = instruction_cache_.find(address);
        if (!latest || !matches(static_cast<size_t>(*latest)))
        {
            return nullptr;
        }
        previous_instruction_ = static_cast<size_t>(*latest);
        if (previous)
        {
            previous->next = previous_instruction_;
        }
        return &cached_instructions_[previous_instruction_];
    }

    void recorder::forget_instructions(const uint64_t address, const uint64_t size)
    {
        if (cached_pages_.empty() || !size)
        {
            return;
        }
        const auto last = last_byte(address, size);
        for (auto page = address / page_size; page <= last / page_size; ++page)
        {
            if (page == code_free_page_)
            {
                continue;
            }
            const auto* list = cached_instructions_by_page_.find(page);
            if (!list)
            {
                code_free_page_ = page;
                continue;
            }
            auto& instructions = cached_pages_[static_cast<size_t>(*list)];
            for (const auto instruction : instructions)
            {
                if (const auto* index = instruction_cache_.find(instruction))
                {
                    cached_instructions_[static_cast<size_t>(*index)].size = 0;
                }
            }
            instructions.clear();
            code_free_page_ = page;
        }
    }

    void recorder::append_host_write(const access_event& event, const std::span<const std::byte> data)
    {
        if (!finished_ && header_.access_mask & static_cast<uint64_t>(access_kind::host_write))
        {
            append_data_event(access_kind::host_write, event.address, data, event.ip,
                              segment_ ? std::optional(event.payload) : std::nullopt);
        }
    }

    void recorder::append_data_event(access_kind kind, uint64_t address, std::span<const std::byte> data,
                                     const std::optional<uint64_t> host_ip,
                                     const std::optional<std::array<uint8_t, inline_data_limit>>& payload)
    {
        if (data.empty())
        {
            return;
        }
        count_events();
        // Before the data goes to the bulk block: this may close the chunk, which takes the data added until then.
        make_event_room();
        // A guest access belongs to the instruction the execute hook just reported. Host writes happen outside guest
        // instructions (syscalls, exception dispatch), where the instruction pointer can differ.
        const auto current_ip =
            kind != access_kind::host_write && tracks_instructions_ ? instruction_ip_ : emu_.active_cpu().read_instruction_pointer();
        const auto ip = host_ip.value_or(current_ip);
        if (kind != access_kind::read)
        {
            forget_instructions(address, data.size());
        }
        if (kind == access_kind::host_write)
        {
            host_changed_memory_ = true;
            if (logs_execution_)
            {
                emu_.report_next_block();
            }
        }
        access_event event{.step = emu_.get_executed_instructions(), .ip = ip, .address = address, .size = data.size(), .kind = kind};
        if (data.size() <= inline_data_limit)
        {
            memcpy(event.payload.data(), data.data(), data.size());
        }
        else if (payload)
        {
            event.payload = *payload;
        }
        else
        {
            const uint64_t offset = current_bulk_->size();
            const auto block = open_bulk_block();
            current_bulk_->insert(current_bulk_->end(), data.begin(), data.end());
            memcpy(event.payload.data(), &offset, sizeof(offset));
            memcpy(event.payload.data() + sizeof(offset), &block, sizeof(block));
        }
        push_event(event);
    }

    void recorder::snapshot_registers(const uint64_t position)
    {
        host_changed_memory_ = false;
        snapshot_register_generation_ = emu_.emu().get_register_generation();
        auto registers = std::make_shared<const std::vector<std::byte>>(emu_.active_cpu().save_registers());
        const auto index = static_cast<uint64_t>(register_snapshots_.size());
        register_snapshot_entry entry{.step = position, .event_number = event_count()};
        if (index % register_snapshots_per_base == 0)
        {
            register_base_ = registers;
            register_compressor_.submit_job(index, [registers] { return utils::compression::zstd::compress(*registers, 3, 0); });
        }
        else
        {
            entry.base = index - index % register_snapshots_per_base;
            register_compressor_.submit_job(
                index, [registers, base = register_base_] { return utils::compression::zstd::compress_with_reference(*registers, *base); });
        }
        register_snapshots_.push_back(entry);
    }

    void recorder::push_event(const access_event& event, const uint64_t code_id)
    {
        // The instructions of the current block that began before the event.
        const log_record record{
            .value = code_id, .info = static_cast<uint32_t>(log_record_type::reader), .count = log_position_.instructions};
        memcpy(log_->next, &record, sizeof(record));
        memcpy(log_->next + sizeof(record), &event, sizeof(event));
        log_->next += sizeof(record) + sizeof(event);
        counted_ = log_->next;

        count_event(event.step);
        log_position_.step = event.step;
        if (event.kind == access_kind::execute)
        {
            log_position_.ip = event.address;
        }
        if (event.kind == access_kind::write || event.kind == access_kind::host_write)
        {
            note_written_pages(event.address, event.size);
        }

        // A thread's first instruction after a switch marks the switch; without execute events, any event does. The event is
        // already counted.
        if (event.kind == access_kind::execute)
        {
            note_syscall_resume(note_thread(event.step, header_.event_count - 1));
        }
        else if (!tracks_instructions_ && !light_)
        {
            note_thread(event.step, header_.event_count - 1);
        }
        if (chunk_event_count_ >= events_per_chunk)
        {
            flush_chunk();
        }
    }

    uint64_t recorder::event_count()
    {
        count_events();
        return header_.event_count;
    }

    void recorder::use_new_event_memory()
    {
        event_memory memory{};
        {
            const std::lock_guard lock{event_memory_pool_->mutex};
            if (!event_memory_pool_->free.empty())
            {
                memory = std::move(event_memory_pool_->free.back());
                event_memory_pool_->free.pop_back();
            }
        }
        if (!memory)
        {
            memory = std::make_unique_for_overwrite<event_memory::element_type>();
        }

        auto* const begin = reinterpret_cast<std::byte*>(memory->data());
        *log_ = {.next = begin, .limit = begin + event_memory_size};
        counted_ = begin;
        chunk_begin_ = begin;
        // Reused once encoded: fresh memory costs a page fault per page as it fills.
        auto owned = std::make_unique<event_memory>(std::move(memory));
        event_memory_ = std::shared_ptr<event_memory>(owned.release(), [pool = event_memory_pool_](event_memory* released) {
            const std::unique_ptr<event_memory> freed(released);
            const std::lock_guard lock{pool->mutex};
            pool->free.push_back(std::move(*freed));
        });
    }

    void recorder::make_event_room()
    {
        if (log_->limit - log_->next < static_cast<ptrdiff_t>(execution_log::min_space))
        {
            flush_chunk();
            use_new_event_memory();
        }
    }

    void recorder::count_event(const uint64_t step)
    {
        if (!chunk_event_count_)
        {
            chunk_first_step_ = step;
        }
        ++chunk_event_count_;
        ++header_.event_count;
        last_event_step_ = step;
    }

    void recorder::count_events()
    {
        if (!logs_execution_)
        {
            return;
        }
        while (counted_ != log_->next)
        {
            auto& record = *reinterpret_cast<log_record*>(counted_);
            counted_ += sizeof(record);
            switch (record.type())
            {
            case log_record_type::read:
            case log_record_type::write:
                if (record.instruction_index() != log_record::last_index)
                {
                    count_instructions(record.instruction_index() + 1);
                }
                count_event(log_position_.step);
                if (record.type() == log_record_type::write)
                {
                    note_written_pages(record.address, record.access_size());
                }
                break;
            case log_record_type::block:
                enter_block(record, 0);
                break;
            case log_record_type::reported:
                enter_block(record, static_cast<uint32_t>(record.value) + 1);
                break;
            case log_record_type::fill:
            case log_record_type::copy: {
                count_instructions(1);
                const auto size = record.count * record.access_size();
                const auto copies = record.type() == log_record_type::copy;
                const auto events = static_cast<uint64_t>(record.count) * (copies ? 3 : 2);
                count_event(log_position_.step);
                chunk_event_count_ += events - 1;
                header_.event_count += events - 1;
                log_position_.step += record.count;
                last_event_step_ = log_position_.step;
                note_written_pages(record.address, size);
                counted_ += copies ? padded_size(size) : 0;
                break;
            }
            case log_record_type::reader:
                throw std::logic_error("Unexpected record in the execution log");
            }
            if (chunk_event_count_ >= events_per_chunk)
            {
                flush_chunk();
            }
        }
        count_instructions(emu_.started_instructions());

        // A reported instruction is counted before it is recorded.
        const auto executed = emu_.get_executed_instructions();
        if (log_position_.step != executed && log_position_.step + 1 != executed)
        {
            throw std::runtime_error("The execution log does not hold every instruction");
        }
    }

    void recorder::count_instructions(const uint32_t end)
    {
        auto& position = log_position_;
        // Until the log has a block, `end` belongs to one that ran before the recording.
        if (!current_block_ || position.instructions >= end)
        {
            return;
        }
        auto& block = *current_block_;
        if (block.known_code_ids < end)
        {
            assign_code_ids(block, end);
        }

        const auto count = end - position.instructions;
        count_event(position.step + 1);
        chunk_event_count_ += count - 1;
        header_.event_count += count - 1;
        position.instructions = end;
        position.step += count;
        position.ip = block.addresses[end - 1];
        last_event_step_ = position.step;
    }

    void recorder::enter_block(log_record& record, const uint32_t counted)
    {
        count_instructions(record.count);
        current_block_ = executed_block_of(*reinterpret_cast<const logged_block*>(static_cast<uintptr_t>(record.address)));
        log_position_.block = current_block_;
        log_position_.instructions = counted;
        // The block of the backend may be gone when a worker reads the record.
        record.address = reinterpret_cast<uintptr_t>(current_block_);
    }

    executed_block* recorder::executed_block_of(const logged_block& block)
    {
        auto& tag = block.tags[0];
        if (tag)
        {
            return reinterpret_cast<executed_block*>(static_cast<uintptr_t>(tag));
        }

        executed_block added{};
        added.addresses.assign(block.addresses, block.addresses + block.count);
        added.sizes.assign(block.sizes, block.sizes + block.count);
        added.bytes.assign(block.bytes, block.bytes + std::accumulate(added.sizes.begin(), added.sizes.end(), size_t{}));
        added.code_ids.resize(block.count);
        if (!added.sizes.back())
        {
            const auto address = added.addresses.back();
            const auto size = decoded_size(emu_, address);
            added.sizes.back() = static_cast<uint8_t>(size);
            const auto offset = added.bytes.size();
            added.bytes.resize(offset + size);
            if (!emu_.emu().try_read_memory(address, added.bytes.data() + offset, size))
            {
                throw std::runtime_error("Cannot read executed instruction bytes");
            }
        }

        // Code that the backend translates again, such as code that is written repeatedly, must not take new memory.
        auto& known_blocks = executed_blocks_at_[added.addresses.front()];
        const auto known = std::ranges::find_if(known_blocks, [&](const executed_block* known_block) {
            return known_block->addresses == added.addresses && known_block->sizes == added.sizes && known_block->bytes == added.bytes;
        });
        auto* const result = known != known_blocks.end() ? *known : &executed_blocks_.emplace_back(std::move(added));
        if (known == known_blocks.end())
        {
            known_blocks.push_back(result);
        }
        tag = reinterpret_cast<uintptr_t>(result);
        return result;
    }

    void recorder::assign_code_ids(executed_block& block, const uint32_t end)
    {
        auto offset = std::accumulate(block.sizes.begin(), block.sizes.begin() + static_cast<ptrdiff_t>(block.known_code_ids), size_t{});
        for (auto& index = block.known_code_ids; index < end; ++index)
        {
            access_event event{.address = block.addresses[index], .size = block.sizes[index], .kind = access_kind::execute};
            memcpy(event.payload.data(), block.bytes.data() + offset, static_cast<size_t>(event.size));
            offset += static_cast<size_t>(event.size);
            block.code_ids[index] = code_.id_of(event);
        }
    }

    void recorder::note_written_pages(const uint64_t address, const uint64_t size)
    {
        if (!page_checkpoints_)
        {
            return;
        }
        const auto last = last_byte(address, size) / page_size;
        for (auto page = address / page_size; page <= last; ++page)
        {
            auto& recent = recent_written_pages_[static_cast<size_t>(page % recent_written_pages_.size())];
            if (recent == page)
            {
                continue;
            }
            recent = page;
            if (!written_page_index_.find(page))
            {
                written_page_index_.set(page, 0);
                written_pages_.push_back(page);
            }
        }
    }

    void recorder::take_written_pages()
    {
        auto pages = emu_.emu().take_written_pages();
        for (auto& page : pages)
        {
            note_written_pages(page, page_size);
            page /= page_size;
        }
        pages.insert(pages.end(), write_fault_pages_.begin(), write_fault_pages_.end());
        write_fault_pages_.clear();
        if (!checkpoints_.empty())
        {
            std::ranges::sort(pages);
            pages.erase(std::ranges::unique(pages).begin(), pages.end());
            interval_written_pages_.push_back(std::move(pages));
        }
    }

    size_t recorder::begin_written_pages()
    {
        written_page_index_.clear();
        recent_written_pages_.fill(no_recent_page);
        return written_pages_.size();
    }

    size_t recorder::chunk_workers()
    {
        return std::clamp<size_t>(std::thread::hardware_concurrency() / 2, 2, 16);
    }

    void recorder::flush_chunk()
    {
        if (!chunk_event_count_)
        {
            chunk_begin_ = counted_;
            chunk_position_ = log_position_;
            return;
        }
        // The chunk's large accesses are the tail of the open bulk block, copied because the block keeps growing.
        chunk_bulk_bytes bulk{.block = open_bulk_block(), .offset = chunk_bulk_start_};
        if (current_bulk_->size() > chunk_bulk_start_)
        {
            bulk.bytes = std::make_shared<const std::vector<std::byte>>(current_bulk_->begin() + static_cast<ptrdiff_t>(chunk_bulk_start_),
                                                                        current_bulk_->end());
        }
        chunk_bulk_start_ = current_bulk_->size();

        const auto index = static_cast<uint32_t>(chunks_.size());
        chunks_.push_back({.first_event = header_.event_count - chunk_event_count_,
                           .event_count = chunk_event_count_,
                           .first_step = chunk_first_step_,
                           .last_step = last_event_step_});
        auto pages = std::make_shared<std::vector<page_entry>>();
        chunk_pages_.push_back(pages);
        logged_chunk chunk{.records = std::span(chunk_begin_, counted_),
                           .begin = chunk_position_,
                           .end_instructions = log_position_.instructions,
                           .bulk = std::move(bulk),
                           .recorded_bulk = segment_ ? segment_->recorded_bulk : chunk_bulk_bytes{},
                           .index = index};
        chunk_compressor_.submit_job(index, [memory = event_memory_, chunk = std::move(chunk), pages = std::move(pages)] {
            return utils::compression::zstd::compress(encode_logged_chunk(chunk, *pages), chunk_compression_level, 0);
        });
        chunk_begin_ = counted_;
        chunk_position_ = log_position_;
        chunk_event_count_ = 0;
        write_compressed(false);
    }

    void recorder::close_bulk_block()
    {
        if (!current_bulk_->empty())
        {
            bulk_compressor_.submit(bulk_table_.size(), current_bulk_);
        }
        bulk_table_.push_back({});
        recent_bulk_.push_back(std::move(current_bulk_));
        if (recent_bulk_.size() > bulk_reference_span)
        {
            recent_bulk_.pop_front();
        }
        current_bulk_ = std::make_shared<std::vector<std::byte>>();
        chunk_bulk_start_ = 0;
        write_compressed(false);
    }

    void recorder::write_compressed(const bool wait)
    {
        for (const auto& [index, compressed] : chunk_compressor_.take_finished(wait))
        {
            if (compressed.empty())
            {
                throw std::runtime_error("Cannot compress TTD event chunk");
            }
            auto& entry = chunks_.at(static_cast<size_t>(index));
            entry.offset = append_to_file(compressed);
            entry.size = compressed.size();
        }
        for (const auto& [index, compressed] : bulk_compressor_.take_finished(wait))
        {
            if (compressed.empty())
            {
                throw std::runtime_error("Cannot compress TTD bulk data");
            }
            bulk_table_.at(static_cast<size_t>(index)) = {.offset = append_to_file(compressed), .size = compressed.size()};
        }
        for (const auto& [index, compressed] : checkpoint_compressor_.take_finished(wait))
        {
            if (compressed.empty())
            {
                throw std::runtime_error("Cannot compress TTD checkpoint");
            }
            auto& entry = checkpoints_.at(static_cast<size_t>(index));
            entry.offset = append_to_file(compressed);
            entry.size = compressed.size();
        }
        for (const auto& [index, compressed] : register_compressor_.take_finished(wait))
        {
            if (compressed.empty())
            {
                throw std::runtime_error("Cannot compress TTD register snapshot");
            }
            auto& entry = register_snapshots_.at(static_cast<size_t>(index));
            entry.offset = append_to_file(compressed);
            entry.size = compressed.size();
        }
    }

    namespace
    {
        // Checkpoint i is based on i - p, where p is the largest power of checkpoints_per_level dividing i (at most
        // checkpoints_per_level^(levels - 1)), so restoring any checkpoint applies fewer than checkpoints_per_level
        // deltas per level. Returns the exponent and p.
        std::pair<size_t, uint64_t> checkpoint_level(const uint64_t index, const size_t per_level, const size_t levels)
        {
            size_t level = 0;
            uint64_t distance = 1;
            while (level + 1 < levels && index % (distance * per_level) == 0)
            {
                ++level;
                distance *= per_level;
            }
            return {level, distance};
        }
    }

    recorder::page_checkpoint_base recorder::current_page_base(windows_emulator::state_layout& layout,
                                                               const std::function<void()>& capture_memory)
    {
        utils::buffer_serializer serializer{};
        emu_.serialize_without_memory_contents(serializer, layout, capture_memory);
        return {.objects = std::make_shared<const std::vector<std::byte>>(serializer.move_buffer()),
                .written_pages = begin_written_pages(),
                .mapping_changes = mapping_changes_.size()};
    }

    std::vector<uint64_t> recorder::changed_pages(const page_checkpoint_base& base) const
    {
        std::vector<uint64_t> written{};
        for (const auto page : std::span(written_pages_).subspan(base.written_pages))
        {
            written.push_back(page * page_size);
        }
        std::ranges::sort(written);
        written.erase(std::ranges::unique(written).begin(), written.end());

        // Sorted, disjoint [begin, end) ranges of whole pages.
        std::vector<std::pair<uint64_t, uint64_t>> remapped{};
        for (const auto& change : std::span(mapping_changes_).subspan(base.mapping_changes))
        {
            remapped.emplace_back(change.address & ~(page_size - 1), (change.address + change.size + page_size - 1) & ~(page_size - 1));
        }
        std::ranges::sort(remapped);
        std::vector<std::pair<uint64_t, uint64_t>> merged{};
        for (const auto& range : remapped)
        {
            if (!merged.empty() && range.first <= merged.back().second)
            {
                merged.back().second = std::max(merged.back().second, range.second);
            }
            else
            {
                merged.push_back(range);
            }
        }

        std::vector<uint64_t> pages{};
        std::vector<uint64_t> remapped_pages{};
        for (const auto& reserved : emu_.memory.get_reserved_regions() | std::views::values)
        {
            if (reserved.kind == memory_region_kind::mmio)
            {
                continue;
            }
            for (const auto& [address, committed] : reserved.committed_regions)
            {
                const auto end = address + committed.length;
                remapped_pages.clear();
                for (auto range = std::ranges::upper_bound(merged, address, {}, &std::pair<uint64_t, uint64_t>::second);
                     range != merged.end() && range->first < end; ++range)
                {
                    for (auto page = std::max(range->first, address); page < std::min(range->second, end); page += page_size)
                    {
                        remapped_pages.push_back(page);
                    }
                }
                const auto first_written = std::ranges::lower_bound(written, address);
                const auto last_written = std::lower_bound(first_written, written.end(), end);
                std::set_union(remapped_pages.begin(), remapped_pages.end(), first_written, last_written, std::back_inserter(pages));
            }
        }
        return pages;
    }

    void recorder::write_page_checkpoint(const uint64_t step)
    {
        const auto index = static_cast<uint64_t>(checkpoints_.size());
        const auto [level, distance] = checkpoint_level(index, checkpoints_per_level, checkpoint_levels);
        auto pages = changed_pages(page_bases_[level]);
        std::vector<std::byte> contents(pages.size() * page_size);
        windows_emulator::state_layout layout{};
        auto current = current_page_base(layout, [&] {
            for (size_t i = 0; i < pages.size(); ++i)
            {
                emu_.memory.read_memory(pages[i], contents.data() + (i * page_size), page_size);
            }
        });
        checkpoint_memory_offsets_.push_back(layout.memory);
        checkpoint_section_sizes_.push_back(current.objects->size() - layout.section_views);

        std::vector<bulk_block> between{};
        if (distance <= bulk_reference_span)
        {
            between.assign(recent_bulk_.end() - static_cast<ptrdiff_t>(distance), recent_bulk_.end());
        }
        checkpoints_.push_back({.step = step, .base = index - distance});
        page_checkpoint_indices_.push_back(index);
        checkpoint_compressor_.submit_job(index, [objects = current.objects, base = page_bases_[level].objects, pages = std::move(pages),
                                                  contents = std::move(contents), between = std::move(between)] {
            std::vector<std::byte> reference{};
            for (const auto& block : between)
            {
                reference.insert(reference.end(), block->begin(), block->end());
            }
            return encode_page_checkpoint(*objects, pages, contents, *base, reference, checkpoint_compression_level, 0);
        });
        std::fill_n(page_bases_.begin(), level + 1, current);
        write_compressed(false);
    }

    void recorder::write_checkpoint(const uint64_t step)
    {
        checkpoint_state_boundaries_.push_back({.event_number = event_count(),
                                                .mapping_change_count = mapping_changes_.size(),
                                                .memory_region_count = memory_regions_.regions.size()});
        windows_replay_inputs_.checkpoints.push_back(
            {.external_state_count = external_states_.entries.size(), .thread_id_count = windows_replay_inputs_.thread_ids.size()});
        if (segment_)
        {
            checkpoints_.push_back({.step = step});
            return;
        }
        if (light_)
        {
            take_written_pages();
        }
        if (page_checkpoints_ && !checkpoints_.empty())
        {
            write_page_checkpoint(step);
            return;
        }

        // A little headroom over the previous state covers ordinary growth without a reallocation.
        const auto expected_size = base_states_.empty() ? 0 : base_states_.front()->size() + base_states_.front()->size() / 16;
        std::vector<std::byte> storage{};
        {
            const std::lock_guard lock{state_pool_->mutex};
            if (!state_pool_->free.empty())
            {
                storage = std::move(state_pool_->free.back());
                state_pool_->free.pop_back();
            }
        }
        // A released state returns its allocation to the pool, which keeps a couple.
        constexpr size_t kept_allocations = 2;
        windows_emulator::state_layout layout{};
        auto owned =
            std::make_unique<std::vector<std::byte>>(snapshot::create_emulator_state(emu_, expected_size, std::move(storage), layout));
        std::optional<page_checkpoint_base> initial_page_base{};
        if (page_checkpoints_)
        {
            const auto [contents_begin, contents_end] = layout.memory_contents;
            if (contents_begin > contents_end || contents_end > owned->size())
            {
                throw std::runtime_error("Initial TTD checkpoint memory range is invalid");
            }
            auto objects = std::make_shared<std::vector<std::byte>>();
            objects->reserve(owned->size() - (contents_end - contents_begin));
            objects->insert(objects->end(), owned->begin(), owned->begin() + static_cast<ptrdiff_t>(contents_begin));
            objects->insert(objects->end(), owned->begin() + static_cast<ptrdiff_t>(contents_end), owned->end());
            initial_page_base = {
                .objects = std::move(objects), .written_pages = begin_written_pages(), .mapping_changes = mapping_changes_.size()};
        }
        checkpoint_memory_offsets_.push_back(layout.memory);
        checkpoint_section_sizes_.push_back(owned->size() - layout.section_views);
        const std::shared_ptr<const std::vector<std::byte>> state(owned.release(), [pool = state_pool_](std::vector<std::byte>* released) {
            const std::unique_ptr<std::vector<std::byte>> freed(released);
            const std::lock_guard lock{pool->mutex};
            if (pool->free.size() < kept_allocations)
            {
                pool->free.push_back(std::move(*freed));
            }
        });
        const auto index = static_cast<uint64_t>(checkpoints_.size());
        if (!index)
        {
            checkpoints_.push_back({.step = step});
            checkpoint_compressor_.submit_job(
                index, [state] { return utils::compression::zstd::compress(*state, checkpoint_compression_level, 0); });
            if (page_checkpoints_)
            {
                if (!initial_page_base)
                {
                    throw std::runtime_error("Initial TTD page checkpoint state is missing");
                }
                page_bases_.assign(checkpoint_levels, *initial_page_base);
            }
            else
            {
                base_states_.assign(checkpoint_levels, state);
            }
            write_compressed(false);
            return;
        }

        const auto [level, distance] = checkpoint_level(index, checkpoints_per_level, checkpoint_levels);
        std::vector<bulk_block> between{};
        if (distance <= bulk_reference_span)
        {
            between.assign(recent_bulk_.end() - static_cast<ptrdiff_t>(distance), recent_bulk_.end());
        }
        checkpoints_.push_back({.step = step, .base = index - distance});
        checkpoint_compressor_.submit_job(index, [state, base = base_states_[level], between = std::move(between)] {
            const auto extended = extended_reference(*base, between);
            return utils::compression::zstd::compress_with_reference(*state, extended.empty() ? std::span(*base) : std::span(extended));
        });
        std::fill_n(base_states_.begin(), level + 1, state);
        write_compressed(false);
    }

    void recorder::close_interval(const uint64_t step)
    {
        count_events();
        flush_chunk();
        close_bulk_block();
        write_checkpoint(step);
    }

    uint64_t recorder::append_to_file(const std::span<const std::byte> bytes)
    {
        const auto offset = static_cast<uint64_t>(file_.tellp());
        file_.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        if (!file_)
        {
            throw std::runtime_error("TTD trace write failed");
        }
        return offset;
    }

    void recorder::checkpoint()
    {
        emu_.synchronize([this] {
            if (finished_)
            {
                throw std::runtime_error("Cannot checkpoint a finished TTD trace");
            }
            const auto step = emu_.get_executed_instructions();
            if (step <= checkpoints_.back().step)
            {
                throw std::runtime_error("TTD checkpoints must have increasing instruction positions");
            }
            close_interval(step);
        });
    }

    void recorder::add_network_event(native_network_record event)
    {
        event.step = emu_.get_executed_instructions();
        if (!network_events_.events.empty() && event.step < network_events_.events.back().step)
        {
            throw std::runtime_error("TTD network event position moved backwards");
        }
        network_events_.events.push_back(std::move(event));
    }

    void recorder::set_manifest(std::string key, std::string value)
    {
        std::erase_if(manifest_, [&](const auto& entry) { return entry.first == key; });
        manifest_.emplace_back(std::move(key), std::move(value));
    }

    void recorder::finish()
    {
        if (finished_)
        {
            return;
        }
        emu_.synchronize([this] {
            emu_.cancel_before_next_instruction();
            if (checkpoints_.empty())
            {
                write_checkpoint(emu_.get_executed_instructions());
            }
            else if (const auto step = emu_.get_executed_instructions(); light_ && step > checkpoints_.back().step)
            {
                close_interval(step);
            }
            finished_ = true;
        });
        if (network_recording_.tap)
        {
            network_recording_.tap->stop_recording();
            network_recording_.tap.reset();
        }
        process_recording_.stop();
        syscall_enter_.reset();
        syscall_exit_.reset();
        module_load_.reset();
        module_unload_.reset();
        // Names given after a thread's last switch.
        for (const auto& thread : emu_.process.threads | std::views::values)
        {
            if (threads_.names.contains(thread.id))
            {
                threads_.names[thread.id] = u16_to_u8(thread.name);
            }
        }
        if (logs_execution_)
        {
            count_events();
            host_log_ = *log_;
            log_ = &host_log_;
            logs_execution_ = false;
            emu_.stop_execution_log();
        }
        if (light_)
        {
            emu_.stop_execution_log();
            emu_.emu().track_written_pages(false);
            write_fault_callback_.reset();
        }
        write_hook_.remove();
        read_hook_.remove();
        execute_hook_.remove();
        instruction_callback_.reset();
        host_write_hook_.remove();
        block_hook_.remove();
        emu_.memory.set_mapping_change_callback({});
        region_callback_.reset();
        emu_.process.section_views.set_view_change_callback({});
        emu_.set_external_state_change_callback({});
        emu_.set_external_memory_write_callback({});
        emu_.process.set_thread_id_observer({});
        if (ui_)
        {
            ui_->stop();
        }
        // The registers at the end, where no further instruction takes a snapshot.
        if (snapshots_registers_ && (register_snapshots_.empty() || register_snapshots_.back().step < emu_.get_executed_instructions()))
        {
            snapshot_registers(emu_.get_executed_instructions());
        }
        flush_chunk();
        close_bulk_block();
        write_compressed(true);
        register_base_.reset();
        base_states_.clear();
        page_bases_.clear();
        recent_bulk_.clear();
        header_.instruction_count = emu_.get_executed_instructions();
        const auto page_blocks = write_page_index();
        if (segment_)
        {
            finish_segment(page_blocks);
            return;
        }
        // Everything this emulator read of its hives since it was created, which covers what a replay from any
        // checkpoint reads, even where this run found the data cached.
        std::vector<recorded_hive_file> hive_files{};
        for (auto& [name, hive] : emu_.registry.read_hives())
        {
            auto& file = hive_files.emplace_back(recorded_hive_file{.name = name, .size = hive.size});
            for (auto& [offset, bytes] : hive.contents)
            {
                file.ranges.emplace_back(offset, std::move(bytes));
            }
        }

        const auto encode = [](auto encoder) { return utils::background_task(std::move(encoder)); };
        auto code_task =
            encode([this] { return utils::compression::zstd::compress(bytes_of(code_.entries()), code_table_compression_level); });
        auto syscalls_task = encode([this] { return encode_syscalls(syscalls_); });
        auto syscall_registers_task = encode([this] { return encode_syscall_registers(syscalls_.entries, syscalls_.registers); });
        auto modules_task = encode([this] { return encode_modules(modules_); });
        auto exports_task = encode([this] { return encode_exports(modules_); });
        auto forwarders_task = encode([this] { return encode_export_forwarders(modules_); });
        auto snapshots_task = encode([this] { return encode_register_snapshots(register_snapshots_); });
        auto regions_task = encode([this] { return encode_memory_regions(memory_regions_); });
        auto hives_task = encode([&hive_files] { return encode_registry_hives(hive_files); });
        auto network_task = encode([this] { return encode_network_inputs(network_inputs_); });
        auto external_states_task = encode([this] { return encode_external_states(external_states_); });

        const auto manifest = encode_manifest(manifest_);
        const auto threads = encode_threads(threads_);
        const auto mappings = encode_mapping_changes(mapping_changes_);
        const auto machines = encode_module_machines(modules_);
        const auto stacks = encode_thread_stacks(thread_stacks_);
        const auto section_views = encode_section_views(section_views_);
        const auto memory_offsets = encode_checkpoint_memory_offsets(checkpoint_memory_offsets_);
        const auto page_checkpoints = encode_page_checkpoint_indices(page_checkpoint_indices_);
        const auto written_pages = encode_written_pages(interval_written_pages_);
        const auto section_sizes = encode_checkpoint_memory_offsets(checkpoint_section_sizes_);
        const auto network_events = encode_native_network_records(network_events_);
        const auto external_writes = encode_external_write_events(external_write_events_);
        const auto windows_inputs = encode_windows_replay_inputs(windows_replay_inputs_);
        const auto processes = encode_process_inputs(process_inputs_);

        const auto code = code_task.get();
        if (code.empty())
        {
            throw std::runtime_error("Cannot compress TTD code table");
        }
        const auto syscalls = syscalls_task.get();
        const auto syscall_registers = syscall_registers_task.get();
        const auto modules = modules_task.get();
        const auto exports = exports_task.get();
        const auto forwarders = forwarders_task.get();
        const auto snapshots = snapshots_task.get();
        const auto regions = regions_task.get();
        const auto hives = hives_task.get();
        const auto network = network_task.get();
        const auto external_states = external_states_task.get();
        hive_files.clear();
        network_inputs_ = {};
        network_events_ = {};
        std::vector sections{
            section_entry{.type = section_type::chunk_table, .offset = append_to_file(bytes_of(chunks_)), .size = chunks_.size()},
            section_entry{
                .type = section_type::checkpoint_table, .offset = append_to_file(bytes_of(checkpoints_)), .size = checkpoints_.size()},
            section_entry{.type = section_type::checkpoint_state_boundaries,
                          .offset = append_to_file(bytes_of(checkpoint_state_boundaries_)),
                          .size = checkpoint_state_boundaries_.size()},
            section_entry{.type = section_type::page_index, .offset = append_to_file(bytes_of(page_blocks)), .size = page_blocks.size()},
            section_entry{.type = section_type::code_table, .offset = append_to_file(code), .size = code.size()},
            section_entry{.type = section_type::bulk_table, .offset = append_to_file(bytes_of(bulk_table_)), .size = bulk_table_.size()},
            section_entry{.type = section_type::manifest, .offset = append_to_file(manifest), .size = manifest.size()},
            section_entry{.type = section_type::ui_inputs, .offset = append_to_file(bytes_of(ui_inputs_)), .size = ui_inputs_.size()},
            section_entry{.type = section_type::syscalls, .offset = append_to_file(syscalls), .size = syscalls.size()},
            section_entry{.type = section_type::modules, .offset = append_to_file(modules), .size = modules.size()},
            section_entry{.type = section_type::threads, .offset = append_to_file(threads), .size = threads.size()},
            section_entry{.type = section_type::exports, .offset = append_to_file(exports), .size = exports.size()},
            section_entry{.type = section_type::export_forwarders, .offset = append_to_file(forwarders), .size = forwarders.size()},
            section_entry{.type = section_type::register_snapshots, .offset = append_to_file(snapshots), .size = snapshots.size()},
            section_entry{.type = section_type::mapping_changes, .offset = append_to_file(mappings), .size = mappings.size()},
            section_entry{.type = section_type::module_machines, .offset = append_to_file(machines), .size = machines.size()},
            section_entry{.type = section_type::thread_stacks, .offset = append_to_file(stacks), .size = stacks.size()},
            section_entry{.type = section_type::memory_regions, .offset = append_to_file(regions), .size = regions.size()},
            section_entry{.type = section_type::section_views, .offset = append_to_file(section_views), .size = section_views.size()},
            section_entry{.type = section_type::checkpoint_memory, .offset = append_to_file(memory_offsets), .size = memory_offsets.size()},
            section_entry{.type = section_type::registry_hives, .offset = append_to_file(hives), .size = hives.size()},
            section_entry{.type = section_type::network_inputs, .offset = append_to_file(network), .size = network.size()},
            section_entry{
                .type = section_type::native_network_events, .offset = append_to_file(network_events), .size = network_events.size()},
            section_entry{
                .type = section_type::page_checkpoints, .offset = append_to_file(page_checkpoints), .size = page_checkpoints.size()},
            section_entry{
                .type = section_type::syscall_registers, .offset = append_to_file(syscall_registers), .size = syscall_registers.size()},
            section_entry{.type = section_type::external_states, .offset = append_to_file(external_states), .size = external_states.size()},
            section_entry{
                .type = section_type::external_write_events, .offset = append_to_file(external_writes), .size = external_writes.size()},
            section_entry{
                .type = section_type::windows_replay_inputs, .offset = append_to_file(windows_inputs), .size = windows_inputs.size()},
            section_entry{.type = section_type::process_inputs, .offset = append_to_file(processes), .size = processes.size()},
        };
        if (light_)
        {
            sections.push_back(
                {.type = section_type::written_pages, .offset = append_to_file(written_pages), .size = written_pages.size()});
            sections.push_back(
                {.type = section_type::checkpoint_section_memory, .offset = append_to_file(section_sizes), .size = section_sizes.size()});
        }
        write_sections(sections);
    }

    std::vector<page_block> recorder::write_page_index()
    {
        for (auto& pages : chunk_pages_)
        {
            pages_.insert(pages_.end(), pages->begin(), pages->end());
            pages.reset();
        }
        std::ranges::sort(
            pages_, [](const page_entry& a, const page_entry& b) { return a.page < b.page || (a.page == b.page && a.chunk < b.chunk); });
        std::vector<page_block> page_blocks{};
        for (size_t first = 0; first < pages_.size(); first += page_block_entries)
        {
            const auto entries = std::span(pages_).subspan(first, std::min<size_t>(page_block_entries, pages_.size() - first));
            const auto encoded = encode_page_block(entries);
            page_blocks.push_back({.first_page = entries.front().page,
                                   .entry_count = entries.size(),
                                   .offset = append_to_file(encoded),
                                   .size = encoded.size()});
        }
        pages_ = {};
        return page_blocks;
    }

    void recorder::finish_segment(const std::span<const page_block> page_blocks)
    {
        const auto code = utils::compression::zstd::compress(bytes_of(code_.entries()), code_table_compression_level, 0);
        if (code.empty())
        {
            throw std::runtime_error("Cannot compress TTD code table");
        }
        const auto tables = [this](const section_type type, const auto& entries) {
            return section_entry{.type = type, .offset = append_to_file(std::as_bytes(std::span(entries))), .size = entries.size()};
        };
        write_sections(std::array{
            tables(section_type::chunk_table, chunks_),
            tables(section_type::page_index, page_blocks),
            tables(section_type::bulk_table, bulk_table_),
            tables(section_type::checkpoint_state_boundaries, checkpoint_state_boundaries_),
            tables(section_type::code_table, code),
            tables(section_type::register_snapshots, encode_register_snapshots(register_snapshots_)),
            tables(section_type::syscalls, encode_syscalls(syscalls_)),
            tables(section_type::mapping_changes, encode_mapping_changes(mapping_changes_)),
            tables(section_type::memory_regions, encode_memory_regions(memory_regions_)),
            tables(section_type::threads, encode_threads(threads_)),
            tables(section_type::thread_stacks, encode_thread_stacks(thread_stacks_)),
            tables(section_type::section_views, encode_section_views(section_views_)),
            tables(section_type::modules, encode_modules(modules_)),
        });
    }

    void recorder::write_sections(const std::span<const section_entry> sections)
    {
        header_.section_count = sections.size();
        header_.section_table_offset = append_to_file(std::as_bytes(sections));
        file_.seekp(0);
        write_object(file_, header_);
        file_.flush();
        if (!file_)
        {
            throw std::runtime_error("Cannot finalize TTD trace");
        }
    }

    namespace
    {
        // The recorded emulator's virtual time when its trace ended, where the manifest has it.
        std::optional<uint64_t> recorded_end_ticks(const trace& recorded)
        {
            const auto ticks = [&](const std::string_view key) -> std::optional<uint64_t> {
                const auto text = recorded.manifest_value(key);
                uint64_t value{};
                if (!text || std::from_chars(text->data(), text->data() + text->size(), value).ec != std::errc{})
                {
                    return std::nullopt;
                }
                return value;
            };
            const auto end = ticks("virtual_clock_end_ticks");
            // Both count from the start of the process tree, but a trace's emulator starts at zero.
            const auto origin = ticks("virtual_clock_start_ticks").value_or(0);
            return end && *end >= origin ? std::optional{*end - origin} : std::nullopt;
        }
    }

    replay_verifier::replay_verifier(windows_emulator& emu, trace& recorded, const uint64_t from_step, const bool strict,
                                     const recorded_files* files)
        : emu_(emu),
          trace_(recorded),
          first_number_(recorded.first_event_after_state(from_step)),
          reader_(recorded, first_number_),
          access_mask_(recorded.access_mask()),
          strict_(strict),
          files_(files),
          earlier_file_uses_(files ? files->uses() : 0)
    {
        caches_code_ =
            recorded.has_mapping_changes() && recorded.has_instruction_bytes() && (access_mask_ & code_change_kinds) == code_change_kinds;
        const auto changes = recorded.mapping_changes();
        const auto& regions = recorded.memory_regions().regions;
        if (const auto boundary = recorded.checkpoint_boundary(from_step))
        {
            pending_mapping_changes_ = changes.subspan(static_cast<size_t>(boundary->mapping_change_count));
            pending_memory_regions_ = std::span(regions).subspan(static_cast<size_t>(boundary->memory_region_count));
        }
        else
        {
            pending_mapping_changes_ = changes.subspan(
                static_cast<size_t>(std::ranges::upper_bound(changes, first_number_, {}, &mapping_change::event_number) - changes.begin()));
            pending_memory_regions_ = std::span(regions).subspan(
                static_cast<size_t>(std::ranges::upper_bound(regions, from_step, {}, &memory_region::step) - regions.begin()));
        }

        const auto external_states = std::span(recorded.recorded_external_states().entries);
        if (const auto boundary = recorded.checkpoint_windows_input_boundary(from_step))
        {
            pending_external_states_ = external_states.subspan(static_cast<size_t>(boundary->external_state_count));
            next_thread_id_input_ = static_cast<size_t>(boundary->thread_id_count);
        }
        else
        {
            const auto first_external =
                recorded.recorded_windows_inputs()
                    ? std::ranges::upper_bound(external_states, std::pair(from_step, first_number_), {},
                                               [](const external_state_entry& entry) { return std::pair(entry.step, entry.event_number); })
                    : std::ranges::lower_bound(external_states, std::pair(from_step, first_number_), {},
                                               [](const external_state_entry& entry) { return std::pair(entry.step, entry.event_number); });
            pending_external_states_ = external_states.subspan(static_cast<size_t>(first_external - external_states.begin()));
            if (const auto& inputs = recorded.recorded_windows_inputs())
            {
                const auto first_thread =
                    std::ranges::upper_bound(inputs->thread_ids, std::pair(from_step, first_number_), {},
                                             [](const thread_id_input& input) { return std::pair(input.step, input.event_number); });
                next_thread_id_input_ = static_cast<size_t>(first_thread - inputs->thread_ids.begin());
            }
        }
        // A replay whose threads all wait for something the trace does not hold, such as an event shared with a child,
        // would idle forever. One that waits where the recording ended stops at the same time.
        if (const auto end = recorded_end_ticks(recorded))
        {
            time_limit_ = *end;
            emu_.set_virtual_time_limit(time_limit_);
        }
        auto& cpu = emu_.emu();
        // verify() then takes the instruction pointer from the execute events instead of the CPU.
        const auto tracks_instructions = (access_mask_ & static_cast<uint64_t>(access_kind::execute)) != 0;
        if (access_mask_ & static_cast<uint64_t>(access_kind::write))
        {
            auto* hook =
                cpu.hook_memory_write_data(0, UINT64_MAX, [this](cpu_interface&, uint64_t address, std::span<const std::byte> data) {
                    verify(access_kind::write, address, data.size(), data);
                });
            write_hook_ = scoped_hook(cpu, hook);
            if (tracks_instructions)
            {
                cpu.hook_reads_no_cpu_state(hook);
            }
        }
        if (access_mask_ & static_cast<uint64_t>(access_kind::read))
        {
            auto* hook =
                cpu.hook_memory_read_data(0, UINT64_MAX, [this](cpu_interface&, uint64_t address, std::span<const std::byte> data) {
                    verify(access_kind::read, address, data.size(), data);
                });
            read_hook_ = scoped_hook(cpu, hook);
            if (tracks_instructions)
            {
                cpu.hook_reads_no_cpu_state(hook);
            }
        }
        // As in the recorder, also without execute events.
        const auto verify_execute = [this](const uint64_t address, const size_t size) {
            const auto length = executed_size(emu_, address, size);
            verified_instruction_.reset();
            if (access_mask_ & static_cast<uint64_t>(access_kind::execute))
            {
                verify(access_kind::execute, address, length);
            }
            if (!error_ && !recorder_)
            {
                const auto instruction = verified_instruction_ ? *verified_instruction_ : instruction_bytes(address, length);
                run_random_instruction(emu_, address, std::span(instruction).first(std::min(length, instruction.size())));
            }
        };
        // As in the recorder: with instruction precision, the emulator's own per-instruction callback.
        if (emu_.uses_instruction_precision())
        {
            instruction_callback_ = instruction_callback(emu_.callbacks.on_instruction_executed, verify_execute);
        }
        else
        {
            execute_hook_ = scoped_hook(
                cpu, cpu.hook_memory_execution_metadata(
                         [verify_execute](cpu_interface&, const uint64_t address, const size_t size) { verify_execute(address, size); }));
        }
        if (access_mask_ & static_cast<uint64_t>(access_kind::host_write))
        {
            host_write_hook_ =
                scoped_hook(cpu, cpu.hook_host_memory_write([this](cpu_interface&, uint64_t address, std::span<const std::byte> data) {
                    verify(access_kind::host_write, address, data.size(), data);
                }));
        }
        emu_.set_between_instructions_callback([this](const bool run_ends) {
            if (!strict_)
            {
                apply_external_inputs_at_boundary(run_ends);
            }
        });
        region_callback_ = region_callback(emu_.memory.on_region_change,
                                           [this](const uint64_t address, const uint64_t size) { match_memory_regions(address, size); });
        if (recorded.recorded_windows_inputs())
        {
            emu_.process.set_thread_id_input_callback([this] { return replay_thread_id(); });
        }
        if (!recorded.has_syscalls())
        {
            return;
        }
        const auto syscalls = recorded.syscalls();
        const auto first = std::ranges::upper_bound(syscalls, from_step, {}, &syscall_entry::step);
        syscalls_ = syscalls.subspan(static_cast<size_t>(first - syscalls.begin()));
        if (access_mask_ & static_cast<uint64_t>(access_kind::host_write))
        {
            host_write_before_hook_ = scoped_hook(cpu, cpu.hook_host_memory_write_before([this](cpu_interface&, const uint64_t address,
                                                                                                const std::span<const std::byte> data) {
                if (!in_syscall_ || substituting_ || error_)
                {
                    return;
                }
                previous_bytes_.resize(data.size());
                if (!emu_.emu().try_read_memory(address, previous_bytes_.data(), previous_bytes_.size()))
                {
                    previous_bytes_.clear();
                }
            }));
        }
        syscall_enter_ = syscall_callback(emu_.callbacks.on_syscall_enter, [this](const uint32_t id) { enter_syscall(id); });
        syscall_exit_ = syscall_callback(emu_.callbacks.on_syscall_exit, [this](uint32_t) { exit_syscall(); });
    }

    void replay_verifier::share_with(recorder& replay_recorder)
    {
        recorder_ = &replay_recorder;
        if (!(access_mask_ & static_cast<uint64_t>(access_kind::execute)))
        {
            instruction_callback_.reset();
            execute_hook_.remove();
        }
    }

    void replay_verifier::report_host_write(const access_event& event, const std::span<const std::byte> data) const
    {
        if (recorder_ && event.kind == access_kind::host_write)
        {
            recorder_->append_host_write(event, data);
        }
    }

    replay_verifier::~replay_verifier()
    {
        emu_.set_virtual_time_limit(0);
        emu_.set_between_instructions_callback({});
        emu_.process.set_thread_id_input_callback({});
    }

    uint64_t replay_verifier::substituted_inputs() const
    {
        return substituted_inputs_ + (files_ ? files_->uses() - earlier_file_uses_ : 0);
    }

    void replay_verifier::diverge(const std::string& message)
    {
        error_ = message;
        emu_.stop();
    }

    uint32_t replay_verifier::replay_thread_id()
    {
        const auto& inputs = trace_.recorded_windows_inputs();
        if (!inputs || next_thread_id_input_ >= inputs->thread_ids.size())
        {
            diverge("TTD replay requested an unrecorded thread ID");
            return 0;
        }
        const auto& input = inputs->thread_ids[next_thread_id_input_];
        const auto step = emu_.get_executed_instructions();
        const auto event = next_event_number();
        if (input.step != step || input.event_number != event)
        {
            std::ostringstream message;
            message << "TTD replay requested thread ID at step " << std::hex << step << " after event " << std::dec << event
                    << ", recorded at step " << std::hex << input.step << " after event " << std::dec << input.event_number;
            diverge(message.str());
            return 0;
        }
        ++next_thread_id_input_;
        ++substituted_inputs_;
        return input.id;
    }

    std::string replay_verifier::syscall_description(const syscall_entry& entry) const
    {
        std::ostringstream description;
        description << "syscall " << trace_.syscall_name(entry.id).value_or("<unknown>") << " (0x" << std::hex << entry.id << ") at step "
                    << entry.step;
        return description.str();
    }

    void replay_verifier::enter_syscall(const uint32_t id)
    {
        if (error_)
        {
            return;
        }
        const auto step = emu_.get_executed_instructions();
        const auto* expected = next_syscall_ < syscalls_.size() ? &syscalls_[next_syscall_] : nullptr;
        if (expected && expected->step == step && expected->event_number == next_event_number() && expected->id == id)
        {
            in_syscall_ = true;
            syscall_events_.clear();
            return;
        }
        std::ostringstream message;
        message << "TTD replay diverged from the recording: dispatched " << syscall_description({.step = step, .id = id}) << ", expected "
                << (expected ? syscall_description(*expected) : "no further syscall");
        diverge(message.str());
    }

    void replay_verifier::exit_syscall()
    {
        if (!in_syscall_)
        {
            return;
        }
        in_syscall_ = false;
        const auto& expected = syscalls_[next_syscall_++];
        if (error_)
        {
            return;
        }
        const auto first_number = next_event_number();
        std::vector<access_event> recorded{};
        recorded.reserve(static_cast<size_t>(expected.event_count));
        for (uint64_t i = 0; i < expected.event_count; ++i)
        {
            const auto event = reader_.next(access_mask_);
            if (!event)
            {
                diverge("TTD trace ends within " + syscall_description(expected));
                return;
            }
            recorded.push_back(*event);
        }

        auto& cpu = emu_.active_x64_cpu();
        const auto result = cpu.reg<uint64_t>(x86_register::rax);
        std::optional<size_t> different_event{};
        for (size_t i = 0; i < std::max(recorded.size(), syscall_events_.size()); ++i)
        {
            if (i >= recorded.size() || i >= syscall_events_.size() ||
                !matches(recorded[i], syscall_events_[i].event, syscall_events_[i].data))
            {
                different_event = i;
                break;
            }
        }
        if (!different_event && result == expected.result)
        {
            verified_events_ += recorded.size();
            for (size_t i = 0; i < recorded.size(); ++i)
            {
                report_host_write(recorded[i], syscall_events_[i].data);
            }
            return;
        }

        if (strict_)
        {
            std::ostringstream message;
            message << "TTD replay diverged from the recording at event " << first_number + different_event.value_or(recorded.size())
                    << " in " << syscall_description(expected) << ": ";
            if (!different_event)
            {
                message << "it returned 0x" << std::hex << result << ", recorded 0x" << expected.result;
            }
            else if (const auto i = *different_event;
                     i < recorded.size() && i < syscall_events_.size() && matches(recorded[i], syscall_events_[i].event, {}, false))
            {
                describe_event(message, syscall_events_[i].event);
                message << " accessed different data";
            }
            else
            {
                message << "expected ";
                if (i < recorded.size())
                {
                    describe_event(message, recorded[i]);
                }
                else
                {
                    message << "no further event";
                }
                message << ", observed ";
                if (i < syscall_events_.size())
                {
                    describe_event(message, syscall_events_[i].event);
                }
                else
                {
                    message << "no further event";
                }
            }
            diverge(message.str());
            return;
        }

        // The guest gets what the recording gave it: the live host writes are undone, newest first, then the recorded
        // ones are applied in order. The handler's other events are descriptor table reads, which change nothing.
        try
        {
            substituting_ = true;
            const auto restore = utils::finally([this] { substituting_ = false; });
            for (const auto& live : std::views::reverse(syscall_events_))
            {
                if (live.event.kind != access_kind::host_write)
                {
                    continue;
                }
                if (live.previous.size() != live.data.size())
                {
                    std::ostringstream message;
                    message << "TTD replay cannot undo a live host write to " << std::hex << live.event.address << " in "
                            << syscall_description(expected);
                    diverge(message.str());
                    return;
                }
                cpu.write_memory(live.event.address, live.previous.data(), live.previous.size());
            }
            for (const auto& event : recorded)
            {
                if (event.kind == access_kind::host_write)
                {
                    const auto data = trace_.access_data(event);
                    cpu.write_memory(event.address, data.data(), data.size());
                    report_host_write(event, data);
                }
            }
            cpu.reg<uint64_t>(x86_register::rax, expected.result);
        }
        catch (const std::exception& e)
        {
            diverge("TTD replay cannot apply the recorded results of " + syscall_description(expected) + ": " + e.what());
            return;
        }
        ++substituted_inputs_;
        verified_events_ += recorded.size();
    }

    bool replay_verifier::matches(const access_event& expected, const access_event& observed, const std::span<const std::byte> data,
                                  const bool compare_data)
    {
        if (expected.kind != observed.kind || expected.step != observed.step || expected.ip != observed.ip ||
            expected.address != observed.address || expected.size != observed.size)
        {
            return false;
        }
        if (observed.kind == access_kind::execute)
        {
            return !trace_.has_instruction_bytes() || expected.payload == observed.payload;
        }
        return !compare_data || !trace_.has_access_data() || std::ranges::equal(trace_.access_data(expected), data);
    }

    void replay_verifier::match_memory_regions(const uint64_t address, const uint64_t size)
    {
        if (error_ || substituting_ || applying_memory_region_)
        {
            return;
        }
        for (const auto& region : current_memory_regions(emu_, address, size))
        {
            if (pending_memory_regions_.empty() || !is_same_region_change(pending_memory_regions_.front(), region))
            {
                return;
            }
            pending_memory_regions_ = pending_memory_regions_.subspan(1);
        }
    }

    bool replay_verifier::apply_memory_region(const memory_region& region)
    {
        applying_memory_region_ = true;
        const auto restore = utils::finally([this] { applying_memory_region_ = false; });
        const auto desired_kind = static_cast<memory_region_kind>(region.kind);
        const auto desired_initial =
            region.state == mem_free ? nt_memory_permission{} : map_nt_to_emulator_protection(region.allocation_protection);
        const auto desired_permission =
            region.state == mem_commit ? map_nt_to_emulator_protection(region.protection) : nt_memory_permission{};
        const auto end = region.address + region.size;
        auto cursor = region.address;
        while (cursor < end)
        {
            auto info = emu_.memory.get_region_info(cursor);
            const auto next = std::min<uint64_t>(end, info.start + info.length);
            if (next <= cursor)
            {
                diverge("TTD replay cannot inspect a recorded memory-region change");
                return false;
            }
            if (region.state == mem_free)
            {
                if (info.is_reserved)
                {
                    if (info.allocation_base < region.address || info.allocation_base + info.allocation_length > end ||
                        !emu_.memory.release_memory(info.allocation_base, info.allocation_length))
                    {
                        diverge("TTD replay cannot apply a recorded memory release");
                        return false;
                    }
                    ++substituted_inputs_;
                    continue;
                }
                cursor = next;
                continue;
            }
            if (region.state != mem_reserve && region.state != mem_commit)
            {
                diverge("TTD replay has an invalid recorded memory-region state");
                return false;
            }
            if (!info.is_reserved)
            {
                if (cursor != region.allocation_base ||
                    !emu_.memory.allocate_memory(region.allocation_base, end - region.allocation_base, desired_initial, true, desired_kind))
                {
                    diverge("TTD replay cannot apply a recorded memory reservation");
                    return false;
                }
                ++substituted_inputs_;
                continue;
            }
            if (info.allocation_base != region.allocation_base || info.kind != desired_kind)
            {
                diverge("TTD replay memory reservation differs from the recorded region");
                return false;
            }
            // A reserve entry can be followed by commit entries at the same position. An already-committed replay
            // region is therefore at least as advanced and must not be decommitted here.
            if (region.state == mem_reserve)
            {
                cursor = next;
                continue;
            }
            if (!info.is_committed)
            {
                if (!emu_.memory.commit_memory(cursor, next - cursor, desired_permission))
                {
                    diverge("TTD replay cannot apply a recorded memory commit");
                    return false;
                }
                ++substituted_inputs_;
                cursor = next;
                continue;
            }
            if (info.permissions != desired_permission)
            {
                if (!emu_.memory.protect_memory(cursor, next - cursor, desired_permission))
                {
                    diverge("TTD replay cannot apply a recorded memory protection");
                    return false;
                }
                ++substituted_inputs_;
            }
            cursor = next;
        }
        return true;
    }

    bool replay_verifier::is_external_write(const uint64_t event_number) const
    {
        return std::ranges::binary_search(trace_.recorded_external_writes().events, event_number);
    }

    bool replay_verifier::apply_external_write(const uint64_t event_number)
    {
        try
        {
            const auto event = trace_.event_at(event_number);
            if (event.kind != access_kind::host_write || !apply_memory_regions(event.step, event_number))
            {
                if (!error_)
                {
                    diverge("TTD external-write provenance does not identify a host write");
                }
                return false;
            }
            const auto recorded = trace_.access_data(event);
            substituting_ = true;
            const auto restore = utils::finally([this] { substituting_ = false; });
            emu_.emu().write_memory(event.address, recorded.data(), recorded.size());
            if (write_observer_)
            {
                write_observer_(event.address, recorded.size());
            }
            report_host_write(event, recorded);
            if (recorder_)
            {
                recorder_->record_external_write();
            }
        }
        catch (const std::exception& e)
        {
            diverge("TTD replay cannot apply recorded external host write at event " + std::to_string(event_number) + ": " + e.what());
            return false;
        }
        ++substituted_inputs_;
        ++verified_events_;
        return true;
    }

    bool replay_verifier::apply_external_inputs_at_boundary(const bool run_ends)
    {
        const auto step = emu_.get_executed_instructions();
        const auto checkpoint = run_ends ? trace_.checkpoint_boundary(step) : std::nullopt;
        const auto input_boundary = run_ends ? trace_.checkpoint_windows_input_boundary(step) : std::nullopt;
        const auto& writes = trace_.recorded_external_writes().events;
        while (next_external_write_ < writes.size() && writes[next_external_write_] < next_event_number())
        {
            ++next_external_write_;
        }
        while (next_external_write_ < writes.size() && writes[next_external_write_] == next_event_number())
        {
            const auto event_number = writes[next_external_write_];
            if (trace_.event_at(event_number).step > step || (checkpoint && event_number >= checkpoint->event_number))
            {
                break;
            }
            const auto expected = reader_.next(access_mask_);
            if (!expected || reader_.last_number() != event_number)
            {
                diverge("TTD external-write provenance is out of event order");
                return false;
            }
            if (!apply_external_write(event_number))
            {
                return false;
            }
            ++next_external_write_;
        }
        if (!input_boundary)
        {
            return apply_external_states(step, next_event_number(), pending_external_states_.size());
        }
        const auto applied = trace_.recorded_external_states().entries.size() - pending_external_states_.size();
        const auto captured = static_cast<size_t>(input_boundary->external_state_count);
        if (captured < applied)
        {
            diverge("TTD replay passed a checkpoint's external-state boundary");
            return false;
        }
        return apply_external_states(step, next_event_number(), captured - applied);
    }

    bool replay_verifier::apply_external_states(const uint64_t step, const uint64_t through_event, size_t limit)
    {
        while (limit && !pending_external_states_.empty())
        {
            const auto& entry = pending_external_states_.front();
            if (entry.step > step || (entry.step == step && entry.event_number > through_event))
            {
                break;
            }
            const auto state_index = trace_.recorded_external_states().entries.size() - pending_external_states_.size();
            if (const auto& inputs = trace_.recorded_windows_inputs())
            {
                const auto& boundary = inputs->external_states.at(state_index);
                if (!advance_mapping_changes_through_count(boundary.mapping_change_count) ||
                    !apply_memory_regions_through_count(boundary.memory_region_count))
                {
                    return false;
                }
            }
            else if (!apply_memory_regions(entry.step, entry.event_number))
            {
                return false;
            }
            try
            {
                utils::buffer_deserializer state{entry.state};
                substituting_ = true;
                const auto restore = utils::finally([this] { substituting_ = false; });
                emu_.deserialize_without_memory_contents(state, [](uint64_t) { return restored_page{.unchanged = true}; });
                if (recorder_)
                {
                    recorder_->record_external_state();
                }
            }
            catch (const std::exception& e)
            {
                diverge("TTD replay cannot apply recorded external state: " + std::string(e.what()));
                return false;
            }
            ++substituted_inputs_;
            pending_external_states_ = pending_external_states_.subspan(1);
            --limit;
        }
        return true;
    }

    bool replay_verifier::apply_memory_regions(const uint64_t step, const uint64_t through_event)
    {
        while (!pending_memory_regions_.empty())
        {
            const auto& region = pending_memory_regions_.front();
            if (region.step > step || (region.step == step && region.event_number > through_event))
            {
                break;
            }
            if (!apply_memory_region(region))
            {
                return false;
            }
            pending_memory_regions_ = pending_memory_regions_.subspan(1);
        }
        return true;
    }

    bool replay_verifier::apply_memory_regions_through_count(const uint64_t count)
    {
        const auto total = trace_.memory_regions().regions.size();
        const auto applied = total - pending_memory_regions_.size();
        if (count < applied || count > total)
        {
            diverge("TTD replay memory-region boundary is out of order");
            return false;
        }
        while (total - pending_memory_regions_.size() < count)
        {
            if (!apply_memory_region(pending_memory_regions_.front()))
            {
                return false;
            }
            pending_memory_regions_ = pending_memory_regions_.subspan(1);
        }
        return true;
    }

    bool replay_verifier::advance_mapping_changes_through_count(const uint64_t count)
    {
        const auto total = trace_.mapping_changes().size();
        const auto applied = total - pending_mapping_changes_.size();
        if (count < applied || count > total)
        {
            diverge("TTD replay mapping-change boundary is out of order");
            return false;
        }
        while (total - pending_mapping_changes_.size() < count)
        {
            ++layout_epoch_;
            pending_mapping_changes_ = pending_mapping_changes_.subspan(1);
        }
        return true;
    }

    void replay_verifier::verify(const access_kind kind, const uint64_t address, const size_t size, const std::span<const std::byte> data)
    {
        // Every write counts for the instruction cache, also the replay's own substitutions.
        if (caches_code_ && (kind == access_kind::write || kind == access_kind::host_write))
        {
            note_write(address, size);
        }
        if (error_ || !size || substituting_)
        {
            return;
        }
        if (write_observer_ && (kind == access_kind::write || kind == access_kind::host_write))
        {
            write_observer_(address, size);
        }
        // An instruction runs with the instruction pointer at its address, and guest accesses belong to the instruction
        // reported last; host writes happen outside instructions.
        if (kind == access_kind::execute)
        {
            instruction_ip_ = address;
        }
        const auto ip = kind == access_kind::host_write || !(access_mask_ & static_cast<uint64_t>(access_kind::execute))
                            ? emu_.active_cpu().read_instruction_pointer()
                            : instruction_ip_;
        access_event observed{.step = emu_.get_executed_instructions(), .ip = ip, .address = address, .size = size, .kind = kind};
        const auto has_bytes = kind == access_kind::execute && trace_.has_instruction_bytes() && size < inline_data_limit;
        if (in_syscall_)
        {
            if (has_bytes)
            {
                emu_.emu().try_read_memory(address, observed.payload.data(), size);
            }
            syscall_events_.push_back({.event = observed,
                                       .previous = kind == access_kind::host_write ? std::move(previous_bytes_) : std::vector<std::byte>{},
                                       .data = {data.begin(), data.end()}});
            previous_bytes_ = {};
            return;
        }
        auto expected = reader_.next(access_mask_);
        // A process manager or debugger can mutate the process between guest instructions. A standalone replay has no
        // live peer to repeat that input. Boundary handling normally applied it before execution; this fallback covers
        // a replay stopped exactly at the mutation boundary.
        while (!strict_ && expected && expected->kind == access_kind::host_write && kind != access_kind::host_write &&
               expected->step <= observed.step && is_external_write(reader_.last_number()))
        {
            if (!apply_external_write(reader_.last_number()))
            {
                return;
            }
            expected = reader_.next(access_mask_);
        }
        if (!strict_ && expected && !apply_memory_regions(expected->step, reader_.last_number()))
        {
            return;
        }
        if (has_bytes)
        {
            // Mapping changes recorded before this event have happened by now.
            while (!pending_mapping_changes_.empty() && pending_mapping_changes_.front().event_number <= reader_.last_number())
            {
                ++layout_epoch_;
                pending_mapping_changes_ = pending_mapping_changes_.subspan(1);
            }
            observed.payload = instruction_bytes(address, size);
            verified_instruction_ = observed.payload;
        }
        const auto same_event = expected && expected->kind == observed.kind && expected->step == observed.step &&
                                expected->ip == observed.ip && expected->address == observed.address && expected->size == observed.size;
        const auto same_instruction =
            kind != access_kind::execute || !trace_.has_instruction_bytes() || (same_event && expected->payload == observed.payload);
        const auto same_data =
            kind == access_kind::execute || !trace_.has_access_data() ||
            (same_event &&
             (expected->size <= inline_data_limit
                  ? std::ranges::equal(std::as_bytes(std::span(expected->payload)).first(static_cast<size_t>(expected->size)), data)
                  : std::ranges::equal(trace_.access_data(*expected), data)));
        if (same_event && same_instruction && same_data)
        {
            ++verified_events_;
            report_host_write(*expected, data);
            return;
        }
        if (same_event && same_instruction && kind == access_kind::host_write && !strict_)
        {
            const auto recorded = trace_.access_data(*expected);
            substituting_ = true;
            const auto restore = utils::finally([this] { substituting_ = false; });
            emu_.emu().write_memory(address, recorded.data(), recorded.size());
            ++substituted_inputs_;
            ++verified_events_;
            report_host_write(*expected, recorded);
            return;
        }
        if (same_event && same_instruction)
        {
            std::ostringstream message;
            message << "TTD replay diverged from the recording at event " << reader_.last_number() << ": ";
            describe_event(message, observed);
            message << " accessed different data";
            diverge(message.str());
            return;
        }
        std::ostringstream message;
        message << "TTD replay diverged from the recording";
        if (expected)
        {
            message << " at event " << reader_.last_number() << ": expected ";
            describe_event(message, *expected);
        }
        else
        {
            message << " after its last event: expected nothing";
        }
        message << ", observed ";
        describe_event(message, observed);
        diverge(message.str());
    }

    uint64_t replay_verifier::page_epoch(const uint64_t address, const size_t size) const
    {
        const auto epoch_of = [this](const uint64_t page) {
            const auto* epoch = page_epochs_.find(page);
            return epoch ? *epoch : 0;
        };
        const auto first = address / page_size;
        const auto last = last_byte(address, size) / page_size;
        return first == last ? epoch_of(first) : std::max(epoch_of(first), epoch_of(last));
    }

    void replay_verifier::note_write(const uint64_t address, const uint64_t size)
    {
        if (!size)
        {
            return;
        }
        ++write_epoch_;
        const auto last = last_byte(address, size);
        for (auto page = address / page_size; page <= last / page_size; ++page)
        {
            page_epochs_.set(page, write_epoch_);
        }
    }

    std::array<uint8_t, inline_data_limit> replay_verifier::instruction_bytes(const uint64_t address, const size_t size)
    {
        if (caches_code_)
        {
            if (const auto* index = code_index_.find(address))
            {
                const auto& entry = code_cache_[static_cast<size_t>(*index)];
                if (entry.size == size && entry.layout_epoch == layout_epoch_ && entry.page_epoch == page_epoch(address, size))
                {
                    return entry.bytes;
                }
            }
        }
        std::array<uint8_t, inline_data_limit> bytes{};
        emu_.emu().try_read_memory(address, bytes.data(), size);
        if (caches_code_)
        {
            const auto* index = code_index_.find(address);
            const cached_code entry{.size = size, .bytes = bytes, .page_epoch = page_epoch(address, size), .layout_epoch = layout_epoch_};
            if (index)
            {
                code_cache_[static_cast<size_t>(*index)] = entry;
            }
            else
            {
                code_index_.set(address, code_cache_.size());
                code_cache_.push_back(entry);
            }
        }
        return bytes;
    }

    void replay_verifier::finish()
    {
        emu_.set_between_instructions_callback({});
        region_callback_.reset();
        emu_.process.set_thread_id_input_callback({});
        if (!strict_ && !apply_external_inputs_at_boundary(true))
        {
            throw divergence_error(*error_);
        }
        syscall_enter_.reset();
        syscall_exit_.reset();
        host_write_before_hook_.remove();
        write_hook_.remove();
        read_hook_.remove();
        execute_hook_.remove();
        instruction_callback_.reset();
        host_write_hook_.remove();
        // A network replay that asked something else is why any later difference arose.
        if (const auto tap = find_network_tap(emu_); tap && tap->error())
        {
            throw divergence_error(*tap->error());
        }
        if (const auto process_error = process_replay_error(emu_))
        {
            throw divergence_error(*process_error);
        }
        if (error_)
        {
            throw divergence_error(*error_);
        }
        const auto position = emu_.get_executed_instructions();
        if (time_limit_ && emu_.virtual_time_ticks() >= time_limit_ && position < trace_.metadata().instruction_count)
        {
            std::ostringstream message;
            message << "TTD replay waits at position " << std::hex << position
                    << " until the time the recording ended, for something the trace does not hold";
            throw divergence_error(message.str());
        }
        const auto checkpoint = trace_.checkpoint_boundary(position);
        const auto exact_boundary = checkpoint.has_value();
        const auto boundary = trace_.first_event_after_state(position);
        if (const auto input_boundary = trace_.checkpoint_windows_input_boundary(position))
        {
            if (next_thread_id_input_ < input_boundary->thread_id_count)
            {
                throw divergence_error("TTD replay reached a checkpoint without a recorded thread-ID allocation");
            }
        }
        else if (const auto& inputs = trace_.recorded_windows_inputs(); inputs && next_thread_id_input_ < inputs->thread_ids.size())
        {
            const auto& missed_thread = inputs->thread_ids[next_thread_id_input_];
            if (missed_thread.step < position || (missed_thread.step == position && missed_thread.event_number < boundary))
            {
                throw divergence_error("TTD replay reached its boundary without a recorded thread-ID allocation");
            }
        }
        auto missed = reader_.next(access_mask_);
        while (!strict_ && missed && reader_.last_number() < boundary && missed->kind == access_kind::host_write &&
               (missed->step < position || (exact_boundary && missed->step == position)) && is_external_write(reader_.last_number()))
        {
            if (!apply_external_write(reader_.last_number()))
            {
                throw divergence_error(*error_);
            }
            missed = reader_.next(access_mask_);
        }
        if (missed && reader_.last_number() < boundary)
        {
            std::ostringstream message;
            message << "TTD replay reached position " << std::hex << position << " without recorded event " << std::dec
                    << reader_.last_number() << " at step " << std::hex << missed->step;
            throw divergence_error(message.str());
        }
        if (checkpoint && !strict_)
        {
            if (!advance_mapping_changes_through_count(checkpoint->mapping_change_count) ||
                !apply_memory_regions_through_count(checkpoint->memory_region_count))
            {
                throw divergence_error(*error_);
            }
        }
        else if (!strict_ && !apply_memory_regions(position, boundary ? boundary - 1 : 0))
        {
            throw divergence_error(*error_);
        }
    }

    replay_selfmod_scanner::replay_selfmod_scanner(windows_emulator& emu, trace& recorded_writes, const uint64_t capture_address,
                                                   const size_t capture_size, const size_t capture_wave)
        : emu_(emu),
          recorded_writes_(recorded_writes),
          expected_writes_(recorded_writes, recorded_writes.first_event_after(emu.get_executed_instructions())),
          capture_address_(capture_address),
          capture_size_(capture_size),
          capture_wave_(capture_wave)
    {
        if (!(recorded_writes_.access_mask() & static_cast<uint64_t>(access_kind::write)))
        {
            throw std::runtime_error(writes_required);
        }
        auto& cpu = emu_.emu();
        emu_.memory.set_mapping_change_callback([this](const uint64_t address, const uint64_t size) {
            if (!size)
            {
                return;
            }
            const auto last = last_byte(address, size);
            const auto first_page = address / page_size;
            const auto last_page = last / page_size;
            for (auto it = writers_.begin(); it != writers_.end();)
            {
                if (it->first >= first_page && it->first <= last_page)
                {
                    page_latest_write_.erase(it->first);
                    reported_page_writes_.erase(it->first);
                    it = writers_.erase(it);
                }
                else
                {
                    ++it;
                }
            }
        });
        write_hook_ = scoped_hook(
            cpu, cpu.hook_memory_write_data(0, UINT64_MAX, [this](cpu_interface&, uint64_t address, std::span<const std::byte> data) {
                const auto size = data.size();
                if (error_ || !size)
                {
                    return;
                }
                const auto expected = expected_writes_.next(static_cast<uint64_t>(access_kind::write));
                if (!expected)
                {
                    error_ = "TTD replay produced an unrecorded memory write";
                    emu_.stop();
                    return;
                }
                const auto number = expected_writes_.last_number();
                const auto step = emu_.get_executed_instructions();
                const auto ip = emu_.active_cpu().read_instruction_pointer();
                if (expected->step != step || expected->ip != ip || expected->address != address || expected->size != size)
                {
                    std::ostringstream message;
                    message << "TTD replay memory write diverged at event " << number << ": expected step=" << expected->step
                            << " ip=" << std::hex << expected->ip << " address=" << expected->address << std::dec
                            << " size=" << expected->size << ", observed step=" << step << " ip=" << std::hex << ip
                            << " address=" << address << std::dec << " size=" << size;
                    error_ = message.str();
                    emu_.stop();
                    return;
                }
                const auto last = last_byte(address, size);
                for (uint64_t byte = address; byte <= last; ++byte)
                {
                    auto [it, inserted] = writers_.try_emplace(byte / page_size);
                    if (inserted)
                    {
                        it->second.first_number = number;
                    }
                    it->second.bytes[(byte % page_size) / 64] |= uint64_t{1} << (byte % 64);
                    page_latest_write_[byte / page_size] = number + 1;
                    if (byte == UINT64_MAX)
                    {
                        break;
                    }
                }
                last_write_number_ = number;
                ++verified_writes_;
            }));
        execute_hook_ = scoped_hook(cpu, cpu.hook_memory_execution_metadata([this](cpu_interface&, uint64_t address, size_t size) {
            if (error_ || !size || hits_.size() >= 256)
            {
                return;
            }
            const auto last = last_byte(address, size);
            for (uint64_t byte = address; byte <= last; ++byte)
            {
                const auto page = writers_.find(byte / page_size);
                if (page != writers_.end() && (page->second.bytes[(byte % page_size) / 64] & (uint64_t{1} << (byte % 64))))
                {
                    const auto reported = reported_page_writes_.find(byte / page_size);
                    const auto latest = page_latest_write_.at(byte / page_size);
                    if (reported != reported_page_writes_.end() && reported->second >= latest)
                    {
                        continue;
                    }
                    const auto first_number = reported == reported_page_writes_.end() ? page->second.first_number : reported->second;
                    const auto writer_number =
                        recorded_writes_.latest_write_to_byte(byte / page_size, byte, first_number, last_write_number_);
                    if (!writer_number)
                    {
                        continue;
                    }
                    reported_page_writes_[byte / page_size] = latest;
                    const auto writer = recorded_writes_.event_at(*writer_number);
                    const auto hit = self_modifying_hit{.address = address,
                                                        .size = size,
                                                        .write_step = writer.step,
                                                        .write_ip = writer.ip,
                                                        .execute_step = emu_.get_executed_instructions(),
                                                        .execute_ip = emu_.active_cpu().read_instruction_pointer(),
                                                        .executions = 1};
                    if (!first_hit_)
                    {
                        first_hit_ = hit;
                    }
                    if (hits_.size() + 1 == capture_wave_ && capture_size_)
                    {
                        captured_memory_.resize(capture_size_);
                        for (size_t offset = 0; offset < capture_size_; offset += page_size)
                        {
                            const auto length = std::min<size_t>(page_size, capture_size_ - offset);
                            if (!emu_.emu().try_read_memory(capture_address_ + offset, captured_memory_.data() + offset, length))
                            {
                                std::fill_n(captured_memory_.data() + offset, length, uint8_t{0});
                                ++missing_capture_pages_;
                            }
                        }
                    }
                    if (hits_.size() < 256)
                    {
                        hits_.push_back(hit);
                    }
                    return;
                }
                if (byte == UINT64_MAX)
                {
                    break;
                }
            }
        }));
    }

    replay_selfmod_scanner::~replay_selfmod_scanner()
    {
        emu_.memory.set_mapping_change_callback({});
    }

    void replay_selfmod_scanner::finish()
    {
        emu_.memory.set_mapping_change_callback({});
        write_hook_.remove();
        execute_hook_.remove();
        if (error_)
        {
            throw std::runtime_error(*error_);
        }
        if (expected_writes_.next(static_cast<uint64_t>(access_kind::write)))
        {
            throw std::runtime_error("TTD replay ended before all recorded writes occurred");
        }
    }
}
