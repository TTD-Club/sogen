#include "ttd_recorded_files.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <ranges>
#include <string_view>

#include <platform/unicode.hpp>
#include <platform/win_pefile.hpp>
#include <utils/buffer_accessor.hpp>
#include <utils/finally.hpp>

namespace sogen::ttd
{
    namespace
    {
        constexpr uint32_t mem_commit = 0x1000;
        constexpr uint64_t sector_size = 0x200;
        constexpr uint64_t page_size = 0x1000;

        constexpr std::array mapping_syscalls{
            std::string_view("NtMapViewOfSection"),
            std::string_view("NtMapViewOfSectionEx"),
            std::string_view("NtGetNlsSectionPtr"),
            std::string_view("NtInitializeNlsFiles"),
        };

        bool read_range(i_file& file, const uint64_t offset, const std::span<std::byte> buffer)
        {
            if (!file.seek(static_cast<int64_t>(offset), SEEK_SET))
            {
                return false;
            }
            for (size_t done = 0; done < buffer.size();)
            {
                const auto count = file.read(buffer.subspan(done));
                if (count == 0)
                {
                    return false;
                }
                done += count;
            }
            return true;
        }

        constexpr std::array opening_syscalls{
            std::string_view("NtOpenFile"),
            std::string_view("NtCreateSection"),
            std::string_view("NtCreateSectionEx"),
            std::string_view("NtQueryAttributesFile"),
            std::string_view("NtQueryFullAttributesFile"),
        };

        bool is_one_of(const std::span<const std::string_view> names, const std::string_view name)
        {
            return std::ranges::find(names, name) != names.end();
        }

        bool is_within(const mapped_bytes& write, const uint64_t address, const uint64_t size)
        {
            return write.address >= address && write.address - address < size && write.data.size() <= size - (write.address - address);
        }

        // The bytes at `address` that one or more writes, each following the previous one, put there.
        std::vector<std::byte> contents_at(const uint64_t address, const std::span<const mapped_bytes> writes)
        {
            std::vector<std::byte> contents{};
            for (const auto& write : writes)
            {
                if (write.address == address + contents.size())
                {
                    contents.insert(contents.end(), write.data.begin(), write.data.end());
                }
            }
            return contents;
        }

        void place(std::vector<std::byte>& file, const uint64_t offset, const std::span<const std::byte> data)
        {
            if (file.size() < offset + data.size())
            {
                file.resize(static_cast<size_t>(offset + data.size()));
            }
            std::ranges::copy(data, file.begin() + static_cast<ptrdiff_t>(offset));
        }

        template <typename T>
        std::vector<std::byte> place_sections(const uint64_t base, const std::span<const mapped_bytes> writes)
        {
            auto file = writes.front().data;
            const auto headers = file;
            const utils::safe_buffer_accessor<const std::byte> buffer{headers};
            const auto nt_headers_offset = buffer.as<PEDosHeader_t>(0).get().e_lfanew;
            const auto nt_headers = buffer.as<PENTHeaders_t<T>>(nt_headers_offset).get();
            const auto sections =
                buffer.as<IMAGE_SECTION_HEADER>(static_cast<size_t>(winpe::get_first_section_offset(nt_headers, nt_headers_offset)));
            // The loader maps whole sectors, except for an image below page alignment, which it maps as the file is.
            const auto alignment = nt_headers.OptionalHeader.SectionAlignment < page_size ? 1 : sector_size;

            for (size_t i = 0; i < nt_headers.FileHeader.NumberOfSections; ++i)
            {
                const auto section = sections.get(i);
                const auto data = contents_at(base + section.VirtualAddress, writes.subspan(1));
                if (section.SizeOfRawData != 0 && !data.empty())
                {
                    place(file, section.PointerToRawData / alignment * alignment, data);
                }
                // The loader rejects a file that ends before its last section does, also where it maps less of it.
                const auto section_end = static_cast<uint64_t>(section.PointerToRawData) + section.SizeOfRawData;
                if (i + 1 == nt_headers.FileHeader.NumberOfSections && file.size() < section_end)
                {
                    file.resize(static_cast<size_t>(section_end));
                }
            }
            return file;
        }

        // The writes up to the first one that changes bytes already written: the image base and the relocations.
        std::span<const mapped_bytes> writes_from_file(const std::span<const mapped_bytes> writes)
        {
            size_t count = 0;
            uint64_t end = 0;
            while (count < writes.size() && writes[count].address >= end)
            {
                end = writes[count].address + writes[count].data.size();
                ++count;
            }
            return writes.first(count);
        }
    }

    std::vector<std::byte> rebuild_image_file(const uint64_t base, const std::span<const mapped_bytes> writes)
    {
        const auto contents = writes_from_file(writes);
        if (contents.empty() || contents.front().address != base)
        {
            return {};
        }
        try
        {
            const utils::safe_buffer_accessor<const std::byte> buffer{contents.front().data};
            const auto nt_headers_offset = buffer.as<PEDosHeader_t>(0).get().e_lfanew;
            const auto magic = buffer.as<uint16_t>(nt_headers_offset + sizeof(uint32_t) + sizeof(PEFileHeader_t)).get();
            if (magic == PEOptionalHeader_t<uint32_t>::k_Magic)
            {
                return place_sections<uint32_t>(base, contents);
            }
            if (magic == PEOptionalHeader_t<uint64_t>::k_Magic)
            {
                return place_sections<uint64_t>(base, contents);
            }
        }
        catch (const std::runtime_error&)
        {
            return {};
        }
        return {};
    }

    recorded_files::recorded_files(windows_emulator& win_emu, trace& recorded)
        : emu_(win_emu),
          trace_(recorded)
    {
        constexpr auto host_writes = static_cast<uint64_t>(access_kind::host_write);
        if (!recorded.has_syscalls() || !recorded.has_access_data() || !(recorded.access_mask() & host_writes))
        {
            return;
        }
        syscall_enter_ = syscall_callback(emu_.callbacks.on_syscall_enter, [this](const uint32_t id) { enter_syscall(id); });
        syscall_exit_ = syscall_callback(emu_.callbacks.on_syscall_exit, [this](uint32_t) { in_syscall_ = false; });
        observer_ = std::exchange(emu_.callbacks.on_syscall,
                                  [this](const uint32_t id, const std::string_view name) { return dispatch_syscall(id, name); });
        emu_.file_sys.set_file_replacement([this](const windows_path& path) { return find(path); });
        emu_.file_sys.set_open_fallback([this](const windows_path&) { return provides_open(); });
    }

    recorded_files::~recorded_files()
    {
        if (observer_)
        {
            emu_.callbacks.on_syscall = std::move(*observer_);
        }
        emu_.file_sys.set_file_replacement({});
        emu_.file_sys.set_open_fallback({});
    }

    void recorded_files::enter_syscall(const uint32_t id)
    {
        in_syscall_ = true;
        opens_files_ = false;
        opens_path_ = false;
        maps_files_ = false;
        fails_open_ = false;
        counted_ = false;
        syscall_ = syscall_at(emu_.get_executed_instructions());
        if (!syscall_ || syscall_->id != id)
        {
            syscall_ = nullptr;
            return;
        }
        const auto name = trace_.syscall_name(id).value_or("");
        if (!NT_SUCCESS(static_cast<NTSTATUS>(syscall_->result)))
        {
            fails_open_ = name == "NtCreateFile" || name == "NtOpenFile";
            return;
        }
        if (name == "NtCreateFile")
        {
            // Any other disposition may create the file, so whether it exists has to come from the emulator's own files.
            constexpr uint64_t create_disposition_offset = 0x40;
            auto& cpu = emu_.active_x64_cpu();
            ULONG disposition{};
            opens_files_ =
                cpu.try_read_memory(cpu.reg<uint64_t>(x86_register::rsp) + create_disposition_offset, &disposition, sizeof(disposition)) &&
                disposition == FILE_OPEN;
            opens_path_ = true;
            return;
        }
        opens_path_ = name == "NtOpenFile";
        maps_files_ = is_one_of(mapping_syscalls, name);
        opens_files_ = maps_files_ || is_one_of(opening_syscalls, name);
    }

    // A handle for an open that failed in the recording would shift the values of all later ones, so the handler does not run.
    instruction_hook_continuation recorded_files::dispatch_syscall(const uint32_t id, const std::string_view name) const
    {
        const auto continuation = (*observer_)(id, name);
        if (!fails_open_ || emu_.process.instrumentation_callback || continuation == instruction_hook_continuation::skip_instruction)
        {
            return continuation;
        }
        emu_.active_x64_cpu().reg<uint64_t>(x86_register::rax, syscall_->result);
        return instruction_hook_continuation::skip_instruction;
    }

    // Without an object for a recorded open, the emulator's later handles would not be the recorded ones. The guest gets the
    // recorded results of what it does with the handle, so the object may be another one.
    bool recorded_files::provides_open()
    {
        if (in_syscall_ && !opens_path_)
        {
            return false;
        }
        if (in_syscall_ && !std::exchange(counted_, true))
        {
            ++uses_;
        }
        return true;
    }

    file_contents recorded_files::find(const windows_path& path)
    {
        if (reading_own_file_ || (in_syscall_ && !opens_files_))
        {
            return {};
        }

        const auto maps = in_syscall_ && maps_files_;
        const auto mappings = maps ? std::span<const mapping>{} : mappings_of(path);
        if (!maps && mappings.empty())
        {
            return {};
        }
        const auto mapped = maps ? mapping_by(*syscall_) : next_mapping(mappings);
        if (is_recorded_file(path, mapped))
        {
            return {};
        }

        auto& rebuilt = rebuilt_[path];
        if (rebuilt.syscall != mapped.syscall || rebuilt.whole == maps)
        {
            rebuilt = {.syscall = mapped.syscall,
                       .whole = !maps,
                       .contents = mapped.image ? rebuild_image(mapped) : rebuild_data_file(mapped, mappings)};
        }
        if (rebuilt.contents && (!in_syscall_ || !std::exchange(counted_, true)))
        {
            ++uses_;
        }
        return rebuilt.contents;
    }

    // The one the guest is about to make, or the last one.
    recorded_files::mapping recorded_files::next_mapping(const std::span<const mapping> mappings) const
    {
        const auto next = std::ranges::lower_bound(mappings, emu_.get_executed_instructions(), {},
                                                   [](const mapping& candidate) { return candidate.syscall->step; });
        return next != mappings.end() ? *next : mappings.back();
    }

    // Where the recording mapped the file, by position.
    std::span<const recorded_files::mapping> recorded_files::mappings_of(const windows_path& path)
    {
        if (!mappings_)
        {
            index_mappings();
        }
        const auto known = mappings_->find(path.lexically_normal());
        return known != mappings_->end() ? std::span<const mapping>(known->second) : std::span<const mapping>{};
    }

    recorded_files::mapping recorded_files::mapping_by(const syscall_entry& syscall) const
    {
        const auto modules = trace_.modules();
        const auto image = std::ranges::find_if(modules, [&](const module_entry& module) {
            return module.load_step == syscall.step && module.load_event_number >= syscall.event_number;
        });
        return {.syscall = &syscall, .image = image != modules.end() ? &*image : nullptr};
    }

    const syscall_entry* recorded_files::syscall_at(const uint64_t step) const
    {
        const auto syscalls = trace_.syscalls();
        const auto syscall = std::ranges::lower_bound(syscalls, step, {}, &syscall_entry::step);
        return syscall != syscalls.end() && syscall->step == step ? &*syscall : nullptr;
    }

    void recorded_files::index_mappings()
    {
        mappings_.emplace();
        const auto add = [&](const std::string& path, const uint64_t step, const uint64_t event_number, const module_entry* image) {
            const auto* syscall = syscall_at(step);
            if (syscall && event_number >= syscall->event_number)
            {
                (*mappings_)[windows_path(u8_to_u16(path)).lexically_normal()].push_back({.syscall = syscall, .image = image});
            }
        };
        for (const auto& module : trace_.modules())
        {
            add(module.path, module.load_step, module.load_event_number, &module);
        }
        const auto& [regions, names] = trace_.memory_regions();
        for (const auto& region : regions)
        {
            if (region.state == mem_commit && static_cast<memory_region_kind>(region.kind) == memory_region_kind::file_section_view &&
                region.name < names.size())
            {
                add(names[region.name], region.step, region.event_number, nullptr);
            }
        }
        for (auto& mappings : *mappings_ | std::views::values)
        {
            std::ranges::sort(mappings, {}, [](const mapping& candidate) { return candidate.syscall->step; });
        }
    }

    std::vector<mapped_bytes> recorded_files::host_writes(const syscall_entry& syscall, const size_t limit)
    {
        std::vector<access_event> events(static_cast<size_t>(syscall.event_count));
        events.resize(trace_.read_events(syscall.event_number, events));

        std::vector<mapped_bytes> writes{};
        for (const auto& event : events)
        {
            if (writes.size() >= limit)
            {
                break;
            }
            if (event.kind == access_kind::host_write)
            {
                writes.push_back({.address = event.address, .data = trace_.access_data(event)});
            }
        }
        return writes;
    }

    file_contents recorded_files::rebuild_image(const mapping& mapped)
    {
        auto writes = host_writes(*mapped.syscall);
        std::erase_if(writes, [&](const mapped_bytes& write) { return !is_within(write, mapped.image->base, mapped.image->size); });
        auto file = rebuild_image_file(mapped.image->base, writes);
        return file.empty() ? nullptr : std::make_shared<const std::vector<std::byte>>(std::move(file));
    }

    // With the contents of the `others` too, so that a section of the file is large enough for each of its views.
    file_contents recorded_files::rebuild_data_file(const mapping& mapped, const std::span<const mapping> others)
    {
        std::vector<std::byte> file{};
        const auto add = [&](const mapping& part) {
            if (const auto view = part.image ? std::nullopt : read_view(*part.syscall))
            {
                place(file, view->offset, view->data);
            }
        };
        for (const auto& other : others)
        {
            if (other.syscall != mapped.syscall)
            {
                add(other);
            }
        }
        add(mapped);
        return file.empty() ? nullptr : std::make_shared<const std::vector<std::byte>>(std::move(file));
    }

    std::optional<recorded_files::view_contents> recorded_files::read_view(const syscall_entry& syscall)
    {
        const auto& regions = trace_.memory_regions().regions;
        const auto created = std::ranges::equal_range(regions, syscall.step, {}, &memory_region::step);
        const auto region = std::ranges::find_if(
            created, [&](const memory_region& entry) { return entry.state == mem_commit && entry.event_number >= syscall.event_number; });
        if (region == created.end())
        {
            return std::nullopt;
        }

        const auto writes = host_writes(syscall);
        const auto is_content = [&](const mapped_bytes& write) { return is_within(write, region->address, region->size); };
        std::vector<mapped_bytes> contents{};
        std::ranges::copy_if(writes, std::back_inserter(contents), is_content);
        view_contents view{.data = contents_at(region->address, contents)};
        if (view.data.empty())
        {
            return std::nullopt;
        }

        if (static_cast<memory_region_kind>(region->kind) == memory_region_kind::file_section_view)
        {
            // After the contents, the syscall returns the view's size, its offset in the file if the guest passed one, and
            // the base address.
            std::vector<uint64_t> results{};
            for (const auto& write : writes)
            {
                if (!is_content(write) && write.data.size() == sizeof(uint64_t))
                {
                    memcpy(&results.emplace_back(), write.data.data(), sizeof(uint64_t));
                }
            }
            if (results.size() == 3)
            {
                view.offset = results[1];
            }
        }
        return view;
    }

    bool recorded_files::is_recorded_file(const windows_path& path, const mapping& mapped)
    {
        reading_own_file_ = true;
        const auto stop_reading = utils::finally([&] { reading_own_file_ = false; });
        const auto info = emu_.file_sys.stat(path);
        if (!info)
        {
            return false;
        }

        const auto is_current = [&](const compared_file& known) {
            return known.syscall == mapped.syscall && known.size == info->st_size && known.modified.tv_sec == info->st_mtimespec.tv_sec &&
                   known.modified.tv_nsec == info->st_mtimespec.tv_nsec;
        };
        auto& known = compared_[path];
        if (!is_current(known))
        {
            const auto own = emu_.file_sys.open_read(path);
            known = {.syscall = mapped.syscall,
                     .size = info->st_size,
                     .modified = info->st_mtimespec,
                     .is_recorded = own.file && holds_recorded_bytes(*own.file, mapped)};
        }
        return known.is_recorded;
    }

    bool recorded_files::holds_recorded_bytes(i_file& file, const mapping& mapped)
    {
        if (mapped.image)
        {
            // The headers hold the link time or a hash of the image, so they tell builds of a DLL apart without reading it.
            const auto headers = host_writes(*mapped.syscall, 1);
            if (headers.empty())
            {
                return true;
            }
            std::vector<std::byte> own_headers(headers.front().data.size());
            return read_range(file, 0, own_headers) && own_headers == headers.front().data;
        }

        const auto view = read_view(*mapped.syscall);
        if (!view)
        {
            return true;
        }
        const auto size = static_cast<uint64_t>(file.size());
        const auto view_end = view->offset + view->data.size();
        const auto ends_in_view = view->data.size() % page_size != 0;
        if (size < view_end || (ends_in_view && size != view_end))
        {
            return false;
        }
        std::vector<std::byte> own_data(view->data.size());
        return read_range(file, view->offset, own_data) && own_data == view->data;
    }
}
