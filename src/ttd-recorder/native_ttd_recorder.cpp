#include "native_ttd_recorder.hpp"

#include <disassembler.hpp>
#include <utils/compression.hpp>

#include <algorithm>
#include <array>
#include <cstring>
#include <iomanip>
#include <random>
#include <ranges>
#include <sstream>
#include <stdexcept>

namespace sogen::ttd
{
    namespace
    {
        constexpr size_t max_instruction_size = 15;
        constexpr uint64_t maximum_manifest_size = 1024 * 1024;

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

        uint64_t last_byte(const uint64_t address, const uint64_t size)
        {
            return address + std::min<uint64_t>(size - 1, UINT64_MAX - address);
        }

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
            if (encoded.size() > maximum_manifest_size)
            {
                throw std::invalid_argument("TTD manifest exceeds 1 MiB");
            }
            return encoded;
        }

        size_t executed_size(x86_64_emulator& cpu, const uint64_t address, const size_t reported)
        {
            if (reported)
            {
                return reported;
            }
            std::array<uint8_t, max_instruction_size> bytes{};
            size_t readable = 0;
            while (readable < bytes.size() && cpu.try_read_memory(address + readable, bytes.data() + readable, 1))
            {
                ++readable;
            }
            const disassembler decoder{};
            const auto decoded = decoder.disassemble(cpu, cpu.reg<uint16_t>(x86_register::cs), std::span(bytes).first(readable), 1, address);
            return decoded.empty() ? 1 : static_cast<size_t>(decoded[0].size);
        }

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

        std::vector<std::byte> extended_reference(const std::span<const std::byte> base, const std::span<const bulk_block> between)
        {
            if (between.empty())
            {
                return {};
            }
            size_t size = base.size();
            for (const auto& block : between)
            {
                size += block->size();
            }
            std::vector<std::byte> reference{};
            reference.reserve(size);
            reference.insert(reference.end(), base.begin(), base.end());
            for (const auto& block : between)
            {
                reference.insert(reference.end(), block->begin(), block->end());
            }
            return reference;
        }
    }

    native_recorder::native_recorder(x86_64_emulator& cpu, const std::filesystem::path& path, native_recorder_settings settings)
        : cpu_(cpu),
          path_(path),
          file_(path, std::ios::binary | std::ios::trunc),
          settings_(std::move(settings))
    {
        if (!(settings_.access_mask & all_access_kinds))
        {
            throw std::invalid_argument("A TTD recording needs at least one access kind");
        }
        if (!settings_.save_state)
        {
            throw std::invalid_argument("A native TTD recording needs a state provider");
        }
        if (!file_)
        {
            throw std::runtime_error("Cannot create TTD trace: " + path.string());
        }

        std::erase_if(settings_.manifest, [](const auto& entry) { return entry.first == trace_id_key; });
        settings_.manifest.emplace_back(trace_id_key, random_trace_id());
        if (std::ranges::none_of(settings_.manifest, [](const auto& entry) { return entry.first == "checkpoint_state"; }))
        {
            settings_.manifest.emplace_back("checkpoint_state", "native-platform-opaque-v2-layout-only");
        }
        encode_manifest(settings_.manifest);

        header_.access_mask = settings_.access_mask & all_access_kinds;
        write_object(file_, header_);
        chunk_events_.reserve(events_per_chunk);
        recent_page_of_kind_.fill(no_recent_page);
        tracks_instructions_ = (header_.access_mask & static_cast<uint64_t>(access_kind::execute)) != 0;
        constexpr auto code_changes = static_cast<uint64_t>(access_kind::execute) | static_cast<uint64_t>(access_kind::write) |
                                      static_cast<uint64_t>(access_kind::host_write);
        caches_instructions_ = (header_.access_mask & code_changes) == code_changes;
        instruction_ip_ = cpu_.read_instruction_pointer();
        write_checkpoint(0);

        if (header_.access_mask & static_cast<uint64_t>(access_kind::write))
        {
            auto* hook = cpu_.hook_memory_write_data(
                0, UINT64_MAX,
                [this](cpu_interface&, const uint64_t address, const std::span<const std::byte> data) {
                    append_data(access_kind::write, address, data);
                });
            write_hook_ = scoped_hook(cpu_, hook);
            cpu_.hook_reads_no_cpu_state(hook);
        }
        if (header_.access_mask & static_cast<uint64_t>(access_kind::read))
        {
            auto* hook = cpu_.hook_memory_read_data(
                0, UINT64_MAX,
                [this](cpu_interface&, const uint64_t address, const std::span<const std::byte> data) {
                    append_data(access_kind::read, address, data);
                });
            read_hook_ = scoped_hook(cpu_, hook);
            cpu_.hook_reads_no_cpu_state(hook);
        }
        execute_hook_ = scoped_hook(
            cpu_, cpu_.hook_memory_execution_metadata([this](cpu_interface&, const uint64_t address, const size_t reported_size) {
                ++position_;
                if (tracks_instructions_)
                {
                    append_execute(address, executed_size(cpu_, address, reported_size));
                }
                else
                {
                    instruction_ip_ = address;
                }
            }));
        host_write_hook_ = scoped_hook(
            cpu_, cpu_.hook_host_memory_write([this](cpu_interface&, const uint64_t address, const std::span<const std::byte> data) {
                if (header_.access_mask & static_cast<uint64_t>(access_kind::host_write))
                {
                    append_data(access_kind::host_write, address, data);
                    return;
                }
                if (data.empty())
                {
                    return;
                }
                forget_instructions(address, data.size());
                host_changed_memory_ = true;
                if (open_input_)
                {
                    open_input_->effects.push_back({
                        .kind = native_replay_effect_kind::host_write,
                        .address = address,
                        .size = data.size(),
                        .data = {data.begin(), data.end()},
                    });
                }
            }));
        snapshots_registers_ = header_.access_mask == all_access_kinds && cpu_.get_register_generation().has_value();
        if (snapshots_registers_)
        {
            block_hook_ = scoped_hook(cpu_, cpu_.hook_basic_block([this](cpu_interface&, const basic_block&) { at_block_start_ = true; }));
        }
    }

    native_recorder::~native_recorder()
    {
        try
        {
            finish();
        }
        catch (...)
        {
        }
    }

    std::array<uint8_t, inline_data_limit> native_recorder::append_execute(const uint64_t address, const size_t size)
    {
        instruction_ip_ = address;
        access_event event{.step = position_, .ip = address, .address = address, .size = size, .kind = access_kind::execute};
        if (snapshots_registers_)
        {
            const auto changed = register_snapshots_.empty() || host_changed_memory_ ||
                                 cpu_.get_register_generation() != snapshot_register_generation_;
            const auto due = !register_snapshots_.empty() && position_ - 1 - register_snapshots_.back().step >= register_snapshot_interval;
            if (changed || (due && at_block_start_))
            {
                snapshot_registers(position_ - 1);
            }
            at_block_start_ = false;
        }

        if (size > inline_data_limit || !cpu_.try_read_memory(address, event.payload.data(), size))
        {
            throw std::runtime_error("Cannot read executed instruction bytes");
        }
        const auto* cached = caches_instructions_ ? instruction_cache_.find(address) : nullptr;
        if (cached && cached_instructions_[static_cast<size_t>(*cached)].size == size &&
            cached_instructions_[static_cast<size_t>(*cached)].bytes == event.payload)
        {
            chunk_code_ids_.push_back(cached_instructions_[static_cast<size_t>(*cached)].code_id);
        }
        else
        {
            const auto code_id = code_.id_of(event);
            chunk_code_ids_.push_back(code_id);
            if (caches_instructions_)
            {
                instruction_cache_.set(address, cached_instructions_.size());
                cached_instructions_.push_back({.size = size, .bytes = event.payload, .code_id = code_id});
                for (auto page = address / page_size; page <= last_byte(address, size) / page_size; ++page)
                {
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
        push_event(event);
        return event.payload;
    }

    void native_recorder::forget_instructions(const uint64_t address, const uint64_t size)
    {
        if (cached_pages_.empty() || !size)
        {
            return;
        }
        for (auto page = address / page_size; page <= last_byte(address, size) / page_size; ++page)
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
            for (const auto instruction : cached_pages_[static_cast<size_t>(*list)])
            {
                if (const auto* index = instruction_cache_.find(instruction))
                {
                    cached_instructions_[static_cast<size_t>(*index)].size = 0;
                }
            }
            cached_pages_[static_cast<size_t>(*list)].clear();
            code_free_page_ = page;
        }
    }

    void native_recorder::append_data(const access_kind kind, const uint64_t address, const std::span<const std::byte> data)
    {
        if (data.empty())
        {
            return;
        }
        if (kind != access_kind::read)
        {
            forget_instructions(address, data.size());
        }
        host_changed_memory_ |= kind == access_kind::host_write;
        if (kind == access_kind::host_write && open_input_)
        {
            open_input_->effects.push_back({
                .kind = native_replay_effect_kind::host_write,
                .address = address,
                .size = data.size(),
                .data = {data.begin(), data.end()},
            });
        }
        const auto ip = kind != access_kind::host_write && tracks_instructions_ ? instruction_ip_ : cpu_.read_instruction_pointer();
        access_event event{.step = position_, .ip = ip, .address = address, .size = data.size(), .kind = kind};
        if (data.size() <= inline_data_limit)
        {
            std::memcpy(event.payload.data(), data.data(), data.size());
        }
        else
        {
            const uint64_t offset = current_bulk_->size();
            const uint64_t block = bulk_table_.size();
            current_bulk_->insert(current_bulk_->end(), data.begin(), data.end());
            std::memcpy(event.payload.data(), &offset, sizeof(offset));
            std::memcpy(event.payload.data() + sizeof(offset), &block, sizeof(block));
        }
        push_event(event);
    }

    void native_recorder::note_thread(const access_event& event)
    {
        if (!settings_.current_thread)
        {
            return;
        }
        const auto current = settings_.current_thread();
        if (!current || running_thread_ == current->id)
        {
            return;
        }
        running_thread_ = current->id;
        threads_.switches.push_back({.step = event.step, .event_number = header_.event_count - 1, .thread_id = current->id});
        threads_.names[current->id] = current->name;
        if (std::ranges::find(thread_stacks_, current->id, &thread_stack::thread_id) == thread_stacks_.end())
        {
            thread_stacks_.push_back({.thread_id = current->id,
                                      .step = event.step,
                                      .event_number = header_.event_count - 1,
                                      .stack_base = current->stack_base,
                                      .stack_limit = current->stack_limit});
        }
    }

    void native_recorder::push_event(const access_event& event)
    {
        chunk_events_.push_back(event);
        ++header_.event_count;
        if (event.kind == access_kind::execute || !tracks_instructions_)
        {
            note_thread(event);
        }
        const auto first_page = event.address / page_size;
        const auto last_page = last_byte(event.address, event.size) / page_size;
        auto& recent_page = recent_page_of_kind_[static_cast<size_t>(event.kind)];
        if (first_page != last_page || recent_page != first_page)
        {
            for (auto page = first_page; page <= last_page; ++page)
            {
                const auto* kinds = chunk_pages_.find(page);
                if (!kinds)
                {
                    chunk_page_list_.push_back(page);
                }
                chunk_pages_.set(page, (kinds ? *kinds : 0) | static_cast<uint64_t>(event.kind));
            }
            recent_page = first_page == last_page ? first_page : no_recent_page;
        }
        if (chunk_events_.size() == events_per_chunk)
        {
            flush_chunk();
        }
    }

    void native_recorder::flush_chunk()
    {
        if (chunk_events_.empty())
        {
            return;
        }
        auto events = std::make_shared<const std::vector<access_event>>(std::move(chunk_events_));
        chunk_events_ = {};
        chunk_events_.reserve(events_per_chunk);
        auto code_ids = std::move(chunk_code_ids_);
        chunk_code_ids_ = {};
        chunk_code_ids_.reserve(code_ids.size());
        chunk_bulk_bytes bulk{.block = bulk_table_.size(), .offset = chunk_bulk_start_};
        if (current_bulk_->size() > chunk_bulk_start_)
        {
            bulk.bytes = std::make_shared<const std::vector<std::byte>>(current_bulk_->begin() + static_cast<ptrdiff_t>(chunk_bulk_start_),
                                                                        current_bulk_->end());
        }
        chunk_bulk_start_ = current_bulk_->size();

        const auto index = static_cast<uint32_t>(chunks_.size());
        chunks_.push_back({.first_event = header_.event_count - events->size(),
                           .event_count = events->size(),
                           .first_step = events->front().step,
                           .last_step = events->back().step});
        for (const auto page : chunk_page_list_)
        {
            pages_.push_back({.page = page, .chunk = index, .kinds = static_cast<uint32_t>(*chunk_pages_.find(page))});
        }
        chunk_pages_.clear();
        chunk_page_list_.clear();
        recent_page_of_kind_.fill(no_recent_page);
        chunk_compressor_.submit_job(index, [events, code_ids = std::move(code_ids), bulk = std::move(bulk)] {
            return utils::compression::zstd::compress(encode_chunk(*events, code_ids, bulk), chunk_compression_level, 0);
        });
        write_compressed(false);
    }

    void native_recorder::close_bulk_block()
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

    void native_recorder::write_compressed(const bool wait)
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

    void native_recorder::write_checkpoint(const uint64_t step)
    {
        auto state = std::make_shared<const std::vector<std::byte>>(settings_.save_state());
        const auto index = static_cast<uint64_t>(checkpoints_.size());
        if (!index)
        {
            checkpoints_.push_back({.step = step});
            checkpoint_compressor_.submit_job(
                index, [state] { return utils::compression::zstd::compress(*state, checkpoint_compression_level, 0); });
            base_states_.assign(checkpoint_levels, state);
            write_compressed(false);
            return;
        }
        const auto [level, distance] = checkpoint_level(index, checkpoints_per_level, checkpoint_levels);
        std::vector<bulk_block> between{};
        if (distance <= recent_bulk_.size())
        {
            between.assign(recent_bulk_.end() - static_cast<ptrdiff_t>(distance), recent_bulk_.end());
        }
        checkpoints_.push_back({.step = step, .base = index - distance});
        checkpoint_compressor_.submit_job(index, [state, base = base_states_[level], between = std::move(between)] {
            const auto reference = extended_reference(*base, between);
            return utils::compression::zstd::compress_with_reference(*state,
                                                                      reference.empty() ? std::span(*base) : std::span(reference));
        });
        std::fill_n(base_states_.begin(), level + 1, state);
        write_compressed(false);
    }

    void native_recorder::checkpoint()
    {
        if (finished_)
        {
            throw std::runtime_error("Cannot checkpoint a finished TTD trace");
        }
        if (position_ <= checkpoints_.back().step)
        {
            throw std::runtime_error("TTD checkpoints must have increasing instruction positions");
        }
        flush_chunk();
        close_bulk_block();
        write_checkpoint(position_);
    }

    void native_recorder::snapshot_registers(const uint64_t position)
    {
        host_changed_memory_ = false;
        snapshot_register_generation_ = cpu_.get_register_generation();
        auto registers = std::make_shared<const std::vector<std::byte>>(cpu_.save_registers());
        const auto index = static_cast<uint64_t>(register_snapshots_.size());
        register_snapshot_entry entry{.step = position, .event_number = header_.event_count};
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

    void native_recorder::enter_syscall(const uint32_t id, const std::string_view name, const std::array<uint64_t, 4> arguments,
                                        const uint64_t stack_pointer)
    {
        if (open_syscall_)
        {
            throw std::runtime_error("Nested native TTD syscall observation");
        }
        open_syscall_ = std::pair(syscall_entry{.step = position_, .event_number = header_.event_count, .id = id},
                                  syscall_register_entry{.arguments = arguments, .stack_pointer = stack_pointer});
        syscalls_.names[id] = std::string(name);
    }

    void native_recorder::leave_syscall(const uint64_t result)
    {
        if (!open_syscall_)
        {
            return;
        }
        auto [entry, registers] = std::move(*open_syscall_);
        open_syscall_.reset();
        entry.event_count = header_.event_count - entry.event_number;
        entry.result = result;
        registers.resume_result = result;
        syscalls_.entries.push_back(entry);
        syscalls_.registers.push_back(registers);
    }

    void native_recorder::begin_input(const native_replay_input_kind kind, const uint64_t call, const uint64_t argument)
    {
        if (open_input_)
        {
            throw std::runtime_error("Nested native replay input");
        }
        open_input_.emplace(native_replay_input{.step = position_, .kind = kind, .call = call, .argument = argument});
    }

    void native_recorder::finish_input(const uint8_t continuation, std::vector<std::byte> state)
    {
        if (!open_input_)
        {
            throw std::runtime_error("Native replay input ended without a matching begin");
        }
        open_input_->continuation = continuation;
        open_input_->state = utils::compression::zstd::compress_with_reference(state, replay_state_reference_);
        if (open_input_->state.empty())
        {
            throw std::runtime_error("Cannot compress native replay input state");
        }
        replay_state_reference_ = std::move(state);
        replay_inputs_.delta_states = true;
        replay_inputs_.inputs.push_back(std::move(*open_input_));
        open_input_.reset();
    }

    void native_recorder::cancel_input()
    {
        if (!open_input_)
        {
            throw std::runtime_error("Native replay input cancelled without a matching begin");
        }
        if (!open_input_->effects.empty())
        {
            throw std::runtime_error("Cannot cancel a native replay input after it changed guest state");
        }
        open_input_.reset();
    }

    void native_recorder::add_network_event(native_network_record event)
    {
        event.step = position_;
        if (!network_events_.events.empty() && event.step < network_events_.events.back().step)
        {
            throw std::runtime_error("Native network event position moved backwards");
        }
        network_events_.events.push_back(std::move(event));
    }

    void native_recorder::add_process_image(native_process_image_info image)
    {
        process_images_.push_back({
            .step = position_,
            .event_number = header_.event_count,
            .executable = std::move(image.executable),
            .arguments = std::move(image.arguments),
            .environment = std::move(image.environment),
        });
    }

    void native_recorder::add_module(const native_module_info& module)
    {
        auto exports = std::make_shared<std::vector<module_export>>(module.exports);
        std::ranges::sort(*exports, {}, [](const module_export& symbol) { return std::tie(symbol.rva, symbol.name); });
        loaded_modules_[module.base] = modules_.size();
        modules_.push_back({.base = module.base,
                            .size = module.size,
                            .load_step = position_,
                            .load_event_number = header_.event_count,
                            .name = module.name,
                            .path = module.path,
                            .exports = std::move(exports),
                            .machine = module.machine});
    }

    void native_recorder::remove_module(const uint64_t base)
    {
        const auto loaded = loaded_modules_.find(base);
        if (loaded == loaded_modules_.end())
        {
            return;
        }
        auto& module = modules_[loaded->second];
        module.unload_step = position_;
        module.unload_event_number = header_.event_count;
        loaded_modules_.erase(loaded);
    }

    void native_recorder::add_initial_memory_region(const native_memory_region& region)
    {
        uint32_t name = UINT32_MAX;
        if (!region.name.empty())
        {
            const auto known = memory_region_names_.try_emplace(region.name, static_cast<uint32_t>(memory_regions_.names.size()));
            if (known.second)
            {
                memory_regions_.names.push_back(region.name);
            }
            name = known.first->second;
        }
        memory_regions_.regions.push_back({.address = region.address,
                                           .size = region.size,
                                           .allocation_base = region.address,
                                           .allocation_protection = region.protection,
                                           .state = 0x1000,
                                           .protection = region.protection,
                                           .name = name});
    }

    void native_recorder::memory_changed(const native_memory_region& region)
    {
        if (!region.size)
        {
            return;
        }
        mapping_changes_.push_back(
            {.step = position_, .event_number = header_.event_count, .address = region.address, .size = region.size});
        forget_instructions(region.address, region.size);
        if (open_input_)
        {
            open_input_->effects.push_back({
                .kind = region.change,
                .address = region.address,
                .size = region.size,
                .protection = region.protection,
            });
        }
        uint32_t name = UINT32_MAX;
        if (!region.name.empty())
        {
            const auto known = memory_region_names_.try_emplace(region.name, static_cast<uint32_t>(memory_regions_.names.size()));
            if (known.second)
            {
                memory_regions_.names.push_back(region.name);
            }
            name = known.first->second;
        }
        memory_regions_.regions.push_back({.step = position_,
                                           .event_number = header_.event_count,
                                           .address = region.address,
                                           .size = region.size,
                                           .allocation_base = region.mapped ? region.address : 0,
                                           .allocation_protection = region.mapped ? region.protection : 0,
                                           .state = region.mapped ? 0x1000U : 0x10000U,
                                           .protection = region.mapped ? region.protection : 0,
                                           .name = name});
    }

    uint64_t native_recorder::append_to_file(const std::span<const std::byte> bytes)
    {
        const auto offset = static_cast<uint64_t>(file_.tellp());
        file_.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        if (!file_)
        {
            throw std::runtime_error("TTD trace write failed");
        }
        return offset;
    }

    void native_recorder::set_manifest(std::string key, std::string value)
    {
        std::erase_if(settings_.manifest, [&](const auto& entry) { return entry.first == key; });
        settings_.manifest.emplace_back(std::move(key), std::move(value));
    }

    void native_recorder::finish()
    {
        if (finished_)
        {
            return;
        }
        finished_ = true;
        if (open_syscall_)
        {
            leave_syscall(cpu_.reg<uint64_t>(x86_register::rax));
        }
        if (open_input_)
        {
            throw std::runtime_error("Cannot finish TTD trace inside a native replay input");
        }
        write_hook_.remove();
        read_hook_.remove();
        execute_hook_.remove();
        host_write_hook_.remove();
        block_hook_.remove();
        if (snapshots_registers_ && (register_snapshots_.empty() || register_snapshots_.back().step < position_))
        {
            snapshot_registers(position_);
        }
        flush_chunk();
        close_bulk_block();
        if (checkpoints_.back().step < position_)
        {
            write_checkpoint(position_);
            close_bulk_block();
        }
        write_compressed(true);
        register_base_.reset();
        base_states_.clear();
        recent_bulk_.clear();
        header_.instruction_count = position_;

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
        const auto code = utils::compression::zstd::compress(bytes_of(code_.entries()), code_table_compression_level);
        const auto manifest = encode_manifest(settings_.manifest);
        const auto syscalls = encode_syscalls(syscalls_);
        const auto syscall_registers = encode_syscall_registers(syscalls_.entries, syscalls_.registers);
        const auto modules = encode_modules(modules_);
        const auto threads = encode_threads(threads_);
        const auto exports = encode_exports(modules_);
        const auto machines = encode_module_machines(modules_);
        const auto snapshots = encode_register_snapshots(register_snapshots_);
        const auto mappings = encode_mapping_changes(mapping_changes_);
        const auto stacks = encode_thread_stacks(thread_stacks_);
        const auto regions = encode_memory_regions(memory_regions_);
        const auto process_images = encode_process_images(process_images_);
        const auto replay_inputs = encode_native_replay_delta_inputs(replay_inputs_);
        const auto network_events = encode_native_network_records(network_events_);

        const std::array sections{
            section_entry{.type = section_type::chunk_table, .offset = append_to_file(bytes_of(chunks_)), .size = chunks_.size()},
            section_entry{.type = section_type::checkpoint_table,
                          .offset = append_to_file(bytes_of(checkpoints_)),
                          .size = checkpoints_.size()},
            section_entry{.type = section_type::page_index, .offset = append_to_file(bytes_of(page_blocks)), .size = page_blocks.size()},
            section_entry{.type = section_type::code_table, .offset = append_to_file(code), .size = code.size()},
            section_entry{.type = section_type::bulk_table, .offset = append_to_file(bytes_of(bulk_table_)), .size = bulk_table_.size()},
            section_entry{.type = section_type::manifest, .offset = append_to_file(manifest), .size = manifest.size()},
            section_entry{.type = section_type::syscalls, .offset = append_to_file(syscalls), .size = syscalls.size()},
            section_entry{.type = section_type::modules, .offset = append_to_file(modules), .size = modules.size()},
            section_entry{.type = section_type::threads, .offset = append_to_file(threads), .size = threads.size()},
            section_entry{.type = section_type::exports, .offset = append_to_file(exports), .size = exports.size()},
            section_entry{.type = section_type::register_snapshots, .offset = append_to_file(snapshots), .size = snapshots.size()},
            section_entry{.type = section_type::mapping_changes, .offset = append_to_file(mappings), .size = mappings.size()},
            section_entry{.type = section_type::module_machines, .offset = append_to_file(machines), .size = machines.size()},
            section_entry{.type = section_type::thread_stacks, .offset = append_to_file(stacks), .size = stacks.size()},
            section_entry{.type = section_type::memory_regions, .offset = append_to_file(regions), .size = regions.size()},
            section_entry{.type = section_type::syscall_registers,
                          .offset = append_to_file(syscall_registers),
                          .size = syscall_registers.size()},
            section_entry{.type = section_type::process_images,
                          .offset = append_to_file(process_images),
                          .size = process_images.size()},
            section_entry{.type = section_type::native_replay_delta_inputs,
                          .offset = append_to_file(replay_inputs),
                          .size = replay_inputs.size()},
            section_entry{.type = section_type::native_network_events,
                          .offset = append_to_file(network_events),
                          .size = network_events.size()},
        };
        header_.section_count = sections.size();
        header_.section_table_offset = append_to_file(std::as_bytes(std::span(sections)));
        file_.seekp(0);
        write_object(file_, header_);
        file_.flush();
        if (!file_)
        {
            throw std::runtime_error("Cannot finalize TTD trace");
        }
    }
}
