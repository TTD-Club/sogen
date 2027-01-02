#include "ttd_scan.hpp"
#include "ttd_playback.hpp"

#include <optional>
#include <ranges>

namespace sogen::ttd
{
    namespace
    {
        std::vector<std::pair<uint64_t, uint64_t>> committed_memory(const windows_emulator& win_emu)
        {
            std::vector<std::pair<uint64_t, uint64_t>> committed{};
            for (const auto& reservation : win_emu.memory.get_reserved_regions() | std::views::values)
            {
                if (reservation.kind == memory_region_kind::mmio || reservation.kind == memory_region_kind::host_reserved)
                {
                    continue;
                }
                for (const auto& [address, region] : reservation.committed_regions)
                {
                    committed.emplace_back(address, region.length);
                }
            }
            return committed;
        }

        // Shows an observer what an emulator does. The replay verifier checks it against the recording.
        class observed_emulator
        {
          public:
            observed_emulator(windows_emulator& win_emu, trace& recorded, replay_observer& observer)
                : win_emu_(win_emu),
                  recorded_writes_(recorded, recorded.first_event_after(win_emu.get_executed_instructions()))
            {
                auto& cpu = win_emu.emu();
                const auto has_writes = (recorded.access_mask() & static_cast<uint64_t>(access_kind::write)) != 0;
                write_hook_ = scoped_hook(
                    cpu,
                    cpu.hook_memory_write_data(
                        0, UINT64_MAX, [this, &observer, has_writes](cpu_interface&, uint64_t address, std::span<const std::byte> data) {
                            if (data.empty())
                            {
                                return;
                            }
                            if (has_writes)
                            {
                                recorded_writes_.next(static_cast<uint64_t>(access_kind::write));
                            }
                            observer.on_write(this->event(access_kind::write, address, data.size()), recorded_writes_.last_number());
                        }));
                execute_hook_ = scoped_hook(
                    cpu, cpu.hook_memory_execution_metadata([this, &observer](cpu_interface&, const uint64_t address, const size_t size) {
                        observer.on_execute(this->event(access_kind::execute, address, size));
                    }));
                win_emu.memory.set_mapping_change_callback(
                    [&observer](const uint64_t address, const uint64_t size) { observer.on_mapping_change(address, size); });
            }

            ~observed_emulator()
            {
                win_emu_.memory.set_mapping_change_callback({});
            }

            observed_emulator(const observed_emulator&) = delete;
            observed_emulator& operator=(const observed_emulator&) = delete;
            observed_emulator(observed_emulator&&) = delete;
            observed_emulator& operator=(observed_emulator&&) = delete;

          private:
            windows_emulator& win_emu_;
            event_reader recorded_writes_;
            scoped_hook write_hook_{};
            scoped_hook execute_hook_{};

            access_event event(const access_kind kind, const uint64_t address, const size_t size) const
            {
                return {.step = win_emu_.get_executed_instructions(),
                        .ip = win_emu_.active_cpu().read_instruction_pointer(),
                        .address = address,
                        .size = size,
                        .kind = kind};
            }
        };
    }

    void scan_playback(trace& recorded, const scan_factory& create)
    {
        playback player(recorded, recorded.start_position());
        auto& observer = create({.cpu = player.cpu(), .position = player.position(), .committed = player.private_memory()});
        player.observe(&observer);
        player.run_to(recorded.metadata().instruction_count);
        observer.on_end(player.position());
    }

    seek_result scan_replay(windows_emulator& win_emu, trace& recorded, const scan_factory& create, const bool strict)
    {
        replay_observer* observer{};
        std::optional<observed_emulator> observed{};
        const auto result = replay_to_end(
            win_emu, recorded,
            [&] {
                observer = &create(
                    {.cpu = win_emu.x64_emu(), .position = win_emu.get_executed_instructions(), .committed = committed_memory(win_emu)});
                observed.emplace(win_emu, recorded, *observer);
            },
            strict);
        observer->on_end(win_emu.get_executed_instructions());
        return result;
    }
}
