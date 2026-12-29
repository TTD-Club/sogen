#include "memory_artifact_reporter.hpp"

#include <algorithm>
#include <string_view>
#include <type_traits>
#include <variant>
#include <vector>

namespace sogen
{
    namespace
    {
        bool captures_allocation(const memory_region_kind kind)
        {
            return kind == memory_region_kind::private_allocation || kind == memory_region_kind::pagefile_section_view ||
                   kind == memory_region_kind::placeholder_backed_allocation;
        }

        uint32_t protection(const nt_memory_permission permission)
        {
            return static_cast<uint32_t>(static_cast<uint8_t>(permission.flattened()));
        }

        bool executable(const nt_memory_permission permission)
        {
            return is_executable(permission.common);
        }

        class memory_artifact_reporter final : public analysis_reporter
        {
          public:
            memory_artifact_reporter(windows_emulator& emu, memory_artifact_reporter_options options)
                : emu_(emu),
                  capture_process_(options.capture_process),
                  writer_(native_memory_artifact_options{
                              .output_directory = std::move(options.output_directory),
                              .platform = "windows",
                              .process_id = emu.process.process_id,
                              .max_dump_bytes = options.max_dump_bytes,
                              .max_process_bytes = options.max_process_bytes,
                              .max_total_bytes = options.max_total_bytes,
                          },
                          [&emu](const uint64_t address, void* data, const size_t size) {
                              return emu.memory.try_read_memory(address, data, size);
                          })
            {
            }

            void report(const analysis_event& event) override
            {
                std::visit(
                    [this](const auto& record) {
                        using event_type = std::decay_t<decltype(record)>;
                        if constexpr (std::is_same_v<event_type, memory_allocate_event>)
                        {
                            if (record.commit)
                            {
                                this->dynamic_allocations_.insert(record.address);
                                this->capture_allocation(record.address, "executable_allocation", record.header.instruction_count,
                                                         record.address, record.length, false);
                            }
                        }
                        else if constexpr (std::is_same_v<event_type, memory_protect_event>)
                        {
                            this->capture_allocation(record.address, "executable_protection", record.header.instruction_count,
                                                     record.address, record.length, true);
                        }
                        else if constexpr (std::is_same_v<event_type, thread_create_event>)
                        {
                            this->capture_allocation(record.start_address, "thread_start", record.header.instruction_count,
                                                     record.start_address, 1, true);
                        }
                        else if constexpr (std::is_same_v<event_type, run_finished_event> ||
                                           std::is_same_v<event_type, run_failed_event>)
                        {
                            this->capture_end(record.header.instruction_count);
                        }
                    },
                    event);
            }

          private:
            windows_emulator& emu_;
            bool capture_process_{};
            native_memory_artifact_writer writer_;
            std::set<uint64_t> dynamic_allocations_{};
            bool end_captured_{};

            void capture_allocation(const uint64_t address, const std::string& trigger, const uint64_t position,
                                    const uint64_t trigger_address, const uint64_t trigger_size, const bool require_executable)
            {
                const auto allocation = this->emu_.memory.get_region_info(address);
                if (!allocation.is_committed || !captures_allocation(allocation.kind))
                {
                    return;
                }
                const auto regions = this->emu_.memory.get_committed_regions(allocation.allocation_base);
                if (require_executable && std::ranges::none_of(regions, [](const auto& region) {
                        return executable(region.permissions);
                    }))
                {
                    return;
                }
                for (const auto& region : regions)
                {
                    this->writer_.capture_region(
                        {.address = region.start, .size = region.length, .protection = protection(region.permissions)},
                        trigger, position, trigger_address, trigger_size);
                }
            }

            std::vector<native_memory_region> process_regions() const
            {
                struct prioritized_region
                {
                    uint8_t priority{};
                    native_memory_region region{};
                };

                std::vector<prioritized_region> prioritized{};
                for (const auto& [base, reservation] : this->emu_.memory.get_reserved_regions())
                {
                    if (reservation.kind == memory_region_kind::host_reserved || reservation.kind == memory_region_kind::mmio ||
                        reservation.kind == memory_region_kind::placeholder)
                    {
                        continue;
                    }
                    for (const auto& [address, region] : reservation.committed_regions)
                    {
                        const auto allocation = captures_allocation(reservation.kind);
                        uint8_t priority{3};
                        if (allocation && executable(region.permissions))
                        {
                            priority = 0;
                        }
                        else if (reservation.kind == memory_region_kind::section_image)
                        {
                            priority = 1;
                        }
                        else if (allocation)
                        {
                            priority = 2;
                        }
                        prioritized.push_back(
                            {.priority = priority,
                             .region = {.address = address,
                                        .size = region.length,
                                        .protection = protection(region.permissions)}});
                    }
                }
                std::ranges::sort(prioritized, {}, [](const prioritized_region& item) {
                    return std::pair{item.priority, item.region.address};
                });

                std::vector<native_memory_region> regions{};
                regions.reserve(prioritized.size());
                for (const auto& item : prioritized)
                {
                    regions.push_back(item.region);
                }
                return regions;
            }

            void capture_end(const uint64_t position)
            {
                if (this->end_captured_)
                {
                    return;
                }
                this->end_captured_ = true;
                for (const auto address : this->dynamic_allocations_)
                {
                    this->capture_allocation(address, "process_exit", position, address, 1, true);
                }
                if (this->capture_process_)
                {
                    const auto regions = this->process_regions();
                    this->writer_.capture_process(regions, "analysis_end", position);
                }
            }
        };
    } // namespace

    std::unique_ptr<analysis_reporter> create_memory_artifact_reporter(windows_emulator& emu,
                                                                        memory_artifact_reporter_options options)
    {
        return std::make_unique<memory_artifact_reporter>(emu, std::move(options));
    }
} // namespace sogen
