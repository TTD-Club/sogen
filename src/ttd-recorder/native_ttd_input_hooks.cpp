#include "native_ttd_input_hooks.hpp"

#include <chrono>
#include <stdexcept>
#include <utility>
#include <vector>

namespace sogen::ttd
{
    void write_host_timestamp_counter(x86_64_emulator& cpu, const bool rdtscp)
    {
        const auto value = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch()).count());
        cpu.reg(x86_register::rax, static_cast<uint32_t>(value));
        cpu.reg(x86_register::rdx, static_cast<uint32_t>(value >> 32U));
        if (rdtscp)
        {
            cpu.reg(x86_register::rcx, uint64_t{0});
        }
    }

    scoped_hook hook_timestamp_inputs(x86_64_emulator& cpu, timestamp_input_callback callback)
    {
        auto* rdtsc = cpu.hook_instruction(x86_hookable_instructions::rdtsc,
                                           [callback](cpu_interface&, uint64_t) { return callback(false); });
        auto* rdtscp = cpu.hook_instruction(x86_hookable_instructions::rdtscp,
                                            [callback = std::move(callback)](cpu_interface&, uint64_t) {
                                                return callback(true);
                                            });
        if (rdtsc == nullptr || rdtscp == nullptr)
        {
            if (rdtsc != nullptr)
            {
                cpu.delete_hook(rdtsc);
            }
            if (rdtscp != nullptr)
            {
                cpu.delete_hook(rdtscp);
            }
            throw std::runtime_error("Selected CPU engine cannot record deterministic RDTSC/RDTSCP inputs");
        }
        return scoped_hook{cpu, std::vector{rdtsc, rdtscp}};
    }
}
