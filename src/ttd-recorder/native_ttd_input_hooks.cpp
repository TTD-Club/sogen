#include "native_ttd_input_hooks.hpp"

#include <algorithm>
#include <chrono>
#include <stdexcept>
#include <utility>
#include <array>
#include <span>
#include <vector>

namespace sogen::ttd
{
    namespace
    {
        constexpr uint64_t fnv_prime = 1099511628211ULL;
    }

    native_input_hasher::native_input_hasher(x86_64_emulator& cpu, const uint64_t call)
        : cpu_(cpu)
    {
        const std::array values{
            call,
            cpu.read_instruction_pointer(),
            cpu.reg<uint64_t>(x86_register::rdi),
            cpu.reg<uint64_t>(x86_register::rsi),
            cpu.reg<uint64_t>(x86_register::rdx),
            cpu.reg<uint64_t>(x86_register::r10),
            cpu.reg<uint64_t>(x86_register::r8),
            cpu.reg<uint64_t>(x86_register::r9),
        };
        for (const auto value : values)
        {
            this->add(value);
        }
    }

    void native_input_hasher::add(const uint64_t value)
    {
        this->add_bytes(std::as_bytes(std::span{&value, size_t{1}}));
    }

    void native_input_hasher::add_memory(uint64_t address, uint64_t size)
    {
        this->add(address);
        this->add(size);
        std::array<std::byte, 4096> buffer{};
        while (size != 0)
        {
            const auto chunk = static_cast<size_t>(std::min<uint64_t>(size, buffer.size()));
            if (!cpu_.try_read_memory(address, buffer.data(), chunk))
            {
                this->add(UINT64_MAX);
                return;
            }
            this->add_bytes(std::span(buffer).first(chunk));
            address += chunk;
            size -= chunk;
        }
    }

    uint64_t native_input_hasher::value() const
    {
        return hash_;
    }

    void native_input_hasher::add_bytes(const std::span<const std::byte> bytes)
    {
        for (const auto value : bytes)
        {
            hash_ = (hash_ ^ std::to_integer<uint8_t>(value)) * fnv_prime;
        }
    }

    void write_timestamp_counter(x86_64_emulator& cpu, const bool rdtscp, const uint64_t value)
    {
        cpu.reg(x86_register::rax, static_cast<uint32_t>(value));
        cpu.reg(x86_register::rdx, static_cast<uint32_t>(value >> 32U));
        if (rdtscp)
        {
            cpu.reg(x86_register::rcx, uint64_t{0});
        }
    }

    void write_host_timestamp_counter(x86_64_emulator& cpu, const bool rdtscp)
    {
        const auto value = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch()).count());
        write_timestamp_counter(cpu, rdtscp, value);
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
