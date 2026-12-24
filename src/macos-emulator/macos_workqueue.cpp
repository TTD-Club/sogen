#include "macos_emulator.hpp"

#include <memory_permission.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <limits>

namespace sogen
{
    namespace
    {
        constexpr uint64_t page_size = 0x1000;
        constexpr uint64_t worker_stack_size = 512 * 1024;
        constexpr uint64_t kevent_data_size = 32 * 1024;
        constexpr uint64_t kevent_list_size = 16 * sizeof(macos_kevent_qos);
        constexpr uint64_t initial_rflags = 0x202;

        constexpr uint32_t wq_flag_thread_prio_qos = 0x00004000;
        constexpr uint32_t wq_flag_thread_overcommit = 0x00010000;
        constexpr uint32_t wq_flag_thread_reuse = 0x00020000;
        constexpr uint32_t wq_flag_thread_newspi = 0x00040000;
        constexpr uint32_t wq_flag_thread_kevent = 0x00080000;
        constexpr uint32_t wq_flag_thread_tsd_base_set = 0x00200000;
        constexpr uint32_t wq_flag_thread_workloop = 0x00400000;
        constexpr uint32_t wq_flag_thread_cooperative = 0x01000000;
        constexpr uint32_t pthread_priority_overcommit = 0x80000000;
        constexpr uint32_t thread_qos_legacy = 4;


        uint32_t priority_qos(const uint32_t priority)
        {
            const auto qos_bits = (priority >> 8) & 0xFF;
            const auto qos = std::bit_width(qos_bits);
            return qos >= 1 && qos <= 6 ? qos : thread_qos_legacy;
        }

        void initialize_floating_point_state(x86_64_emulator& emu)
        {
            x86_64_cpu::floating_point_state state{};
            state.control_word = 0x037F;
            state.mxcsr = 0x1F80;
            emu.write_floating_point_state(state);
        }

        void clear_worker_registers(x86_64_emulator& emu)
        {
            constexpr std::array registers{
                x86_register::rax, x86_register::rbx, x86_register::rcx, x86_register::rdx, x86_register::rsi,
                x86_register::rdi, x86_register::rbp, x86_register::r8,  x86_register::r9,  x86_register::r10,
                x86_register::r11, x86_register::r12, x86_register::r13, x86_register::r14, x86_register::r15,
                x86_register::fs_base, x86_register::gs_base,
            };
            for (const auto reg : registers)
            {
                emu.reg(reg, uint64_t{0});
            }
        }
    }

    bool macos_emulator::register_pthreads(const uint64_t thread_entry_point, const uint64_t workqueue_entry_point,
                                           const uint64_t pthread_size, const uint32_t tsd_offset,
                                           const uint32_t mach_thread_self_offset, const uint64_t stack_hint)
    {
        if (workqueue_entry_point == 0 || pthread_size == 0 || pthread_size > 64 * 1024 || tsd_offset >= pthread_size)
        {
            return false;
        }

        this->workqueue_.pthread_entry_point = thread_entry_point;
        this->workqueue_.entry_point = workqueue_entry_point;
        this->workqueue_.pthread_size = pthread_size;
        this->workqueue_.tsd_offset = tsd_offset;
        this->workqueue_.mach_thread_self_offset = mach_thread_self_offset;
        if (stack_hint != 0)
        {
            this->workqueue_.stack_hint = stack_hint;
        }
        return true;
    }

    void macos_emulator::open_workqueue()
    {
        this->workqueue_.opened = true;
    }

    bool macos_emulator::queue_workqueue_threads(const uint32_t count, const uint32_t priority, const bool cooperative)
    {
        if (!this->workqueue_.opened || this->workqueue_.entry_point == 0 || count > 1024)
        {
            return false;
        }

        for (uint32_t i = 0; i < count; ++i)
        {
            this->workqueue_.pending.push_back({
                .kind = macos_workqueue_request_kind::worker,
                .priority = priority,
                .cooperative = cooperative,
            });
        }
        this->schedule_workqueue_switch();
        return true;
    }

    bool macos_emulator::queue_workloop(const uint64_t workloop_id, const macos_kevent_qos& event)
    {
        if (!this->workqueue_.opened || this->workqueue_.entry_point == 0)
        {
            return false;
        }

        this->workqueue_.pending.push_back({
            .kind = macos_workqueue_request_kind::workloop,
            .workloop_id = workloop_id,
            .priority = event.qos,
            .event = event,
        });
        this->schedule_workqueue_switch();
        return true;
    }

    void macos_emulator::schedule_workqueue_switch()
    {
        if (this->workqueue_.worker_running || this->workqueue_.pthread_running || this->workqueue_.switch_scheduled ||
            this->workqueue_.pending.empty())
        {
            return;
        }

        this->workqueue_.switch_scheduled = true;
        this->after_syscall([this] {
            this->workqueue_.switch_scheduled = false;
            this->start_next_workqueue_request();
        });
    }

    void macos_emulator::create_workqueue_thread()
    {
        const auto pthread_size = page_align_up(this->workqueue_.pthread_size);
        const auto allocation_size = page_size + worker_stack_size + pthread_size;
        const auto allocation = this->memory.allocate_memory(static_cast<size_t>(allocation_size), memory_permission::read_write,
                                                             this->workqueue_.stack_hint);
        if (allocation == 0 || !this->memory.protect_memory(allocation, page_size, memory_permission::none))
        {
            throw std::runtime_error("Unable to allocate macOS workqueue stack");
        }

        const auto stack_bottom = allocation + page_size;
        const auto pthread_self = stack_bottom + worker_stack_size;
        this->workqueue_.worker = macos_workqueue_thread{
            .id = this->workqueue_.next_thread_id++,
            .port = this->mach_ports.create_kernel_object(mach_port_object::thread),
            .allocation = allocation,
            .allocation_size = allocation_size,
            .stack_bottom = stack_bottom,
            .pthread_self = pthread_self,
        };
        this->workqueue_.stack_hint = allocation + allocation_size + page_size;
    }

    void macos_emulator::configure_workqueue_thread(const macos_workqueue_request& request)
    {
        if (!this->workqueue_.worker)
        {
            this->create_workqueue_thread();
        }
        auto& worker = *this->workqueue_.worker;
        auto& cpu = this->emu();
        if (worker.initialized)
        {
            cpu.restore_registers(worker.parked_registers);
        }
        else
        {
            initialize_floating_point_state(cpu);
        }
        clear_worker_registers(cpu);

        uint64_t event_list{};
        uint64_t stack_pointer = worker.pthread_self;
        uint32_t flags = wq_flag_thread_newspi | wq_flag_thread_tsd_base_set | wq_flag_thread_prio_qos |
                         priority_qos(request.priority);
        int32_t event_count{};
        if (worker.initialized)
        {
            flags |= wq_flag_thread_reuse;
        }
        if (request.priority & pthread_priority_overcommit)
        {
            flags |= wq_flag_thread_overcommit;
        }
        if (request.cooperative)
        {
            flags |= wq_flag_thread_cooperative;
        }
        if (request.kind == macos_workqueue_request_kind::workloop)
        {
            flags |= wq_flag_thread_kevent | wq_flag_thread_workloop;
            event_list = worker.pthread_self - kevent_list_size;
            stack_pointer = event_list - kevent_data_size;
            event_count = 1;
            this->memory.write_memory(event_list, &request.event, sizeof(request.event));
            this->memory.write_memory(event_list - sizeof(request.workloop_id), &request.workloop_id, sizeof(request.workloop_id));
        }

        cpu.reg(x86_register::rip, this->workqueue_.entry_point);
        cpu.reg(x86_register::rsp, stack_pointer & ~uint64_t{0xF});
        cpu.reg(x86_register::rflags, initial_rflags);
        cpu.reg(x86_register::rdi, worker.pthread_self);
        cpu.reg(x86_register::rsi, worker.port);
        cpu.reg(x86_register::rdx, worker.stack_bottom);
        cpu.reg(x86_register::rcx, event_list);
        cpu.reg(x86_register::r8, flags);
        cpu.reg(x86_register::r9, static_cast<uint64_t>(event_count));
        cpu.set_segment_base(x86_register::gs, worker.pthread_self + this->workqueue_.tsd_offset);

        worker.initialized = true;
        this->workqueue_.current_thread_id = worker.id;
        this->workqueue_.worker_running = true;
    }

    std::optional<uint64_t> macos_emulator::create_pthread(const uint64_t function, const uint64_t argument, const uint64_t stack,
                                                           const uint64_t pthread_self, const uint32_t flags)
    {
        constexpr uint32_t pthread_start_custom = 0x01000000;
        constexpr uint32_t pthread_start_suspended = 0x20000000;
        if (this->workqueue_.pthread_entry_point == 0 || (flags & pthread_start_custom) == 0 ||
            (flags & pthread_start_suspended) != 0 || this->workqueue_.pthread_running || this->workqueue_.worker_running)
        {
            return std::nullopt;
        }

        const auto port = this->mach_ports.create_kernel_object(mach_port_object::thread);
        const auto id = this->workqueue_.next_thread_id++;
        if (this->workqueue_.mach_thread_self_offset != 0)
        {
            const uint64_t port_value = port;
            const auto port_slot = pthread_self + this->workqueue_.tsd_offset + this->workqueue_.mach_thread_self_offset;
            if (!this->memory.try_write_memory(port_slot, &port_value, sizeof(port_value)))
            {
                return std::nullopt;
            }
        }

        this->workqueue_.pthread_thread = macos_pthread_thread{.id = id, .port = port, .pthread_self = pthread_self};
        this->after_syscall(
            [this, function, argument, stack, pthread_self, flags] { this->configure_pthread(function, argument, stack, pthread_self, flags); });
        return pthread_self;
    }

    void macos_emulator::configure_pthread(const uint64_t function, const uint64_t argument, const uint64_t stack,
                                           const uint64_t pthread_self, uint32_t flags)
    {
        constexpr uint32_t pthread_start_tsd_base_set = 0x10000000;
        constexpr uint32_t pthread_start_suspended = 0x20000000;
        auto& thread = *this->workqueue_.pthread_thread;
        this->workqueue_.suspended_registers = this->emu().save_registers();
        this->workqueue_.suspended_thread_id = this->workqueue_.current_thread_id;

        initialize_floating_point_state(this->emu());
        clear_worker_registers(this->emu());
        flags = (flags | pthread_start_tsd_base_set) & ~pthread_start_suspended;
        this->emu().reg(x86_register::rip, this->workqueue_.pthread_entry_point);
        this->emu().reg(x86_register::rsp, stack);
        this->emu().reg(x86_register::rflags, initial_rflags);
        this->emu().reg(x86_register::rdi, pthread_self);
        this->emu().reg(x86_register::rsi, thread.port);
        this->emu().reg(x86_register::rdx, function);
        this->emu().reg(x86_register::rcx, argument);
        this->emu().reg(x86_register::r8, stack);
        this->emu().reg(x86_register::r9, flags);
        this->emu().set_segment_base(x86_register::gs, pthread_self + this->workqueue_.tsd_offset);
        this->workqueue_.current_thread_id = thread.id;
        this->workqueue_.pthread_running = true;
    }

    bool macos_emulator::terminate_pthread()
    {
        if (!this->workqueue_.pthread_running || !this->workqueue_.pthread_thread ||
            this->workqueue_.current_thread_id != this->workqueue_.pthread_thread->id)
        {
            return false;
        }

        this->after_syscall([this] {
            this->workqueue_.pthread_running = false;
            this->workqueue_.pthread_thread.reset();
            if (!this->workqueue_.pending.empty())
            {
                auto request = this->workqueue_.pending.front();
                this->workqueue_.pending.pop_front();
                this->configure_workqueue_thread(request);
                return;
            }
            this->emu().restore_registers(this->workqueue_.suspended_registers);
            this->workqueue_.current_thread_id = this->workqueue_.suspended_thread_id;
            this->workqueue_.suspended_registers.clear();
            this->workqueue_.suspended_thread_id = 0;
        });
        return true;
    }

    void macos_emulator::start_next_workqueue_request()
    {
        if (this->workqueue_.pending.empty())
        {
            return;
        }

        if (!this->workqueue_.worker_running)
        {
            this->workqueue_.suspended_registers = this->emu().save_registers();
            this->workqueue_.suspended_thread_id = this->workqueue_.current_thread_id;
        }

        auto request = this->workqueue_.pending.front();
        this->workqueue_.pending.pop_front();
        this->configure_workqueue_thread(request);
    }

    bool macos_emulator::return_workqueue_thread()
    {
        if (!this->workqueue_.worker_running || !this->workqueue_.worker ||
            this->workqueue_.current_thread_id != this->workqueue_.worker->id)
        {
            return false;
        }

        this->after_syscall([this] {
            auto& worker = *this->workqueue_.worker;
            worker.parked_registers = this->emu().save_registers();
            this->workqueue_.worker_running = false;

            if (!this->workqueue_.pending.empty())
            {
                auto request = this->workqueue_.pending.front();
                this->workqueue_.pending.pop_front();
                this->configure_workqueue_thread(request);
                return;
            }

            this->emu().restore_registers(this->workqueue_.suspended_registers);
            this->workqueue_.current_thread_id = this->workqueue_.suspended_thread_id;
            this->workqueue_.suspended_registers.clear();
            this->workqueue_.suspended_thread_id = 0;
        });
        return true;
    }

    uint64_t macos_emulator::current_thread_id() const
    {
        return this->workqueue_.current_thread_id;
    }

    uint32_t macos_emulator::current_thread_port() const
    {
        if (this->workqueue_.pthread_thread && this->workqueue_.current_thread_id == this->workqueue_.pthread_thread->id)
        {
            return this->workqueue_.pthread_thread->port;
        }
        if (this->workqueue_.worker && this->workqueue_.current_thread_id == this->workqueue_.worker->id)
        {
            return this->workqueue_.worker->port;
        }
        return macos_mach_ports::THREAD_PORT_NAME;
    }

    std::string macos_emulator::current_thread_name() const
    {
        if (this->workqueue_.current_thread_id == macos_workqueue_state::main_thread_id)
        {
            return this->process_name;
        }
        return (this->workqueue_.pthread_running ? "pthread-" : "workqueue-") +
               std::to_string(this->workqueue_.current_thread_id);
    }

    void macos_emulator::reset_workqueue()
    {
        this->workqueue_.reset();
    }
} // namespace sogen
