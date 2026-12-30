#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <string>
#include <vector>
#include <serialization.hpp>

namespace sogen
{
#pragma pack(push, 1)

    // Darwin's kevent_qos_s ABI. Keeping the guest layout explicit avoids depending on host SDK headers.
    struct macos_kevent_qos
    {
        uint64_t ident{};
        int16_t filter{};
        uint16_t flags{};
        uint32_t qos{};
        uint64_t udata{};
        uint32_t fflags{};
        uint32_t xflags{};
        int64_t data{};
        std::array<uint64_t, 4> ext{};
    };

    struct macos_pthread_registration_data
    {
        uint64_t version{};
        uint64_t dispatch_queue_offset{};
        uint64_t main_qos{};
        uint32_t tsd_offset{};
        uint32_t return_to_kernel_offset{};
        uint32_t mach_thread_self_offset{};
        uint64_t stack_addr_hint{};
        uint32_t mutex_default_policy{};
        uint32_t joinable_offset_bits{};
        uint32_t workqueue_quantum_expiry_offset{};
    };

#pragma pack(pop)
    static_assert(sizeof(macos_kevent_qos) == 72);
    static_assert(sizeof(macos_pthread_registration_data) == 56);

    enum class macos_workqueue_request_kind : uint8_t
    {
        worker,
        workloop,
    };

    struct macos_workqueue_request
    {
        macos_workqueue_request_kind kind{};
        uint64_t workloop_id{};
        uint32_t priority{};
        bool cooperative{};
        macos_kevent_qos event{};
    };

    struct macos_workqueue_thread
    {
        uint64_t id{};
        uint32_t port{};
        uint64_t allocation{};
        uint64_t allocation_size{};
        uint64_t stack_bottom{};
        uint64_t pthread_self{};
        bool initialized{};
        std::vector<std::byte> parked_registers{};
    };

    struct macos_pthread_thread
    {
        uint64_t id{};
        uint32_t port{};
        uint64_t pthread_self{};
    };

    struct macos_workqueue_state
    {
        static constexpr uint64_t main_thread_id = 0x1000;

        uint64_t entry_point{};
        uint64_t pthread_entry_point{};
        uint64_t pthread_size{};
        uint32_t tsd_offset{};
        uint32_t mach_thread_self_offset{};
        uint64_t stack_hint{0x700000000000};
        bool opened{};
        bool switch_scheduled{};
        bool worker_running{};
        bool pthread_running{};
        uint64_t current_thread_id{main_thread_id};
        uint64_t next_thread_id{main_thread_id + 1};
        std::optional<macos_workqueue_thread> worker{};
        std::optional<macos_pthread_thread> pthread_thread{};
        std::deque<macos_workqueue_request> pending{};
        std::vector<std::byte> suspended_registers{};
        uint64_t suspended_thread_id{};

        void serialize(utils::buffer_serializer& buffer) const
        {
            const auto write_event = [&buffer](const macos_kevent_qos& event) {
                buffer.write(event.ident);
                buffer.write(event.filter);
                buffer.write(event.flags);
                buffer.write(event.qos);
                buffer.write(event.udata);
                buffer.write(event.fflags);
                buffer.write(event.xflags);
                buffer.write(event.data);
                buffer.write(event.ext);
            };
            buffer.write(this->entry_point);
            buffer.write(this->pthread_entry_point);
            buffer.write(this->pthread_size);
            buffer.write(this->tsd_offset);
            buffer.write(this->mach_thread_self_offset);
            buffer.write(this->stack_hint);
            buffer.write(this->opened);
            buffer.write(this->switch_scheduled);
            buffer.write(this->worker_running);
            buffer.write(this->pthread_running);
            buffer.write(this->current_thread_id);
            buffer.write(this->next_thread_id);
            buffer.write(this->worker.has_value());
            if (this->worker)
            {
                buffer.write(this->worker->id);
                buffer.write(this->worker->port);
                buffer.write(this->worker->allocation);
                buffer.write(this->worker->allocation_size);
                buffer.write(this->worker->stack_bottom);
                buffer.write(this->worker->pthread_self);
                buffer.write(this->worker->initialized);
                buffer.write(this->worker->parked_registers);
            }
            buffer.write(this->pthread_thread.has_value());
            if (this->pthread_thread)
            {
                buffer.write(this->pthread_thread->id);
                buffer.write(this->pthread_thread->port);
                buffer.write(this->pthread_thread->pthread_self);
            }
            buffer.write<uint64_t>(this->pending.size());
            for (const auto& request : this->pending)
            {
                buffer.write(request.kind);
                buffer.write(request.workloop_id);
                buffer.write(request.priority);
                buffer.write(request.cooperative);
                write_event(request.event);
            }
            buffer.write(this->suspended_registers);
            buffer.write(this->suspended_thread_id);
        }

        void deserialize(utils::buffer_deserializer& buffer)
        {
            const auto read_event = [&buffer](macos_kevent_qos& event) {
                buffer.read(event.ident);
                buffer.read(event.filter);
                buffer.read(event.flags);
                buffer.read(event.qos);
                buffer.read(event.udata);
                buffer.read(event.fflags);
                buffer.read(event.xflags);
                buffer.read(event.data);
                buffer.read(event.ext);
            };
            buffer.read(this->entry_point);
            buffer.read(this->pthread_entry_point);
            buffer.read(this->pthread_size);
            buffer.read(this->tsd_offset);
            buffer.read(this->mach_thread_self_offset);
            buffer.read(this->stack_hint);
            buffer.read(this->opened);
            buffer.read(this->switch_scheduled);
            buffer.read(this->worker_running);
            buffer.read(this->pthread_running);
            buffer.read(this->current_thread_id);
            buffer.read(this->next_thread_id);
            if (buffer.read<bool>())
            {
                this->worker.emplace();
                buffer.read(this->worker->id);
                buffer.read(this->worker->port);
                buffer.read(this->worker->allocation);
                buffer.read(this->worker->allocation_size);
                buffer.read(this->worker->stack_bottom);
                buffer.read(this->worker->pthread_self);
                buffer.read(this->worker->initialized);
                buffer.read(this->worker->parked_registers);
            }
            else
            {
                this->worker.reset();
            }
            if (buffer.read<bool>())
            {
                this->pthread_thread.emplace();
                buffer.read(this->pthread_thread->id);
                buffer.read(this->pthread_thread->port);
                buffer.read(this->pthread_thread->pthread_self);
            }
            else
            {
                this->pthread_thread.reset();
            }
            this->pending.clear();
            const auto pending_count = buffer.read<uint64_t>();
            for (uint64_t i = 0; i < pending_count; ++i)
            {
                auto& request = this->pending.emplace_back();
                buffer.read(request.kind);
                buffer.read(request.workloop_id);
                buffer.read(request.priority);
                buffer.read(request.cooperative);
                read_event(request.event);
            }
            buffer.read(this->suspended_registers);
            buffer.read(this->suspended_thread_id);
        }

        void reset()
        {
            *this = {};
        }
    };
} // namespace sogen
