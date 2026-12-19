#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <string>
#include <vector>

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

        void reset()
        {
            *this = {};
        }
    };
} // namespace sogen
