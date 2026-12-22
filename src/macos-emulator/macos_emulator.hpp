#pragma once

#include <arch_emulator.hpp>
#include <hook_interface.hpp>
#include <logger.hpp>
#include <posix_child_processes.hpp>
#include <posix_fd_table.hpp>
#include <posix_file_system.hpp>
#include <posix_memory_manager.hpp>
#include <posix_emulation_clock.hpp>
#include <utils/function.hpp>
#include <posix_network.hpp>

#include "macho.hpp"
#include "macos_file_ids.hpp"
#include "macos_mach_ports.hpp"
#include "macos_shared_region.hpp"
#include "macos_workqueue.hpp"
#include "macos_signals.hpp"
#include "macos_syscall_context.hpp"
#include "macos_syscall_dispatcher.hpp"

#include <array>
#include <cstddef>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace sogen
{
    using x86_64_emulator_factory = std::function<std::unique_ptr<x86_64_emulator>()>;

    bool is_macos_executable(std::span<const std::byte> image);

    // A Mach-O image whose load commands have been checked, so mapping its segments cannot fail on its content.
    struct macos_macho_image
    {
        std::vector<std::byte> file{};
        std::vector<macho::segment_command_64> segments{};
        uint64_t slide{};
        uint64_t header_address{};
        uint64_t end_address{};
        std::optional<uint64_t> unixthread_entry_point{};
        std::optional<std::string> dylinker_path{};
        std::array<uint8_t, 16> uuid{};
    };

    // XNU loads a new image completely before switching the process over to it, so execve can still fail back to
    // an unchanged caller. Everything the loader reads is therefore read and checked while the old image is intact.
    struct macos_process_image
    {
        macos_macho_image executable{};
        std::optional<macos_macho_image> dylinker{};
        std::shared_ptr<macos_shared_region> shared_region{};
        uint64_t entry_point{};
    };

    struct macos_process_identity
    {
        uint32_t process_id{MACOS_PROCESS_ID};
        uint32_t parent_process_id{1};
        uint32_t process_group_id{MACOS_PROCESS_ID};
        uint32_t session_id{MACOS_PROCESS_ID};
        uint64_t unique_id{MACOS_PROCESS_UNIQUE_ID};
        uint64_t parent_unique_id{1};
    };

    struct macos_loaded_module
    {
        uint64_t base{};
        uint64_t size{};
        std::string name{};
        std::string path{};
    };

    // What the processes of one emulation share, as they would share a kernel.
    struct macos_system
    {
        x86_64_emulator_factory create_backend{};
        uint32_t last_process_id{MACOS_PROCESS_ID};
        uint64_t last_unique_id{MACOS_PROCESS_UNIQUE_ID};
        uint64_t last_activity_id{};
        uint64_t entropy_state{0x5EED5EED5EED5EED};
    };

    class macos_emulator
    {
        struct forked_tag
        {
        };

        std::shared_ptr<macos_system> system_{};
        std::shared_ptr<posix_emulation_clock> clock_{std::make_shared<posix_emulation_clock>()};
        std::unique_ptr<x86_64_emulator> emu_{};
        uint64_t executed_instructions_{};
        macos_workqueue_state workqueue_{};

      public:
        logger log{};
        posix_memory_manager memory;
        posix_file_system file_system;
        posix_fd_table fds{};
        posix_network network{};
        macos_file_ids file_ids{};
        macos_mach_ports mach_ports{};
        macos_syscall_dispatcher dispatcher{};
        std::shared_ptr<macos_shared_region> shared_region{};
        std::optional<int> exit_status{};
        macos_signal_state signals{};
        macos_process_identity identity{};
        posix_child_processes children{};
        std::array<uint8_t, 16> executable_uuid{};
        std::string process_name{};
        std::string working_directory{"/"};
        std::string executable_path{};
        std::vector<std::string> argv{};
        std::vector<std::string> envp{};

        std::vector<macos_loaded_module> loaded_modules{};
        std::function<instruction_hook_continuation(uint64_t syscall_id, std::string_view syscall_name)> on_syscall{};
        std::function<void(uint64_t syscall_id, std::string_view syscall_name)> on_syscall_return{};
        std::function<void(uint64_t syscall_id, std::string_view syscall_name, instruction_hook_continuation continuation)>
            on_syscall_complete{};
        std::function<void()> on_after_syscall{};
        std::function<bool(uint64_t address, size_t size)> on_shared_memory_fault{};
        utils::callback_list<void(const macos_loaded_module&)> on_module_load{};
        utils::callback_list<void(const macos_loaded_module&)> on_module_unload{};
        std::function<void(macos_emulator& child)> on_fork{};
        utils::callback_list<void()> on_exec{};

        bool register_pthreads(uint64_t thread_entry_point, uint64_t workqueue_entry_point, uint64_t pthread_size,
                               uint32_t tsd_offset, uint32_t mach_thread_self_offset, uint64_t stack_hint);
        void open_workqueue();
        bool queue_workqueue_threads(uint32_t count, uint32_t priority, bool cooperative);
        bool queue_workloop(uint64_t workloop_id, const macos_kevent_qos& event);
        bool return_workqueue_thread();
        std::optional<uint64_t> create_pthread(uint64_t function, uint64_t argument, uint64_t stack, uint64_t pthread_self,
                                               uint32_t flags);
        bool terminate_pthread();
        uint64_t current_thread_id() const;
        uint32_t current_thread_port() const;
        std::string current_thread_name() const;
        uint64_t next_entropy();
        uint64_t next_activity_id();

        std::string resolve_guest_path(const std::string_view guest_path) const
        {
            return posix_file_system::resolve_guest_path_string(this->working_directory, guest_path);
        }

        std::function<void(std::string_view data)> on_stdout{};
        std::function<void(std::string_view data)> on_stderr{};

        macos_emulator(x86_64_emulator_factory create_backend, std::filesystem::path emulation_root,
                       const std::filesystem::path& executable, const std::vector<std::string>& argv, const std::vector<std::string>& envp);
        macos_emulator(x86_64_emulator_factory create_backend, std::filesystem::path emulation_root,
                       const std::filesystem::path& executable, const std::string& executable_path,
                       const std::vector<std::string>& argv, const std::vector<std::string>& envp);
        macos_emulator(x86_64_emulator_factory create_backend, std::filesystem::path emulation_root, std::span<const std::byte> image,
                       const std::string& executable_path, const std::vector<std::string>& argv, const std::vector<std::string>& envp);

        macos_emulator(const macos_emulator&) = delete;
        macos_emulator& operator=(const macos_emulator&) = delete;
        macos_emulator(macos_emulator&&) = delete;
        macos_emulator& operator=(macos_emulator&&) = delete;

        ~macos_emulator() = default;

        x86_64_emulator& emu()
        {
            return *this->emu_;
        }

        const x86_64_emulator& emu() const
        {
            return *this->emu_;
        }

        void start(size_t count = 0);
        void serialize_ttd_checkpoint(utils::buffer_serializer& buffer) const;
        void deserialize_ttd_checkpoint(utils::buffer_deserializer& buffer);
        void serialize_ttd_replay_state(utils::buffer_serializer& buffer) const;
        void deserialize_ttd_replay_state(utils::buffer_deserializer& buffer);
        void stop();

        uint64_t get_executed_instructions() const
        {
            return this->executed_instructions_;
        }
        void configure_virtual_clock(const uint64_t ticks_per_second, const uint64_t limit_seconds)
        {
            this->clock_->configure(ticks_per_second, limit_seconds);
        }

        posix_emulation_clock& clock()
        {
            return *this->clock_;
        }

        const posix_emulation_clock& clock() const
        {
            return *this->clock_;
        }
        bool stop_requested() const
        {
            return this->should_stop_;
        }


        // Runs once the CPU has left the current syscall, for work that replaces or copies the running image.
        void after_syscall(std::function<void()> operation);
        bool has_deferred_syscall_operation() const
        {
            return static_cast<bool>(after_syscall_);
        }

        macos_process_image prepare_process_image(std::vector<std::byte> image);
        void exec_image(const macos_process_image& process_image, const std::string& executable_path, const std::vector<std::string>& argv,
                        const std::vector<std::string>& envp);
        uint32_t fork_process(const std::function<void(macos_emulator& child)>& prepare_child);

        int wait_status() const;

      private:
        bool should_stop_{false};
        std::function<void()> after_syscall_{};
        void schedule_workqueue_switch();
        void create_workqueue_thread();
        void configure_workqueue_thread(const macos_workqueue_request& request);
        void configure_pthread(uint64_t function, uint64_t argument, uint64_t stack, uint64_t pthread_self, uint32_t flags);
        void start_next_workqueue_request();
        void reset_workqueue();

        macos_emulator(forked_tag, macos_emulator& parent);

        void load_image(const macos_process_image& process_image, const std::string& executable_path, const std::vector<std::string>& argv,
                        const std::vector<std::string>& envp);
        void setup_hooks();
    };
}
