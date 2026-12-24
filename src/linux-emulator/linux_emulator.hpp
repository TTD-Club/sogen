#pragma once

#include "std_include.hpp"

#include <arch_emulator.hpp>
#include <hook_interface.hpp>
#include <stop_reason.hpp>
#include <platform/compiler.hpp>
#include <utils/function.hpp>

#include <logger.hpp>
#include <posix_file_system.hpp>
#include <posix_memory_manager.hpp>
#include "linux_process_context.hpp"
#include "linux_syscall_dispatcher.hpp"
#include "signal_dispatch.hpp"
#include "procfs.hpp"
#include <posix_child_processes.hpp>
#include <posix_emulation_clock.hpp>
#include <posix_network.hpp>

#include "vdso.hpp"
#include "module/linux_module_manager.hpp"

namespace sogen
{

    class linux_port_mapper
    {
      public:
        void map_port(const uint16_t emulator_port, const uint16_t host_port)
        {
            if (emulator_port == 0 || host_port == 0)
            {
                throw std::runtime_error("Linux port mappings require non-zero TCP ports");
            }

            if (const auto old_host = this->get_host_port(emulator_port); old_host != 0)
            {
                this->host_to_emulator_.erase(old_host);
            }
            if (const auto old_emulator = this->get_emulator_port(host_port); old_emulator != 0)
            {
                this->emulator_to_host_.erase(old_emulator);
            }

            this->emulator_to_host_[emulator_port] = host_port;
            this->host_to_emulator_[host_port] = emulator_port;
        }

        uint16_t get_host_port(const uint16_t emulator_port) const
        {
            const auto it = this->emulator_to_host_.find(emulator_port);
            return it == this->emulator_to_host_.end() ? 0 : it->second;
        }

        uint16_t get_emulator_port(const uint16_t host_port) const
        {
            const auto it = this->host_to_emulator_.find(host_port);
            return it == this->host_to_emulator_.end() ? 0 : it->second;
        }

      private:
        std::map<uint16_t, uint16_t> emulator_to_host_{};
        std::map<uint16_t, uint16_t> host_to_emulator_{};
    };
    struct linux_system
    {
        std::function<std::unique_ptr<x86_64_emulator>()> create_backend{};
        uint32_t last_process_id{1};
    };


    class linux_emulator
    {
        struct forked_tag
        {
        };

        std::shared_ptr<linux_system> system_{};
        std::shared_ptr<posix_emulation_clock> clock_{std::make_shared<posix_emulation_clock>()};
        uint64_t executed_instructions_{0};
        std::unique_ptr<x86_64_emulator> emu_{};
      public:
        std::filesystem::path emulation_root{};
        logger log{};
        posix_file_system file_sys{};
        posix_memory_manager memory;
        linux_module_manager mod_manager;
        linux_process_context process{};
        linux_syscall_dispatcher dispatcher{};
        signal_dispatcher signals{};
        procfs proc_fs{};
        linux_vdso vdso{};
        linux_port_mapper port_mapper{};
        posix_network network{};
        posix_child_processes children{};


        linux_emulator(std::unique_ptr<x86_64_emulator> emu, const std::filesystem::path& emulation_root);
        linux_emulator(std::unique_ptr<x86_64_emulator> emu, const std::filesystem::path& emulation_root,
                       const std::filesystem::path& executable, std::vector<std::string> argv, const std::vector<std::string>& envp);
        linux_emulator(std::function<std::unique_ptr<x86_64_emulator>()> create_backend,
                       const std::filesystem::path& emulation_root);
        linux_emulator(std::function<std::unique_ptr<x86_64_emulator>()> create_backend,
                       const std::filesystem::path& emulation_root, const std::filesystem::path& executable,
                       std::vector<std::string> argv, const std::vector<std::string>& envp);

        linux_emulator(const linux_emulator&) = delete;
        linux_emulator& operator=(const linux_emulator&) = delete;
        linux_emulator(linux_emulator&&) = delete;
        linux_emulator& operator=(linux_emulator&&) = delete;

        ~linux_emulator() = default;

        x86_64_emulator& emu()
        {
            return *this->emu_;
        }

        const x86_64_emulator& emu() const
        {
            return *this->emu_;
        }

        std::function<void(std::string_view data)> on_stdout{};
        std::function<void(std::string_view data)> on_stderr{};
        std::function<instruction_hook_continuation(uint64_t syscall_id, std::string_view syscall_name)> on_syscall{};
        std::function<void(uint64_t syscall_id, std::string_view syscall_name)> on_syscall_return{};
        std::function<void(uint64_t syscall_id, std::string_view syscall_name, instruction_hook_continuation continuation)>
            on_syscall_complete{};
        std::function<void()> on_after_syscall{};
        utils::callback_list<void(int signum, uint64_t fault_addr, int si_code)> on_signal{};
        utils::callback_list<void(linux_mapped_module&)> on_module_load{};
        utils::callback_list<void(linux_thread&)> on_thread_create{};
        utils::callback_list<void(linux_thread&)> on_thread_terminated{};
        utils::callback_list<void(uint32_t old_tid, uint32_t new_tid)> on_thread_switch{};
        utils::callback_list<void(linux_mapped_module&)> on_module_unload{};
        std::function<void(linux_emulator& child)> on_fork{};
        utils::callback_list<void()> on_exec{};


        // Callback invoked periodically during emulation (every 0x20000 instructions).
        // Used by the web debugger for ASYNCIFY yield and event handling.
        std::function<void()> on_periodic_event{};

        void start(size_t count = 0);
        void stop();
        linux_thread* current_thread() const;
        std::optional<uint32_t> current_thread_id() const;
        bool activate_thread(uint32_t tid);
        bool perform_thread_switch();
        void yield_thread();

        void serialize(utils::buffer_serializer& buffer, bool is_snapshot) const;
        void deserialize(utils::buffer_deserializer& buffer, bool is_snapshot);
        void serialize_ttd_checkpoint(utils::buffer_serializer& buffer) const;
        void deserialize_ttd_checkpoint(utils::buffer_deserializer& buffer);
        void serialize_ttd_replay_state(utils::buffer_serializer& buffer) const;
        void deserialize_ttd_replay_state(utils::buffer_deserializer& buffer);

        uint64_t get_executed_instructions() const
        {
            return this->executed_instructions_;
        }
        uint64_t current_instruction_address() const
        {
            return this->current_instruction_address_;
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
            return this->should_stop;
        }


        stop_reason last_stop_reason() const
        {
            return this->last_stop_reason_;
        }

        const std::string& last_stop_detail() const
        {
            return this->last_stop_detail_;
        }

        void record_stop(stop_reason reason, std::string detail = {});
        void load_application(const std::filesystem::path& executable, std::vector<std::string> argv, const std::vector<std::string>& envp);
        void exec_image(const std::filesystem::path& executable, std::vector<std::string> argv,
                        const std::vector<std::string>& envp);
        uint32_t fork_process(const std::function<void(linux_emulator& child)>& prepare_child = {});
        int wait_status() const;
        void after_syscall(std::function<void()> operation);
        bool has_deferred_syscall_operation() const
        {
            return static_cast<bool>(after_syscall_);
        }


        uint64_t add_memory_violation_observer(
            std::function<memory_violation_continuation(uint64_t, size_t, memory_operation, memory_violation_type)> observer);
        void remove_memory_violation_observer(uint64_t id);
        uint64_t add_interrupt_observer(std::function<void(int)> observer);
        void remove_interrupt_observer(uint64_t id);

      private:
        std::atomic_bool should_stop{false};
        uint64_t current_instruction_address_{};
        stop_reason last_stop_reason_{stop_reason::none};
        std::string last_stop_detail_{};
        std::function<void()> after_syscall_{};

        uint64_t next_memory_violation_observer_id_{1};
        std::vector<
            std::pair<uint64_t, std::function<memory_violation_continuation(uint64_t, size_t, memory_operation, memory_violation_type)>>>
            memory_violation_observers_{};
        memory_violation_continuation notify_memory_violation_observers(uint64_t address, size_t size, memory_operation operation,
                                                                        memory_violation_type type);
        uint64_t next_interrupt_observer_id_{1};
        std::vector<std::pair<uint64_t, std::shared_ptr<std::function<void(int)>>>> interrupt_observers_{};
        void notify_interrupt_observers(int interrupt);
        void initialize_cpu_and_filesystem();
        void setup_hooks();
        void on_instruction_execution(uint64_t address);
        void resolve_irelative_relocations();
        linux_emulator(forked_tag, linux_emulator& parent);

    };

} // namespace sogen
