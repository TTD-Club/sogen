#include "ttd_processes.hpp"

#include <algorithm>
#include <sstream>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

#include <serialization.hpp>

namespace sogen::ttd
{
    namespace
    {
        auto fields(process_exit& value)
        {
            return std::tie(value.kind, value.code, value.cycles);
        }

        auto fields(process_exit_status_result& value)
        {
            return std::tie(value.status, value.error, value.input_idle, value.console_process);
        }

        auto fields(process_debug_event& value)
        {
            return std::tie(value.kind, value.thread_id, value.base_address, value.start_address, value.path, value.exit_status,
                            value.exception_code, value.exception_flags, value.exception_address, value.exception_parameters,
                            value.first_chance);
        }

        auto fields(process_debug_event_result& value)
        {
            return std::tie(value.event, value.error);
        }

        auto fields(process_open_result& value)
        {
            return std::tie(value.process.handle.value, value.process.identity, value.error);
        }

        auto fields(process_create_result& value)
        {
            return std::tie(value.process.handle.value, value.process.identity, value.thread_id, value.native_parameters,
                            value.compatibility_parameters, value.error);
        }

        auto fields(process_memory_result& value)
        {
            return std::tie(value.address, value.size, value.permission, value.error);
        }

        auto fields(process_memory_read_result& value)
        {
            return std::tie(value.data, value.error);
        }

        auto fields(process_memory_region& value)
        {
            return std::tie(value.base_address, value.allocation_base, value.allocation_protect, value.region_size, value.state,
                            value.protect, value.type, value.mapped_file, value.error);
        }

        auto fields(process_object_install_result& value)
        {
            return std::tie(value.handle, value.error);
        }

        auto fields(process_object_export_result& value)
        {
            auto& object = value.object;
            return std::tie(object.kind, object.guest_handle, object.memory, object.size, object.protection, object.attributes,
                            object.event_type, object.access, object.inherit, object.protect_from_close, value.error);
        }

        auto fields(process_thread_token_result& value)
        {
            return std::tie(value.token.identity, value.token.privileges, value.error);
        }

        auto fields(process_cycle_time_result& value)
        {
            return std::tie(value.cycles, value.error);
        }

        auto fields(process_thread_context_result& value)
        {
            return std::tie(value.context, value.error);
        }

        auto fields(process_thread_information& value)
        {
            return std::tie(value.teb, value.exited, value.error);
        }

        auto fields(process_suspend_result& value)
        {
            return std::tie(value.previous_count, value.error);
        }

        template <typename T>
        concept has_fields = requires(T& value) { fields(value); };

        template <typename T>
        void write(utils::buffer_serializer& buffer, T& value);

        template <typename T>
        void write(utils::buffer_serializer& buffer, std::optional<T>& value)
        {
            buffer.write(value.has_value());
            if (value)
            {
                write(buffer, *value);
            }
        }

        template <typename T>
        void write(utils::buffer_serializer& buffer, T& value)
        {
            if constexpr (has_fields<T>)
            {
                std::apply([&](auto&... field) { (write(buffer, field), ...); }, fields(value));
            }
            else if constexpr (std::is_same_v<T, std::string>)
            {
                buffer.write_string(value);
            }
            else
            {
                buffer.write(value);
            }
        }

        template <typename T>
        void read(utils::buffer_deserializer& buffer, T& value);

        template <typename T>
        void read(utils::buffer_deserializer& buffer, std::optional<T>& value)
        {
            value.reset();
            if (buffer.read<bool>())
            {
                read(buffer, value.emplace());
            }
        }

        template <typename T>
        void read(utils::buffer_deserializer& buffer, T& value)
        {
            if constexpr (has_fields<T>)
            {
                std::apply([&](auto&... field) { (read(buffer, field), ...); }, fields(value));
            }
            else if constexpr (std::is_same_v<T, std::string>)
            {
                buffer.read_string(value);
            }
            else
            {
                buffer.read(value);
            }
        }

        template <typename Result>
        std::vector<std::byte> encode(Result result)
        {
            utils::buffer_serializer buffer{};
            write(buffer, result);
            return buffer.move_buffer();
        }

        template <typename Result>
        Result decode(const std::vector<std::byte>& data)
        {
            utils::buffer_deserializer buffer(data);
            Result result{};
            read(buffer, result);
            return result;
        }

        template <typename Result>
        struct unanswered
        {
            static Result value()
            {
                return {.error = process_error::unavailable};
            }
        };

        template <>
        struct unanswered<process_error>
        {
            static process_error value()
            {
                return process_error::unavailable;
            }
        };

        // Logs what the host's process manager answers.
        class answer_recorder
        {
          public:
            answer_recorder(const windows_emulator& win_emu, process_inputs& inputs)
                : emu_(&win_emu),
                  inputs_(&inputs)
            {
            }

            template <typename Result, typename Live>
            Result ask(const process_call call, const managed_process process, const Live& live)
            {
                Result result = live();
                this->note(call, process, encode(result));
                return result;
            }

            // How often waits ask within one tick depends on where runs start and stop, so a status that was given holds
            // for the whole tick.
            template <typename Live>
            process_exit_status_result exit_status(const managed_process process, const Live& live)
            {
                const auto now = this->emu_->virtual_time_ticks();
                auto& last = this->statuses_[process.value];
                if (last.tick == now)
                {
                    return last.status;
                }
                last.tick = now;
                if (auto status = live(); status != last.status)
                {
                    last.status = status;
                    this->note(process_call::exit_status, process, encode(status));
                }
                return last.status;
            }

            template <typename Live>
            process_debug_event_result next_debug_event(const managed_process process, const Live& live)
            {
                const auto now = this->emu_->virtual_time_ticks();
                auto& without_event = this->ticks_without_event_[process.value];
                if (without_event == now)
                {
                    return {};
                }
                auto result = live();
                if (!result.event)
                {
                    without_event = now;
                    return {};
                }
                this->note(process_call::next_debug_event, process, encode(result));
                return result;
            }

          private:
            struct given_status
            {
                std::optional<uint64_t> tick{};
                process_exit_status_result status{};
            };

            const windows_emulator* emu_{};
            process_inputs* inputs_{};
            std::unordered_map<uint64_t, given_status> statuses_{};
            std::unordered_map<uint64_t, std::optional<uint64_t>> ticks_without_event_{};

            void note(const process_call call, const managed_process process, std::vector<std::byte> data)
            {
                this->inputs_->inputs.push_back(
                    {.tick = this->emu_->virtual_time_ticks(), .call = call, .process = process.value, .data = std::move(data)});
            }
        };

        // Gives the logged answers.
        class answer_player
        {
          public:
            answer_player(windows_emulator& win_emu, std::shared_ptr<const process_inputs> recorded)
                : emu_(&win_emu),
                  recorded_(std::move(recorded))
            {
                for (const auto& input : this->recorded_->inputs)
                {
                    if (input.call == process_call::exit_status)
                    {
                        this->statuses_[input.process].push_back(
                            {.tick = input.tick, .status = decode<process_exit_status_result>(input.data)});
                    }
                    else
                    {
                        this->answers_.push_back(&input);
                    }
                }
            }

            const std::optional<std::string>& error() const
            {
                return this->error_;
            }

            template <typename Result, typename Live>
            Result ask(const process_call call, const managed_process process, const Live& /*live*/)
            {
                if (const auto* input = this->take(call, process))
                {
                    return decode<Result>(input->data);
                }
                if (!this->error_)
                {
                    std::ostringstream message;
                    message << "TTD replay asked the process manager call " << static_cast<unsigned>(call) << " of process " << std::hex
                            << process.value << " at step " << this->emu_->get_executed_instructions() << ", which the recording did not";
                    this->error_ = message.str();
                    this->emu_->stop();
                }
                return unanswered<Result>::value();
            }

            template <typename Live>
            process_exit_status_result exit_status(const managed_process process, const Live& /*live*/) const
            {
                const auto changes = this->statuses_.find(process.value);
                if (changes == this->statuses_.end())
                {
                    return {};
                }
                const auto next = std::ranges::upper_bound(changes->second, this->emu_->virtual_time_ticks(), {}, &status_change::tick);
                return next == changes->second.begin() ? process_exit_status_result{} : std::prev(next)->status;
            }

            template <typename Live>
            process_debug_event_result next_debug_event(const managed_process process, const Live& /*live*/)
            {
                const auto* input = this->take(process_call::next_debug_event, process);
                return input ? decode<process_debug_event_result>(input->data) : process_debug_event_result{};
            }

          private:
            struct status_change
            {
                uint64_t tick{};
                process_exit_status_result status{};
            };

            windows_emulator* emu_{};
            std::shared_ptr<const process_inputs> recorded_{};
            std::vector<const process_input*> answers_{};
            std::unordered_map<uint64_t, std::vector<status_change>> statuses_{};
            // The next answer, if it belongs to tick_. Found by time, so a replay may start anywhere.
            std::optional<uint64_t> tick_{};
            size_t next_{};
            std::optional<std::string> error_{};

            const process_input* take(const process_call call, const managed_process process)
            {
                const auto now = this->emu_->virtual_time_ticks();
                if (this->tick_ != now)
                {
                    this->tick_ = now;
                    const auto first = std::ranges::lower_bound(this->answers_, now, {}, &process_input::tick);
                    this->next_ = static_cast<size_t>(first - this->answers_.begin());
                }
                if (this->next_ >= this->answers_.size())
                {
                    return nullptr;
                }
                const auto* input = this->answers_[this->next_];
                if (input->tick != now || input->call != call || input->process != process.value)
                {
                    return nullptr;
                }
                ++this->next_;
                return input;
            }
        };

        // `Answers` decides where answers come from. What only tells the host about this process passes through to it.
        template <typename Answers>
        class process_interceptor final : public process_manager
        {
          public:
            process_interceptor(process_manager* host, Answers answers)
                : host_(host),
                  answers_(std::move(answers))
            {
            }

            const Answers& answers() const
            {
                return this->answers_;
            }

            void initialize_current_process(const process_identity& identity, const uint32_t initial_thread_id) override
            {
                if (this->host_)
                {
                    this->host_->initialize_current_process(identity, initial_thread_id);
                }
            }

            std::optional<guest_id_result> allocate_thread_id(const uint32_t requested_id) override
            {
                return this->host_ ? this->host_->allocate_thread_id(requested_id) : std::nullopt;
            }

            void notify_current_process_exit(const uint64_t exit_code) override
            {
                if (this->host_)
                {
                    this->host_->notify_current_process_exit(exit_code);
                }
            }

            void notify_input_idle(const bool console_process) override
            {
                if (this->host_)
                {
                    this->host_->notify_input_idle(console_process);
                }
            }

            void wait_for_processes() override
            {
                if (this->host_)
                {
                    this->host_->wait_for_processes();
                }
            }

            process_open_result open_process(const uint32_t process_id) override
            {
                return this->template ask<process_open_result>(process_call::open_process, {},
                                                               [&] { return this->host_->open_process(process_id); });
            }

            process_create_result create_process(process_create_request request) override
            {
                return this->template ask<process_create_result>(process_call::create_process, {},
                                                                 [&] { return this->host_->create_process(std::move(request)); });
            }

            process_error resume_process(const managed_process process) override
            {
                return this->template ask<process_error>(process_call::resume_process, process,
                                                         [&] { return this->host_->resume_process(process); });
            }

            process_error terminate_process(const managed_process process, const uint64_t exit_code) override
            {
                return this->template ask<process_error>(process_call::terminate_process, process,
                                                         [&] { return this->host_->terminate_process(process, exit_code); });
            }

            process_exit_status_result exit_status(const managed_process process) const override
            {
                return this->answers_.exit_status(process, [&] { return this->host_->exit_status(process); });
            }

            process_exit_status_result poll_exit_status(const managed_process process) const override
            {
                return this->answers_.exit_status(process, [&] { return this->host_->poll_exit_status(process); });
            }

            process_memory_result allocate_memory(const managed_process process, const uint64_t address, const uint64_t size,
                                                  const memory_permission permission, const bool reserve, const bool commit) override
            {
                return this->template ask<process_memory_result>(process_call::allocate_memory, process, [&] {
                    return this->host_->allocate_memory(process, address, size, permission, reserve, commit);
                });
            }

            process_error free_memory(const managed_process process, const uint64_t address, const uint64_t size,
                                      const bool release) override
            {
                return this->template ask<process_error>(process_call::free_memory, process,
                                                         [&] { return this->host_->free_memory(process, address, size, release); });
            }

            process_memory_result protect_memory(const managed_process process, const uint64_t address, const uint64_t size,
                                                 const memory_permission permission) override
            {
                return this->template ask<process_memory_result>(
                    process_call::protect_memory, process, [&] { return this->host_->protect_memory(process, address, size, permission); });
            }

            process_memory_read_result read_memory(const managed_process process, const uint64_t address,
                                                   const uint64_t size) const override
            {
                return this->template ask<process_memory_read_result>(process_call::read_memory, process,
                                                                      [&] { return this->host_->read_memory(process, address, size); });
            }

            process_memory_result write_memory(const managed_process process, const uint64_t address,
                                               const std::span<const uint8_t> data) override
            {
                return this->template ask<process_memory_result>(process_call::write_memory, process,
                                                                 [&] { return this->host_->write_memory(process, address, data); });
            }

            process_memory_region query_memory(const managed_process process, const uint64_t address) const override
            {
                return this->template ask<process_memory_region>(process_call::query_memory, process,
                                                                 [&] { return this->host_->query_memory(process, address); });
            }

            process_debug_event_result next_debug_event(const managed_process process) override
            {
                return this->answers_.next_debug_event(process, [&] { return this->host_->next_debug_event(process); });
            }

            process_error continue_debug_event(const managed_process process, const uint32_t thread_id, const uint32_t status) override
            {
                return this->template ask<process_error>(process_call::continue_debug_event, process,
                                                         [&] { return this->host_->continue_debug_event(process, thread_id, status); });
            }

            process_error detach_debugger(const managed_process process) override
            {
                return this->template ask<process_error>(process_call::detach_debugger, process,
                                                         [&] { return this->host_->detach_debugger(process); });
            }

            process_object_install_result install_object(const managed_process process, const process_shared_object& object) override
            {
                return this->template ask<process_object_install_result>(process_call::install_object, process,
                                                                         [&] { return this->host_->install_object(process, object); });
            }

            process_object_export_result export_object(const managed_process process, const uint64_t handle) override
            {
                return this->template ask<process_object_export_result>(process_call::export_object, process,
                                                                        [&] { return this->host_->export_object(process, handle); });
            }

            process_error close_handle(const managed_process process, const uint64_t handle) override
            {
                return this->template ask<process_error>(process_call::close_handle, process,
                                                         [&] { return this->host_->close_handle(process, handle); });
            }

            process_error set_thread_token(const managed_process process, const uint32_t thread_id, const process_token& token) override
            {
                return this->template ask<process_error>(process_call::set_thread_token, process,
                                                         [&] { return this->host_->set_thread_token(process, thread_id, token); });
            }

            process_thread_token_result get_thread_token(const managed_process process, const uint32_t thread_id) override
            {
                return this->template ask<process_thread_token_result>(process_call::get_thread_token, process,
                                                                       [&] { return this->host_->get_thread_token(process, thread_id); });
            }

            process_cycle_time_result cycle_time(const managed_process process) const override
            {
                return this->template ask<process_cycle_time_result>(process_call::cycle_time, process,
                                                                     [&] { return this->host_->cycle_time(process); });
            }

            process_thread_context_result get_thread_context(const managed_process process, const uint32_t thread_id,
                                                             const bool wow64) override
            {
                return this->template ask<process_thread_context_result>(
                    process_call::get_thread_context, process, [&] { return this->host_->get_thread_context(process, thread_id, wow64); });
            }

            process_error set_thread_context(const managed_process process, const uint32_t thread_id,
                                             const std::span<const uint8_t> context, const bool wow64) override
            {
                return this->template ask<process_error>(process_call::set_thread_context, process, [&] {
                    return this->host_->set_thread_context(process, thread_id, context, wow64);
                });
            }

            process_thread_information thread_information(const managed_process process, const uint32_t thread_id) override
            {
                return this->template ask<process_thread_information>(process_call::thread_information, process,
                                                                      [&] { return this->host_->thread_information(process, thread_id); });
            }

            process_suspend_result suspend_thread(const managed_process process, const uint32_t thread_id, const bool resume) override
            {
                return this->template ask<process_suspend_result>(process_call::suspend_thread, process,
                                                                  [&] { return this->host_->suspend_thread(process, thread_id, resume); });
            }

            process_error queue_user_apc(const managed_process process, const uint32_t thread_id, const uint32_t flags,
                                         const uint64_t routine, const uint64_t argument1, const uint64_t argument2,
                                         const uint64_t argument3) override
            {
                return this->template ask<process_error>(process_call::queue_user_apc, process, [&] {
                    return this->host_->queue_user_apc(process, thread_id, flags, routine, argument1, argument2, argument3);
                });
            }

          private:
            process_manager* host_{};
            // Const questions advance it too.
            mutable Answers answers_;

            template <typename Result, typename Live>
            Result ask(const process_call call, const managed_process process, const Live& live) const
            {
                return this->answers_.template ask<Result>(call, process, live);
            }
        };
    }

    process_recording::~process_recording()
    {
        this->stop();
    }

    void process_recording::start(windows_emulator& win_emu, process_inputs& inputs)
    {
        auto* host = win_emu.host_processes();
        inputs = {.managed = host != nullptr, .child_processes_allowed = win_emu.child_processes_allowed()};
        win_emu.intercept_processes(host ? std::make_unique<process_interceptor<answer_recorder>>(host, answer_recorder(win_emu, inputs))
                                         : nullptr);
        this->emu_ = &win_emu;
    }

    void process_recording::stop()
    {
        if (auto* win_emu = std::exchange(this->emu_, nullptr))
        {
            win_emu->intercept_processes({});
        }
    }

    void replay_processes(windows_emulator& win_emu, std::shared_ptr<const process_inputs> recorded)
    {
        win_emu.set_child_processes_allowed(recorded->child_processes_allowed);
        win_emu.intercept_processes(
            std::make_unique<process_interceptor<answer_player>>(win_emu.host_processes(), answer_player(win_emu, std::move(recorded))));
    }

    std::optional<std::string> process_replay_error(const windows_emulator& win_emu)
    {
        const auto* replay = dynamic_cast<const process_interceptor<answer_player>*>(win_emu.processes());
        return replay ? replay->answers().error() : std::nullopt;
    }
}
