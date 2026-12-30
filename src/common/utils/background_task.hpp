#pragma once

#include <future>
#include <memory>
#include <system_error>
#include <thread>
#include <type_traits>
#include <utility>

namespace sogen
{

    namespace utils
    {
        // A task that runs on a thread of its own or, where none can be started, in get(). std::async reports such a
        // failure differently on each platform; Microsoft's only throws once the result is read or dropped.
        template <typename T>
        class background_task
        {
          public:
            background_task() = default;

            template <typename F>
                requires(!std::is_same_v<std::remove_cvref_t<F>, background_task>)
            explicit background_task(F&& function)
                : state_(std::make_unique<state>(std::packaged_task<T()>(std::forward<F>(function))))
            {
                try
                {
                    thread_ = std::thread([state = state_.get()] { state->task(); });
                }
                catch (const std::system_error&)
                {
                    // get() runs the task.
                }
            }

            ~background_task()
            {
                join();
            }

            background_task(background_task&& other) noexcept = default;

            background_task& operator=(background_task&& other) noexcept
            {
                if (this != &other)
                {
                    join();
                    state_ = std::move(other.state_);
                    thread_ = std::move(other.thread_);
                }
                return *this;
            }

            background_task(const background_task&) = delete;
            background_task& operator=(const background_task&) = delete;

            // Can be called once.
            T get()
            {
                if (thread_.joinable())
                {
                    thread_.join();
                }
                else
                {
                    state_->task();
                }
                const auto finished = std::move(state_);
                return finished->result.get();
            }

          private:
            struct state
            {
                explicit state(std::packaged_task<T()> function)
                    : task(std::move(function)),
                      result(task.get_future())
                {
                }

                std::packaged_task<T()> task;
                std::future<T> result;
            };

            void join()
            {
                if (thread_.joinable())
                {
                    thread_.join();
                }
            }

            std::unique_ptr<state> state_{};
            std::thread thread_{};
        };

        template <typename F>
        background_task(F) -> background_task<std::invoke_result_t<F&>>;
    }

} // namespace sogen
