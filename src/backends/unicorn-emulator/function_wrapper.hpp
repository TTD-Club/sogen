#pragma once

#include <memory>
#include <type_traits>
#include <utility>

#include <utils/object.hpp>

namespace sogen
{

    template <typename ReturnType, typename... Args>
    class function_wrapper : public utils::object
    {
      public:
        using user_data_pointer = void*;
        using c_function_type = ReturnType(Args..., user_data_pointer);

        function_wrapper() = default;

        template <typename Functor>
            requires(std::is_invocable_r_v<ReturnType, Functor&, Args...>)
        function_wrapper(Functor functor)
            : functor_(
                  new Functor(std::move(functor)), +[](void* object) { delete static_cast<Functor*>(object); }),
              function_(+[](Args... args, user_data_pointer user_data) -> ReturnType {
                  return (*static_cast<Functor*>(user_data))(std::forward<Args>(args)...);
              })
        {
        }

        c_function_type* get_c_function() const
        {
            return this->function_;
        }

        void* get_function() const
        {
            return reinterpret_cast<void*>(this->get_c_function());
        }

        user_data_pointer get_user_data() const
        {
            return this->functor_.get();
        }

      private:
        std::unique_ptr<void, void (*)(void*)> functor_{nullptr, +[](void*) {}};
        c_function_type* function_{};
    };

} // namespace sogen
