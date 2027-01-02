#include <nanobind/nanobind.h>
#include <nanobind/stl/array.h>
#include <nanobind/stl/pair.h>

#include "sogen_internal.hpp"

#include <ttd_buffer_scan.hpp>
#include <ttd_playback.hpp>
#include <ttd_scan.hpp>
#include <ttd_selfmod_scan.hpp>
#include <ttd_session.hpp>
#include <ttd_string_scan.hpp>
#include <ttd_trace.hpp>
#include <ttd_ui.hpp>
#include <ttd_view.hpp>

#include <sstream>

namespace sogen::py
{
    namespace
    {
        using ttd::access_kind;

        nb::bytes to_bytes(const std::span<const std::byte> data)
        {
            return nb::bytes(reinterpret_cast<const char*>(data.data()), data.size());
        }

        struct ttd_event
        {
            uint64_t position{};
            uint64_t ip{};
            uint64_t address{};
            uint64_t size{};
            // NOLINTNEXTLINE(bugprone-invalid-enum-default-initialization)
            access_kind kind{};
            // Small accesses, nearly all of them, keep their bytes here and need no allocation.
            std::array<std::byte, ttd::inline_data_limit> small_data{};
            size_t small_size{};
            std::vector<std::byte> large_data{};

            // Bytes read or written, or for an execute the instruction bytes.
            std::span<const std::byte> data() const
            {
                return this->large_data.empty() ? std::span(this->small_data).first(this->small_size) : std::span(this->large_data);
            }

            std::string repr() const
            {
                std::ostringstream text;
                text << std::hex << "Event(position=0x" << this->position << ", kind=" << ttd::access_kind_name(this->kind) << ", ip=0x"
                     << this->ip << ", address=0x" << this->address << ", size=" << std::dec << this->size << ")";
                return text.str();
            }
        };

        struct ttd_syscall
        {
            uint64_t position{};
            uint32_t id{};
            std::optional<std::string> name{};
            uint64_t result{};
            uint64_t event_number{};
            uint64_t event_count{};
            std::optional<std::array<uint64_t, 4>> arguments{};
            std::optional<uint64_t> stack_pointer{};
            std::optional<uint64_t> resume_result{};

            std::string repr() const
            {
                std::ostringstream text;
                text << std::hex << "Syscall(position=0x" << this->position << ", name=" << this->name.value_or("<unknown>")
                     << ", result=0x" << this->result << ", event_count=" << std::dec << this->event_count << ")";
                return text.str();
            }
        };

        struct ttd_history_entry
        {
            ttd_event event{};
            // The range's bytes after the event; None for bytes no access has shown yet.
            std::vector<std::optional<uint8_t>> value{};
        };

        // The callbacks run on the calling thread while the GIL is released. The references must outlive the control.
        ttd::operation_control python_control(const nb::object& interrupted, const nb::object& progress)
        {
            ttd::operation_control control{};
            if (!interrupted.is_none())
            {
                control.interrupted = [&interrupted] {
                    const nb::gil_scoped_acquire acquire{};
                    return nb::cast<bool>(interrupted());
                };
            }
            if (!progress.is_none())
            {
                control.progress = [&progress](const uint64_t done, const uint64_t total) {
                    const nb::gil_scoped_acquire acquire{};
                    progress(done, total);
                };
            }
            return control;
        }

        // What Trace.attach_indexer got.
        struct python_indexer
        {
            std::vector<nb::object> emulators{};
            std::vector<windows_emulator*> natives{};
            nb::object interrupted{};
            nb::object progress{};

            int traverse(const visitproc visit, void* arg) const
            {
                for (const auto& emulator : this->emulators)
                {
                    Py_VISIT(emulator.ptr());
                }
                Py_VISIT(this->interrupted.ptr());
                Py_VISIT(this->progress.ptr());
                return 0;
            }
        };

        class ttd_trace
        {
          public:
            explicit ttd_trace(const std::filesystem::path& path)
                : trace_(std::make_shared<ttd::trace>(path))
            {
            }

            explicit ttd_trace(std::shared_ptr<ttd::trace> trace)
                : trace_(std::move(trace))
            {
            }

            // A trace with the events of `kinds` in the range: itself, or for a light one with the events of its index.
            ttd_trace with_events(const uint64_t kinds, const uint64_t start, const uint64_t end) const
            {
                constexpr auto host_writes = static_cast<uint64_t>(access_kind::host_write);
                return this->native().light() && (kinds & ~host_writes) ? ttd_trace(this->native().indexed_trace(kinds, start, end))
                                                                        : *this;
            }

            ttd::trace& native() const
            {
                if (!this->trace_)
                {
                    throw std::runtime_error("TTD trace is closed");
                }
                return *this->trace_;
            }

            // The file stays open while a replay or an event iterator of this trace exists.
            void close()
            {
                this->set_indexer(nullptr);
                this->trace_.reset();
            }

            void set_indexer(std::shared_ptr<python_indexer> indexer)
            {
                this->indexer_ = std::move(indexer);
                if (!this->trace_)
                {
                    return;
                }
                if (!this->indexer_)
                {
                    this->trace_->set_indexer({});
                    return;
                }
                this->trace_->set_indexer([attached = std::weak_ptr(this->indexer_),
                                           &recorded = *this->trace_](const std::span<const size_t> intervals) {
                    const auto current = attached.lock();
                    if (!current)
                    {
                        throw std::runtime_error("The TTD trace with the indexer is gone");
                    }
                    // Queries come with or without the GIL.
                    const nb::gil_scoped_acquire acquire{};
                    const nb::gil_scoped_release release{};
                    ttd::index_intervals(recorded, current->natives, intervals, python_control(current->interrupted, current->progress));
                });
            }

            int traverse(const visitproc visit, void* arg) const
            {
                // Copies of this trace, in replays and iterators, share the references.
                return this->indexer_ && this->indexer_.use_count() == 1 ? this->indexer_->traverse(visit, arg) : 0;
            }

            ttd_event event(const ttd::access_event& event) const
            {
                ttd_event result{.position = event.step, .ip = event.ip, .address = event.address, .size = event.size, .kind = event.kind};
                const auto execute = event.kind == access_kind::execute;
                const auto small = execute ? event.size < ttd::inline_data_limit : event.size <= ttd::inline_data_limit;
                if (small && (execute ? this->native().has_instruction_bytes() : this->native().has_access_data()))
                {
                    result.small_size = static_cast<size_t>(event.size);
                    std::ranges::copy(std::as_bytes(std::span(event.payload)).first(result.small_size), result.small_data.begin());
                }
                else if (!execute)
                {
                    result.large_data = this->native().access_data(event);
                }
                return result;
            }

            std::vector<ttd_event> events(const std::vector<ttd::access_event>& events) const
            {
                std::vector<ttd_event> result{};
                result.reserve(events.size());
                for (const auto& event : events)
                {
                    result.push_back(this->event(event));
                }
                return result;
            }

            std::vector<ttd_history_entry> history(const uint64_t address, const uint64_t size, const uint64_t end) const
            {
                constexpr auto kinds = static_cast<uint64_t>(access_kind::read) | static_cast<uint64_t>(access_kind::write) |
                                       static_cast<uint64_t>(access_kind::host_write);
                std::vector<std::optional<uint8_t>> value(static_cast<size_t>(size));
                std::vector<ttd_history_entry> result{};
                for (const auto& access : this->native().accesses(address, size, 0, end, kinds))
                {
                    auto event = this->event(access);
                    const auto data = event.data();
                    for (size_t i = 0; i < data.size(); ++i)
                    {
                        const auto byte_address = event.address + i;
                        if (byte_address >= address && byte_address - address < size)
                        {
                            value[static_cast<size_t>(byte_address - address)] = static_cast<uint8_t>(data[i]);
                        }
                    }
                    result.push_back({.event = std::move(event), .value = value});
                }
                return result;
            }

          private:
            std::shared_ptr<ttd::trace> trace_;
            std::shared_ptr<python_indexer> indexer_{};
        };

        struct ttd_difference
        {
            std::optional<uint64_t> first_number{};
            std::optional<ttd_event> first{};
            std::optional<uint64_t> second_number{};
            std::optional<ttd_event> second{};
        };

        std::optional<ttd_difference> first_difference(const ttd_trace& first, const ttd_trace& second)
        {
            const auto difference = ttd::first_difference(first.native(), second.native());
            if (!difference)
            {
                return std::nullopt;
            }
            ttd_difference result{};
            if (difference->first)
            {
                result.first_number = difference->first_number;
                result.first = first.event(*difference->first);
            }
            if (difference->second)
            {
                result.second_number = difference->second_number;
                result.second = second.event(*difference->second);
            }
            return result;
        }

        class ttd_event_iterator
        {
          public:
            ttd_event_iterator(const ttd_trace& recorded, const uint64_t first, const uint64_t end, const uint64_t kinds,
                               const std::optional<uint32_t> thread)
                : trace_(recorded),
                  reader_(recorded.native(), first),
                  end_(end),
                  kinds_(kinds),
                  thread_(thread)
            {
                if (thread && recorded.native().threads().switches.empty())
                {
                    throw std::runtime_error("This TTD trace does not record threads");
                }
            }

            ttd_event next()
            {
                while (true)
                {
                    const auto event = this->reader_.next(this->kinds_);
                    if (!event || event->step > this->end_)
                    {
                        throw nb::stop_iteration();
                    }
                    if (!this->thread_ || this->thread_of(this->reader_.last_number()) == *this->thread_)
                    {
                        return this->trace_.event(*event);
                    }
                }
            }

          private:
            ttd_trace trace_;
            ttd::event_reader reader_;
            uint64_t end_{};
            uint64_t kinds_{};
            std::optional<uint32_t> thread_{};
            // The switch in effect for the last event; events are read in order.
            size_t switch_{};

            std::optional<uint32_t> thread_of(const uint64_t number)
            {
                const auto& switches = this->trace_.native().threads().switches;
                while (this->switch_ + 1 < switches.size() && switches[this->switch_ + 1].event_number <= number)
                {
                    ++this->switch_;
                }
                if (switches[this->switch_].event_number > number)
                {
                    return std::nullopt;
                }
                return switches[this->switch_].thread_id;
            }
        };

        class ttd_replay
        {
          public:
            ttd_replay(ttd_trace recorded, sogen_windows_emulator* emulator, const bool strict)
                : trace_(std::move(recorded)),
                  emulator_(emulator),
                  strict_(strict)
            {
                if (this->emulator_)
                {
                    ttd::require_deterministic(this->emulator_->native());
                    return;
                }
                if (strict)
                {
                    throw std::invalid_argument("A strict Replay needs an emulator: without one, no system call runs");
                }
                if (!ttd::playback::supports(this->trace_.native()))
                {
                    throw std::runtime_error("This TTD trace does not hold what a Replay without an emulator needs (older "
                                             "recordings may lack it); give Replay an emulator from ttd.create_emulator");
                }
            }

            ttd::seek_result seek(const uint64_t position) const
            {
                if (!this->emulator_)
                {
                    return this->seek_playback(position);
                }
                this->replayed_.reset();
                const auto result = ttd::seek(this->emulator_->native(), this->trace_.native(), position, this->strict_);
                this->replayed_ = position;
                return result;
            }

            ttd::seek_result run_to(const uint64_t position) const
            {
                if (!this->emulator_)
                {
                    const auto start = this->played().position();
                    if (position < start)
                    {
                        throw std::out_of_range("Replay.run_to only moves forward; seek instead");
                    }
                    this->played().run_to(position);
                    return this->played_result(start, position);
                }
                if (this->replayed_ != this->emulator_->native().get_executed_instructions())
                {
                    throw std::runtime_error("Replay.run_to continues where the last seek or run_to stopped, but the emulator ran "
                                             "since; seek instead");
                }
                this->replayed_.reset();
                const auto result = ttd::run_to(this->emulator_->native(), this->trace_.native(), position, this->strict_);
                this->replayed_ = position;
                return result;
            }

            ttd_trace record_range(const uint64_t start, const uint64_t end, const std::filesystem::path& path,
                                   const access_kind kinds) const
            {
                auto& emulator = this->emulator().native();
                this->replayed_.reset();
                ttd::record_range(emulator, this->trace_.native(), start, end, path, static_cast<uint64_t>(kinds));
                this->replayed_ = end;
                return ttd_trace(path);
            }

            std::vector<ttd::recovered_string> strings(const size_t minimum_length) const
            {
                std::optional<ttd::string_scanner> scanner{};
                this->scan([&](const ttd::scanned_guest& guest) -> ttd::replay_observer& {
                    scanner.emplace(guest.cpu, minimum_length);
                    scanner->scan_initial_memory(guest.committed, guest.position);
                    return *scanner;
                });
                return scanner->results();
            }

            std::vector<ttd::recovered_buffer> buffers() const
            {
                std::optional<ttd::buffer_scanner> scanner{};
                this->scan([&](const ttd::scanned_guest& guest) -> ttd::replay_observer& {
                    return scanner.emplace(guest.cpu, this->trace_.native());
                });
                return scanner->results();
            }

            std::vector<ttd::self_modifying_hit> self_modifying_waves() const
            {
                std::optional<ttd::replay_selfmod_scanner> scanner{};
                this->scan([&](const ttd::scanned_guest& guest) -> ttd::replay_observer& {
                    return scanner.emplace(guest.cpu, this->trace_.native());
                });
                return scanner->hits();
            }

            std::vector<std::string> manifest_differences() const
            {
                return ttd::manifest_differences(this->emulator().native(), this->trace_.native());
            }

            uint64_t position() const
            {
                if (!this->emulator_)
                {
                    return this->playback_ ? this->playback_->position() : this->trace_.native().start_position();
                }
                return this->emulator_->native().get_executed_instructions();
            }

            bool has_emulator() const
            {
                return this->emulator_ != nullptr;
            }

            sogen_windows_emulator& emulator() const
            {
                if (!this->emulator_)
                {
                    throw std::runtime_error("This Replay has no emulator, only the recording; Replay.fork gives the position to an "
                                             "emulator that can be changed and run on");
                }
                return *this->emulator_;
            }

            ttd_replay fork(sogen_windows_emulator& emulator) const
            {
                ttd_replay result(this->trace_, &emulator, false);
                result.seek(this->position());
                return result;
            }

            x86_64_emulator& cpu() const
            {
                return this->emulator_ ? this->emulator_->native().x64_emu() : this->played().cpu();
            }

            std::vector<std::byte> read_memory(const uint64_t address, const size_t size) const
            {
                std::vector<std::byte> data(size);
                if (!this->cpu().try_read_memory(address, data.data(), data.size()))
                {
                    throw std::runtime_error("The guest has no memory there at this position");
                }
                return data;
            }

          private:
            ttd_trace trace_;
            sogen_windows_emulator* emulator_{};
            // The guest without an emulator; created when first needed.
            mutable std::shared_ptr<ttd::playback> playback_{};
            bool strict_{};
            // The position the last successful seek or run_to reached; run_to checks the emulator is still there.
            mutable std::optional<uint64_t> replayed_{};

            ttd::playback& played() const
            {
                if (!this->playback_)
                {
                    this->playback_ = std::make_shared<ttd::playback>(this->trace_.native(), this->trace_.native().start_position());
                }
                return *this->playback_;
            }

            ttd::seek_result played_result(const uint64_t start, const uint64_t position) const
            {
                auto& recorded = this->trace_.native();
                return {.checkpoint = start, .verified_events = recorded.first_event_after(position) - recorded.first_event_after(start)};
            }

            ttd::seek_result seek_playback(const uint64_t position) const
            {
                const auto checkpoint = this->trace_.native().checkpoint_step_for(position);
                if (this->playback_ && this->playback_->position() <= position && this->playback_->position() >= checkpoint)
                {
                    return this->run_to(position);
                }
                this->playback_.reset();
                this->playback_ = std::make_shared<ttd::playback>(this->trace_.native(), position);
                return this->played_result(checkpoint, position);
            }

            void scan(const ttd::scan_factory& create) const
            {
                if (!this->emulator_)
                {
                    ttd::scan_playback(this->trace_.native(), create);
                    return;
                }
                ttd::scan_replay(this->emulator_->native(), this->trace_.native(), create, this->strict_);
            }
        };

        std::vector<windows_emulator*> native_emulators(const std::vector<sogen_windows_emulator*>& emulators)
        {
            std::vector<windows_emulator*> natives{};
            natives.reserve(emulators.size());
            for (const auto* emulator : emulators)
            {
                natives.push_back(&emulator->native());
            }
            return natives;
        }

        void attach_indexer(ttd_trace& self, const std::optional<std::vector<nb::object>>& emulators, const nb::object& interrupted,
                            const nb::object& progress)
        {
            if (!self.native().light())
            {
                throw nb::value_error("Only light TTD traces have an index");
            }
            if (!emulators)
            {
                self.set_indexer(nullptr);
                return;
            }
            const auto indexer = std::make_shared<python_indexer>(
                python_indexer{.emulators = *emulators, .natives = {}, .interrupted = interrupted, .progress = progress});
            for (const auto& emulator : *emulators)
            {
                indexer->natives.push_back(&nb::cast<sogen_windows_emulator&>(emulator).native());
            }
            self.set_indexer(indexer);
        }

        // An attached indexer can refer back to the trace; these slots let the garbage collector free such cycles.
        int trace_tp_traverse(PyObject* self, const visitproc visit, void* arg)
        {
            Py_VISIT(Py_TYPE(self));
            return nb::inst_ready(self) ? nb::inst_ptr<ttd_trace>(self)->traverse(visit, arg) : 0;
        }

        int trace_tp_clear(PyObject* self)
        {
            nb::inst_ptr<ttd_trace>(self)->set_indexer(nullptr);
            return 0;
        }

        std::array<PyType_Slot, 3> trace_slots = {{
            {.slot = Py_tp_traverse, .pfunc = reinterpret_cast<void*>(trace_tp_traverse)},
            {.slot = Py_tp_clear, .pfunc = reinterpret_cast<void*>(trace_tp_clear)},
            {},
        }};

        uint64_t end_position(const std::optional<uint64_t>& end)
        {
            return end.value_or(UINT64_MAX);
        }

        std::optional<uint64_t> optional_position(const uint64_t position)
        {
            return position == UINT64_MAX ? std::nullopt : std::optional(position);
        }

        sogen_windows_emulator create_ttd_emulator(const nb::object& application, const nb::object& args, const ttd_trace* recorded,
                                                   const nb::kwargs& kwargs)
        {
            for (const auto* forced : {"backend", "use_relative_time"})
            {
                if (kwargs.contains(forced))
                {
                    throw nb::value_error("TTD emulators always use the Unicorn backend and the relative clock");
                }
            }
            nb::dict settings{};
            for (const auto& [key, value] : kwargs)
            {
                settings[key] = value;
            }
            settings["backend"] = backend_type::unicorn;
            settings["use_relative_time"] = true;
            const auto make_recordable = [](std::unique_ptr<ui_backend> inner) {
                return std::unique_ptr<ui_backend>(std::make_unique<ttd::recordable_ui_backend>(std::move(inner)));
            };
            const auto machine = recorded ? ttd::recorded_application_machine(recorded->native()) : std::nullopt;
            sogen_windows_emulator emulator(
                create_application_emulator(application, args, nb::borrow<nb::kwargs>(settings), make_recordable, machine));
            ttd::install_cpuid_overrides(emulator.native());
            return emulator;
        }

        void register_types(nb::module_& m)
        {
            nb::enum_<access_kind>(m, "Access", nb::is_flag(), "Kinds of recorded events; combine with |")
                .value("READ", access_kind::read)
                .value("WRITE", access_kind::write, "A write by a guest instruction")
                .value("EXECUTE", access_kind::execute)
                .value("HOST_WRITE", access_kind::host_write, "A write Sogen makes itself: syscall output, loader, exception frames")
                // A named member, because the stub generator needs a name and Python 3.10 gives combined flags none.
                .value("ALL", static_cast<access_kind>(ttd::all_access_kinds))
                .export_values();
            const nb::exception<ttd::divergence_error> divergence_error(m, "DivergenceError", PyExc_RuntimeError);
            const nb::exception<ttd::operation_cancelled> operation_cancelled(m, "OperationCancelled", PyExc_RuntimeError);
            const nb::exception<ttd::not_indexed_error> not_indexed_error(m, "NotIndexedError", PyExc_RuntimeError);

            nb::class_<ttd_event>(m, "Event", "One recorded access. Position N is the state after instruction N.")
                .def_ro("position", &ttd_event::position, "1-based number of the instruction performing the access")
                .def_ro("ip", &ttd_event::ip)
                .def_ro("address", &ttd_event::address)
                .def_ro("size", &ttd_event::size)
                .def_ro("kind", &ttd_event::kind)
                .def_prop_ro(
                    "data", [](const ttd_event& self) { return to_bytes(self.data()); },
                    "Bytes read or written; instruction bytes for executes")
                .def("__repr__", &ttd_event::repr);

            nb::class_<ttd_history_entry>(m, "HistoryEntry")
                .def_ro("event", &ttd_history_entry::event)
                .def_ro("value", &ttd_history_entry::value, "The range after the event; None for bytes not seen yet");

            nb::class_<ttd::self_modifying_hit>(m, "SelfModifyingHit", "An executed instruction whose bytes were written earlier")
                .def_ro("address", &ttd::self_modifying_hit::address)
                .def_ro("size", &ttd::self_modifying_hit::size)
                .def_ro("write_position", &ttd::self_modifying_hit::write_step)
                .def_ro("write_ip", &ttd::self_modifying_hit::write_ip)
                .def_ro("execute_position", &ttd::self_modifying_hit::execute_step)
                .def_ro("execute_ip", &ttd::self_modifying_hit::execute_ip)
                .def_ro("executions", &ttd::self_modifying_hit::executions);

            nb::class_<ttd::ui_input_entry>(m, "UiInput", "A host window event delivered while recording")
                .def_ro("position", &ttd::ui_input_entry::step)
                .def_ro("event_number", &ttd::ui_input_entry::event_number, "Number of events recorded before it")
                .def_ro("checkpoint", &ttd::ui_input_entry::checkpoint, "Index of the last checkpoint before it")
                .def_ro("window", &ttd::ui_input_entry::window)
                .def_ro("message", &ttd::ui_input_entry::message)
                .def_ro("wparam", &ttd::ui_input_entry::wparam)
                .def_ro("lparam", &ttd::ui_input_entry::lparam);

            nb::class_<ttd_syscall>(m, "Syscall", "A syscall the recording dispatched")
                .def_ro("position", &ttd_syscall::position, "Position of the syscall instruction")
                .def_ro("id", &ttd_syscall::id)
                .def_ro("name", &ttd_syscall::name, "As the recording emulator's ntdll or win32u exports it")
                .def_ro("result", &ttd_syscall::result, "RAX after the handler ran (the NTSTATUS for most syscalls)")
                .def_ro("event_number", &ttd_syscall::event_number, "Number of events recorded before its handler ran")
                .def_ro("event_count", &ttd_syscall::event_count,
                        "Number of events its handler produced (host writes, and descriptor table reads when it loads segment "
                        "registers): events event_number to event_number + event_count - 1")
                .def_ro("arguments", &ttd_syscall::arguments,
                        "r10, rdx, r8 and r9 at the syscall instruction (the first four arguments); None when the trace has "
                        "no syscall registers")
                .def_ro("stack_pointer", &ttd_syscall::stack_pointer,
                        "rsp at the syscall instruction (the fifth argument is at rsp + 0x28); None when the trace has no "
                        "syscall registers")
                .def_ro("resume_result", &ttd_syscall::resume_result,
                        "RAX at the thread's next instruction: for a syscall that blocked, the status the thread woke with; "
                        "None when unknown")
                .def("__repr__", &ttd_syscall::repr);

            nb::class_<ttd::module_export>(m, "Export", "A symbol a module's export directory lists")
                .def_ro("rva", &ttd::module_export::rva)
                .def_ro("ordinal", &ttd::module_export::ordinal)
                .def_ro("name", &ttd::module_export::name, "#<ordinal> for an export by ordinal only")
                .def_prop_ro(
                    "forwarder",
                    [](const ttd::module_export& self) { return self.forwarder.empty() ? std::nullopt : std::optional(self.forwarder); },
                    "For a forwarded export, its target as module.dll!name (API sets resolved), or None; rva then points "
                    "at the forwarder string")
                .def("__repr__", [](const ttd::module_export& self) {
                    std::ostringstream text;
                    text << "Export(name=" << self.name << ", rva=0x" << std::hex << self.rva;
                    if (!self.forwarder.empty())
                    {
                        text << ", forwarder=" << self.forwarder;
                    }
                    text << ")";
                    return text.str();
                });

            nb::class_<ttd::module_entry>(m, "Module", "A module mapped while recording")
                .def_ro("name", &ttd::module_entry::name)
                .def_ro("path", &ttd::module_entry::path, "Guest path")
                .def_ro("base", &ttd::module_entry::base)
                .def_ro("size", &ttd::module_entry::size)
                .def_ro("load_position", &ttd::module_entry::load_step, "The trace's start for modules mapped before it")
                .def_ro("load_event_number", &ttd::module_entry::load_event_number, "Number of events recorded before the load")
                .def_ro("unload_position", &ttd::module_entry::unload_step, "None while still mapped at the end")
                .def_ro("unload_event_number", &ttd::module_entry::unload_event_number)
                .def_ro("machine", &ttd::module_entry::machine,
                        "PE machine: 0x8664 for x64, 0x14c for 32-bit WoW64 code; 0 for traces recorded before it was")
                .def_prop_ro(
                    "exports",
                    [](const ttd::module_entry& self) { return self.exports ? *self.exports : std::vector<ttd::module_export>{}; },
                    "Sorted by RVA; empty for traces recorded before exports were recorded")
                .def("__repr__", [](const ttd::module_entry& self) {
                    std::ostringstream text;
                    text << std::hex << "Module(name=" << self.name << ", base=0x" << self.base << ", size=0x" << self.size
                         << ", load_position=0x" << self.load_step << ")";
                    return text.str();
                });

            nb::class_<ttd::thread_switch>(m, "ThreadSwitch", "Thread thread_id runs from event event_number on")
                .def_ro("position", &ttd::thread_switch::step, "Position of the thread's first instruction after the switch")
                .def_ro("event_number", &ttd::thread_switch::event_number)
                .def_ro("thread_id", &ttd::thread_switch::thread_id)
                .def("__repr__", [](const ttd::thread_switch& self) {
                    std::ostringstream text;
                    text << "ThreadSwitch(position=0x" << std::hex << self.step << ", event_number=" << std::dec << self.event_number
                         << ", thread_id=" << self.thread_id << ")";
                    return text.str();
                });

            nb::class_<ttd::thread_stack>(m, "ThreadStack",
                                          "A thread's stack as its TEB described it when the thread first ran in the trace")
                .def_ro("thread_id", &ttd::thread_stack::thread_id)
                .def_ro("position", &ttd::thread_stack::step, "Position of the thread's first instruction in the trace")
                .def_ro("event_number", &ttd::thread_stack::event_number)
                .def_ro("teb", &ttd::thread_stack::teb)
                .def_ro("stack_base", &ttd::thread_stack::stack_base, "High end of the stack (NT_TIB StackBase)")
                .def_ro("stack_limit", &ttd::thread_stack::stack_limit, "Low end of the stack (NT_TIB StackLimit)")
                .def_ro("teb32", &ttd::thread_stack::teb32, "The 32-bit TEB of a WoW64 thread, 0 otherwise")
                .def_ro("stack32_base", &ttd::thread_stack::stack32_base)
                .def_ro("stack32_limit", &ttd::thread_stack::stack32_limit)
                .def("__repr__", [](const ttd::thread_stack& self) {
                    std::ostringstream text;
                    text << "ThreadStack(thread_id=" << self.thread_id << ", position=0x" << std::hex << self.step << ", teb=0x" << self.teb
                         << ", stack=[0x" << self.stack_limit << ", 0x" << self.stack_base << "))";
                    return text.str();
                });

            nb::class_<ttd::memory_region>(m, "MemoryRegion",
                                           "What NtQueryVirtualMemory showed for a range from a position on (Windows MEM_* and "
                                           "PAGE_* values)")
                .def_ro("position", &ttd::memory_region::step)
                .def_ro("event_number", &ttd::memory_region::event_number)
                .def_ro("address", &ttd::memory_region::address)
                .def_ro("size", &ttd::memory_region::size)
                .def_ro("allocation_base", &ttd::memory_region::allocation_base, "0 for free memory")
                .def_ro("allocation_protection", &ttd::memory_region::allocation_protection)
                .def_ro("state", &ttd::memory_region::state, "MEM_COMMIT, MEM_RESERVE or MEM_FREE")
                .def_ro("type", &ttd::memory_region::type, "MEM_PRIVATE, MEM_MAPPED or MEM_IMAGE; 0 for free memory")
                .def_ro("protection", &ttd::memory_region::protection, "PAGE_* of committed memory (PAGE_GUARD included), else 0")
                .def_ro("kind", &ttd::memory_region::kind,
                        "0 free, 1 private, 2 file view, 3 pagefile-backed view, 4 image, 5 MMIO or host memory, 6 host-reserved")
                .def_ro("name_index", &ttd::memory_region::name,
                        "The mapped file of a file view, as an index into Trace.memory_region_names; 0xFFFFFFFF for none "
                        "(images have none: see Trace.modules)")
                .def("__repr__", [](const ttd::memory_region& self) {
                    std::ostringstream text;
                    text << "MemoryRegion(position=0x" << std::hex << self.step << ", address=0x" << self.address << ", size=0x"
                         << self.size << ", state=0x" << self.state << ", type=0x" << self.type << ", protection=0x" << self.protection
                         << ", allocation_base=0x" << self.allocation_base << ")";
                    return text.str();
                });

            nb::class_<ttd::recovered_string>(m, "RecoveredString")
                .def_ro("address", &ttd::recovered_string::address)
                .def_ro("position", &ttd::recovered_string::step, "Position at which the string was last seen extended")
                .def_ro("encoding", &ttd::recovered_string::encoding, "ascii or utf16le")
                .def_ro("value", &ttd::recovered_string::value);

            nb::class_<ttd::recovered_buffer>(m, "RecoveredBuffer")
                .def_ro("address", &ttd::recovered_buffer::address)
                .def_ro("size", &ttd::recovered_buffer::size)
                .def_ro("first_position", &ttd::recovered_buffer::first_step)
                .def_ro("last_position", &ttd::recovered_buffer::last_step)
                .def_ro("writer_ip", &ttd::recovered_buffer::writer_ip)
                .def_ro("writes", &ttd::recovered_buffer::writes)
                .def_ro("kind", &ttd::recovered_buffer::kind)
                .def_ro("preview", &ttd::recovered_buffer::preview)
                .def_prop_ro("data", [](const ttd::recovered_buffer& self) {
                    return nb::bytes(reinterpret_cast<const char*>(self.data.data()), self.data.size());
                });

            nb::class_<ttd::call_event>(m, "CallEvent", "An entry into a function, from Trace.calls_to")
                .def_prop_ro(
                    "position", [](const ttd::call_event& self) { return optional_position(self.step); },
                    "Position of the instruction that led there (the call), or None at the thread's first instruction")
                .def_ro("entry_position", &ttd::call_event::entry_step, "Position of the function's first instruction")
                .def_prop_ro(
                    "return_position", [](const ttd::call_event& self) { return optional_position(self.return_step); },
                    "Position of the return instruction leaving this invocation (cpu_at there shows the return value), or None "
                    "when the trace does not show one")
                .def_ro("site", &ttd::call_event::site, "Address of the instruction at position")
                .def_ro("target", &ttd::call_event::target)
                .def_ro("thread_id", &ttd::call_event::thread_id)
                .def_ro("is_call", &ttd::call_event::is_call, "False when a jump or anything else led there")
                .def("__repr__", [](const ttd::call_event& self) {
                    std::ostringstream text;
                    text << std::hex << "CallEvent(position=0x" << self.step << ", entry_position=0x" << self.entry_step
                         << ", return_position=0x" << self.return_step << ", site=0x" << self.site << ", is_call=" << self.is_call << ")";
                    return text.str();
                });

            nb::class_<ttd::exception_event>(m, "ExceptionEvent", "An exception dispatched to user mode, from Trace.exceptions")
                .def_ro("position", &ttd::exception_event::step, "Position of the dispatcher's first instruction")
                .def_prop_ro(
                    "raise_position", [](const ttd::exception_event& self) { return optional_position(self.raise_step); },
                    "Position of the instruction that raised it, or None")
                .def_ro("thread_id", &ttd::exception_event::thread_id)
                .def_ro("code", &ttd::exception_event::code)
                .def_ro("flags", &ttd::exception_event::flags)
                .def_ro("address", &ttd::exception_event::address)
                .def_ro("information", &ttd::exception_event::information, "ExceptionInformation[0..1]")
                .def("__repr__", [](const ttd::exception_event& self) {
                    std::ostringstream text;
                    text << std::hex << "ExceptionEvent(position=0x" << self.step << ", code=0x" << self.code << ", address=0x"
                         << self.address << ")";
                    return text.str();
                });

            nb::class_<ttd::indirect_branch>(m, "IndirectBranch", "Where an indirect call or jump went, from Trace.indirect_branches")
                .def_ro("site", &ttd::indirect_branch::site)
                .def_ro("target", &ttd::indirect_branch::target)
                .def_ro("hits", &ttd::indirect_branch::hits)
                .def_ro("first_position", &ttd::indirect_branch::first_step)
                .def_ro("is_call", &ttd::indirect_branch::is_call)
                .def("__repr__", [](const ttd::indirect_branch& self) {
                    std::ostringstream text;
                    text << std::hex << "IndirectBranch(site=0x" << self.site << ", target=0x" << self.target << std::dec
                         << ", hits=" << self.hits << ", is_call=" << self.is_call << ")";
                    return text.str();
                });

            nb::class_<ttd::seek_result>(m, "SeekResult")
                .def_ro("checkpoint", &ttd::seek_result::checkpoint, "Position of the checkpoint the seek restored")
                .def_ro("verified_events", &ttd::seek_result::verified_events)
                .def_ro("substituted_inputs", &ttd::seek_result::substituted_inputs,
                        "Syscalls whose live writes or result differed (a network answer, a missing file), and host writes "
                        "outside syscalls whose live bytes differed, that took the recorded ones");
        }

        void register_trace(nb::module_& m)
        {
            nb::class_<ttd_event_iterator>(m, "EventIterator")
                .def("__iter__", [](nb::handle self) { return self; })
                .def("__next__", &ttd_event_iterator::next);

            nb::class_<ttd_trace>(m, "Trace", nb::type_slots{trace_slots.data()}, "A recorded trace, queried without replaying")
                .def(nb::init<std::filesystem::path>(), nb::arg("path"))
                .def("close", &ttd_trace::close, "Release the trace file; replays and iterators keep their own reference")
                .def("__enter__", [](nb::handle self) { return self; })
                .def(
                    "__exit__", [](ttd_trace& self, const nb::args&) { self.close(); }, nb::arg("args"))
                .def(
                    "prepare_seeks",
                    [](const ttd_trace& self, const std::vector<sogen_windows_emulator*>& emulators, const nb::object& interrupted,
                       const nb::object& progress) {
                        const auto natives = native_emulators(emulators);
                        const auto control = python_control(interrupted, progress);
                        const nb::gil_scoped_release release{};
                        ttd::prepare_keyframes(self.native(), natives, control);
                    },
                    nb::arg("emulators"), nb::arg("interrupted") = nb::none(), nb::arg("progress") = nb::none(),
                    "Replay the whole trace on these emulators in parallel (from ttd.create_emulator, one thread each) and keep "
                    "keyframes, so that seeks anywhere become fast; the emulators end up at arbitrary positions. "
                    "interrupted() returning True stops it with OperationCancelled (keyframes kept so far stay); "
                    "progress(done, total) reports instructions replayed")
                .def("attach_indexer", &attach_indexer, nb::arg("emulators").none(), nb::arg("interrupted") = nb::none(),
                     nb::arg("progress") = nb::none(),
                     "For a light trace: from now on, queries replay the parts their index lacks on these emulators (from "
                     "ttd.create_emulator, one thread each) and add them to the index file beside the trace, instead of raising "
                     "NotIndexedError; None detaches them. interrupted and progress as for build_index, for each time that happens")
                .def_prop_ro(
                    "indexed_ranges", [](const ttd_trace& self) { return self.native().indexed_ranges(); },
                    "For a light trace: the (first, last) positions whose events its index holds, in order")
                .def_prop_rw(
                    "keyframe_budget", [](const ttd_trace& self) { return sogen::ttd::keyframes(self.native()).memory_budget(); },
                    [](const ttd_trace& self, const size_t budget) { sogen::ttd::keyframes(self.native()).set_memory_budget(budget); },
                    "Bytes of memory the keyframes of seeks may use; the least recently used are dropped beyond it")
                .def_prop_ro("keyframe_count", [](const ttd_trace& self) { return sogen::ttd::keyframes(self.native()).size(); })
                .def_prop_ro("keyframe_memory", [](const ttd_trace& self) { return sogen::ttd::keyframes(self.native()).memory_usage(); })
                .def_prop_ro(
                    "instruction_count", [](const ttd_trace& self) { return self.native().metadata().instruction_count; },
                    "Position of the last recorded instruction; positions run from start_position + 1 to it, so for a fork "
                    "it is not the number of instructions the trace holds (that is instruction_count - start_position)")
                .def_prop_ro(
                    "end_position", [](const ttd_trace& self) { return self.native().metadata().instruction_count; },
                    "Position of the last recorded instruction, the last position a seek reaches; the same as instruction_count")
                .def_prop_ro("event_count", [](const ttd_trace& self) { return self.native().metadata().event_count; })
                .def_prop_ro("access_mask", [](const ttd_trace& self) { return static_cast<access_kind>(self.native().access_mask()); })
                .def_prop_ro(
                    "light", [](const ttd_trace& self) { return self.native().light(); },
                    "Whether this is a light recording, which holds host writes but no accesses of the guest. Queries that "
                    "need those take them from the trace's index (see attach_indexer and build_index) or raise "
                    "NotIndexedError. Event numbers count host writes only.")
                .def(
                    "written_pages",
                    [](const ttd_trace& self, const size_t interval) {
                        std::vector<uint64_t> addresses{};
                        for (const auto page : self.native().written_pages(interval))
                        {
                            addresses.push_back(page * 4096);
                        }
                        return addresses;
                    },
                    nb::arg("interval"),
                    "The addresses of the pages guest instructions wrote to between checkpoints interval and interval + 1, which only "
                    "light recordings keep")
                .def_prop_ro(
                    "ui_inputs",
                    [](const ttd_trace& self) {
                        const auto inputs = self.native().ui_inputs();
                        return std::vector<ttd::ui_input_entry>(inputs.begin(), inputs.end());
                    },
                    "Host window events delivered while recording, which a replay delivers again")
                .def_prop_ro(
                    "syscalls",
                    [](const ttd_trace& self) {
                        const auto& native = self.native();
                        std::vector<ttd_syscall> syscalls{};
                        const auto entries = native.syscalls();
                        const auto registers = native.syscall_registers();
                        syscalls.reserve(entries.size());
                        for (size_t i = 0; i < entries.size(); ++i)
                        {
                            const auto& entry = entries[i];
                            const auto name = native.syscall_name(entry.id);
                            auto& syscall =
                                syscalls.emplace_back(ttd_syscall{.position = entry.step,
                                                                  .id = entry.id,
                                                                  .name = name ? std::optional<std::string>(*name) : std::nullopt,
                                                                  .result = entry.result,
                                                                  .event_number = entry.event_number,
                                                                  .event_count = entry.event_count});
                            if (i < registers.size())
                            {
                                syscall.arguments = registers[i].arguments;
                                syscall.stack_pointer = registers[i].stack_pointer;
                                syscall.resume_result = registers[i].resume_result;
                            }
                        }
                        return syscalls;
                    },
                    "Every syscall the recording dispatched, in order; empty for traces recorded before syscalls were recorded")
                .def_prop_ro(
                    "start_position", [](const ttd_trace& self) { return self.native().start_position(); },
                    "Position of the initial state: 0, or the fork position of a trace recorded after a seek")
                .def_prop_ro(
                    "manifest",
                    [](const ttd_trace& self) {
                        nb::dict manifest{};
                        for (const auto& [key, value] : self.native().manifest())
                        {
                            manifest[nb::str(key.data(), key.size())] = nb::str(value.data(), value.size());
                        }
                        return manifest;
                    },
                    "How the trace was recorded (build, backend, cpuid, emulation_root, registry, system_dlls, windows_version, "
                    "executable, command_line, checkpoint_interval, tool, and the entries passed to record); empty for older "
                    "traces")
                .def_prop_ro(
                    "checkpoints",
                    [](const ttd_trace& self) {
                        std::vector<uint64_t> positions{self.native().start_position()};
                        for (const auto& checkpoint : self.native().checkpoints())
                        {
                            positions.push_back(checkpoint.step);
                        }
                        return positions;
                    },
                    "Positions a seek can restore directly, starting with start_position")
                .def(
                    "accesses",
                    [](const ttd_trace& self, const uint64_t address, const uint64_t size, const access_kind kinds, const uint64_t start,
                       const std::optional<uint64_t> end) {
                        return self.events(self.native().accesses(address, size, start, end_position(end), static_cast<uint64_t>(kinds)));
                    },
                    nb::arg("address"), nb::arg("size") = 1, nb::arg("kinds") = static_cast<access_kind>(ttd::all_access_kinds),
                    nb::arg("start") = 0, nb::arg("end") = nb::none(),
                    "Events overlapping [address, address + size) at positions start through end, in order")
                .def(
                    "next_access",
                    [](const ttd_trace& self, const uint64_t address, const uint64_t size, const uint64_t position,
                       const access_kind kinds) -> std::optional<ttd_event> {
                        const auto event = self.native().next_access(address, size, position, static_cast<uint64_t>(kinds));
                        return event ? std::optional(self.event(*event)) : std::nullopt;
                    },
                    nb::arg("address"), nb::arg("size") = 1, nb::arg("position") = 0,
                    nb::arg("kinds") = static_cast<access_kind>(ttd::all_access_kinds), "The first matching event after position")
                .def(
                    "previous_access",
                    [](const ttd_trace& self, const uint64_t address, const uint64_t size, const uint64_t position,
                       const access_kind kinds) -> std::optional<ttd_event> {
                        const auto event = self.native().previous_access(address, size, position, static_cast<uint64_t>(kinds));
                        return event ? std::optional(self.event(*event)) : std::nullopt;
                    },
                    nb::arg("address"), nb::arg("size") = 1, nb::arg("position"),
                    nb::arg("kinds") = static_cast<access_kind>(ttd::all_access_kinds), "The last matching event before position")
                .def("history", &ttd_trace::history, nb::arg("address"), nb::arg("size") = 8, nb::arg("end") = UINT64_MAX,
                     "Every read and write of the range up to end, with the range's value after each")
                .def(
                    "events",
                    [](const ttd_trace& self, const uint64_t first, const access_kind kinds, const std::optional<uint32_t> thread,
                       const uint64_t start, const std::optional<uint64_t> end) {
                        const auto kind_mask = static_cast<uint64_t>(kinds);
                        const auto recorded = self.with_events(kind_mask, start, end_position(end));
                        auto& native = recorded.native();
                        if (first && native.light() != self.native().light())
                        {
                            throw nb::value_error("Event numbers of a light trace count host writes only; pass start instead of first");
                        }
                        const auto first_in_range = start > native.start_position() ? native.first_event_after(start - 1) : 0;
                        return ttd_event_iterator(recorded, std::max(first, first_in_range), end_position(end), kind_mask, thread);
                    },
                    nb::arg("first") = 0, nb::arg("kinds") = static_cast<access_kind>(ttd::all_access_kinds),
                    nb::arg("thread") = nb::none(), nb::kw_only(), nb::arg("start") = 0, nb::arg("end") = nb::none(),
                    "Iterate events from event number first at positions start through end, optionally only those of one thread")
                .def_prop_ro(
                    "modules",
                    [](const ttd_trace& self) {
                        const auto modules = self.native().modules();
                        return std::vector<ttd::module_entry>(modules.begin(), modules.end());
                    },
                    "Every module mapped while recording, in load order (those mapped before the start first); empty for "
                    "traces recorded before modules were recorded")
                .def(
                    "module_at",
                    [](const ttd_trace& self, const uint64_t address, const uint64_t position) -> std::optional<ttd::module_entry> {
                        const auto* mod = self.native().module_at(address, position);
                        return mod ? std::optional(*mod) : std::nullopt;
                    },
                    nb::arg("address"), nb::arg("position"), "The module whose image holds address at position, or None")
                .def(
                    "symbol",
                    [](const ttd_trace& self, const uint64_t address, const uint64_t position) -> std::optional<std::string> {
                        const auto location = self.native().symbol_at(address, position);
                        if (!location)
                        {
                            return std::nullopt;
                        }
                        std::ostringstream text;
                        text << location->module->name;
                        if (location->symbol)
                        {
                            text << '!' << location->symbol->name;
                        }
                        if (location->offset)
                        {
                            text << "+0x" << std::hex << location->offset;
                        }
                        return text.str();
                    },
                    nb::arg("address"), nb::arg("position"),
                    "address at position as module!export+0xoffset (module+0xoffset below the first export), or None outside "
                    "every module")
                .def(
                    "find_exports",
                    [](const ttd_trace& self, const std::string& name) {
                        std::vector<std::pair<ttd::module_entry, ttd::module_export>> found{};
                        for (const auto& [mod, symbol] : self.native().find_exports(name))
                        {
                            found.emplace_back(*mod, *symbol);
                        }
                        return found;
                    },
                    nb::arg("name"),
                    "(Module, Export) pairs for name or module!name (the module ignoring case, .dll optional), in load order; "
                    "the address is module.base + export.rva")
                .def(
                    "calls",
                    [](const ttd_trace& self, const std::string& name, const uint64_t start, const std::optional<uint64_t> end) {
                        return self.events(self.native().calls(name, start, end_position(end)));
                    },
                    nb::arg("name"), nb::arg("start") = 0, nb::arg("end") = nb::none(),
                    "Execute events of the first instruction of the exports find_exports(name) returns, at positions start "
                    "through end while their module was mapped, in order: calls of the function, and jumps to it")
                .def_prop_ro(
                    "thread_switches", [](const ttd_trace& self) { return self.native().threads().switches; },
                    "Where another thread starts running, in order (the first entry is the thread running at the start); "
                    "empty for traces recorded before threads were recorded")
                .def_prop_ro(
                    "thread_names", [](const ttd_trace& self) { return self.native().threads().names; },
                    "Name of each thread that ran, by id; empty for unnamed threads")
                .def_prop_ro(
                    "memory_regions", [](const ttd_trace& self) { return self.native().memory_regions().regions; },
                    "The memory map at the start and every change to it, in order; empty for traces recorded before it was")
                .def_prop_ro(
                    "memory_region_names", [](const ttd_trace& self) { return self.native().memory_regions().names; },
                    "The mapped files MemoryRegion.name_index refers to")
                .def_prop_ro(
                    "has_checkpoint_memory", [](const ttd_trace& self) { return self.native().has_checkpoint_memory(); },
                    "Whether memory_at takes bytes no access shows from checkpoints")
                .def_prop_ro(
                    "has_section_views", [](const ttd_trace& self) { return self.native().has_section_views(); },
                    "Whether the trace records which section views share memory; without it, memory_at misses writes made "
                    "through another view of the same section")
                .def_prop_ro(
                    "has_registry_hives", [](const ttd_trace& self) { return self.native().has_registry_hives(); },
                    "Whether the trace holds what the recording read of its registry hives: replays then need no hive files "
                    "(create_emulator(..., load_registry=False))")
                .def_prop_rw(
                    "checkpoint_cache_size", [](const ttd_trace& self) { return self.native().checkpoint_cache_size(); },
                    [](const ttd_trace& self, const size_t count) { self.native().set_checkpoint_cache_size(count); },
                    "Decoded checkpoint states kept (default 4, at least 1); the least recently used are dropped beyond it")
                .def(
                    "memory_regions_at",
                    [](const ttd_trace& self, const uint64_t position) { return self.native().memory_regions_at(position); },
                    nb::arg("position"),
                    "The memory map at position, as NtQueryVirtualMemory would list it: reserved and committed ranges in "
                    "address order, free memory left out")
                .def_prop_ro(
                    "thread_stacks",
                    [](const ttd_trace& self) {
                        const auto stacks = self.native().thread_stacks();
                        return std::vector<ttd::thread_stack>(stacks.begin(), stacks.end());
                    },
                    "The stack of each thread that ran, in the order threads first ran; empty for traces recorded before "
                    "stacks were")
                .def(
                    "thread_at", [](const ttd_trace& self, const uint64_t position) { return self.native().thread_at(position); },
                    nb::arg("position"), "Id of the thread executing the instruction at position, or None before the first switch")
                .def(
                    "cpu_at",
                    [](const ttd_trace& self, const uint64_t position) {
                        auto& native = self.native();
                        const nb::gil_scoped_release release{};
                        return ttd::cpu_view(native, position);
                    },
                    nb::arg("position"),
                    "The registers at position, replayed from the nearest register snapshot without an emulated process "
                    "(verified against the recording; DivergenceError otherwise). Needs a trace with register snapshots")
                .def(
                    "cpu_at_many",
                    [](const ttd_trace& self, const std::vector<uint64_t>& positions) {
                        auto& native = self.native();
                        const nb::gil_scoped_release release{};
                        return ttd::cpu_views_at(native, positions);
                    },
                    nb::arg("positions"),
                    "cpu_at for each of positions, in their order, replaying each register snapshot interval once for all "
                    "the positions in it (both ends of every call to a function cost one replay per interval)")
                .def(
                    "memory_at",
                    [](const ttd_trace& self, const uint64_t position, const uint64_t address, const uint64_t size) {
                        auto& native = self.native();
                        const nb::gil_scoped_release release{};
                        return native.memory_at(position, address, size);
                    },
                    nb::arg("position"), nb::arg("address"), nb::arg("size"),
                    "Each byte of [address, address + size) at position (as cpu_at sees it), from the nearest recorded access "
                    "that shows it; None for bytes no access shows")
                .def(
                    "read_memory",
                    [](const ttd_trace& self, const uint64_t position, const uint64_t address, const uint64_t size) {
                        std::vector<std::optional<uint8_t>> value{};
                        {
                            auto& native = self.native();
                            const nb::gil_scoped_release release{};
                            value = native.memory_at(position, address, size);
                        }
                        std::vector<std::byte> bytes{};
                        bytes.reserve(value.size());
                        for (size_t i = 0; i < value.size(); ++i)
                        {
                            if (!value[i])
                            {
                                std::ostringstream text;
                                text << "No recorded access shows the byte at 0x" << std::hex << address + i << " at this position";
                                throw nb::value_error(text.str().c_str());
                            }
                            bytes.push_back(static_cast<std::byte>(*value[i]));
                        }
                        return to_bytes(bytes);
                    },
                    nb::arg("position"), nb::arg("address"), nb::arg("size"), "memory_at as bytes; ValueError when a byte is unknown")
                .def_prop_ro(
                    "has_register_snapshots", [](const ttd_trace& self) { return !self.native().register_snapshots().empty(); },
                    "Whether cpu_at works on this trace (recorded with every access kind by a recorder that takes snapshots)")
                .def(
                    "event", [](const ttd_trace& self, const uint64_t number) { return self.event(self.native().event_at(number)); },
                    nb::arg("number"))
                .def(
                    "self_modifying_code", [](const ttd_trace& self) { return self.native().self_modifying_code(); },
                    "Executed instructions whose bytes a guest instruction wrote earlier")
                .def_prop_ro(
                    "id", [](const ttd_trace& self) { return self.native().id(); },
                    "Identifies the recording (random per recording; a hash of the header and tables for older traces)")
                .def_prop_ro(
                    "version", [](const ttd_trace& self) { return self.native().version(); }, "Trace format version")
                .def(
                    "calls_to",
                    [](const ttd_trace& self, const uint64_t address, const uint64_t start, const std::optional<uint64_t> end) {
                        auto& native = self.native();
                        const nb::gil_scoped_release release{};
                        return native.calls_to(address, start, end_position(end));
                    },
                    nb::arg("address"), nb::arg("start") = 0, nb::arg("end") = nb::none(),
                    "Every entry into the function at address, at positions start through end, with the instruction that led "
                    "there and the matching return")
                .def(
                    "exceptions",
                    [](const ttd_trace& self) {
                        auto& native = self.native();
                        const nb::gil_scoped_release release{};
                        return native.exceptions();
                    },
                    "Every exception dispatched to user mode, in order")
                .def(
                    "indirect_branches",
                    [](const ttd_trace& self, const std::vector<std::pair<uint64_t, uint64_t>>& ranges, const bool jumps) {
                        auto& native = self.native();
                        const nb::gil_scoped_release release{};
                        return native.indirect_branches(ranges, jumps);
                    },
                    nb::arg("ranges"), nb::arg("jumps") = false,
                    "Targets of the indirect calls (and with jumps, indirect jumps) starting in the (address, size) ranges, by "
                    "site and target");

            nb::class_<ttd::cpu_view>(m, "CpuView", "The CPU at a trace position, from Trace.cpu_at")
                .def_prop_ro("position", &ttd::cpu_view::position)
                .def_prop_ro("replayed_instructions", &ttd::cpu_view::replayed_instructions,
                             "Instructions replayed from the register snapshot to the position")
                .def(
                    "read_register", [](const ttd::cpu_view& self, const x86_register reg) { return self.read_register(reg); },
                    nb::arg("register"), "The low 64 bits of a register")
                .def(
                    "read_register_bytes",
                    [](const ttd::cpu_view& self, const x86_register reg) {
                        std::array<std::byte, 64> value{};
                        const auto size = self.read_register(reg, value.data(), value.size());
                        return to_bytes(std::span(value).first(size));
                    },
                    nb::arg("register"), "A register's full value, little-endian (16 bytes for xmm registers)")
                .def("__repr__", [](const ttd::cpu_view& self) {
                    std::ostringstream text;
                    text << "CpuView(position=0x" << std::hex << self.position() << ")";
                    return text.str();
                });

            nb::class_<ttd_difference>(m, "Difference", "The first event two traces record differently")
                .def_ro("first", &ttd_difference::first, "The first trace's event; None when it has no further event")
                .def_ro("first_number", &ttd_difference::first_number)
                .def_ro("second", &ttd_difference::second, "The second trace's event; None when it has no further event")
                .def_ro("second_number", &ttd_difference::second_number);

            m.def("first_difference", &first_difference, nb::arg("first"), nb::arg("second"), nb::call_guard<nb::gil_scoped_release>(),
                  "The first event the traces record differently (kinds both recorded, with their data), from the later "
                  "start_position to the earlier end; None when they agree. For a recorded fork and its parent this is where "
                  "the change first shows.");

            m.def("trace_file_version", &ttd::trace_file_version, nb::arg("path"),
                  "The format version of a Sogen TTD trace file (read from its first 8 bytes), or None if it is not one");
            m.def("is_supported_trace_version", &ttd::is_supported_trace_version, nb::arg("version"),
                  "Whether this build reads traces of that format version");
            m.def(
                "environment_differences",
                [](const ttd_trace& recorded, const nb::kwargs& kwargs) {
                    return ttd::environment_differences(recorded.native(), make_emulator_settings(kwargs));
                },
                nb::arg("trace"), nb::arg("kwargs"),
                "Before building an emulator: the recorded inputs outside the checkpoints (emulation_root, registry, "
                "system_dlls, build) that an emulator with these keyword arguments (as for create_emulator) would read "
                "differently. Replay.manifest_differences is the same check after a seek.");
            m.def("registry_fingerprint", &ttd::registry_fingerprint, nb::arg("hive_directory"),
                  R"(The manifest's "registry" value for a folder of hives; compare it with Trace.manifest["registry"])");
            m.def("system_dll_fingerprint", &ttd::system_dll_fingerprint, nb::arg("system32"),
                  "The manifest's \"system_dlls\" value for a System32 folder on this machine");
        }

        void register_replay(nb::module_& m)
        {
            m.def(
                "create_emulator",
                [](const nb::object& application, const nb::object& args, const ttd_trace* recorded, const nb::kwargs& kwargs) {
                    return create_ttd_emulator(application, args, recorded, kwargs);
                },
                nb::arg("application"), nb::arg("args") = nb::none(), nb::arg("trace").none() = nb::none(), nb::arg("kwargs"),
                "A Windows emulator set up for recording and replay: Unicorn, the relative clock, the CPUID results traces "
                "depend on, and a UI whose window input a recording logs and a replay delivers again (headless=True for no "
                "window). With the trace it will replay, the application's file need not exist. Accepts the keyword arguments of "
                "sogen.windows.create_application except backend and use_relative_time.");

            m.def(
                "build_index",
                [](const ttd_trace& recorded, const std::vector<sogen_windows_emulator*>& emulators, const uint64_t start,
                   const std::optional<uint64_t> end, const nb::object& interrupted, const nb::object& progress) {
                    const auto natives = native_emulators(emulators);
                    const auto control = python_control(interrupted, progress);
                    const nb::gil_scoped_release release{};
                    ttd::build_index(recorded.native(), natives, start, end_position(end), control);
                },
                nb::arg("trace"), nb::arg("emulators"), nb::arg("start") = 0, nb::arg("end") = nb::none(),
                nb::arg("interrupted") = nb::none(), nb::arg("progress") = nb::none(),
                "Index a light trace at positions start through end, in whole checkpoint intervals: replay what the index file "
                "beside the trace lacks on these emulators (from ttd.create_emulator, one thread each) and add every event. Raises "
                "DivergenceError where a replay differs from the recording, which adds nothing for that interval. interrupted() "
                "returning True stops it with OperationCancelled (finished intervals stay); progress(done, total) reports "
                "instructions replayed");

            m.def(
                "inject_ui_event",
                [](sogen_windows_emulator& emulator, const uint64_t window, const uint32_t message, const uint64_t wparam,
                   const uint64_t lparam) {
                    auto* ui = dynamic_cast<ttd::recordable_ui_backend*>(&emulator.native().ui());
                    if (!ui)
                    {
                        throw nb::value_error("inject_ui_event needs an emulator from ttd.create_emulator");
                    }
                    ui->inject({.window = window, .message = message, .wParam = wparam, .lParam = lparam});
                },
                nb::arg("emulator"), nb::arg("window"), nb::arg("message"), nb::arg("wparam") = 0, nb::arg("lparam") = 0,
                "Deliver a window event at the emulator's next UI pump as if the host window produced it; a recording logs "
                "it like live input");

            m.def(
                "record",
                [](sogen_windows_emulator& emulator, const std::filesystem::path& path, const std::optional<uint64_t> checkpoint_interval,
                   const uint64_t max_instructions, const access_kind kinds, const std::optional<nb::dict>& manifest, const bool light) {
                    ttd::manifest_entries entries{{"tool", "sogen.ttd"}};
                    if (manifest)
                    {
                        for (const auto& [key, value] : *manifest)
                        {
                            entries.emplace_back(nb::cast<std::string>(key), nb::cast<std::string>(value));
                        }
                    }
                    {
                        const nb::gil_scoped_release release{};
                        ttd::record(emulator.native(), {.path = path,
                                                        .access_mask = static_cast<uint64_t>(kinds),
                                                        .mode = light ? ttd::recording_mode::light : ttd::recording_mode::full,
                                                        .checkpoint_interval = checkpoint_interval,
                                                        .max_instructions = max_instructions,
                                                        .manifest = std::move(entries)});
                    }
                    return ttd_trace(path);
                },
                nb::arg("emulator"), nb::arg("path"), nb::arg("checkpoint_interval") = nb::none(), nb::arg("max_instructions") = 0,
                nb::arg("kinds") = static_cast<access_kind>(ttd::all_access_kinds), nb::arg("manifest") = nb::none(),
                nb::arg("light") = false,
                "Run the emulator from its current state until the process exits or max_instructions more instructions ran, "
                "recording a trace. checkpoint_interval defaults to 500,000 instructions, or 5,000,000 with light; 0 keeps only the "
                "initial state (and the final one with light). light: record only what a replay needs (see Trace.light). manifest: extra "
                "str entries for "
                "Trace.manifest. Recording after Replay.seek forks the replayed trace: the new trace starts at that position.");

            nb::class_<ttd_replay>(
                m, "Replay",
                "Moves through a recording. Without an emulator, it needs only the trace, a full recording: seek, "
                "run_to and the scans work, and read_memory and read_register show the guest, which can be "
                "neither changed nor run on. fork(emulator) gives the position to an emulator for that. "
                "With an emulator from the start, it moves that one. After a seek the emulator is a normal emulator at that "
                "position: change registers or memory and start() it to fork the recording. Host writes "
                "(syscall results, network data) are the environment's input: one whose live bytes differ "
                "from the recording takes the recorded bytes, unless strict=True, which reports it as a "
                "divergence (and exposes emulator bugs such as uninitialized host bytes).")
                .def(nb::init<ttd_trace, sogen_windows_emulator*, bool>(), nb::arg("trace"), nb::arg("emulator").none() = nb::none(),
                     nb::arg("strict") = false, nb::keep_alive<1, 3>())
                .def("fork", &ttd_replay::fork, nb::arg("emulator"), nb::keep_alive<0, 2>(), nb::call_guard<nb::gil_scoped_release>(),
                     "Bring an emulator (from ttd.create_emulator) to this position by running the recording's system calls again, and "
                     "return the Replay that moves it. The emulator can then be changed and run on, so it needs what the program "
                     "goes on to use: the recording's emulation root, files and registry.")
                .def(
                    "read_memory",
                    [](const ttd_replay& self, const uint64_t address, const size_t size) {
                        return to_bytes(self.read_memory(address, size));
                    },
                    nb::arg("address"), nb::arg("size"),
                    "The guest's memory at the position. Without an emulator, the clock in KUSER_SHARED_DATA can be out of date.")
                .def(
                    "read_register", [](const ttd_replay& self, const x86_register reg) { return self.cpu().reg<uint64_t>(reg); },
                    nb::arg("register"), "The low 64 bits of a register at the position")
                .def("seek", &ttd_replay::seek, nb::arg("position"), nb::call_guard<nb::gil_scoped_release>(),
                     "Restore the last checkpoint at or before position and replay to it, verifying every recorded event. Raises "
                     "DivergenceError where the replay diverges from the recording, and RuntimeError for a trace recorded with "
                     "another backend or other CPUID results.")
                .def("run_to", &ttd_replay::run_to, nb::arg("position"), nb::call_guard<nb::gil_scoped_release>(),
                     "Replay forward from where the last seek or run_to stopped to position, verifying every recorded event, "
                     "without restoring a checkpoint: much faster than seek for short moves forward. Raises RuntimeError when "
                     "the emulator ran since, and IndexError for a position before the current one. Changes made to the "
                     "emulator in between that the replay does not observe before position go unnoticed; seek after "
                     "changing it.")
                .def("record_range", &ttd_replay::record_range, nb::arg("start"), nb::arg("end"), nb::arg("path"),
                     nb::arg("kinds") = static_cast<access_kind>(ttd::all_access_kinds), nb::call_guard<nb::gil_scoped_release>(),
                     "Replay from the checkpoint at position start to end and record it into a new trace, with the given access "
                     "kinds: reads, writes and executions that a trace recorded with HOST_WRITE alone does not have. Raises "
                     "DivergenceError like seek, also when the state at a checkpoint end differs from the recorded one.")
                .def("strings", &ttd_replay::strings, nb::arg("minimum_length") = 6, nb::call_guard<nb::gil_scoped_release>(),
                     "Replay the whole trace (verified) and return the ASCII and UTF-16LE strings that appeared in memory, "
                     "including transient ones, ordered by address. Leaves the emulator at the end of the trace.")
                .def("buffers", &ttd_replay::buffers, nb::call_guard<nb::gil_scoped_release>(),
                     "Replay the whole trace (verified; needs write events) and return the buffers guest code wrote. Leaves "
                     "the emulator at the end of the trace.")
                .def("self_modifying_waves", &ttd_replay::self_modifying_waves, nb::call_guard<nb::gil_scoped_release>(),
                     "Replay the whole trace (verified; needs write events) and return the first written-then-executed "
                     "instruction of each wave (at most 256). Trace.self_modifying_code lists every hit without replaying.")
                .def("manifest_differences", &ttd_replay::manifest_differences,
                     "After a seek: the recorded inputs outside the checkpoints (emulation_root, registry, system_dlls, "
                     "build) that differ for this emulator. A divergence error lists them too.")
                .def_prop_ro("position", &ttd_replay::position)
                .def_prop_ro("has_emulator", &ttd_replay::has_emulator)
                .def_prop_ro("emulator", &ttd_replay::emulator, nb::rv_policy::reference_internal,
                             "The emulator this moves; raises RuntimeError without one");
        }
    }

    void register_ttd_bindings(nb::module_& m)
    {
        register_types(m);
        register_trace(m);
        register_replay(m);
    }
}
