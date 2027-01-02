// Fixture for test/ttd_step_test.py: one store and one load of a known global, one syscall that writes its output
// into a known global, code written at runtime and then executed, a ud2 that raises an exception, RDRAND and RDSEED
// results kept in a known global, a string that only exists transiently, the attributes of an input file the tests
// create and delete (live host input), and a window that briefly waits for WM_APP (test/ttd_python_test.py injects
// one), and a pagefile section written and read through different views. The addresses are printed so the tests can
// locate the matching trace events.

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string_view>

#include <windows.h>
#include <intrin.h>

namespace
{
    volatile uint64_t ttd_value = 0x1111111111111111;
    volatile uint64_t ttd_copy = 0;
    volatile uint64_t ttd_ui_value = 0;
    volatile DWORD ttd_input_attributes = 0;
    MEMORY_BASIC_INFORMATION ttd_info{};

    // mov eax, 42; ret
    constexpr std::array<uint8_t, 6> generated_code{0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3};

    // CPUID hides RDRAND under TTD, but a guest may execute it and RDSEED anyway. Each one returns its result in
    // EAX/RAX, or 0 when CF reports a failure.
    // rdrand eax; jc +2; xor eax, eax; ret
    constexpr std::array<uint8_t, 8> rdrand_eax{0x0F, 0xC7, 0xF0, 0x72, 0x02, 0x31, 0xC0, 0xC3};
    // rdseed ecx; jc +2; xor ecx, ecx; mov eax, ecx; ret
    constexpr std::array<uint8_t, 10> rdseed_ecx{0x0F, 0xC7, 0xF9, 0x72, 0x02, 0x31, 0xC9, 0x89, 0xC8, 0xC3};
    // mov eax, 0x89ABCDEF; rdrand ax; ret (the upper half of EAX must stay)
    constexpr std::array<uint8_t, 10> rdrand_ax{0xB8, 0xEF, 0xCD, 0xAB, 0x89, 0x66, 0x0F, 0xC7, 0xF0, 0xC3};
#ifdef _WIN64
    // rdrand r9; jc +3; xor r9d, r9d; mov rax, r9; ret
    constexpr std::array<uint8_t, 13> rdrand_r9{0x49, 0x0F, 0xC7, 0xF1, 0x72, 0x03, 0x45, 0x31, 0xC9, 0x4C, 0x89, 0xC8, 0xC3};
#endif

    std::array<volatile uint64_t, 4> ttd_random{};

    template <size_t Size>
    uint64_t run_generated(uint8_t* code, const std::array<uint8_t, Size>& bytes)
    {
        memcpy(code, bytes.data(), bytes.size());
        return reinterpret_cast<uint64_t (*)()>(code)();
    }

    // The results stay in ttd_random for the tests, which compare them across the recording and its replays.
    bool run_random_instructions(uint8_t* code)
    {
        ttd_random[0] = static_cast<uint32_t>(run_generated(code, rdrand_eax));
        ttd_random[1] = static_cast<uint32_t>(run_generated(code, rdseed_ecx));
        ttd_random[2] = static_cast<uint32_t>(run_generated(code, rdrand_ax));
#ifdef _WIN64
        ttd_random[3] = run_generated(code, rdrand_r9);
#endif
        return ttd_random[0] && ttd_random[1] && (ttd_random[2] >> 16) == 0x89AB;
    }

    constexpr std::string_view transient_text = "SOGEN_TTD_TRANSIENT_STRING_FOR_RECOVERY";
    std::array<volatile char, transient_text.size() + 1> transient{};

    volatile bool illegal_instruction_raised = false;

    volatile LONG thread_ready = 0;
    volatile LONG thread_go = 0;
    volatile LONG thread_ran = 0;

    DWORD WINAPI thread_worker(void*)
    {
        thread_ran = 1;
        return 7;
    }

    int run_thread_child()
    {
        thread_ready = 1;
        while (!thread_go)
        {
            YieldProcessor();
        }
        DWORD id{};
        auto* const thread = CreateThread(nullptr, 0, thread_worker, nullptr, CREATE_SUSPENDED, &id);
        auto* const opened = OpenThread(THREAD_SUSPEND_RESUME, FALSE, id);
        if (!thread || !opened)
        {
            return 7;
        }
        const auto previous = ResumeThread(opened);
        CloseHandle(opened);
        WaitForSingleObject(thread, INFINITE);
        CloseHandle(thread);
        return thread_ran == 1 && previous == 1 ? 0 : 8;
    }

    int run_thread_parent()
    {
        std::array<char, MAX_PATH> executable{};
        if (!GetModuleFileNameA(nullptr, executable.data(), static_cast<DWORD>(executable.size())))
        {
            return 9;
        }
        std::array<char, MAX_PATH * 2> command{};
        std::snprintf(command.data(), command.size(), "\"%s\" ttd-thread-child", executable.data());
        STARTUPINFOA startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION process{};
        if (!CreateProcessA(executable.data(), command.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &startup, &process))
        {
            return 10;
        }
        LONG ready{};
        for (int i = 0; i < 400000 && ready != 1; ++i)
        {
            ReadProcessMemory(process.hProcess, const_cast<const LONG*>(&thread_ready), &ready, sizeof(ready), nullptr);
            Sleep(1);
        }
        for (int i = 0; i < 64 && ready == 1; ++i)
        {
            if (SuspendThread(process.hThread) == static_cast<DWORD>(-1) || ResumeThread(process.hThread) == static_cast<DWORD>(-1))
            {
                ready = 0;
            }
        }
        LONG go = 1;
        if (ready != 1 || !WriteProcessMemory(process.hProcess, const_cast<LONG*>(&thread_go), &go, sizeof(go), nullptr))
        {
            TerminateProcess(process.hProcess, 11);
        }
        WaitForSingleObject(process.hProcess, INFINITE);
        DWORD result{};
        GetExitCodeProcess(process.hProcess, &result);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        return static_cast<int>(result);
    }

    constexpr size_t shared_size = 0x2000;

    int run_section_child(const char* handle)
    {
        auto* const section = reinterpret_cast<HANDLE>(static_cast<uintptr_t>(std::strtoull(handle, nullptr, 16)));
        auto* const view = static_cast<char*>(MapViewOfFile(section, FILE_MAP_ALL_ACCESS, 0, 0, shared_size));
        if (!view || view[0] != 'P')
        {
            return 12;
        }
        std::memset(view + shared_size / 2, 'C', shared_size / 2);
        return 0;
    }

    // The child changes memory of this process, and no instruction or system call of this process does.
    int run_section_parent()
    {
        SECURITY_ATTRIBUTES inherited{.nLength = sizeof(inherited), .lpSecurityDescriptor = nullptr, .bInheritHandle = TRUE};
        auto* const section = CreateFileMappingA(INVALID_HANDLE_VALUE, &inherited, PAGE_READWRITE, 0, shared_size, nullptr);
        auto* const view = static_cast<char*>(MapViewOfFile(section, FILE_MAP_ALL_ACCESS, 0, 0, shared_size));
        std::array<char, MAX_PATH> executable{};
        if (!view || !GetModuleFileNameA(nullptr, executable.data(), static_cast<DWORD>(executable.size())))
        {
            return 13;
        }
        std::memset(view, 'P', shared_size);
        std::array<char, MAX_PATH * 2> command{};
        std::snprintf(command.data(), command.size(), "\"%s\" ttd-section-child %llx", executable.data(),
                      static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(section)));
        STARTUPINFOA startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION process{};
        if (!CreateProcessA(executable.data(), command.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr, &startup, &process))
        {
            return 14;
        }
        WaitForSingleObject(process.hProcess, INFINITE);
        DWORD result{};
        GetExitCodeProcess(process.hProcess, &result);
        volatile uint32_t steps = 0;
        while (steps < 20000)
        {
            steps = steps + 1;
        }
        return result == 0 && view[shared_size / 2] == 'C' ? 0 : 15;
    }

    // Skips the two-byte ud2. A vectored handler instead of __try/__except, which MinGW does not support.
    LONG WINAPI skip_illegal_instruction(EXCEPTION_POINTERS* exception)
    {
        if (exception->ExceptionRecord->ExceptionCode != STATUS_ILLEGAL_INSTRUCTION)
        {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        illegal_instruction_raised = true;
#ifdef _WIN64
        exception->ContextRecord->Rip += 2;
#else
        exception->ContextRecord->Eip += 2;
#endif
        return EXCEPTION_CONTINUE_EXECUTION;
    }

    // Unicorn cannot decode ud2 and reports no instruction size for it.
    bool raises_illegal_instruction(void* address)
    {
        auto* handler = AddVectoredExceptionHandler(1, skip_illegal_instruction);
        if (!handler)
        {
            return false;
        }
        reinterpret_cast<void (*)()>(address)();
        RemoveVectoredExceptionHandler(handler);
        return illegal_instruction_raised;
    }

    struct file_mapping
    {
        HANDLE handle{CreateFileMappingA(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, 0x20000, nullptr)};

        file_mapping() = default;
        file_mapping(const file_mapping&) = delete;
        file_mapping& operator=(const file_mapping&) = delete;

        ~file_mapping()
        {
            CloseHandle(handle);
        }

        uint8_t* map(const DWORD offset, const size_t size) const
        {
            return static_cast<uint8_t*>(MapViewOfFile(handle, FILE_MAP_ALL_ACCESS, 0, offset, size));
        }
    };

    void store(uint8_t* address, const uint64_t value)
    {
        *reinterpret_cast<volatile uint64_t*>(address) = value;
    }

    uint64_t load(const uint8_t* address)
    {
        return *reinterpret_cast<const volatile uint64_t*>(address);
    }

    // Views of one section share its memory, so most of these bytes change without an access at the address of the view
    // the tests read them through.
    bool use_section_views()
    {
        const file_mapping section{};
        auto* const watched = section.map(0, 0x20000);
        auto* const writer = section.map(0, 0x10000);
        if (!watched || !writer)
        {
            return false;
        }
        printf("ttd-views %p %p\n", static_cast<void*>(watched), static_cast<void*>(writer));
        fflush(stdout);

        store(watched, 0x5EC7000000000001);
        if (load(writer) != 0x5EC7000000000001)
        {
            return false;
        }
        store(writer, 0x5EC7000000000002);
        store(writer + 0x200, 0x5EC7000000000003);
        store(writer + 0x1000, 0x5EC7000000000004);

        // The section keeps what a view wrote after the view is gone.
        UnmapViewOfFile(writer);
        auto* const upper = section.map(0x10000, 0x10000);
        if (!upper)
        {
            return false;
        }
        store(upper, 0x5EC7000000000005);
        UnmapViewOfFile(upper);
        store(watched + 0x3000, 0x5EC7000000000006);
        const auto last = load(watched + 0x10000);
        UnmapViewOfFile(watched);
        return last == 0x5EC7000000000005;
    }

    // ttd-input.txt next to the executable, which exists only when a test creates it. Empty if the path is too long.
    std::array<char, MAX_PATH> input_path()
    {
        std::array<char, MAX_PATH> path{};
        const auto length = GetModuleFileNameA(nullptr, path.data(), static_cast<DWORD>(path.size()));
        const std::string_view module(path.data(), length);
        const auto directory = module.substr(0, module.find_last_of('\\') + 1);
        constexpr std::string_view input_name = "ttd-input.txt";
        if (directory.size() + input_name.size() >= path.size())
        {
            return {};
        }
        memcpy(path.data() + directory.size(), input_name.data(), input_name.size());
        path[directory.size() + input_name.size()] = 0;
        return path;
    }

    // Live host input.
    void read_input_attributes()
    {
        ttd_input_attributes = GetFileAttributesA(input_path().data());
    }

    // Opens a folder, without FILE_DIRECTORY_FILE as CreateFile opens every folder, and the input file. Both stay open while
    // a DLL is loaded, whose file gets the next handle.
    int load_library_beside_open_files()
    {
        constexpr DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE;
        auto* const folder =
            CreateFileA("C:\\Windows", FILE_READ_ATTRIBUTES, share, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        auto* const file = CreateFileA(input_path().data(), GENERIC_READ, share, nullptr, OPEN_EXISTING, 0, nullptr);
        if (folder == INVALID_HANDLE_VALUE || file == INVALID_HANDLE_VALUE)
        {
            return 13;
        }
        const auto* const library = LoadLibraryA("version.dll");
        std::array<char, 3> text{};
        DWORD size{};
        const auto read = ReadFile(file, text.data(), static_cast<DWORD>(text.size()), &size, nullptr);
        CloseHandle(file);
        CloseHandle(folder);
        return library && read && std::string_view(text.data(), size) == "ttd" ? 0 : 14;
    }

    // The input file, which is missing, and then a DLL, whose file gets the next handle.
    int load_library_after_missing_file()
    {
        auto* const file = CreateFileA(input_path().data(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
        return file == INVALID_HANDLE_VALUE && LoadLibraryA("version.dll") ? 0 : 15;
    }

    // Window input arrives between instruction slices; each Sleep gives the emulator a chance to deliver it.
    void wait_for_window_input()
    {
        WNDCLASSA window_class{};
        window_class.lpfnWndProc = DefWindowProcA;
        window_class.hInstance = GetModuleHandleA(nullptr);
        window_class.lpszClassName = "ttd-step-sample";
        RegisterClassA(&window_class);
        auto* const window = CreateWindowExA(0, window_class.lpszClassName, "ttd-step-sample", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, nullptr,
                                             nullptr, window_class.hInstance, nullptr);
        printf("ttd-window %p\n", static_cast<void*>(window));
        printf("ttd-ui %p\n", static_cast<void*>(const_cast<uint64_t*>(&ttd_ui_value)));
        fflush(stdout);
        for (int i = 0; i < 20 && !ttd_ui_value; ++i)
        {
            MSG message{};
            while (PeekMessageA(&message, nullptr, 0, 0, PM_REMOVE))
            {
                if (message.message == WM_APP)
                {
                    ttd_ui_value = message.wParam;
                }
                DispatchMessageA(&message);
            }
            if (!ttd_ui_value)
            {
                Sleep(1);
            }
        }
        DestroyWindow(window);
    }
}

int main(const int argc, char** argv)
{
    if (argc > 1 && std::strcmp(argv[1], "ttd-thread-child") == 0)
    {
        return run_thread_child();
    }
    if (argc > 1 && std::strcmp(argv[1], "ttd-thread-parent") == 0)
    {
        return run_thread_parent();
    }
    if (argc > 2 && std::strcmp(argv[1], "ttd-section-child") == 0)
    {
        return run_section_child(argv[2]);
    }
    if (argc > 1 && std::strcmp(argv[1], "ttd-section-parent") == 0)
    {
        return run_section_parent();
    }
    if (argc > 1 && std::strcmp(argv[1], "ttd-sleep") == 0)
    {
        Sleep(5000);
        return 0;
    }
    if (argc > 1 && std::strcmp(argv[1], "ttd-open-files") == 0)
    {
        return load_library_beside_open_files();
    }
    if (argc > 1 && std::strcmp(argv[1], "ttd-missing-file") == 0)
    {
        return load_library_after_missing_file();
    }
    auto* code = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    auto* illegal = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    auto* random_code = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    if (!code || !illegal || !random_code)
    {
        return 4;
    }

    printf("ttd-value %p\n", static_cast<void*>(const_cast<uint64_t*>(&ttd_value)));
    printf("ttd-info %p\n", static_cast<void*>(&ttd_info));
    printf("ttd-code %p\n", static_cast<void*>(code));
    printf("ttd-ud2 %p\n", static_cast<void*>(illegal));
    printf("ttd-input %p\n", static_cast<void*>(const_cast<DWORD*>(&ttd_input_attributes)));
    printf("ttd-random %p\n", static_cast<void*>(const_cast<uint64_t*>(ttd_random.data())));
    printf("ttd-random-code %p\n", static_cast<void*>(random_code));
    std::array<int, 4> cpu_info{};
    __cpuid(cpu_info.data(), 1);
    printf("ttd-rdrand %d\n", (cpu_info[2] >> 30) & 1);
    fflush(stdout);

    ttd_value = 0x2222222222222222;
    ttd_copy = ttd_value;
    if (VirtualQuery(&ttd_info, &ttd_info, sizeof(ttd_info)) != sizeof(ttd_info))
    {
        return 2;
    }

    memcpy(code, generated_code.data(), generated_code.size());
    if (reinterpret_cast<int (*)()>(code)() != 42)
    {
        return 3;
    }

    // ud2; ret
    illegal[0] = 0x0F;
    illegal[1] = 0x0B;
    illegal[2] = 0xC3;
    if (!raises_illegal_instruction(illegal))
    {
        return 5;
    }

    if (!run_random_instructions(random_code))
    {
        return 6;
    }

    for (size_t i = 0; i < transient_text.size(); ++i)
    {
        transient[i] = transient_text[i];
    }
    transient[transient_text.size()] = 0;
    for (auto& character : transient)
    {
        character = 0;
    }

    if (!use_section_views())
    {
        return 12;
    }

    read_input_attributes();
    wait_for_window_input();

    return ttd_copy == 0x2222222222222222 ? 0 : 1;
}
