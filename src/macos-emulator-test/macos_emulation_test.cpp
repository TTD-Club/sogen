#include <gtest/gtest.h>

#include <backend_selection.hpp>
#include <dyld_cache_format.hpp>
#include <macho.hpp>
#include <macos_emulator.hpp>
#include <macos_memory_protection.hpp>
#include <utils/io.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <filesystem>
#include <iterator>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace sogen::macos_test
{
    namespace
    {
        std::unique_ptr<x86_64_emulator> create_backend()
        {
            return create_x86_64_emulator_from_environment();
        }

        constexpr uint64_t IMAGE_BASE = 0x100000000;
        constexpr uint64_t IMAGE_SIZE = 0x1000;
        constexpr uint32_t CPU_TYPE_ARM64 = 0x0100000C;

        constexpr auto HELLO_CODE = std::to_array<uint8_t>({
            0xB8, 0x04, 0x00, 0x00, 0x02,             // mov eax, 0x2000004 (write)
            0xBF, 0x01, 0x00, 0x00, 0x00,             // mov edi, 1
            0x48, 0x8D, 0x35, 0x13, 0x00, 0x00, 0x00, // lea rsi, [rip + message]
            0xBA, 0x06, 0x00, 0x00, 0x00,             // mov edx, 6
            0x0F, 0x05,                               // syscall
            0xB8, 0x01, 0x00, 0x00, 0x02,             // mov eax, 0x2000001 (exit)
            0xBF, 0x07, 0x00, 0x00, 0x00,             // mov edi, 7
            0x0F, 0x05,                               // syscall
            'h',  'e',  'l',  'l',  'o',  '\n',       // message
        });

        constexpr auto BAD_FD_WRITE_CODE = std::to_array<uint8_t>({
            0xB8, 0x04, 0x00, 0x00, 0x02, // mov eax, 0x2000004 (write)
            0xBF, 0x05, 0x00, 0x00, 0x00, // mov edi, 5
            0x31, 0xF6,                   // xor esi, esi
            0x31, 0xD2,                   // xor edx, edx
            0x0F, 0x05,                   // syscall
            0x89, 0xC7,                   // mov edi, eax
            0x11, 0xFF,                   // adc edi, edi
            0xB8, 0x01, 0x00, 0x00, 0x02, // mov eax, 0x2000001 (exit)
            0x0F, 0x05,                   // syscall
        });

        constexpr auto DUPLICATED_STDERR_WRITE_CODE = std::to_array<uint8_t>({
            0xB8, 0x29, 0x00, 0x00, 0x02,             // mov eax, 0x2000029 (dup)
            0xBF, 0x02, 0x00, 0x00, 0x00,             // mov edi, 2
            0x0F, 0x05,                               // syscall
            0x89, 0xC7,                               // mov edi, eax
            0xB8, 0x04, 0x00, 0x00, 0x02,             // mov eax, 0x2000004 (write)
            0x48, 0x8D, 0x35, 0x10, 0x00, 0x00, 0x00, // lea rsi, [rip + message]
            0xBA, 0x06, 0x00, 0x00, 0x00,             // mov edx, 6
            0x0F, 0x05,                               // syscall
            0xB8, 0x01, 0x00, 0x00, 0x02,             // mov eax, 0x2000001 (exit)
            0x31, 0xFF,                               // xor edi, edi
            0x0F, 0x05,                               // syscall
            'h',  'e',  'l',  'l',  'o',  '\n',       // message
        });

        constexpr auto READ_AFTER_FAULTING_READ_CODE = std::to_array<uint8_t>({
            0x48, 0x8D, 0x3D, 0x44, 0x00, 0x00, 0x00, // lea rdi, [rip + path]
            0x31, 0xF6,                               // xor esi, esi (O_RDONLY)
            0xB8, 0x05, 0x00, 0x00, 0x02,             // mov eax, 0x2000005 (open)
            0x0F, 0x05,                               // syscall
            0x89, 0xC3,                               // mov ebx, eax
            0x89, 0xDF,                               // mov edi, ebx
            0xBE, 0x00, 0x10, 0x00, 0x00,             // mov esi, 0x1000 (unmapped)
            0xBA, 0x01, 0x00, 0x00, 0x00,             // mov edx, 1
            0xB8, 0x03, 0x00, 0x00, 0x02,             // mov eax, 0x2000003 (read)
            0x0F, 0x05,                               // syscall
            0x41, 0x89, 0xC4,                         // mov r12d, eax
            0x89, 0xDF,                               // mov edi, ebx
            0x48, 0x89, 0xE6,                         // mov rsi, rsp
            0xBA, 0x01, 0x00, 0x00, 0x00,             // mov edx, 1
            0xB8, 0x03, 0x00, 0x00, 0x02,             // mov eax, 0x2000003 (read)
            0x0F, 0x05,                               // syscall
            0x41, 0xC1, 0xE4, 0x08,                   // shl r12d, 8
            0x0F, 0xB6, 0x3C, 0x24,                   // movzx edi, byte [rsp]
            0x44, 0x01, 0xE7,                         // add edi, r12d
            0xB8, 0x01, 0x00, 0x00, 0x02,             // mov eax, 0x2000001 (exit)
            0x0F, 0x05,                               // syscall
            '/',  'd',  'a',  't',  'a',  '\0',       // path
        });

        // A pipe whose write end is not where XNU returns it fails the write and exits instead of blocking on the read.
        constexpr auto PIPE_ROUND_TRIP_CODE = std::to_array<uint8_t>({
            0xBA, 0xFF, 0xFF, 0xFF, 0xFF, // mov edx, -1
            0xB8, 0x2A, 0x00, 0x00, 0x02, // mov eax, 0x200002A (pipe)
            0x0F, 0x05,                   // syscall
            0x89, 0xC3,                   // mov ebx, eax (read end)
            0x41, 0x89, 0xD4,             // mov r12d, edx (write end)
            0xC6, 0x04, 0x24, 0x5A,       // mov byte [rsp], 'Z'
            0x44, 0x89, 0xE7,             // mov edi, r12d
            0x48, 0x89, 0xE6,             // mov rsi, rsp
            0xBA, 0x01, 0x00, 0x00, 0x00, // mov edx, 1
            0xB8, 0x04, 0x00, 0x00, 0x02, // mov eax, 0x2000004 (write)
            0x0F, 0x05,                   // syscall
            0x89, 0xC7,                   // mov edi, eax
            0x83, 0xFF, 0x01,             // cmp edi, 1
            0x75, 0x19,                   // jne exit
            0xC6, 0x04, 0x24, 0x00,       // mov byte [rsp], 0
            0x89, 0xDF,                   // mov edi, ebx
            0x48, 0x89, 0xE6,             // mov rsi, rsp
            0xBA, 0x01, 0x00, 0x00, 0x00, // mov edx, 1
            0xB8, 0x03, 0x00, 0x00, 0x02, // mov eax, 0x2000003 (read)
            0x0F, 0x05,                   // syscall
            0x0F, 0xB6, 0x3C, 0x24,       // movzx edi, byte [rsp]
            0xB8, 0x01, 0x00, 0x00, 0x02, // exit: mov eax, 0x2000001 (exit)
            0x0F, 0x05,                   // syscall
        });

        constexpr auto PIPE_FIONREAD_CODE = std::to_array<uint8_t>({
            0xB8, 0x2A, 0x00, 0x00, 0x02,                   // mov eax, 0x200002A (pipe)
            0x0F, 0x05,                                     // syscall
            0x89, 0xC3,                                     // mov ebx, eax (read end)
            0x89, 0xD7,                                     // mov edi, edx (write end)
            0xC6, 0x04, 0x24, 0x5A,                         // mov byte [rsp], 'Z'
            0x48, 0x89, 0xE6,                               // mov rsi, rsp
            0xBA, 0x01, 0x00, 0x00, 0x00,                   // mov edx, 1
            0xB8, 0x04, 0x00, 0x00, 0x02,                   // mov eax, 0x2000004 (write)
            0x0F, 0x05,                                     // syscall
            0xC7, 0x44, 0x24, 0x08, 0xFF, 0xFF, 0xFF, 0xFF, // mov dword [rsp + 8], -1
            0x89, 0xDF,                                     // mov edi, ebx
            0xBE, 0x7F, 0x66, 0x04, 0x40,                   // mov esi, 0x4004667F (FIONREAD)
            0x48, 0x8D, 0x54, 0x24, 0x08,                   // lea rdx, [rsp + 8]
            0xB8, 0x36, 0x00, 0x00, 0x02,                   // mov eax, 0x2000036 (ioctl)
            0x0F, 0x05,                                     // syscall
            0x8B, 0x7C, 0x24, 0x08,                         // mov edi, dword [rsp + 8]
            0xB8, 0x01, 0x00, 0x00, 0x02,                   // mov eax, 0x2000001 (exit)
            0x0F, 0x05,                                     // syscall
        });

        constexpr auto PIPE_FIONBIO_READ_CODE = std::to_array<uint8_t>({
            0xB8, 0x2A, 0x00, 0x00, 0x02,                   // mov eax, 0x200002A (pipe)
            0x0F, 0x05,                                     // syscall
            0x89, 0xC3,                                     // mov ebx, eax (read end)
            0xC7, 0x44, 0x24, 0x08, 0x01, 0x00, 0x00, 0x00, // mov dword [rsp + 8], 1
            0x89, 0xDF,                                     // mov edi, ebx
            0xBE, 0x7E, 0x66, 0x04, 0x80,                   // mov esi, 0x8004667E (FIONBIO)
            0x48, 0x8D, 0x54, 0x24, 0x08,                   // lea rdx, [rsp + 8]
            0xB8, 0x36, 0x00, 0x00, 0x02,                   // mov eax, 0x2000036 (ioctl)
            0x0F, 0x05,                                     // syscall
            0x89, 0xDF,                                     // mov edi, ebx
            0x48, 0x89, 0xE6,                               // mov rsi, rsp
            0xBA, 0x01, 0x00, 0x00, 0x00,                   // mov edx, 1
            0xB8, 0x03, 0x00, 0x00, 0x02,                   // mov eax, 0x2000003 (read)
            0x0F, 0x05,                                     // syscall
            0x89, 0xC7,                                     // mov edi, eax
            0x11, 0xFF,                                     // adc edi, edi
            0xB8, 0x01, 0x00, 0x00, 0x02,                   // mov eax, 0x2000001 (exit)
            0x0F, 0x05,                                     // syscall
        });

        constexpr auto FIOCLEX_GETFD_CODE = std::to_array<uint8_t>({
            0xBF, 0x01, 0x00, 0x00, 0x00, // mov edi, 1
            0xBE, 0x01, 0x66, 0x00, 0x20, // mov esi, 0x20006601 (FIOCLEX)
            0xB8, 0x36, 0x00, 0x00, 0x02, // mov eax, 0x2000036 (ioctl)
            0x0F, 0x05,                   // syscall
            0xBF, 0x01, 0x00, 0x00, 0x00, // mov edi, 1
            0xBE, 0x01, 0x00, 0x00, 0x00, // mov esi, 1 (F_GETFD)
            0xB8, 0x5C, 0x00, 0x00, 0x02, // mov eax, 0x200005C (fcntl)
            0x0F, 0x05,                   // syscall
            0x89, 0xC7,                   // mov edi, eax
            0x11, 0xFF,                   // adc edi, edi
            0xB8, 0x01, 0x00, 0x00, 0x02, // mov eax, 0x2000001 (exit)
            0x0F, 0x05,                   // syscall
        });

        // mmap(NULL, length, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0), exiting with errno * 2 + carry.
        constexpr std::array<uint8_t, 47> make_anonymous_mmap_code(const std::array<uint8_t, 4> length)
        {
            return {
                0x31, 0xFF,                                                   // xor edi, edi
                0x48, 0xC7, 0xC6, length[0], length[1], length[2], length[3], // mov rsi, length
                0xBA, 0x03, 0x00, 0x00,      0x00,                            // mov edx, 3
                0x41, 0xBA, 0x02, 0x10,      0x00,      0x00,                 // mov r10d, 0x1002
                0x41, 0xB8, 0xFF, 0xFF,      0xFF,      0xFF,                 // mov r8d, -1
                0x45, 0x31, 0xC9,                                             // xor r9d, r9d
                0xB8, 0xC5, 0x00, 0x00,      0x02,                            // mov eax, 0x20000C5 (mmap)
                0x0F, 0x05,                                                   // syscall
                0x89, 0xC7,                                                   // mov edi, eax
                0x11, 0xFF,                                                   // adc edi, edi
                0xB8, 0x01, 0x00, 0x00,      0x02,                            // mov eax, 0x2000001 (exit)
                0x0F, 0x05,                                                   // syscall
            };
        }

        constexpr auto WRAPPING_MMAP_LENGTH_CODE = make_anonymous_mmap_code({0x01, 0xF0, 0xFF, 0xFF});
        constexpr auto ADDRESS_SPACE_MMAP_LENGTH_CODE = make_anonymous_mmap_code({0x00, 0xF0, 0xFF, 0xFF});

        constexpr auto OVERSIZED_WRITE_CODE = std::to_array<uint8_t>({
            0xB8, 0x04, 0x00, 0x00, 0x02,                               // mov eax, 0x2000004 (write)
            0xBF, 0x01, 0x00, 0x00, 0x00,                               // mov edi, 1
            0x48, 0x8D, 0x35, 0x00, 0x00, 0x00, 0x00,                   // lea rsi, [rip]
            0x48, 0xBA, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, // mov rdx, 0xFFFFFFFFFFFF
            0x0F, 0x05,                                                 // syscall
            0x89, 0xC7,                                                 // mov edi, eax
            0x11, 0xFF,                                                 // adc edi, edi
            0xB8, 0x01, 0x00, 0x00, 0x02,                               // mov eax, 0x2000001 (exit)
            0x0F, 0x05,                                                 // syscall
        });

        constexpr auto MACH_MSG_FROM_UNMAPPED_BUFFER_CODE = std::to_array<uint8_t>({
            0xB8, 0x2F, 0x00, 0x00, 0x01,                               // mov eax, 0x100002F (mach_msg2)
            0xBF, 0x00, 0x10, 0x00, 0x00,                               // mov edi, 0x1000 (unmapped)
            0xBE, 0x01, 0x00, 0x00, 0x00,                               // mov esi, 1 (MACH64_SEND_MSG)
            0x48, 0xBA, 0x00, 0x00, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00, // mov rdx, 24 << 32 (send size)
            0x0F, 0x05,                                                 // syscall
            0x31, 0xFF,                                                 // xor edi, edi
            0x3D, 0x02, 0x00, 0x00, 0x10,                               // cmp eax, 0x10000002 (MACH_SEND_INVALID_DATA)
            0x40, 0x0F, 0x94, 0xC7,                                     // sete dil
            0xB8, 0x01, 0x00, 0x00, 0x02,                               // mov eax, 0x2000001 (exit)
            0x0F, 0x05,                                                 // syscall
        });

        constexpr auto LEGACY_MACH_MSG_FROM_UNMAPPED_BUFFER_CODE = std::to_array<uint8_t>({
            0xB8, 0x1F, 0x00, 0x00, 0x01,                   // mov eax, 0x100001F (mach_msg)
            0xBF, 0x00, 0x10, 0x00, 0x00,                   // mov edi, 0x1000 (unmapped)
            0xBE, 0x01, 0x00, 0x00, 0x00,                   // mov esi, 1 (MACH_SEND_MSG)
            0xBA, 0x18, 0x00, 0x00, 0x00,                   // mov edx, 24 (send size)
            0x0F, 0x05,                                     // syscall
            0x31, 0xFF,                                     // xor edi, edi
            0x3D, 0x02, 0x00, 0x00, 0x10,                   // cmp eax, 0x10000002 (MACH_SEND_INVALID_DATA)
            0x40, 0x0F, 0x94, 0xC7,                         // sete dil
            0xB8, 0x01, 0x00, 0x00, 0x02,                   // mov eax, 0x2000001 (exit)
            0x0F, 0x05,                                     // syscall
        });

        constexpr auto MACH_TIMEBASE_INFO_CODE = std::to_array<uint8_t>({
            0x48, 0x83, 0xEC, 0x08,             // sub rsp, 8
            0x48, 0x89, 0xE7,                   // mov rdi, rsp
            0xB8, 0x59, 0x00, 0x00, 0x01,       // mov eax, 0x1000059 (mach_timebase_info)
            0x0F, 0x05,                         // syscall
            0x8B, 0x3C, 0x24,                   // mov edi, [rsp]
            0x03, 0x7C, 0x24, 0x04,             // add edi, [rsp + 4]
            0xB8, 0x01, 0x00, 0x00, 0x02,       // mov eax, 0x2000001 (exit)
            0x0F, 0x05,                         // syscall
        });

        constexpr auto SYSCTLBYNAME_CODE = std::to_array<uint8_t>({
            0x48, 0x83, 0xEC, 0x40,                                     // sub rsp, 0x40
            0x48, 0xB8, 0x6B, 0x65, 0x72, 0x6E, 0x2E, 0x6F, 0x73, 0x76, // mov rax, "kern.osv"
            0x48, 0x89, 0x44, 0x24, 0x20,                               // mov [rsp + 0x20], rax
            0x48, 0xB8, 0x65, 0x72, 0x73, 0x69, 0x6F, 0x6E, 0x00, 0x00, // mov rax, "ersion"
            0x48, 0x89, 0x44, 0x24, 0x28,                               // mov [rsp + 0x28], rax
            0x48, 0xC7, 0x04, 0x24, 0x10, 0x00, 0x00, 0x00,             // mov qword [rsp], 16
            0x48, 0x8D, 0x7C, 0x24, 0x20,                               // lea rdi, [rsp + 0x20]
            0xBE, 0x0E, 0x00, 0x00, 0x00,                               // mov esi, 14
            0x48, 0x8D, 0x54, 0x24, 0x08,                               // lea rdx, [rsp + 8]
            0x49, 0x89, 0xE2,                                           // mov r10, rsp
            0x45, 0x31, 0xC0,                                           // xor r8d, r8d
            0x45, 0x31, 0xC9,                                           // xor r9d, r9d
            0xB8, 0x12, 0x01, 0x00, 0x02,                               // mov eax, 0x2000112 (sysctlbyname)
            0x0F, 0x05,                                                 // syscall
            0x0F, 0xB6, 0x7C, 0x24, 0x08,                               // movzx edi, byte [rsp + 8]
            0xB8, 0x01, 0x00, 0x00, 0x02,                               // mov eax, 0x2000001 (exit)
            0x0F, 0x05,                                                 // syscall
        });

        constexpr auto KERN_PROC_PID_SIZE_CODE = std::to_array<uint8_t>({
            0x48, 0x83, 0xEC, 0x20,                         // sub rsp, 0x20
            0xC7, 0x04, 0x24, 0x01, 0x00, 0x00, 0x00,       // mov dword [rsp], 1 (CTL_KERN)
            0xC7, 0x44, 0x24, 0x04, 0x0E, 0x00, 0x00, 0x00, // mov dword [rsp + 4], 14 (KERN_PROC)
            0xC7, 0x44, 0x24, 0x08, 0x01, 0x00, 0x00, 0x00, // mov dword [rsp + 8], 1 (KERN_PROC_PID)
            0xC7, 0x44, 0x24, 0x0C, 0x64, 0x00, 0x00, 0x00, // mov dword [rsp + 12], 100
            0x48, 0x89, 0xE7,                               // mov rdi, rsp
            0xBE, 0x04, 0x00, 0x00, 0x00,                   // mov esi, 4
            0x31, 0xD2,                                     // xor edx, edx
            0x4C, 0x8D, 0x54, 0x24, 0x10,                   // lea r10, [rsp + 0x10]
            0x45, 0x31, 0xC0,                               // xor r8d, r8d
            0x45, 0x31, 0xC9,                               // xor r9d, r9d
            0xB8, 0xCA, 0x00, 0x00, 0x02,                   // mov eax, 0x20000CA (sysctl)
            0x0F, 0x05,                                     // syscall
            0x8B, 0x7C, 0x24, 0x10,                         // mov edi, [rsp + 0x10]
            0xB8, 0x01, 0x00, 0x00, 0x02,                   // mov eax, 0x2000001 (exit)
            0x0F, 0x05,                                     // syscall
        });

        constexpr auto GETTID_WITHOUT_OVERRIDE_CODE = std::to_array<uint8_t>({
            0x31, 0xFF,                         // xor edi, edi
            0x31, 0xF6,                         // xor esi, esi
            0xB8, 0x1E, 0x01, 0x00, 0x02,       // mov eax, 0x200011E (gettid)
            0x0F, 0x05,                         // syscall
            0x89, 0xC7,                         // mov edi, eax
            0x11, 0xFF,                         // adc edi, edi
            0xB8, 0x01, 0x00, 0x00, 0x02,       // mov eax, 0x2000001 (exit)
            0x0F, 0x05,                         // syscall
        });

        constexpr auto SETSID_AS_GROUP_LEADER_CODE = std::to_array<uint8_t>({
            0xB8, 0x93, 0x00, 0x00, 0x02, // mov eax, 0x2000093 (setsid)
            0x0F, 0x05,                   // syscall
            0x89, 0xC7,                   // mov edi, eax
            0x11, 0xFF,                   // adc edi, edi
            0xB8, 0x01, 0x00, 0x00, 0x02, // mov eax, 0x2000001 (exit)
            0x0F, 0x05,                   // syscall
        });

        constexpr auto BOUNDED_MACH_RECEIVE_CODE = std::to_array<uint8_t>({
            0xB8, 0x1A, 0x00, 0x00, 0x01, // mov eax, 0x100001A (mach_reply_port)
            0x0F, 0x05,                   // syscall
            0x41, 0x89, 0xC0,             // mov r8d, eax (valid empty receive right)
            0xB8, 0x1F, 0x00, 0x00, 0x01, // mov eax, 0x100001F (mach_msg)
            0x31, 0xFF,                   // xor edi, edi
            0xBE, 0x02, 0x01, 0x00, 0x00, // mov esi, MACH_RCV_MSG | MACH_RCV_TIMEOUT
            0x31, 0xD2,                   // xor edx, edx
            0x45, 0x31, 0xD2,             // xor r10d, r10d
            0x45, 0x31, 0xC9,             // xor r9d, r9d
            0x0F, 0x05,                   // syscall
            0x31, 0xFF,                   // xor edi, edi
            0x3D, 0x03, 0x40, 0x00, 0x10, // cmp eax, MACH_RCV_TIMED_OUT
            0x40, 0x0F, 0x94, 0xC7,       // sete dil
            0xB8, 0x01, 0x00, 0x00, 0x02, // mov eax, 0x2000001 (exit)
            0x0F, 0x05,                   // syscall
        });

        constexpr auto KEVENT_STACK_ARGUMENT_CODE = std::to_array<uint8_t>({
            0x48, 0x83, 0xEC, 0x20,                         // sub rsp, 0x20
            0x48, 0x8D, 0x44, 0x24, 0x18,                   // lea rax, [rsp + 0x18]
            0x48, 0x89, 0x44, 0x24, 0x08,                   // mov [rsp + 8], rax (seventh argument)
            0x48, 0xC7, 0x44, 0x24, 0x18, 0x2A, 0x00, 0x00, 0x00, // mov qword [rsp + 0x18], 42
            0xBF, 0xFF, 0xFF, 0xFF, 0xFF,                   // mov edi, -1
            0x31, 0xF6,                                     // xor esi, esi
            0x31, 0xD2,                                     // xor edx, edx
            0x45, 0x31, 0xD2,                               // xor r10d, r10d
            0x45, 0x31, 0xC0,                               // xor r8d, r8d
            0x45, 0x31, 0xC9,                               // xor r9d, r9d
            0xB8, 0x76, 0x01, 0x00, 0x02,                   // mov eax, 0x2000176 (kevent_qos)
            0x0F, 0x05,                                     // syscall
            0x8B, 0x7C, 0x24, 0x18,                         // mov edi, [rsp + 0x18]
            0xB8, 0x01, 0x00, 0x00, 0x02,                   // mov eax, 0x2000001 (exit)
            0x0F, 0x05,                                     // syscall
        });

        constexpr auto WORKQ_SETUP_CODE = std::to_array<uint8_t>({
            0x48, 0x83, 0xEC, 0x20,                         // sub rsp, 0x20
            0xC7, 0x04, 0x24, 0x02, 0x00, 0x00, 0x00,       // mov dword [rsp], 2 (config version)
            0xC7, 0x44, 0x24, 0x04, 0x00, 0x00, 0x00, 0x00, // mov dword [rsp + 4], 0 (flags)
            0xBF, 0x00, 0x04, 0x00, 0x00,                   // mov edi, WQOPS_SETUP_DISPATCH
            0x48, 0x89, 0xE6,                               // mov rsi, rsp
            0xBA, 0x18, 0x00, 0x00, 0x00,                   // mov edx, 24
            0x45, 0x31, 0xD2,                               // xor r10d, r10d
            0xB8, 0x70, 0x01, 0x00, 0x02,                   // mov eax, 0x2000170 (workq_kernreturn)
            0x0F, 0x05,                                     // syscall
            0x89, 0xC7,                                     // mov edi, eax
            0xB8, 0x01, 0x00, 0x00, 0x02,                   // mov eax, 0x2000001 (exit)
            0x0F, 0x05,                                     // syscall
        });

        constexpr auto POSIX_SPAWN_CODE = std::to_array<uint8_t>({
            0x48, 0x81, 0xEC, 0x80, 0x00, 0x00, 0x00,       // sub rsp, 0x80
            0x48, 0x8D, 0x05, 0x4E, 0x00, 0x00, 0x00,       // lea rax, [rip + path]
            0x48, 0x89, 0x44, 0x24, 0x70,                   // mov [rsp + 0x70], rax
            0x48, 0xC7, 0x44, 0x24, 0x78, 0x00, 0x00, 0x00, 0x00, // mov qword [rsp + 0x78], 0
            0x31, 0xC0,                                     // xor eax, eax
            0x48, 0x89, 0x44, 0x24, 0x20,                   // mov [rsp + 0x20], rax
            0x48, 0x89, 0x44, 0x24, 0x28,                   // mov [rsp + 0x28], rax
            0x48, 0x89, 0x44, 0x24, 0x30,                   // mov [rsp + 0x30], rax
            0x48, 0x89, 0x44, 0x24, 0x38,                   // mov [rsp + 0x38], rax
            0x48, 0x8D, 0x3C, 0x24,                         // lea rdi, [rsp]
            0x48, 0x8D, 0x35, 0x1F, 0x00, 0x00, 0x00,       // lea rsi, [rip + path]
            0x48, 0x8D, 0x54, 0x24, 0x20,                   // lea rdx, [rsp + 0x20]
            0x4C, 0x8D, 0x54, 0x24, 0x70,                   // lea r10, [rsp + 0x70]
            0x45, 0x31, 0xC0,                               // xor r8d, r8d
            0xB8, 0xF4, 0x00, 0x00, 0x02,                   // mov eax, 0x20000F4 (posix_spawn)
            0x0F, 0x05,                                     // syscall
            0x89, 0xC7,                                     // mov edi, eax
            0x11, 0xFF,                                     // adc edi, edi
            0xB8, 0x01, 0x00, 0x00, 0x02,                   // mov eax, 0x2000001 (exit)
            0x0F, 0x05,                                     // syscall
            '/',  'c',  'h',  'i',  'l',  'd', 0x00,        // path
        });

        constexpr auto OPENAT_CODE = std::to_array<uint8_t>({
            0x48, 0x8D, 0x35, 0x1A, 0x00, 0x00, 0x00, // lea rsi, [rip + path]
            0xBF, 0xFE, 0xFF, 0xFF, 0xFF,             // mov edi, AT_FDCWD
            0x31, 0xD2,                               // xor edx, edx
            0x45, 0x31, 0xD2,                         // xor r10d, r10d
            0xB8, 0xCF, 0x01, 0x00, 0x02,             // mov eax, 0x20001CF (openat)
            0x0F, 0x05,                               // syscall
            0x89, 0xC7,                               // mov edi, eax
            0xB8, 0x01, 0x00, 0x00, 0x02,             // mov eax, 0x2000001 (exit)
            0x0F, 0x05,                               // syscall
            '/',  'f',  'i',  'l',  'e', 0x00,        // path
        });

        constexpr auto READLINK_CODE = std::to_array<uint8_t>({
            0x48, 0x83, 0xEC, 0x20,                   // sub rsp, 0x20
            0x48, 0x8D, 0x3D, 0x1A, 0x00, 0x00, 0x00, // lea rdi, [rip + path]
            0x48, 0x89, 0xE6,                         // mov rsi, rsp
            0xBA, 0x20, 0x00, 0x00, 0x00,             // mov edx, 0x20
            0xB8, 0x3A, 0x00, 0x00, 0x02,             // mov eax, 0x200003A (readlink)
            0x0F, 0x05,                               // syscall
            0x0F, 0xB6, 0x3C, 0x24,                   // movzx edi, byte [rsp]
            0xB8, 0x01, 0x00, 0x00, 0x02,             // mov eax, 0x2000001 (exit)
            0x0F, 0x05,                               // syscall
            '/',  'l',  'i',  'n',  'k', 0x00,        // path
        });

        constexpr auto PROC_PIDPATHINFO_CODE = std::to_array<uint8_t>({
            0x48, 0x81, 0xEC, 0x80, 0x00, 0x00, 0x00,       // sub rsp, 0x80
            0xBF, 0x02, 0x00, 0x00, 0x00,                   // mov edi, 2 (PROC_INFO_CALL_PIDINFO)
            0xBE, 0x64, 0x00, 0x00, 0x00,                   // mov esi, 100
            0xBA, 0x0B, 0x00, 0x00, 0x00,                   // mov edx, 11 (PROC_PIDPATHINFO)
            0x45, 0x31, 0xD2,                               // xor r10d, r10d
            0x4C, 0x8D, 0x44, 0x24, 0x20,                   // lea r8, [rsp + 0x20]
            0x41, 0xB9, 0x40, 0x00, 0x00, 0x00,             // mov r9d, 64
            0xB8, 0x50, 0x01, 0x00, 0x02,                   // mov eax, 0x2000150 (proc_info)
            0x0F, 0x05,                                     // syscall
            0x0F, 0xB6, 0x7C, 0x24, 0x20,                   // movzx edi, byte [rsp + 0x20]
            0xB8, 0x01, 0x00, 0x00, 0x02,                   // mov eax, 0x2000001 (exit)
            0x0F, 0x05,                                     // syscall
        });

        constexpr auto TRUNCATED_TASK_INFO_CODE = std::to_array<uint8_t>({
            0x48, 0x83, 0xEC, 0x40,                                     // sub rsp, 0x40
            0xC7, 0x04, 0x24, 0x13, 0x00, 0x00, 0x00,                   // mov dword [rsp], 0x13 (copy send)
            0xC7, 0x44, 0x24, 0x04, 0x18, 0x00, 0x00, 0x00,             // mov dword [rsp + 4], 24 (header only)
            0xC7, 0x44, 0x24, 0x08, 0x03, 0x02, 0x00, 0x00,             // mov dword [rsp + 8], 0x203 (task port)
            0xC7, 0x44, 0x24, 0x0C, 0x00, 0x00, 0x00, 0x00,             // mov dword [rsp + 12], 0
            0xC7, 0x44, 0x24, 0x10, 0x00, 0x00, 0x00, 0x00,             // mov dword [rsp + 16], 0
            0xC7, 0x44, 0x24, 0x14, 0x4D, 0x0D, 0x00, 0x00,             // mov dword [rsp + 20], 3405 (task_info)
            0x48, 0x89, 0xE7,                                           // mov rdi, rsp
            0xBE, 0x01, 0x00, 0x00, 0x00,                               // mov esi, 1 (MACH64_SEND_MSG)
            0x48, 0xBA, 0x00, 0x00, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00, // mov rdx, 24 << 32 (send size)
            0xB8, 0x2F, 0x00, 0x00, 0x01,                               // mov eax, 0x100002F (mach_msg2)
            0x0F, 0x05,                                                 // syscall
            0x89, 0xC7,                                                 // mov edi, eax
            0xB8, 0x01, 0x00, 0x00, 0x02,                               // mov eax, 0x2000001 (exit)
            0x0F, 0x05,                                                 // syscall
        });

        constexpr auto FORK_AND_WAIT_CODE = std::to_array<uint8_t>({
            0xB8, 0x02, 0x00, 0x00, 0x02, // mov eax, 0x2000002 (fork)
            0x0F, 0x05,                   // syscall
            0x85, 0xD2,                   // test edx, edx
            0x75, 0x30,                   // jnz child
            0x89, 0xC3,                   // mov ebx, eax
            0x48, 0x83, 0xEC, 0x10,       // sub rsp, 16
            0xBF, 0xFF, 0xFF, 0xFF, 0xFF, // mov edi, -1
            0x48, 0x89, 0xE6,             // mov rsi, rsp
            0x31, 0xD2,                   // xor edx, edx
            0x4D, 0x31, 0xD2,             // xor r10, r10
            0xB8, 0x07, 0x00, 0x00, 0x02, // mov eax, 0x2000007 (wait4)
            0x0F, 0x05,                   // syscall
            0x8B, 0x3C, 0x24,             // mov edi, [rsp]
            0xC1, 0xEF, 0x08,             // shr edi, 8
            0x39, 0xD8,                   // cmp eax, ebx
            0x74, 0x05,                   // je exit
            0xBF, 0xFF, 0x00, 0x00, 0x00, // mov edi, 0xFF
            0xB8, 0x01, 0x00, 0x00, 0x02, // exit: mov eax, 0x2000001 (exit)
            0x0F, 0x05,                   // syscall
            0xBF, 0x07, 0x00, 0x00, 0x00, // child: mov edi, 7
            0xB8, 0x01, 0x00, 0x00, 0x02, // mov eax, 0x2000001 (exit)
            0x0F, 0x05,                   // syscall
        });

        constexpr auto EXECVE_MALFORMED_CODE = std::to_array<uint8_t>({
            0x48, 0x8D, 0x3D, 0x16, 0x00, 0x00, 0x00,                      // lea rdi, [rip + path]
            0x31, 0xF6,                                                    // xor esi, esi
            0x31, 0xD2,                                                    // xor edx, edx
            0xB8, 0x3B, 0x00, 0x00, 0x02,                                  // mov eax, 0x200003B (execve)
            0x0F, 0x05,                                                    // syscall
            0x89, 0xC7,                                                    // mov edi, eax
            0x11, 0xFF,                                                    // adc edi, edi
            0xB8, 0x01, 0x00, 0x00, 0x02,                                  // mov eax, 0x2000001 (exit)
            0x0F, 0x05,                                                    // syscall
            '/',  'm',  'a',  'l',  'f',  'o',  'r',  'm', 'e', 'd', 0x00, // path
        });

        constexpr auto EXIT_WITH_ARGC_CODE = std::to_array<uint8_t>({
            0x48,
            0x8B,
            0x3C,
            0x24, // mov rdi, [rsp]
            0xB8,
            0x01,
            0x00,
            0x00,
            0x02, // mov eax, 0x2000001 (exit)
            0x0F,
            0x05, // syscall
        });

        constexpr auto INVALID_MACH_TRAP_CODE = std::to_array<uint8_t>({
            0xB8,
            0x00,
            0x00,
            0x00,
            0x01, // mov eax, 0x1000000 (Mach trap 0, kern_invalid)
            0x0F,
            0x05, // syscall
        });

        constexpr auto READ_COMMPAGE_PAGE_SHIFT_CODE = std::to_array<uint8_t>({
            0xA0, 0x4E, 0x00, 0xE0, 0xFF, 0xFF, 0x7F, 0x00, 0x00, // mov al, [0x7FFFFFE0004E] (user page shift)
            0x0F, 0xB6, 0xF8,                                     // movzx edi, al
            0xB8, 0x01, 0x00, 0x00, 0x02,                         // mov eax, 0x2000001 (exit)
            0x0F, 0x05,                                           // syscall
        });

        constexpr auto FAKE_DYLD_CODE = std::to_array<uint8_t>({
            0x48, 0x8B, 0x04, 0x24,                                     // mov rax, [rsp]
            0x48, 0xB9, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, // mov rcx, 0x100000000
            0x31, 0xFF,                                                 // xor edi, edi
            0x48, 0x39, 0xC8,                                           // cmp rax, rcx
            0x40, 0x0F, 0x95, 0xC7,                                     // setne dil
            0x6B, 0xFF, 0x64,                                           // imul edi, edi, 100
            0x48, 0x03, 0x7C, 0x24, 0x08,                               // add rdi, [rsp + 8]
            0xB8, 0x01, 0x00, 0x00, 0x02,                               // mov eax, 0x2000001 (exit)
            0x0F, 0x05,                                                 // syscall
        });

        constexpr auto CHECK_REBASED_CACHE_POINTERS_CODE = std::to_array<uint8_t>({
            0x48, 0xA1, 0x00, 0x10, 0x00, 0x00, 0xF8, 0x7F, 0x00, 0x00, // mov rax, [0x7FF800001000]
            0x48, 0xB9, 0x34, 0x12, 0x00, 0x00, 0xF8, 0x7F, 0x00, 0x00, // mov rcx, 0x7FF800001234
            0x31, 0xFF,                                                 // xor edi, edi
            0x48, 0x39, 0xC8,                                           // cmp rax, rcx
            0x40, 0x0F, 0x94, 0xC7,                                     // sete dil
            0x48, 0xA1, 0x08, 0x10, 0x00, 0x00, 0xF8, 0x7F, 0x00, 0x00, // mov rax, [0x7FF800001008]
            0x48, 0xB9, 0x10, 0x00, 0x00, 0x00, 0xF8, 0x7F, 0x00, 0x00, // mov rcx, 0x7FF800000010
            0x48, 0x39, 0xC8,                                           // cmp rax, rcx
            0x0F, 0x94, 0xC0,                                           // sete al
            0x0F, 0xB6, 0xC0,                                           // movzx eax, al
            0x8D, 0x3C, 0x47,                                           // lea edi, [rdi + 2 * rax]
            0xB8, 0x01, 0x00, 0x00, 0x02,                               // mov eax, 0x2000001 (exit)
            0x0F, 0x05,                                                 // syscall
        });

        constexpr uint64_t SHARED_REGION_BASE = 0x7FF800000000;

        template <typename T>
        void write_at(std::vector<std::byte>& data, const size_t offset, const T& value)
        {
            std::memcpy(data.data() + offset, &value, sizeof(value));
        }

        // A one-file cache: a text mapping holding the header and a data mapping whose two pointers form a
        // slide info v2 chain (delta in bits 40-55, scaled by 4).
        std::vector<std::byte> make_synthetic_shared_cache(const bool legacy_subcache = false,
                                                           const bool legacy_header = false)
        {
            constexpr uint64_t page_size = 0x1000;
            constexpr uint64_t delta_mask = 0x00FFFF0000000000;
            constexpr size_t header_size = 0x228;
            constexpr size_t slide_info_offset = 2 * page_size;

            std::vector<std::byte> data(slide_info_offset + sizeof(dyld_cache::slide_info_v2) + sizeof(uint16_t));
            std::memcpy(data.data(), "dyld_v1  x86_64", 16);
            write_at<uint32_t>(data, dyld_cache::MAPPING_OFFSET_OFFSET, legacy_header ? 0x1C8 : header_size);
            write_at<uint64_t>(data, 0xE0, SHARED_REGION_BASE);
            write_at<uint64_t>(data, 0xE8, 0x10000);
            write_at<uint32_t>(data, 0x138, header_size);
            write_at<uint32_t>(data, 0x13C, 2);
            write_at<uint64_t>(data, dyld_cache::DYNAMIC_DATA_OFFSET_OFFSET, legacy_header ? page_size : 0x8000);
            write_at<uint64_t>(data, dyld_cache::DYNAMIC_DATA_MAX_SIZE_OFFSET, legacy_header ? page_size : 0x4000);
            if (legacy_subcache)
            {
                constexpr uint32_t subcache_entry_position = 0x300;
                write_at<uint32_t>(data, dyld_cache::SUBCACHE_ARRAY_OFFSET_OFFSET, subcache_entry_position);
                write_at<uint32_t>(data, dyld_cache::SUBCACHE_ARRAY_COUNT_OFFSET, 1);
                write_at(data, subcache_entry_position,
                         dyld_cache::legacy_subcache_entry{.uuid = {}, .cache_vm_offset = 0x100000000});
            }

            write_at(data, header_size,
                     dyld_cache::mapping_and_slide_info{.address = SHARED_REGION_BASE,
                                                        .size = page_size,
                                                        .file_offset = 0,
                                                        .slide_info_file_offset = 0,
                                                        .slide_info_file_size = 0,
                                                        .flags = 0,
                                                        .max_prot = MACOS_PROT_READ | MACOS_PROT_EXECUTE,
                                                        .init_prot = MACOS_PROT_READ | MACOS_PROT_EXECUTE});
            write_at(data, header_size + sizeof(dyld_cache::mapping_and_slide_info),
                     dyld_cache::mapping_and_slide_info{.address = SHARED_REGION_BASE + page_size,
                                                        .size = page_size,
                                                        .file_offset = page_size,
                                                        .slide_info_file_offset = slide_info_offset,
                                                        .slide_info_file_size = sizeof(dyld_cache::slide_info_v2) + sizeof(uint16_t),
                                                        .flags = 0,
                                                        .max_prot = MACOS_PROT_READ | MACOS_PROT_WRITE,
                                                        .init_prot = MACOS_PROT_READ | MACOS_PROT_WRITE});

            write_at<uint64_t>(data, page_size, (uint64_t{2} << 40) | 0x1234);
            write_at<uint64_t>(data, page_size + 8, 0x10);

            write_at(data, slide_info_offset,
                     dyld_cache::slide_info_v2{.version = 2,
                                               .page_size = page_size,
                                               .page_starts_offset = sizeof(dyld_cache::slide_info_v2),
                                               .page_starts_count = 1,
                                               .page_extras_offset = sizeof(dyld_cache::slide_info_v2) + sizeof(uint16_t),
                                               .page_extras_count = 0,
                                               .delta_mask = delta_mask,
                                               .value_add = SHARED_REGION_BASE});
            write_at<uint16_t>(data, slide_info_offset + sizeof(dyld_cache::slide_info_v2), 0);

            return data;
        }

        std::vector<std::byte> make_synthetic_empty_subcache()
        {
            std::vector<std::byte> data(dyld_cache::HEADER_SIZE);
            std::memcpy(data.data(), "dyld_v1  x86_64", 16);
            return data;
        }

        struct test_image
        {
            macho::mach_header_64 header{};
            macho::segment_command_64 text{};
            macho::thread_command thread{};
            macho::x86_thread_state64 thread_state{};
            std::vector<std::vector<std::byte>> extra_commands{};
            std::vector<uint8_t> code{};

            std::vector<std::byte> serialize() const
            {
                std::vector<std::byte> data{};
                const auto append = [&data](const void* value, const size_t size) {
                    std::ranges::copy(std::span{static_cast<const std::byte*>(value), size}, std::back_inserter(data));
                };

                auto final_header = this->header;
                final_header.ncmds = static_cast<uint32_t>(2 + this->extra_commands.size());
                final_header.sizeofcmds = static_cast<uint32_t>(sizeof(this->text) + sizeof(this->thread) + sizeof(this->thread_state));
                for (const auto& command : this->extra_commands)
                {
                    final_header.sizeofcmds += static_cast<uint32_t>(command.size());
                }

                append(&final_header, sizeof(final_header));
                append(&this->text, sizeof(this->text));
                append(&this->thread, sizeof(this->thread));
                append(&this->thread_state, sizeof(this->thread_state));
                for (const auto& command : this->extra_commands)
                {
                    append(command.data(), command.size());
                }
                append(this->code.data(), this->code.size());

                return data;
            }
        };

        struct image_options
        {
            uint64_t base{IMAGE_BASE};
            uint32_t file_type{macho::MH_EXECUTE};
            std::vector<std::vector<std::byte>> extra_commands{};
        };

        test_image make_test_image(const std::span<const uint8_t> code, image_options options = {})
        {
            test_image image{};
            image.code.assign(code.begin(), code.end());
            image.extra_commands = std::move(options.extra_commands);

            auto code_offset = sizeof(image.header) + sizeof(image.text) + sizeof(image.thread) + sizeof(image.thread_state);
            for (const auto& command : image.extra_commands)
            {
                code_offset += command.size();
            }

            image.header.magic = macho::MH_MAGIC_64;
            image.header.cputype = macho::CPU_TYPE_X86_64;
            image.header.filetype = options.file_type;

            image.text.cmd = macho::LC_SEGMENT_64;
            image.text.cmdsize = sizeof(image.text);
            std::memcpy(image.text.segname.data(), "__TEXT", sizeof("__TEXT"));
            image.text.vmaddr = options.base;
            image.text.vmsize = IMAGE_SIZE;
            image.text.filesize = code_offset + image.code.size();
            image.text.maxprot = MACOS_PROT_READ | MACOS_PROT_EXECUTE;
            image.text.initprot = MACOS_PROT_READ | MACOS_PROT_EXECUTE;

            image.thread.cmd = macho::LC_UNIXTHREAD;
            image.thread.cmdsize = sizeof(image.thread) + sizeof(image.thread_state);
            image.thread.flavor = macho::X86_THREAD_STATE64;
            image.thread.count = sizeof(image.thread_state) / sizeof(uint32_t);
            image.thread_state.rip = options.base + code_offset;

            return image;
        }

        test_image make_workqueue_test_image(const bool worker_returns)
        {
            std::vector<uint8_t> code{};
            const auto append = [&code](const std::initializer_list<uint8_t> bytes) { code.insert(code.end(), bytes); };
            const auto append_u64 = [&code](const uint64_t value) {
                const auto old_size = code.size();
                code.resize(old_size + sizeof(value));
                std::memcpy(code.data() + old_size, &value, sizeof(value));
            };

            append({0x48, 0x81, 0xEC, 0x00, 0x01, 0x00, 0x00});             // sub rsp, 0x100
            append({0x48, 0xC7, 0x04, 0x24, 0x38, 0x00, 0x00, 0x00});       // mov qword [rsp], 56
            append({0xC7, 0x44, 0x24, 0x18, 0xE0, 0x00, 0x00, 0x00});       // mov dword [rsp + 24], 0xe0
            append({0x31, 0xFF, 0x48, 0xBE});                               // xor edi, edi; movabs rsi, worker
            const auto worker_pointer = code.size();
            append_u64(0);
            append({0xBA, 0x00, 0x20, 0x00, 0x00});                         // mov edx, 0x2000
            append({0x49, 0x89, 0xE2});                                     // mov r10, rsp
            append({0x41, 0xB8, 0x38, 0x00, 0x00, 0x00});                   // mov r8d, 56
            append({0x45, 0x31, 0xC9});                                     // xor r9d, r9d
            append({0xB8, 0x6E, 0x01, 0x00, 0x02, 0x0F, 0x05});             // bsdthread_register
            append({0xB8, 0x6F, 0x01, 0x00, 0x02, 0x0F, 0x05});             // workq_open
            append({0x48, 0xC7, 0x44, 0x24, 0x08, 0x00, 0x00, 0x00, 0x00}); // seventh argument: NULL
            append({0xBF, 0x34, 0x12, 0x00, 0x00, 0x48, 0xBE});             // mov edi, 0x1234; movabs rsi, event
            const auto event_pointer = code.size();
            append_u64(0);
            append({0xBA, 0x01, 0x00, 0x00, 0x00});                         // mov edx, 1
            append({0x45, 0x31, 0xD2, 0x45, 0x31, 0xC0, 0x45, 0x31, 0xC9}); // clear r10d, r8d, r9d
            append({0xB8, 0x77, 0x01, 0x00, 0x02, 0x0F, 0x05});             // kevent_id
            append({0xBF, 0x07, 0x00, 0x00, 0x00});                         // mov edi, 7
            append({0xB8, 0x01, 0x00, 0x00, 0x02, 0x0F, 0x05});             // exit

            const auto worker_offset = code.size();
            if (worker_returns)
            {
                append({0xBF, 0x00, 0x01, 0x00, 0x00});                     // mov edi, WQOPS_THREAD_WORKLOOP_RETURN
                append({0x31, 0xF6, 0x31, 0xD2, 0x45, 0x31, 0xD2});         // clear rsi, rdx, r10d
                append({0xB8, 0x70, 0x01, 0x00, 0x02, 0x0F, 0x05});         // workq_kernreturn
                append({0x0F, 0x0B});                                       // ud2: the syscall must not return
            }
            else
            {
                append({0xBF, 0x2A, 0x00, 0x00, 0x00});                     // mov edi, 42
                append({0xB8, 0x01, 0x00, 0x00, 0x02, 0x0F, 0x05});         // exit
            }

            const auto event_offset = code.size();
            const macos_kevent_qos event{
                .ident = 0x1234,
                .filter = -17,
                .flags = 0x0005,
                .qos = 0x000008FF,
                .udata = 0x1234,
                .fflags = 0x00000111,
            };
            const auto* event_bytes = reinterpret_cast<const uint8_t*>(&event);
            code.insert(code.end(), event_bytes, event_bytes + sizeof(event));

            const auto code_address =
                IMAGE_BASE + sizeof(macho::mach_header_64) + sizeof(macho::segment_command_64) +
                sizeof(macho::thread_command) + sizeof(macho::x86_thread_state64);
            const auto worker_address = code_address + worker_offset;
            const auto event_address = code_address + event_offset;
            std::memcpy(code.data() + worker_pointer, &worker_address, sizeof(worker_address));
            std::memcpy(code.data() + event_pointer, &event_address, sizeof(event_address));
            return make_test_image(code);
        }

        test_image make_pthread_test_image()
        {
            std::vector<uint8_t> code{};
            const auto append = [&code](const std::initializer_list<uint8_t> bytes) { code.insert(code.end(), bytes); };
            const auto append_u64 = [&code](const uint64_t value) {
                const auto old_size = code.size();
                code.resize(old_size + sizeof(value));
                std::memcpy(code.data() + old_size, &value, sizeof(value));
            };

            append({0x48, 0x81, 0xEC, 0x00, 0x40, 0x00, 0x00});             // sub rsp, 0x4000
            append({0x48, 0xC7, 0x04, 0x24, 0x38, 0x00, 0x00, 0x00});       // registration version = 56
            append({0xC7, 0x44, 0x24, 0x18, 0xE0, 0x00, 0x00, 0x00});       // tsd offset = 0xe0
            append({0xC7, 0x44, 0x24, 0x20, 0x08, 0x00, 0x00, 0x00});       // mach-thread-self TSD offset = 8
            append({0x48, 0xBF});
            const auto entry_pointer = code.size();
            append_u64(0);
            append({0x48, 0xBE});
            const auto workqueue_pointer = code.size();
            append_u64(0);
            append({0xBA, 0x00, 0x20, 0x00, 0x00, 0x49, 0x89, 0xE2});       // pthread size; r10 = registration
            append({0x41, 0xB8, 0x38, 0x00, 0x00, 0x00, 0x45, 0x31, 0xC9});
            append({0xB8, 0x6E, 0x01, 0x00, 0x02, 0x0F, 0x05});             // bsdthread_register
            append({0x66, 0x0F, 0x74, 0xC0});                               // seed main-thread xmm0 with nonzero bytes
            append({0x48, 0xBF});
            const auto function_pointer = code.size();
            append_u64(0);
            append({0x48, 0x31, 0xF6});                                     // argument = NULL
            append({0x48, 0x8D, 0x94, 0x24, 0x00, 0x20, 0x00, 0x00});       // stack = rsp + 0x2000
            append({0x4C, 0x8D, 0x94, 0x24, 0x00, 0x30, 0x00, 0x00});       // pthread = rsp + 0x3000
            append({0x41, 0xB8, 0x00, 0x00, 0x00, 0x01});                   // PTHREAD_START_CUSTOM
            append({0xB8, 0x68, 0x01, 0x00, 0x02, 0x0F, 0x05});             // bsdthread_create
            append({0xBF, 0x07, 0x00, 0x00, 0x00});                         // resumed main exits 7
            append({0xB8, 0x01, 0x00, 0x00, 0x02, 0x0F, 0x05});

            const auto entry_offset = code.size();
            append({0xFF, 0xE2});                                           // thread entry jumps to user function in rdx
            const auto function_offset = code.size();
            append({0xB8, 0x69, 0x01, 0x00, 0x02, 0x0F, 0x05});             // bsdthread_terminate
            append({0x0F, 0x0B});                                           // termination must not return

            const auto code_address =
                IMAGE_BASE + sizeof(macho::mach_header_64) + sizeof(macho::segment_command_64) +
                sizeof(macho::thread_command) + sizeof(macho::x86_thread_state64);
            const auto entry_address = code_address + entry_offset;
            const auto function_address = code_address + function_offset;
            std::memcpy(code.data() + entry_pointer, &entry_address, sizeof(entry_address));
            std::memcpy(code.data() + workqueue_pointer, &entry_address, sizeof(entry_address));
            std::memcpy(code.data() + function_pointer, &function_address, sizeof(function_address));
            return make_test_image(code);
        }

        std::vector<std::byte> make_dylinker_command(const std::string_view path)
        {
            macho::dylinker_command command{};
            command.cmd = macho::LC_LOAD_DYLINKER;
            command.name_offset = sizeof(command);
            command.cmdsize = static_cast<uint32_t>((sizeof(command) + path.size() + 1 + 7) & ~size_t{7});

            std::vector<std::byte> data(command.cmdsize);
            std::memcpy(data.data(), &command, sizeof(command));
            std::memcpy(data.data() + sizeof(command), path.data(), path.size());
            return data;
        }

        class temporary_root
        {
          public:
            temporary_root()
                : path_(std::filesystem::temp_directory_path() /
                        ("sogen-macos-root-" + std::string{::testing::UnitTest::GetInstance()->current_test_info()->name()}))
            {
                std::filesystem::remove_all(this->path_);
                std::filesystem::create_directories(this->path_);
            }

            temporary_root(const temporary_root&) = delete;
            temporary_root& operator=(const temporary_root&) = delete;
            temporary_root(temporary_root&&) = delete;
            temporary_root& operator=(temporary_root&&) = delete;

            ~temporary_root()
            {
                std::error_code ec{};
                std::filesystem::remove_all(this->path_, ec);
            }

            void add_file(const std::string_view guest_path, const std::span<const std::byte> data) const
            {
                const auto host_path = this->path_ / guest_path.substr(1);
                std::filesystem::create_directories(host_path.parent_path());
                ASSERT_TRUE(utils::io::write_file(host_path, data));
            }

            const std::filesystem::path& path() const
            {
                return this->path_;
            }

          private:
            std::filesystem::path path_{};
        };

        struct run_result
        {
            std::string stdout_data{};
            std::string stderr_data{};
            std::optional<int> exit_status{};
        };

        struct universal_slice
        {
            uint32_t cputype{};
            std::vector<std::byte> data{};
        };

        std::vector<std::byte> make_universal_binary(const std::vector<universal_slice>& slices)
        {
            constexpr uint64_t slice_alignment = 0x1000;

            std::vector<std::byte> data{};
            const auto append_big_endian_u32 = [&data](const uint64_t value) {
                for (int shift = 24; shift >= 0; shift -= 8)
                {
                    data.push_back(static_cast<std::byte>((value >> shift) & 0xFF));
                }
            };

            append_big_endian_u32(macho::FAT_MAGIC);
            append_big_endian_u32(slices.size());

            uint64_t slice_offset = slice_alignment;
            for (const auto& slice : slices)
            {
                append_big_endian_u32(slice.cputype);
                append_big_endian_u32(0);
                append_big_endian_u32(slice_offset);
                append_big_endian_u32(slice.data.size());
                append_big_endian_u32(12);
                slice_offset += (slice.data.size() + slice_alignment - 1) & ~(slice_alignment - 1);
            }

            for (const auto& slice : slices)
            {
                data.resize((data.size() + slice_alignment - 1) & ~(slice_alignment - 1));
                data.insert(data.end(), slice.data.begin(), slice.data.end());
            }

            return data;
        }

        run_result run_binary(const std::span<const std::byte> data, const std::vector<std::string>& argv = {"test"},
                              const std::filesystem::path& emulation_root = {})
        {
            macos_emulator emu{create_backend, emulation_root, data, "/test", argv, {}};
            emu.log.disable_output(true);

            run_result result{};
            emu.on_stdout = [&result](const std::string_view output) { result.stdout_data += output; };
            emu.on_stderr = [&result](const std::string_view output) { result.stderr_data += output; };

            emu.start();

            result.exit_status = emu.exit_status;
            return result;
        }

        run_result run_image(const test_image& image, const std::vector<std::string>& argv = {"test"},
                             const std::filesystem::path& emulation_root = {})
        {
            return run_binary(image.serialize(), argv, emulation_root);
        }

        void expect_execve_fails_with_ebadmacho(const test_image& malformed)
        {
            const temporary_root root{};
            root.add_file("/malformed", malformed.serialize());
            std::filesystem::permissions(root.path() / "malformed", std::filesystem::perms::owner_exec, std::filesystem::perm_options::add);

            const auto result = run_image(make_test_image(EXECVE_MALFORMED_CODE), {"test"}, root.path());

            constexpr int ebadmacho = 88;
            EXPECT_EQ(result.exit_status, (ebadmacho * 2) + 1);
        }

        void expect_rejected(const std::span<const std::byte> data, const std::filesystem::path& emulation_root = {})
        {
            EXPECT_THROW(macos_emulator(create_backend, emulation_root, data, "/test", {"test"}, {}), std::runtime_error);
        }

        void expect_rejected(const test_image& image, const std::filesystem::path& emulation_root = {})
        {
            expect_rejected(image.serialize(), emulation_root);
        }
    }

    TEST(MacosEmulationTest, RunsStaticExecutable)
    {
        const auto result = run_image(make_test_image(HELLO_CODE));

        EXPECT_EQ(result.stdout_data, "hello\n");
        EXPECT_TRUE(result.stderr_data.empty());
        EXPECT_EQ(result.exit_status, 7);
    }

    TEST(MacosEmulationTest, BoundsExecutionAndReportsSyscallReturns)
    {
        const auto image = make_test_image(HELLO_CODE).serialize();
        macos_emulator emu{create_backend, {}, image, "/test", {"test"}, {}};
        emu.log.disable_output(true);
        std::vector<uint64_t> entered{};
        std::vector<uint64_t> returned{};
        emu.on_syscall = [&entered](const uint64_t id, std::string_view) {
            entered.push_back(id);
            return instruction_hook_continuation::run_instruction;
        };
        emu.on_syscall_return = [&returned](const uint64_t id, std::string_view) { returned.push_back(id); };

        emu.start(2);
        EXPECT_EQ(emu.get_executed_instructions(), 2);
        EXPECT_FALSE(emu.exit_status);
        emu.start();

        EXPECT_EQ(emu.exit_status, 7);
        EXPECT_EQ(entered, returned);
        EXPECT_EQ(entered, std::vector<uint64_t>({0x2000004, 0x2000001}));
        ASSERT_EQ(emu.loaded_modules.size(), 1);
        EXPECT_EQ(emu.loaded_modules.front().path, "/test");
    }

    TEST(MacosEmulationTest, RestoresCompleteNativeTtdCheckpoint)
    {
        const auto image = make_test_image(HELLO_CODE).serialize();
        macos_emulator emu{create_backend, {}, image, "/test", {"test"}, {}};
        emu.log.disable_output(true);
        utils::buffer_serializer initial{};
        emu.serialize_ttd_checkpoint(initial);
        const auto expected = initial.get_buffer();

        emu.start(2);
        ASSERT_EQ(emu.get_executed_instructions(), 2);
        utils::buffer_deserializer state{expected};
        emu.deserialize_ttd_checkpoint(state);
        EXPECT_EQ(state.get_remaining_size(), 0);

        utils::buffer_serializer restored{};
        emu.serialize_ttd_checkpoint(restored);
        EXPECT_EQ(restored.get_buffer(), expected);
        EXPECT_EQ(emu.get_executed_instructions(), 0);
        EXPECT_FALSE(emu.exit_status);
    }

    TEST(MacosEmulationTest, ReportsSyscallErrorsThroughCarryFlag)
    {
        const auto result = run_image(make_test_image(BAD_FD_WRITE_CODE));

        constexpr int ebadf = 9;
        EXPECT_EQ(result.exit_status, (ebadf * 2) + 1);
    }

    TEST(MacosEmulationTest, WritesThroughDuplicatedStandardStream)
    {
        const auto result = run_image(make_test_image(DUPLICATED_STDERR_WRITE_CODE));

        EXPECT_EQ(result.stderr_data, "hello\n");
        EXPECT_TRUE(result.stdout_data.empty());
        EXPECT_EQ(result.exit_status, 0);
    }

    TEST(MacosEmulationTest, ReturnsBothPipeEndsInRegisters)
    {
        const auto result = run_image(make_test_image(PIPE_ROUND_TRIP_CODE));

        EXPECT_EQ(result.exit_status, 'Z');
    }

    TEST(MacosEmulationTest, ReportsBytesQueuedInPipe)
    {
        const auto result = run_image(make_test_image(PIPE_FIONREAD_CODE));

        EXPECT_EQ(result.exit_status, 1);
    }

    TEST(MacosEmulationTest, ReadOfEmptyPipeMadeNonBlockingByIoctlFailsWithAgain)
    {
        const auto result = run_image(make_test_image(PIPE_FIONBIO_READ_CODE));

        constexpr int eagain = 35;
        EXPECT_EQ(result.exit_status, (eagain * 2) + 1);
    }

    TEST(MacosEmulationTest, MarksDescriptorCloseOnExecThroughIoctl)
    {
        const auto result = run_image(make_test_image(FIOCLEX_GETFD_CODE));

        constexpr int fd_cloexec = 1;
        EXPECT_EQ(result.exit_status, fd_cloexec * 2);
    }

    TEST(MacosEmulationTest, FailsMmapWhoseLengthWrapsWhenRoundedToAPage)
    {
        const auto result = run_image(make_test_image(WRAPPING_MMAP_LENGTH_CODE));

        constexpr int einval = 22;
        EXPECT_EQ(result.exit_status, (einval * 2) + 1);
    }

    TEST(MacosEmulationTest, FailsMmapLongerThanTheAddressSpace)
    {
        const auto result = run_image(make_test_image(ADDRESS_SPACE_MMAP_LENGTH_CODE));

        constexpr int enomem = 12;
        EXPECT_EQ(result.exit_status, (enomem * 2) + 1);
    }

    TEST(MacosEmulationTest, FailsReadIntoUnwritableRangeWithoutConsumingInput)
    {
        const temporary_root root{};
        root.add_file("/data", std::as_bytes(std::span{std::string_view{"AB"}}));

        const auto result = run_image(make_test_image(READ_AFTER_FAULTING_READ_CODE), {"test"}, root.path());

        constexpr int efault = 14;
        EXPECT_EQ(result.exit_status, (efault << 8) + 'A');
    }

    TEST(MacosEmulationTest, FailsWriteFromUnreadableRangeWithoutHostAllocation)
    {
        const auto result = run_image(make_test_image(OVERSIZED_WRITE_CODE));

        constexpr int efault = 14;
        EXPECT_EQ(result.exit_status, (efault * 2) + 1);
    }

    TEST(MacosEmulationTest, FailsMachMessageFromUnmappedBuffer)
    {
        const auto result = run_image(make_test_image(MACH_MSG_FROM_UNMAPPED_BUFFER_CODE));

        EXPECT_EQ(result.exit_status, 1);
    }

    TEST(MacosEmulationTest, FailsLegacyMachMessageFromUnmappedBuffer)
    {
        const auto result = run_image(make_test_image(LEGACY_MACH_MSG_FROM_UNMAPPED_BUFFER_CODE));

        EXPECT_EQ(result.exit_status, 1);
    }

    TEST(MacosEmulationTest, ReportsIntelMachTimebase)
    {
        const auto result = run_image(make_test_image(MACH_TIMEBASE_INFO_CODE));

        EXPECT_EQ(result.exit_status, 2);
    }

    TEST(MacosEmulationTest, ReadsNamedSysctlDirectly)
    {
        const auto result = run_image(make_test_image(SYSCTLBYNAME_CODE));

        EXPECT_EQ(result.exit_status, '2');
    }

    TEST(MacosEmulationTest, ReportsKernProcPidSize)
    {
        const auto result = run_image(make_test_image(KERN_PROC_PID_SIZE_CODE));

        EXPECT_EQ(result.exit_status, 648);
    }

    TEST(MacosEmulationTest, ReportsNoPerThreadOverrideIdentity)
    {
        const auto result = run_image(make_test_image(GETTID_WITHOUT_OVERRIDE_CODE));

        EXPECT_EQ(result.exit_status, (macos_errno::MACOS_ESRCH * 2) + 1);
    }

    TEST(MacosEmulationTest, ReportsExecutablePath)
    {
        const auto result = run_image(make_test_image(PROC_PIDPATHINFO_CODE));

        EXPECT_EQ(result.exit_status, '/');
    }

    TEST(MacosEmulationTest, AnswersTruncatedMigRequestWithoutStopping)
    {
        const auto result = run_image(make_test_image(TRUNCATED_TASK_INFO_CODE));

        EXPECT_EQ(result.exit_status, 0);
    }

    TEST(MacosEmulationTest, StopsAtVirtualClockLimitWithinBackendBudget)
    {
        const auto binary = make_test_image(HELLO_CODE).serialize();
        macos_emulator emu{create_backend, {}, binary, "/test", {"test"}, {}};
        emu.log.disable_output(true);
        emu.configure_virtual_clock(1, 1);

        emu.start(1000);

        EXPECT_EQ(emu.get_executed_instructions(), 1);
        EXPECT_TRUE(emu.clock().expired());
        EXPECT_FALSE(emu.exit_status.has_value());
    }

    TEST(MacosEmulationTest, ReapsForkedChildWithItsExitStatus)
    {
        const auto result = run_image(make_test_image(FORK_AND_WAIT_CODE));

        EXPECT_EQ(result.exit_status, 7);
    }

    TEST(MacosEmulationTest, NotifiesForkObserver)
    {
        const auto binary = make_test_image(FORK_AND_WAIT_CODE).serialize();
        macos_emulator emu{create_backend, {}, binary, "/test", {"test"}, {}};
        bool observed = false;
        emu.on_fork = [&](macos_emulator& child) {
            observed = true;
            EXPECT_EQ(child.identity.parent_process_id, emu.identity.process_id);
            child.start();
        };

        emu.start();

        EXPECT_TRUE(observed);
        EXPECT_EQ(emu.exit_status, 7);
    }

    TEST(MacosEmulationTest, RejectsSetsidForProcessGroupLeader)
    {
        const auto result = run_image(make_test_image(SETSID_AS_GROUP_LEADER_CODE));

        EXPECT_EQ(result.exit_status, (macos_errno::MACOS_EPERM * 2) + 1);
    }

    TEST(MacosEmulationTest, TimesOutBoundedEmptyMachReceive)
    {
        const auto result = run_image(make_test_image(BOUNDED_MACH_RECEIVE_CODE));

        EXPECT_EQ(result.exit_status, 1);
    }

    TEST(MacosEmulationTest, ReadsSeventhSyscallArgumentFromStack)
    {
        const auto result = run_image(make_test_image(KEVENT_STACK_ARGUMENT_CODE));

        EXPECT_EQ(result.exit_status, 0);
    }

    TEST(MacosEmulationTest, AcceptsDispatchWorkqueueConfiguration)
    {
        const auto result = run_image(make_test_image(WORKQ_SETUP_CODE));

        EXPECT_EQ(result.exit_status, 0);
    }

    TEST(MacosEmulationTest, RunsRequestedWorkloopThread)
    {
        const auto result = run_image(make_workqueue_test_image(false));

        EXPECT_EQ(result.exit_status, 42);
    }

    TEST(MacosEmulationTest, ParksWorkloopThreadAndResumesSubmitter)
    {
        const auto binary = make_workqueue_test_image(true).serialize();
        macos_emulator emu{create_backend, {}, binary, "/test", {"test"}, {}};
        bool observed_worker_return = false;
        emu.on_syscall = [&emu, &observed_worker_return](uint64_t, const std::string_view name) {
            if (name == "workq_kernreturn" && emu.current_thread_id() != macos_workqueue_state::main_thread_id)
            {
                observed_worker_return = true;
            }
            return instruction_hook_continuation::run_instruction;
        };

        emu.start();

        EXPECT_TRUE(observed_worker_return);
        EXPECT_EQ(emu.exit_status, 7);
    }

    TEST(MacosEmulationTest, RunsCreatedPthreadWithFreshFloatingPointState)
    {
        const auto binary = make_pthread_test_image().serialize();
        macos_emulator emu{create_backend, {}, binary, "/test", {"test"}, {}};
        bool observed_termination = false;
        emu.on_syscall = [&emu, &observed_termination](uint64_t, const std::string_view name) {
            if (name == "bsdthread_terminate")
            {
                x86_64_cpu::floating_point_state state{};
                emu.emu().read_floating_point_state(state);
                EXPECT_EQ(state.control_word, 0x037F);
                EXPECT_EQ(state.mxcsr, 0x1F80U);
                EXPECT_EQ(state.xmm[0], (std::array<std::byte, 16>{}));
                observed_termination = true;
            }
            return instruction_hook_continuation::run_instruction;
        };

        emu.start();

        EXPECT_TRUE(observed_termination);
        EXPECT_EQ(emu.exit_status, 7);
    }

    TEST(MacosEmulationTest, RejectsUnresumableSuspendedPthread)
    {
        const auto binary = make_test_image(EXIT_WITH_ARGC_CODE).serialize();
        macos_emulator emu{create_backend, {}, binary, "/test", {"test"}, {}};
        ASSERT_TRUE(emu.register_pthreads(1, 1, 0x2000, 0xE0, 8, 0));

        EXPECT_FALSE(emu.create_pthread(1, 0, 1, 1, 0x21000000));
    }

    TEST(MacosEmulationTest, DestructsOnlyMachReceiveRights)
    {
        macos_mach_ports ports{};
        EXPECT_FALSE(ports.destroy(macos_mach_ports::TASK_PORT_NAME));
        EXPECT_NE(ports.find(macos_mach_ports::TASK_PORT_NAME), nullptr);

        const auto receive = ports.allocate_receive_right();
        EXPECT_TRUE(ports.destroy(receive));
        EXPECT_EQ(ports.find(receive), nullptr);
    }

    TEST(MacosEmulationTest, SpawnsExecutableAndReportsChildOutput)
    {
        const temporary_root root{};
        root.add_file("/child", make_test_image(HELLO_CODE).serialize());
        std::filesystem::permissions(root.path() / "child", std::filesystem::perms::owner_exec,
                                     std::filesystem::perm_options::add);

        const auto result = run_image(make_test_image(POSIX_SPAWN_CODE), {"test"}, root.path());

        EXPECT_EQ(result.exit_status, 0);
        EXPECT_EQ(result.stdout_data, "hello\n");
    }

    TEST(MacosEmulationTest, OpensPathAtWorkingDirectory)
    {
        const temporary_root root{};
        constexpr std::array data{std::byte{0x78}};
        root.add_file("/file", data);

        const auto result = run_image(make_test_image(OPENAT_CODE), {"test"}, root.path());

        EXPECT_EQ(result.exit_status, 3);
    }

    TEST(MacosEmulationTest, ReadsSymbolicLink)
    {
        const temporary_root root{};
        std::filesystem::create_symlink("target", root.path() / "link");

        const auto result = run_image(make_test_image(READLINK_CODE), {"test"}, root.path());

        EXPECT_EQ(result.exit_status, 't');
    }

    TEST(MacosEmulationTest, FailsExecveOfSegmentExceedingFileBackToCaller)
    {
        auto malformed = make_test_image(HELLO_CODE);
        malformed.text.filesize = IMAGE_SIZE;

        expect_execve_fails_with_ebadmacho(malformed);
    }

    TEST(MacosEmulationTest, FailsExecveOfUnalignedSegmentBackToCaller)
    {
        auto malformed = make_test_image(HELLO_CODE);
        malformed.text.vmaddr += 0x800;

        expect_execve_fails_with_ebadmacho(malformed);
    }

    TEST(MacosEmulationTest, PassesArgumentCountOnInitialStack)
    {
        const auto result = run_image(make_test_image(EXIT_WITH_ARGC_CODE), {"test", "a", "b"});

        EXPECT_EQ(result.exit_status, 3);
    }

    TEST(MacosEmulationTest, PreservesProcessImageMetadataAcrossExec)
    {
        const auto initial = make_test_image(EXIT_WITH_ARGC_CODE).serialize();
        macos_emulator emu{create_backend, {}, initial, "/initial", {"initial"}, {"HOME=/initial"}};
        const auto replacement = emu.prepare_process_image(make_test_image(EXIT_WITH_ARGC_CODE).serialize());
        std::vector<std::pair<uint64_t, size_t>> expected_releases{};
        for (const auto& [address, region] : emu.memory.get_mapped_regions())
        {
            expected_releases.emplace_back(address, region.length);
        }
        std::vector<std::pair<uint64_t, size_t>> releases{};
        const auto release_callback = emu.memory.add_memory_release_callback(
            [&releases](const uint64_t address, const size_t size) { releases.emplace_back(address, size); });
        size_t exec_events{};
        const auto callback = emu.on_exec.add([&exec_events] { ++exec_events; });

        emu.exec_image(replacement, "/next", {"next", "--check", ""}, {"PATH=/usr/bin:/bin", "HOME=/next"});

        EXPECT_EQ(emu.executable_path, "/next");
        EXPECT_EQ(emu.argv, (std::vector<std::string>{"next", "--check", ""}));
        EXPECT_EQ(emu.envp, (std::vector<std::string>{"PATH=/usr/bin:/bin", "HOME=/next"}));
        EXPECT_EQ(exec_events, 1);
        EXPECT_EQ(releases, expected_releases);
        emu.on_exec.remove(callback);
        emu.memory.remove_memory_callback(release_callback);
    }

    TEST(MacosEmulationTest, StopsOnUnknownMachTrap)
    {
        const auto result = run_image(make_test_image(INVALID_MACH_TRAP_CODE));

        EXPECT_FALSE(result.exit_status.has_value());
    }

    TEST(MacosEmulationTest, MapsCommpage)
    {
        const auto result = run_image(make_test_image(READ_COMMPAGE_PAGE_SHIFT_CODE));

        EXPECT_EQ(result.exit_status, 12);
    }

    TEST(MacosEmulationTest, StartsDyldWithMainHeaderAndArguments)
    {
        const temporary_root root{};
        root.add_file("/usr/lib/dyld", make_test_image(FAKE_DYLD_CODE, {.base = 0, .file_type = macho::MH_DYLINKER}).serialize());

        const auto executable = make_test_image(HELLO_CODE, {.extra_commands = {make_dylinker_command("/usr/lib/dyld")}});
        const auto result = run_image(executable, {"test", "a"}, root.path());

        EXPECT_TRUE(result.stdout_data.empty());
        EXPECT_EQ(result.exit_status, 2);
    }

    TEST(MacosEmulationTest, RebasesSharedCachePagesOnFirstAccess)
    {
        const temporary_root root{};
        root.add_file("/usr/lib/dyld",
                      make_test_image(CHECK_REBASED_CACHE_POINTERS_CODE, {.base = 0, .file_type = macho::MH_DYLINKER}).serialize());
        root.add_file("/System/Library/dyld/dyld_shared_cache_x86_64", make_synthetic_shared_cache());

        const auto executable = make_test_image(HELLO_CODE, {.extra_commands = {make_dylinker_command("/usr/lib/dyld")}});
        const auto result = run_image(executable, {"test"}, root.path());

        EXPECT_EQ(result.exit_status, 3);
    }

    TEST(MacosEmulationTest, LoadsLegacyNumberedSharedSubcaches)
    {
        const temporary_root root{};
        root.add_file("/usr/lib/dyld",
                      make_test_image(CHECK_REBASED_CACHE_POINTERS_CODE, {.base = 0, .file_type = macho::MH_DYLINKER}).serialize());
        root.add_file("/System/Library/dyld/dyld_shared_cache_x86_64", make_synthetic_shared_cache(true));
        root.add_file("/System/Library/dyld/dyld_shared_cache_x86_64.1", make_synthetic_empty_subcache());

        const auto executable = make_test_image(HELLO_CODE, {.extra_commands = {make_dylinker_command("/usr/lib/dyld")}});
        const auto result = run_image(executable, {"test"}, root.path());

        EXPECT_EQ(result.exit_status, 3);
    }

    TEST(MacosEmulationTest, IgnoresUnavailableDynamicRegionFieldsInLegacyHeader)
    {
        const temporary_root root{};
        root.add_file("/usr/lib/dyld",
                      make_test_image(CHECK_REBASED_CACHE_POINTERS_CODE, {.base = 0, .file_type = macho::MH_DYLINKER}).serialize());
        root.add_file("/System/Library/dyld/dyld_shared_cache_x86_64", make_synthetic_shared_cache(false, true));

        const auto executable = make_test_image(HELLO_CODE, {.extra_commands = {make_dylinker_command("/usr/lib/dyld")}});
        const auto result = run_image(executable, {"test"}, root.path());

        EXPECT_EQ(result.exit_status, 3);
    }

    TEST(MacosLoaderTest, RejectsDynamicExecutableWithoutDyld)
    {
        const temporary_root root{};

        expect_rejected(make_test_image(HELLO_CODE, {.extra_commands = {make_dylinker_command("/usr/lib/dyld")}}), root.path());
    }

    TEST(MacosLoaderTest, RejectsNonX86_64Image)
    {
        auto image = make_test_image(HELLO_CODE);
        image.header.cputype = CPU_TYPE_ARM64;

        expect_rejected(image);
    }

    TEST(MacosLoaderTest, RejectsSegmentExceedingFile)
    {
        auto image = make_test_image(HELLO_CODE);
        image.text.filesize = IMAGE_SIZE;

        expect_rejected(image);
    }

    TEST(MacosLoaderTest, RejectsSegmentOutsideUserAddressSpace)
    {
        auto image = make_test_image(HELLO_CODE);
        image.text.vmaddr = 0x800000000000;

        expect_rejected(image);
    }

    TEST(MacosLoaderTest, RejectsLoadCommandsBeyondSizeofcmds)
    {
        const auto image = make_test_image(HELLO_CODE);
        auto data = image.serialize();

        const auto truncated_size = static_cast<uint32_t>(sizeof(image.text));
        std::memcpy(data.data() + offsetof(macho::mach_header_64, sizeofcmds), &truncated_size, sizeof(truncated_size));

        expect_rejected(data);
    }

    TEST(MacosLoaderTest, RejectsUnsupportedThreadStateFlavor)
    {
        auto image = make_test_image(HELLO_CODE);
        image.thread.flavor = 1;

        expect_rejected(image);
    }

    TEST(MacosEmulationTest, RunsX86_64SliceOfUniversalBinary)
    {
        const auto data = make_universal_binary({
            {.cputype = CPU_TYPE_ARM64, .data = std::vector<std::byte>(0x40)},
            {.cputype = macho::CPU_TYPE_X86_64, .data = make_test_image(HELLO_CODE).serialize()},
        });

        const auto result = run_binary(data);

        EXPECT_EQ(result.stdout_data, "hello\n");
        EXPECT_EQ(result.exit_status, 7);
    }

    TEST(MacosLoaderTest, RejectsUniversalBinaryWithoutX86_64Slice)
    {
        expect_rejected(make_universal_binary({{.cputype = CPU_TYPE_ARM64, .data = std::vector<std::byte>(0x40)}}));
    }
}
