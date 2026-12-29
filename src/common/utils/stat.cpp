#define _FILE_OFFSET_BITS 64

#include "stat.hpp"
#include "time.hpp"

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <windows.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

#ifdef OS_MAC
#include <array>
#include <sys/fsgetpath.h>
#include <sys/mount.h>
#include <sys/param.h>
#endif

#include <sys/stat.h>

#include <array>
#include <chrono>

#undef st_atime
#undef st_mtime
#undef st_ctime

namespace sogen
{

    LARGE_INTEGER convert_timespec_to_filetime(const timespec timespec)
    {
        return {.QuadPart = (timespec.tv_sec * HUNDRED_NANOSECONDS_IN_ONE_SECOND) + (timespec.tv_nsec / 100) + WINDOWS_EPOCH_DIFFERENCE};
    }

#ifdef _WIN32

    static timespec convert_filetime_to_timespec(const FILETIME windows_time)
    {
        const LARGE_INTEGER time{.LowPart = windows_time.dwLowDateTime, .HighPart = static_cast<LONG>(windows_time.dwHighDateTime)};
        const auto value = time.QuadPart - WINDOWS_EPOCH_DIFFERENCE;
        return {.tv_sec = value / HUNDRED_NANOSECONDS_IN_ONE_SECOND,
                .tv_nsec = static_cast<LONG>((value % HUNDRED_NANOSECONDS_IN_ONE_SECOND) * 100)};
    }

    static bool do_stat(HANDLE handle, struct compat_stat* stat)
    {
        const auto file_type = GetFileType(handle);
        if (file_type != FILE_TYPE_DISK)
        {
            return false;
        }

        BY_HANDLE_FILE_INFORMATION file_info{};
        if (!GetFileInformationByHandle(handle, &file_info))
        {
            return false;
        }

        stat->st_dev = file_info.dwVolumeSerialNumber;
        stat->st_rdev = 0;
        stat->st_uid = 0;
        stat->st_gid = 0;
        stat->st_nlink = file_info.nNumberOfLinks;

        auto st_mode = (file_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? _S_IFDIR | _S_IEXEC : _S_IFREG;
        st_mode |= (file_info.dwFileAttributes & FILE_ATTRIBUTE_READONLY) ? _S_IREAD : _S_IREAD | _S_IWRITE;
        st_mode |= (st_mode & 0700) >> 3;
        st_mode |= (st_mode & 0700) >> 6;
        stat->st_mode = st_mode;

        stat->st_mtimespec = convert_filetime_to_timespec(file_info.ftLastWriteTime);
        stat->st_atimespec = convert_filetime_to_timespec(file_info.ftLastAccessTime);
        stat->st_ctimespec = convert_filetime_to_timespec(file_info.ftCreationTime);

        stat->st_size = static_cast<int64_t>((file_info.nFileSizeHigh * 0x100000000ULL) + file_info.nFileSizeLow);
        stat->st_ino = (file_info.nFileIndexHigh * 0x100000000ULL) + file_info.nFileIndexLow;

        return true;
    }

    bool compat_fstat(int fd, struct compat_stat* stat)
    {
        auto* const handle = reinterpret_cast<HANDLE>(_get_osfhandle(fd));
        if (handle == INVALID_HANDLE_VALUE)
        {
            return false;
        }

        return do_stat(handle, stat);
    }

    bool compat_stat(const std::filesystem::path& file_name, struct compat_stat* stat)
    {
        if (file_name.empty())
        {
            return false;
        }

        constexpr DWORD share_all = FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE;
        auto* file_handle =
            CreateFileW(file_name.c_str(), FILE_READ_ATTRIBUTES, share_all, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);

        // A reparse point no filter handles (an app execution alias) has no target to stat; Windows reports the
        // entry itself, as for its attributes.
        if (file_handle == INVALID_HANDLE_VALUE && GetLastError() == ERROR_CANT_ACCESS_FILE)
        {
            file_handle = CreateFileW(file_name.c_str(), FILE_READ_ATTRIBUTES, share_all, nullptr, OPEN_EXISTING,
                                      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        }

        if (file_handle == INVALID_HANDLE_VALUE)
        {
            return false;
        }

        const auto result = do_stat(file_handle, stat);
        CloseHandle(file_handle);

        return result;
    }

    bool compat_set_file_times(const std::filesystem::path& file_name, const std::optional<LARGE_INTEGER> access_time,
                               const std::optional<LARGE_INTEGER> write_time)
    {
        auto* const file_handle =
            CreateFileW(file_name.c_str(), FILE_WRITE_ATTRIBUTES, FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if (file_handle == INVALID_HANDLE_VALUE)
        {
            return false;
        }

        const auto to_filetime = [](const std::optional<LARGE_INTEGER> time) {
            return time ? FILETIME{.dwLowDateTime = time->LowPart, .dwHighDateTime = static_cast<DWORD>(time->HighPart)} : FILETIME{};
        };
        const auto access = to_filetime(access_time);
        const auto write = to_filetime(write_time);
        const auto result = SetFileTime(file_handle, nullptr, access_time ? &access : nullptr, write_time ? &write : nullptr) != FALSE;
        CloseHandle(file_handle);

        return result;
    }

    static std::optional<std::wstring> get_final_path(HANDLE handle)
    {
        std::wstring path(MAX_PATH, L'\0');
        auto length = GetFinalPathNameByHandleW(handle, path.data(), static_cast<DWORD>(path.size()), VOLUME_NAME_DOS);
        if (length >= path.size())
        {
            path.resize(length);
            length = GetFinalPathNameByHandleW(handle, path.data(), static_cast<DWORD>(path.size()), VOLUME_NAME_DOS);
        }

        if (length == 0 || length >= path.size())
        {
            return std::nullopt;
        }

        path.resize(length);

        constexpr std::wstring_view extended_prefix = L"\\\\?\\";
        if (path.starts_with(extended_prefix))
        {
            path.erase(0, extended_prefix.size());
        }

        return path;
    }

    std::optional<std::filesystem::path> compat_find_path_by_inode(const std::filesystem::path& search_root, const uint64_t inode)
    {
        auto* const volume_hint =
            CreateFileW(search_root.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if (volume_hint == INVALID_HANDLE_VALUE)
        {
            return std::nullopt;
        }

        FILE_ID_DESCRIPTOR descriptor{};
        descriptor.dwSize = sizeof(descriptor);
        descriptor.Type = FileIdType;
        descriptor.FileId.QuadPart = static_cast<LONGLONG>(inode);

        auto* const file_handle = OpenFileById(volume_hint, &descriptor, FILE_READ_ATTRIBUTES,
                                               FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, FILE_FLAG_BACKUP_SEMANTICS);
        if (file_handle == INVALID_HANDLE_VALUE)
        {
            CloseHandle(volume_hint);
            return std::nullopt;
        }

        const auto root = get_final_path(volume_hint);
        const auto found = get_final_path(file_handle);
        CloseHandle(file_handle);
        CloseHandle(volume_hint);
        if (!found)
        {
            return std::nullopt;
        }

        if (root && found->size() >= root->size() && _wcsnicmp(found->c_str(), root->c_str(), root->size()) == 0 &&
            (found->size() == root->size() || found->at(root->size()) == L'\\' || root->back() == L'\\'))
        {
            return search_root / std::filesystem::path(found->substr(root->size())).relative_path();
        }

        return std::filesystem::path(*found);
    }

#else

    static void set_stat(struct compat_stat* dst, const struct stat* src)
    {
        dst->st_dev = static_cast<uint32_t>(src->st_dev);
        dst->st_rdev = 0;
        dst->st_uid = 0;
        dst->st_gid = 0;
        dst->st_nlink = static_cast<uint32_t>(src->st_nlink);
        dst->st_mode = src->st_mode & (S_IFMT | 0700);
        dst->st_mode |= (src->st_mode & 0700) >> 3;
        dst->st_mode |= (src->st_mode & 0700) >> 6;
        dst->st_ino = src->st_ino;
        dst->st_size = src->st_size;
#ifdef OS_MAC
        dst->st_atimespec = src->st_atimespec;
        dst->st_mtimespec = src->st_mtimespec;
        dst->st_ctimespec = src->st_ctimespec;
#else
        dst->st_atimespec = src->st_atim;
        dst->st_mtimespec = src->st_mtim;
        dst->st_ctimespec = src->st_ctim;
#endif
    }

    bool compat_fstat(int fd, struct compat_stat* stat)
    {
        struct stat file_stat{};
        if (fstat(fd, &file_stat))
        {
            return false;
        }

        set_stat(stat, &file_stat);

        return true;
    }

    bool compat_stat(const std::filesystem::path& file_name, struct compat_stat* stat)
    {
        struct stat file_stat{};
        if (::stat(file_name.string().c_str(), &file_stat) != 0)
        {
            return false;
        }

        set_stat(stat, &file_stat);

        return true;
    }

    bool compat_set_file_times(const std::filesystem::path& file_name, const std::optional<LARGE_INTEGER> access_time,
                               const std::optional<LARGE_INTEGER> write_time)
    {
        const auto to_timespec = [](const std::optional<LARGE_INTEGER> time) {
            if (!time)
            {
                return timespec{.tv_sec = 0, .tv_nsec = UTIME_OMIT};
            }
            const auto value = time->QuadPart - WINDOWS_EPOCH_DIFFERENCE;
            return timespec{.tv_sec = static_cast<time_t>(value / HUNDRED_NANOSECONDS_IN_ONE_SECOND),
                            .tv_nsec =
                                static_cast<decltype(timespec::tv_nsec)>((value % HUNDRED_NANOSECONDS_IN_ONE_SECOND) * 100)};
        };
        const std::array<timespec, 2> times{to_timespec(access_time), to_timespec(write_time)};
        return utimensat(AT_FDCWD, file_name.string().c_str(), times.data(), 0) == 0;
    }

    std::optional<std::filesystem::path> compat_find_path_by_inode(const std::filesystem::path& search_root, const uint64_t inode)
    {
#ifdef OS_MAC
        struct statfs volume{};
        if (statfs(search_root.c_str(), &volume) != 0)
        {
            return std::nullopt;
        }

        std::array<char, MAXPATHLEN> path{};
        if (fsgetpath(path.data(), path.size(), &volume.f_fsid, inode) <= 0)
        {
            return std::nullopt;
        }

        return std::filesystem::path(path.data());
#else
        struct stat root_stat{};
        if (::stat(search_root.c_str(), &root_stat) != 0)
        {
            return std::nullopt;
        }

        const auto has_inode = [&](const std::filesystem::path& candidate) {
            struct stat candidate_stat{};
            return ::stat(candidate.c_str(), &candidate_stat) == 0 && candidate_stat.st_ino == inode &&
                   candidate_stat.st_dev == root_stat.st_dev;
        };

        if (has_inode(search_root))
        {
            return search_root;
        }

        std::error_code ec{};
        for (auto it =
                 std::filesystem::recursive_directory_iterator(search_root, std::filesystem::directory_options::skip_permission_denied, ec);
             !ec && it != std::filesystem::recursive_directory_iterator(); it.increment(ec))
        {
            std::error_code symlink_ec{};
            if (!it->is_symlink(symlink_ec) && has_inode(it->path()))
            {
                return it->path();
            }
        }

        return std::nullopt;
#endif
    }

#endif

    std::map<std::u16string, compat_host_entry> compat_host_entries(const std::filesystem::path& directory, const std::u16string& pattern)
    {
        std::map<std::u16string, compat_host_entry> entries{};
#ifdef _WIN32
        WIN32_FIND_DATAW data{};
        auto* const find = FindFirstFileExW((directory / std::filesystem::path(pattern)).c_str(), FindExInfoStandard, &data,
                                            FindExSearchNameMatch, nullptr, 0);
        if (find == INVALID_HANDLE_VALUE)
        {
            return entries;
        }

        do
        {
            compat_host_entry entry{};
            if (data.cAlternateFileName[0] != L'\0')
            {
                entry.short_name = std::filesystem::path{data.cAlternateFileName}.u16string();
            }
            // FindFirstFile reports a reparse point's tag in dwReserved0.
            if (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
            {
                entry.reparse_tag = data.dwReserved0;
            }

            if (!entry.short_name.empty() || entry.reparse_tag)
            {
                entries.emplace(std::filesystem::path{data.cFileName}.u16string(), std::move(entry));
            }
        } while (FindNextFileW(find, &data));

        FindClose(find);
#else
        (void)directory;
        (void)pattern;
#endif
        return entries;
    }

    std::optional<std::vector<uint8_t>> compat_reparse_data(const std::filesystem::path& path)
    {
#ifdef _WIN32
        const auto attributes = GetFileAttributesW(path.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES || !(attributes & FILE_ATTRIBUTE_REPARSE_POINT))
        {
            return std::nullopt;
        }

        auto* const handle = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                         nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if (handle == INVALID_HANDLE_VALUE)
        {
            return std::nullopt;
        }

        // FSCTL_GET_REPARSE_POINT (winioctl.h clashes with the platform headers' CTL_CODE).
        constexpr DWORD fsctl_get_reparse_point = 0x000900A8;
        std::vector<uint8_t> data(MAXIMUM_REPARSE_DATA_BUFFER_SIZE);
        DWORD returned{};
        const auto read =
            DeviceIoControl(handle, fsctl_get_reparse_point, nullptr, 0, data.data(), static_cast<DWORD>(data.size()), &returned, nullptr);
        CloseHandle(handle);
        if (!read)
        {
            return std::nullopt;
        }

        data.resize(returned);
        return data;
#else
        (void)path;
        return std::nullopt;
#endif
    }

    FILE* compat_open_reparse_point(const std::filesystem::path& path, const bool writable)
    {
#ifdef _WIN32
        auto* const handle =
            CreateFileW(path.c_str(), GENERIC_READ | (writable ? GENERIC_WRITE : 0), FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if (handle == INVALID_HANDLE_VALUE)
        {
            return nullptr;
        }

        const auto fd = _open_osfhandle(reinterpret_cast<intptr_t>(handle), _O_BINARY | (writable ? _O_RDWR : _O_RDONLY));
        if (fd == -1)
        {
            CloseHandle(handle);
            return nullptr;
        }

        auto* const file = _fdopen(fd, writable ? "r+b" : "rb");
        if (!file)
        {
            _close(fd);
        }

        return file;
#else
        (void)path;
        (void)writable;
        return nullptr;
#endif
    }
} // namespace sogen
