// Before version 12, mingw-w64's _wopendir cuts paths off at MAX_PATH and then lists the current directory instead.
// libstdc++ builds its directory iterators and remove_all on it, so these definitions take its place.
#ifdef __MINGW32__

#include "host_path.hpp"
#include "win.hpp"

#include <algorithm>
#include <cerrno>
#include <dirent.h>
#include <iterator>
#include <memory>
#include <string_view>

namespace
{
    struct directory_stream
    {
        HANDLE handle{INVALID_HANDLE_VALUE};
        WIN32_FIND_DATAW next{};
        bool has_next{};
        _wdirent entry{};

        directory_stream() = default;
        directory_stream(const directory_stream&) = delete;
        directory_stream& operator=(const directory_stream&) = delete;

        ~directory_stream()
        {
            if (this->handle != INVALID_HANDLE_VALUE)
            {
                FindClose(this->handle);
            }
        }
    };

    int to_errno(const DWORD error)
    {
        switch (error)
        {
        case ERROR_ACCESS_DENIED:
        case ERROR_SHARING_VIOLATION:
            return EACCES;
        case ERROR_FILE_NOT_FOUND:
        case ERROR_PATH_NOT_FOUND:
        case ERROR_INVALID_NAME:
        case ERROR_BAD_NETPATH:
            return ENOENT;
        default:
            return EIO;
        }
    }
}

extern "C"
{
    _WDIR* _wopendir(const wchar_t* path)
    try
    {
        if (!path || !*path)
        {
            errno = ENOENT;
            return nullptr;
        }

        const auto directory = sogen::utils::to_host_api_path(path);
        const auto attributes = GetFileAttributesW(directory.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES)
        {
            errno = to_errno(GetLastError());
            return nullptr;
        }

        if (!(attributes & FILE_ATTRIBUTE_DIRECTORY))
        {
            errno = ENOTDIR;
            return nullptr;
        }

        auto stream = std::make_unique<directory_stream>();
        stream->handle = FindFirstFileW((directory / L"*").c_str(), &stream->next);
        stream->has_next = stream->handle != INVALID_HANDLE_VALUE;

        // The root of an empty volume has no entries at all, not even "." and "..".
        if (!stream->has_next && GetLastError() != ERROR_FILE_NOT_FOUND)
        {
            errno = to_errno(GetLastError());
            return nullptr;
        }

        return reinterpret_cast<_WDIR*>(stream.release());
    }
    catch (...)
    {
        errno = ENOMEM;
        return nullptr;
    }

    _wdirent* _wreaddir(_WDIR* dir)
    {
        auto* stream = reinterpret_cast<directory_stream*>(dir);
        if (!stream)
        {
            errno = EBADF;
            return nullptr;
        }

        if (!stream->has_next)
        {
            return nullptr;
        }

        const std::wstring_view name{stream->next.cFileName};
        const auto length = std::min(name.size(), std::size(stream->entry.d_name) - 1);
        name.copy(stream->entry.d_name, length);
        stream->entry.d_name[length] = L'\0';
        stream->entry.d_namlen = static_cast<unsigned short>(length);

        stream->has_next = FindNextFileW(stream->handle, &stream->next) != FALSE;
        return &stream->entry;
    }

    int _wclosedir(_WDIR* dir)
    {
        if (!dir)
        {
            errno = EBADF;
            return -1;
        }

        delete reinterpret_cast<directory_stream*>(dir);
        return 0;
    }
}

#endif
