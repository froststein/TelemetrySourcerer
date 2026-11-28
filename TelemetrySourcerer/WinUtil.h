#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>

namespace telemetry {

class UniqueHandle {
public:
    explicit UniqueHandle(HANDLE handle = nullptr) noexcept : handle_(handle) {}
    ~UniqueHandle() { reset(); }
    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    UniqueHandle(UniqueHandle&& other) noexcept : handle_(other.release()) {}
    UniqueHandle& operator=(UniqueHandle&& other) noexcept {
        if (this != &other) reset(other.release());
        return *this;
    }
    HANDLE get() const noexcept { return handle_; }
    explicit operator bool() const noexcept {
        return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE;
    }
    HANDLE release() noexcept { HANDLE value = handle_; handle_ = nullptr; return value; }
    void reset(HANDLE value = nullptr) noexcept {
        if (*this) CloseHandle(handle_);
        handle_ = value;
    }
private:
    HANDLE handle_;
};

inline bool ContainsRange(std::size_t size, std::size_t offset, std::size_t length) noexcept {
    return offset <= size && length <= size - offset;
}

// Read only inside the returned byte range, and require an actual terminator.
inline bool ReadWideString(const void* buffer, std::size_t bytes, std::size_t offset,
                           std::wstring& result) {
    result.clear();
    if (!buffer || offset % alignof(wchar_t) || !ContainsRange(bytes, offset, sizeof(wchar_t))) return false;
    const auto* value = reinterpret_cast<const wchar_t*>(static_cast<const unsigned char*>(buffer) + offset);
    const auto count = (bytes - offset) / sizeof(wchar_t);
    for (std::size_t i = 0; i < count; ++i) {
        if (value[i] == L'\0') { result.assign(value, i); return true; }
    }
    return false;
}

}  // namespace telemetry
