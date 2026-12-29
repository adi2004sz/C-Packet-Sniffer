#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>

using Bytes = std::span<const std::uint8_t>;

// Reads big-endian fields one after another. Past the end it returns zeros and ok() turns false,
// so a parser can read a whole header and check once.
class Reader {
public:
    explicit Reader(Bytes data) : data_(data) {}

    Bytes bytes(std::size_t count) {
        if (count > data_.size()) {
            ok_ = false;
            data_ = {};
            return {};
        }
        const auto out = data_.first(count);
        data_ = data_.subspan(count);
        return out;
    }
    void skip(std::size_t count) { bytes(count); }
    std::uint8_t u8() {
        const auto b = bytes(1);
        return b.empty() ? 0 : b[0];
    }
    std::uint16_t u16() {
        const auto high = u8();
        return std::uint16_t(high << 8 | u8());
    }
    std::uint32_t u32() {
        const std::uint32_t high = u16();
        return high << 16 | u16();
    }

    Bytes rest() const { return data_; }
    bool ok() const { return ok_; }

private:
    Bytes data_;
    bool ok_ = true;
};

// Unprintable bytes are replaced so hostile text cannot inject terminal escape codes.
std::string printable(Bytes text);

std::string_view asText(Bytes data);
std::string lower(std::string_view text);

// Removes the first line from the text and returns it without its line ending.
std::string_view takeLine(std::string_view& text);

std::string macText(Bytes mac);
std::string ipText(Bytes address);  // 4 bytes for IPv4, 16 for IPv6

// False for private, loopback, link-local, multicast and other addresses that never cross the Internet.
bool isInternetAddress(const std::string& ip);
