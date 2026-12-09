#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace pqc {

// Non-owning, bounds-checked big-endian reader over wire bytes.
class WireCursor {
public:
    explicit constexpr WireCursor(std::span<const uint8_t> data) noexcept : buf_(data) {}

    [[nodiscard]] constexpr size_t size() const noexcept { return buf_.size(); }
    [[nodiscard]] constexpr size_t position() const noexcept { return pos_; }
    [[nodiscard]] constexpr size_t remaining() const noexcept { return buf_.size() - pos_; }
    [[nodiscard]] constexpr bool empty() const noexcept { return pos_ >= buf_.size(); }

    [[nodiscard]] constexpr std::span<const uint8_t> tail() const noexcept {
        return buf_.subspan(pos_);
    }

    [[nodiscard]] constexpr bool skip(size_t n) noexcept {
        if (n > remaining()) return false;
        pos_ += n;
        return true;
    }

    [[nodiscard]] std::optional<uint8_t> u8() noexcept {
        if (remaining() < 1) return std::nullopt;
        return buf_[pos_++];
    }

    [[nodiscard]] std::optional<uint16_t> be16() noexcept {
        if (remaining() < 2) return std::nullopt;
        const uint16_t v = static_cast<uint16_t>(
            (static_cast<uint16_t>(buf_[pos_]) << 8) | buf_[pos_ + 1]);
        pos_ += 2;
        return v;
    }

    [[nodiscard]] std::optional<uint32_t> be24() noexcept {
        if (remaining() < 3) return std::nullopt;
        const uint32_t v = (static_cast<uint32_t>(buf_[pos_]) << 16) |
                           (static_cast<uint32_t>(buf_[pos_ + 1]) << 8) |
                           static_cast<uint32_t>(buf_[pos_ + 2]);
        pos_ += 3;
        return v;
    }

    [[nodiscard]] std::optional<uint32_t> be32() noexcept {
        if (remaining() < 4) return std::nullopt;
        const uint32_t v = (static_cast<uint32_t>(buf_[pos_]) << 24) |
                           (static_cast<uint32_t>(buf_[pos_ + 1]) << 16) |
                           (static_cast<uint32_t>(buf_[pos_ + 2]) << 8) |
                           static_cast<uint32_t>(buf_[pos_ + 3]);
        pos_ += 4;
        return v;
    }

    [[nodiscard]] std::optional<std::span<const uint8_t>> take(size_t n) noexcept {
        if (n > remaining()) return std::nullopt;
        auto s = buf_.subspan(pos_, n);
        pos_ += n;
        return s;
    }

    [[nodiscard]] std::optional<WireCursor> subcursor(size_t n) noexcept {
        auto s = take(n);
        if (!s.has_value()) return std::nullopt;
        return WireCursor(*s);
    }

    [[nodiscard]] std::optional<WireCursor> subcursor_u8() noexcept {
        auto n = u8();
        if (!n.has_value()) return std::nullopt;
        return subcursor(*n);
    }

    [[nodiscard]] std::optional<WireCursor> subcursor_u16() noexcept {
        auto n = be16();
        if (!n.has_value()) return std::nullopt;
        return subcursor(*n);
    }

    [[nodiscard]] std::optional<WireCursor> subcursor_u24() noexcept {
        auto n = be24();
        if (!n.has_value()) return std::nullopt;
        return subcursor(*n);
    }

private:
    std::span<const uint8_t> buf_;
    size_t pos_{0};
};

}  // namespace pqc
