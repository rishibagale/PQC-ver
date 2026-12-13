#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace pqc {

inline constexpr size_t kMaxKeyShareBytes = 8192;
inline constexpr size_t kMaxTlsHandshakeBytes = 65536;
inline constexpr size_t kMaxBatchDecompressedBytes = 16u * 1024u * 1024u;
inline constexpr uint16_t kFips203ModulusQ = 3329;

// TLS Record / Handshake types
inline constexpr uint8_t kTlsContentHandshake = 0x16;
inline constexpr uint8_t kTlsHandshakeClientHello = 0x01;
inline constexpr uint8_t kTlsHandshakeServerHello = 0x02;
inline constexpr uint8_t kTlsHandshakeCertificate = 0x0b;

// TLS Versions
inline constexpr uint16_t kTlsVersion10 = 0x0301;
inline constexpr uint16_t kTlsVersion11 = 0x0302;
inline constexpr uint16_t kTlsVersion12 = 0x0303;
inline constexpr uint16_t kTlsVersion13 = 0x0304;

// TLS Extension IDs
inline constexpr uint16_t kExtServerName = 0x0000;
inline constexpr uint16_t kExtSupportedGroups = 0x000a;
inline constexpr uint16_t kExtSignatureAlgorithms = 0x000d;
inline constexpr uint16_t kExtSupportedVersions = 0x002b;
inline constexpr uint16_t kExtSignatureAlgorithmsCert = 0x0032;
inline constexpr uint16_t kExtKeyShare = 0x0033;

// Key TLS Cipher Suites
inline constexpr uint16_t kCipherAes128GcmSha256 = 0x1301;
inline constexpr uint16_t kCipherAes256GcmSha384 = 0x1302;
inline constexpr uint16_t kCipherChacha20Poly1305Sha256 = 0x1303;

// RFC 8446 Section 4.1.3 HelloRetryRequest SHA-256("HelloRetryRequest")
inline constexpr std::array<uint8_t, 32> kHelloRetryRequestRandom = {
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
    0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
    0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C
};

// RFC 8446 Section 4.1.3 Downgrade Sentinels ("DOWNGRD\x01" / "DOWNGRD\x00")
inline constexpr std::array<uint8_t, 8> kDowngradeTls12Sentinel = {
    0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01
};
inline constexpr std::array<uint8_t, 8> kDowngradeTls11Sentinel = {
    0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x00
};

enum class NamedGroupCategory {
    Hybrid,
    PostQuantum,
    DraftDeprecated,
    Classical,
    Unknown
};

struct NamedGroupSpec {
    uint16_t id{};
    std::string_view name;
    NamedGroupCategory category{NamedGroupCategory::Unknown};
    std::string_view kem_alg;
    size_t client_kx_len{};
    size_t server_kx_len{};
    size_t kem_ek_offset{};
    size_t kem_ek_len{};
    size_t kem_ct_offset{};
    size_t kem_ct_len{};
    int nist_quantum_level{};
    std::string_view oid;
};

struct SigAlgSpec {
    uint16_t tls_scheme{};
    std::string_view tls_name;
    std::string_view oid;
    std::string_view oqs_alg;
    bool is_post_quantum{false};
    size_t public_key_bytes{};
    size_t signature_bytes{};
    int nist_quantum_level{};
};

std::optional<NamedGroupSpec> lookup_named_group(uint16_t group_id);
std::string named_group_label(uint16_t group_id);
std::optional<SigAlgSpec> lookup_sig_scheme(uint16_t scheme_id);
std::optional<SigAlgSpec> lookup_sig_oid(std::string_view oid);
std::optional<SigAlgSpec> lookup_sig_by_oqs_alg(std::string_view oqs_alg);
std::string cipher_suite_label(uint16_t cipher_id);
std::string tls_version_label(uint16_t version);

std::string base64_encode(std::span<const uint8_t> data);
std::optional<std::vector<uint8_t>> base64_decode(std::string_view encoded);
std::string make_rfc4122_uuid_v4();

[[nodiscard]] std::string sanitize_utf8(std::string_view raw);
[[nodiscard]] std::string latin1_to_utf8(std::span<const uint8_t> raw);
[[nodiscard]] std::string utf16be_to_utf8(std::span<const uint8_t> raw);

}  // namespace pqc
