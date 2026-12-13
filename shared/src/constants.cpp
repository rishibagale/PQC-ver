#include "pqc/constants.hpp"

#include <array>
#include <cstdio>
#include <random>

namespace pqc {
namespace {

constexpr std::array<NamedGroupSpec, 15> kNamedGroups = {{
    // RFC 10024 Hybrid ML-KEM Groups
    {0x11EC, "X25519MLKEM768", NamedGroupCategory::Hybrid, "ML-KEM-768",
     1216, 1120, 0, 1184, 0, 1088, 3, "2.16.840.1.101.3.4.4.2"},
    {0x11EB, "SecP256r1MLKEM768", NamedGroupCategory::Hybrid, "ML-KEM-768",
     1249, 1153, 65, 1184, 65, 1088, 3, "2.16.840.1.101.3.4.4.2"},
    {0x11ED, "SecP384r1MLKEM1024", NamedGroupCategory::Hybrid, "ML-KEM-1024",
     1665, 1665, 97, 1568, 97, 1568, 5, "2.16.840.1.101.3.4.4.3"},

    // Pure NIST FIPS 203 ML-KEM Groups
    {0x0200, "MLKEM512", NamedGroupCategory::PostQuantum, "ML-KEM-512",
     800, 768, 0, 800, 0, 768, 1, "2.16.840.1.101.3.4.4.1"},
    {0x0201, "MLKEM768", NamedGroupCategory::PostQuantum, "ML-KEM-768",
     1184, 1088, 0, 1184, 0, 1088, 3, "2.16.840.1.101.3.4.4.2"},
    {0x0202, "MLKEM1024", NamedGroupCategory::PostQuantum, "ML-KEM-1024",
     1568, 1568, 0, 1568, 0, 1568, 5, "2.16.840.1.101.3.4.4.3"},

    // Deprecated Pre-Standard Kyber Draft
    {0x6399, "X25519Kyber768Draft00", NamedGroupCategory::DraftDeprecated, "",
     1216, 1120, 0, 0, 0, 0, 0, ""},

    // Classical Groups
    {0x001D, "x25519", NamedGroupCategory::Classical, "", 32, 32, 0, 0, 0, 0, 0, ""},
    {0x001E, "x448", NamedGroupCategory::Classical, "", 56, 56, 0, 0, 0, 0, 0, ""},
    {0x0017, "secp256r1", NamedGroupCategory::Classical, "", 65, 65, 0, 0, 0, 0, 0, ""},
    {0x0018, "secp384r1", NamedGroupCategory::Classical, "", 97, 97, 0, 0, 0, 0, 0, ""},
    {0x0019, "secp521r1", NamedGroupCategory::Classical, "", 133, 133, 0, 0, 0, 0, 0, ""},
    {0x0100, "ffdhe2048", NamedGroupCategory::Classical, "", 256, 256, 0, 0, 0, 0, 0, ""},
    {0x0101, "ffdhe3072", NamedGroupCategory::Classical, "", 384, 384, 0, 0, 0, 0, 0, ""},
    {0x0102, "ffdhe4096", NamedGroupCategory::Classical, "", 512, 512, 0, 0, 0, 0, 0, ""},
}};

constexpr std::array<SigAlgSpec, 14> kSigAlgs = {{
    // NIST FIPS 204 ML-DSA
    {0x0904, "mldsa44", "2.16.840.1.101.3.4.3.17", "ML-DSA-44", true, 1312, 2420, 2},
    {0x0905, "mldsa65", "2.16.840.1.101.3.4.3.18", "ML-DSA-65", true, 1952, 3309, 3},
    {0x0906, "mldsa87", "2.16.840.1.101.3.4.3.19", "ML-DSA-87", true, 2592, 4627, 5},

    // Classical TLS 1.3 / 1.2 Signature Schemes & X.509 OIDs
    {0x0403, "ecdsa_secp256r1_sha256", "1.2.840.10045.4.3.2", "", false, 0, 0, 0},
    {0x0503, "ecdsa_secp384r1_sha384", "1.2.840.10045.4.3.3", "", false, 0, 0, 0},
    {0x0603, "ecdsa_secp521r1_sha512", "1.2.840.10045.4.3.4", "", false, 0, 0, 0},
    {0x0804, "rsa_pss_rsae_sha256", "1.2.840.113549.1.1.10", "", false, 0, 0, 0},
    {0x0805, "rsa_pss_rsae_sha384", "1.2.840.113549.1.1.10", "", false, 0, 0, 0},
    {0x0806, "rsa_pss_rsae_sha512", "1.2.840.113549.1.1.10", "", false, 0, 0, 0},
    {0x0807, "ed25519", "1.3.101.112", "", false, 0, 0, 0},
    {0x0808, "ed448", "1.3.101.113", "", false, 0, 0, 0},
    {0x0401, "rsa_pkcs1_sha256", "1.2.840.113549.1.1.11", "", false, 0, 0, 0},
    {0x0501, "rsa_pkcs1_sha384", "1.2.840.113549.1.1.12", "", false, 0, 0, 0},
    {0x0601, "rsa_pkcs1_sha512", "1.2.840.113549.1.1.13", "", false, 0, 0, 0},
}};

std::string hex_u16(uint16_t v) {
    char buf[8];
    std::snprintf(buf, sizeof(buf), "0x%04x", static_cast<unsigned>(v));
    return std::string(buf);
}

constexpr char kB64Table[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int b64_char_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

}  // namespace

std::optional<NamedGroupSpec> lookup_named_group(uint16_t group_id) {
    for (const auto& spec : kNamedGroups) {
        if (spec.id == group_id) {
            return spec;
        }
    }
    return std::nullopt;
}

std::string named_group_label(uint16_t group_id) {
    if (auto spec = lookup_named_group(group_id)) {
        return std::string(spec->name);
    }
    return "unknown(" + hex_u16(group_id) + ")";
}

std::optional<SigAlgSpec> lookup_sig_scheme(uint16_t scheme_id) {
    for (const auto& spec : kSigAlgs) {
        if (spec.tls_scheme == scheme_id) {
            return spec;
        }
    }
    return std::nullopt;
}

std::optional<SigAlgSpec> lookup_sig_oid(std::string_view oid) {
    if (oid.empty()) return std::nullopt;
    for (const auto& spec : kSigAlgs) {
        if (spec.oid == oid) {
            return spec;
        }
    }
    return std::nullopt;
}

std::optional<SigAlgSpec> lookup_sig_by_oqs_alg(std::string_view oqs_alg) {
    if (oqs_alg.empty()) return std::nullopt;
    for (const auto& spec : kSigAlgs) {
        if (spec.oqs_alg == oqs_alg) {
            return spec;
        }
    }
    return std::nullopt;
}

std::string cipher_suite_label(uint16_t cipher_id) {
    switch (cipher_id) {
        case 0x1301: return "TLS_AES_128_GCM_SHA256";
        case 0x1302: return "TLS_AES_256_GCM_SHA384";
        case 0x1303: return "TLS_CHACHA20_POLY1305_SHA256";
        case 0x1304: return "TLS_AES_128_CCM_SHA256";
        case 0x1305: return "TLS_AES_128_CCM_8_SHA256";
        case 0xC02F: return "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";
        case 0xC030: return "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384";
        case 0xC02B: return "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256";
        case 0xC02C: return "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384";
        case 0xCCA8: return "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256";
        case 0xCCA9: return "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256";
        case 0x009C: return "TLS_RSA_WITH_AES_128_GCM_SHA256";
        case 0x009D: return "TLS_RSA_WITH_AES_256_GCM_SHA384";
        default: return "cipher(" + hex_u16(cipher_id) + ")";
    }
}

std::string tls_version_label(uint16_t version) {
    switch (version) {
        case kTlsVersion10: return "1.0";
        case kTlsVersion11: return "1.1";
        case kTlsVersion12: return "1.2";
        case kTlsVersion13: return "1.3";
        default: return hex_u16(version);
    }
}

std::string base64_encode(std::span<const uint8_t> data) {
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    size_t i = 0;
    while (i + 3 <= data.size()) {
        uint32_t n = (uint32_t(data[i]) << 16) | (uint32_t(data[i + 1]) << 8) | data[i + 2];
        out.push_back(kB64Table[(n >> 18) & 0x3F]);
        out.push_back(kB64Table[(n >> 12) & 0x3F]);
        out.push_back(kB64Table[(n >> 6) & 0x3F]);
        out.push_back(kB64Table[n & 0x3F]);
        i += 3;
    }
    const size_t rem = data.size() - i;
    if (rem == 1) {
        uint32_t n = uint32_t(data[i]) << 16;
        out.push_back(kB64Table[(n >> 18) & 0x3F]);
        out.push_back(kB64Table[(n >> 12) & 0x3F]);
        out.push_back('=');
        out.push_back('=');
    } else if (rem == 2) {
        uint32_t n = (uint32_t(data[i]) << 16) | (uint32_t(data[i + 1]) << 8);
        out.push_back(kB64Table[(n >> 18) & 0x3F]);
        out.push_back(kB64Table[(n >> 12) & 0x3F]);
        out.push_back(kB64Table[(n >> 6) & 0x3F]);
        out.push_back('=');
    }
    return out;
}

std::optional<std::vector<uint8_t>> base64_decode(std::string_view encoded) {
    if (encoded.empty()) return std::vector<uint8_t>{};
    if (encoded.size() % 4 != 0) return std::nullopt;

    size_t padding = 0;
    if (encoded.back() == '=') ++padding;
    if (encoded.size() >= 2 && encoded[encoded.size() - 2] == '=') ++padding;

    std::vector<uint8_t> out;
    out.reserve((encoded.size() / 4) * 3 - padding);

    for (size_t i = 0; i < encoded.size(); i += 4) {
        int v[4]{};
        for (int j = 0; j < 4; ++j) {
            unsigned char ch = static_cast<unsigned char>(encoded[i + j]);
            if (ch == '=') {
                if (i + 4 != encoded.size() || j < 2) return std::nullopt;
                if (j == 2 && encoded[i + 3] != '=') return std::nullopt;
                v[j] = 0;
            } else {
                v[j] = b64_char_val(ch);
                if (v[j] < 0) return std::nullopt;
            }
        }
        uint32_t n = (uint32_t(v[0]) << 18) | (uint32_t(v[1]) << 12) |
                     (uint32_t(v[2]) << 6) | uint32_t(v[3]);
        out.push_back(static_cast<uint8_t>((n >> 16) & 0xFF));
        if (encoded[i + 2] != '=') out.push_back(static_cast<uint8_t>((n >> 8) & 0xFF));
        if (encoded[i + 3] != '=') out.push_back(static_cast<uint8_t>(n & 0xFF));
    }
    return out;
}

std::string make_rfc4122_uuid_v4() {
    thread_local std::mt19937_64 rng([] {
        std::random_device rd;
        std::seed_seq seq{rd(), rd(), rd(), rd()};
        return std::mt19937_64(seq);
    }());

    const uint64_t hi = rng();
    const uint64_t lo = rng();
    std::array<uint8_t, 16> bytes{};
    for (size_t i = 0; i < 8; ++i) {
        bytes[i] = static_cast<uint8_t>((hi >> (56u - i * 8u)) & 0xFFu);
        bytes[8 + i] = static_cast<uint8_t>((lo >> (56u - i * 8u)) & 0xFFu);
    }
    bytes[6] = static_cast<uint8_t>((bytes[6] & 0x0Fu) | 0x40u);  // Version 4
    bytes[8] = static_cast<uint8_t>((bytes[8] & 0x3Fu) | 0x80u);  // Variant 1 (RFC 4122)

    char out[37];
    std::snprintf(
        out, sizeof(out),
        "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]);
    return std::string(out);
}

namespace {

void append_fffd(std::string& out) {
    out.append("\xEF\xBF\xBD", 3);
}

void append_codepoint_utf8(std::string& out, uint32_t cp) {
    if (cp == 0 || (cp >= 0xD800u && cp <= 0xDFFFu) || cp > 0x10FFFFu) {
        append_fffd(out);
        return;
    }
    if (cp < 0x80u) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800u) {
        out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp < 0x10000u) {
        out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
        out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
}

bool is_cont(uint8_t b) noexcept {
    return (b & 0xC0u) == 0x80u;
}

}  // namespace

std::string sanitize_utf8(std::string_view raw) {
    std::string out;
    out.reserve(raw.size());
    size_t i = 0;
    const size_t n = raw.size();
    while (i < n) {
        const uint8_t b0 = static_cast<uint8_t>(raw[i]);
        if (b0 == 0x00u) {
            append_fffd(out);
            ++i;
        } else if (b0 < 0x80u) {
            out.push_back(static_cast<char>(b0));
            ++i;
        } else if ((b0 & 0xE0u) == 0xC0u) {
            if (b0 >= 0xC2u && i + 1 < n && is_cont(static_cast<uint8_t>(raw[i + 1]))) {
                out.append(raw.data() + i, 2);
                i += 2;
            } else {
                append_fffd(out);
                ++i;
            }
        } else if ((b0 & 0xF0u) == 0xE0u) {
            if (i + 2 < n) {
                const uint8_t b1 = static_cast<uint8_t>(raw[i + 1]);
                const uint8_t b2 = static_cast<uint8_t>(raw[i + 2]);
                const bool valid = is_cont(b1) && is_cont(b2) &&
                                   !(b0 == 0xE0u && b1 < 0xA0u) &&
                                   !(b0 == 0xEDu && b1 >= 0xA0u);
                if (valid) {
                    out.append(raw.data() + i, 3);
                    i += 3;
                    continue;
                }
            }
            append_fffd(out);
            ++i;
        } else if ((b0 & 0xF8u) == 0xF0u) {
            if (b0 <= 0xF4u && i + 3 < n) {
                const uint8_t b1 = static_cast<uint8_t>(raw[i + 1]);
                const uint8_t b2 = static_cast<uint8_t>(raw[i + 2]);
                const uint8_t b3 = static_cast<uint8_t>(raw[i + 3]);
                const bool valid = is_cont(b1) && is_cont(b2) && is_cont(b3) &&
                                   !(b0 == 0xF0u && b1 < 0x90u) &&
                                   !(b0 == 0xF4u && b1 > 0x8Fu);
                if (valid) {
                    out.append(raw.data() + i, 4);
                    i += 4;
                    continue;
                }
            }
            append_fffd(out);
            ++i;
        } else {
            append_fffd(out);
            ++i;
        }
    }
    return out;
}

std::string latin1_to_utf8(std::span<const uint8_t> raw) {
    std::string out;
    out.reserve(raw.size());
    for (uint8_t b : raw) {
        append_codepoint_utf8(out, b);
    }
    return out;
}

std::string utf16be_to_utf8(std::span<const uint8_t> raw) {
    std::string out;
    out.reserve(raw.size());
    size_t i = 0;
    while (i + 1 < raw.size()) {
        const uint16_t u1 = static_cast<uint16_t>((static_cast<uint16_t>(raw[i]) << 8) | raw[i + 1]);
        i += 2;
        if (u1 >= 0xD800u && u1 <= 0xDBFFu && i + 1 < raw.size()) {
            const uint16_t u2 = static_cast<uint16_t>((static_cast<uint16_t>(raw[i]) << 8) | raw[i + 1]);
            if (u2 >= 0xDC00u && u2 <= 0xDFFFu) {
                i += 2;
                const uint32_t cp = 0x10000u +
                                    ((static_cast<uint32_t>(u1 - 0xD800u) << 10) |
                                     static_cast<uint32_t>(u2 - 0xDC00u));
                append_codepoint_utf8(out, cp);
                continue;
            }
            append_fffd(out);
            continue;
        }
        append_codepoint_utf8(out, u1);
    }
    if (i < raw.size()) {
        append_fffd(out);
    }
    return out;
}

}  // namespace pqc
