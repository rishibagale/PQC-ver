#include "edge/tls_parser.hpp"
#include "pqc/constants.hpp"

#include <algorithm>
#include <cstring>

namespace pqc::edge {
namespace {

uint16_t read_u16(std::span<const uint8_t> s, size_t off) {
    return static_cast<uint16_t>((uint16_t(s[off]) << 8) | s[off + 1]);
}

uint32_t read_u24(std::span<const uint8_t> s, size_t off) {
    return (uint32_t(s[off]) << 16) | (uint32_t(s[off + 1]) << 8) | uint32_t(s[off + 2]);
}

bool parse_u16_list_prefixed2(std::span<const uint8_t> data, std::vector<uint16_t>& out) {
    if (data.size() < 2) return false;
    const size_t byte_len = read_u16(data, 0);
    if (2 + byte_len > data.size() || (byte_len % 2) != 0) return false;
    out.reserve(out.size() + byte_len / 2);
    for (size_t pos = 2; pos < 2 + byte_len; pos += 2) {
        out.push_back(read_u16(data, pos));
    }
    return true;
}

void parse_sni_extension(std::span<const uint8_t> data, std::string& out_sni) {
    if (data.size() < 2) return;
    const size_t list_len = read_u16(data, 0);
    if (2 + list_len > data.size()) return;
    size_t pos = 2;
    const size_t end = 2 + list_len;
    while (pos + 3 <= end) {
        const uint8_t name_type = data[pos];
        const uint16_t name_len = read_u16(data, pos + 1);
        pos += 3;
        if (pos + name_len > end) return;
        if (name_type == 0x00 && name_len > 0 && name_len <= 255) {
            out_sni.assign(reinterpret_cast<const char*>(data.data() + pos), name_len);
            return;
        }
        pos += name_len;
    }
}

void parse_key_share_client(std::span<const uint8_t> data, std::vector<KeyShareEntry>& out) {
    if (data.size() < 2) return;
    const size_t total_len = read_u16(data, 0);
    if (2 + total_len > data.size()) return;
    size_t pos = 2;
    const size_t end = 2 + total_len;
    while (pos + 4 <= end) {
        const uint16_t group_id = read_u16(data, pos);
        const uint16_t kx_len = read_u16(data, pos + 2);
        pos += 4;
        if (pos + kx_len > end || kx_len > kMaxKeyShareBytes) return;
        auto raw_kx = data.subspan(pos, kx_len);
        out.push_back(KeyShareEntry{
            group_id,
            named_group_label(group_id),
            kx_len,
            base64_encode(raw_kx),
        });
        pos += kx_len;
    }
}

std::optional<ClientHelloMeta> parse_client_hello(std::span<const uint8_t> body) {
    // version(2) + random(32) + sid_len(1)
    if (body.size() < 35) return std::nullopt;
    ClientHelloMeta ch;
    ch.legacy_version = read_u16(body, 0);
    size_t pos = 34;

    const uint8_t sid_len = body[pos++];
    if (pos + sid_len + 2 > body.size()) return std::nullopt;
    pos += sid_len;

    const uint16_t cs_len = read_u16(body, pos);
    pos += 2;
    if (pos + cs_len + 1 > body.size() || (cs_len % 2) != 0) return std::nullopt;
    ch.cipher_suites.reserve(cs_len / 2);
    for (size_t i = 0; i < cs_len; i += 2) {
        ch.cipher_suites.push_back(read_u16(body, pos + i));
    }
    pos += cs_len;

    const uint8_t comp_len = body[pos++];
    if (pos + comp_len > body.size()) return std::nullopt;
    pos += comp_len;

    if (pos == body.size()) return ch;  // No extensions
    if (pos + 2 > body.size()) return std::nullopt;
    const uint16_t exts_len = read_u16(body, pos);
    pos += 2;
    if (pos + exts_len > body.size()) return std::nullopt;

    const size_t exts_end = pos + exts_len;
    while (pos + 4 <= exts_end) {
        const uint16_t ext_type = read_u16(body, pos);
        const uint16_t ext_len = read_u16(body, pos + 2);
        pos += 4;
        if (pos + ext_len > exts_end) return std::nullopt;
        auto ext_data = body.subspan(pos, ext_len);
        pos += ext_len;

        switch (ext_type) {
            case kExtServerName:
                parse_sni_extension(ext_data, ch.sni);
                break;
            case kExtSupportedGroups:
                parse_u16_list_prefixed2(ext_data, ch.supported_groups);
                break;
            case kExtSignatureAlgorithms:
                parse_u16_list_prefixed2(ext_data, ch.signature_algorithms);
                break;
            case kExtSignatureAlgorithmsCert:
                parse_u16_list_prefixed2(ext_data, ch.signature_algorithms_cert);
                break;
            case kExtSupportedVersions:
                if (!ext_data.empty()) {
                    const size_t ver_len = ext_data[0];
                    if (1 + ver_len <= ext_data.size() && (ver_len % 2) == 0) {
                        for (size_t i = 1; i < 1 + ver_len; i += 2) {
                            ch.supported_versions.push_back(read_u16(ext_data, i));
                        }
                    }
                }
                break;
            case kExtKeyShare:
                parse_key_share_client(ext_data, ch.key_shares);
                break;
            default:
                break;
        }
    }
    return ch;
}

std::optional<ServerHelloMeta> parse_server_hello(std::span<const uint8_t> body) {
    // version(2) + random(32) + sid_len(1)
    if (body.size() < 35) return std::nullopt;
    ServerHelloMeta sh;
    sh.legacy_version = read_u16(body, 0);

    auto random_bytes = body.subspan(2, 32);
    if (std::equal(random_bytes.begin(), random_bytes.end(), kHelloRetryRequestRandom.begin())) {
        sh.is_hello_retry_request = true;
    } else {
        auto tail8 = random_bytes.subspan(24, 8);
        if (std::equal(tail8.begin(), tail8.end(), kDowngradeTls12Sentinel.begin())) {
            sh.downgrade_sentinel = "TLS12";
        } else if (std::equal(tail8.begin(), tail8.end(), kDowngradeTls11Sentinel.begin())) {
            sh.downgrade_sentinel = "TLS11_OR_LOWER";
        }
    }

    size_t pos = 34;
    const uint8_t sid_len = body[pos++];
    if (pos + sid_len + 3 > body.size()) return std::nullopt;
    pos += sid_len;

    sh.cipher_suite = read_u16(body, pos);
    pos += 2;
    ++pos;  // compression method

    if (pos == body.size()) {
        sh.negotiated_version = sh.legacy_version;
        return sh;
    }
    if (pos + 2 > body.size()) return std::nullopt;
    const uint16_t exts_len = read_u16(body, pos);
    pos += 2;
    if (pos + exts_len > body.size()) return std::nullopt;

    const size_t exts_end = pos + exts_len;
    while (pos + 4 <= exts_end) {
        const uint16_t ext_type = read_u16(body, pos);
        const uint16_t ext_len = read_u16(body, pos + 2);
        pos += 4;
        if (pos + ext_len > exts_end) return std::nullopt;
        auto ext_data = body.subspan(pos, ext_len);
        pos += ext_len;

        if (ext_type == kExtSupportedVersions && ext_data.size() == 2) {
            sh.negotiated_version = read_u16(ext_data, 0);
        } else if (ext_type == kExtKeyShare) {
            if (sh.is_hello_retry_request && ext_data.size() == 2) {
                sh.selected_group = read_u16(ext_data, 0);
            } else if (ext_data.size() >= 4) {
                const uint16_t group_id = read_u16(ext_data, 0);
                const uint16_t kx_len = read_u16(ext_data, 2);
                if (4u + kx_len <= ext_data.size() && kx_len <= kMaxKeyShareBytes) {
                    sh.selected_group = group_id;
                    sh.key_share = KeyShareEntry{
                        group_id,
                        named_group_label(group_id),
                        kx_len,
                        base64_encode(ext_data.subspan(4, kx_len)),
                    };
                }
            }
        }
    }

    if (!sh.negotiated_version.has_value()) {
        sh.negotiated_version = sh.legacy_version;
    }
    return sh;
}

// Minimal DER TLV walker for zero-OpenSSL edge X.509 metadata extraction
struct DerTlv {
    uint8_t tag{};
    std::span<const uint8_t> tlv;
    std::span<const uint8_t> value;
};

bool read_der_tlv(std::span<const uint8_t> in, size_t& offset, DerTlv& out) {
    if (offset >= in.size()) return false;
    const size_t start = offset;
    const uint8_t tag = in[offset++];
    if (offset >= in.size()) return false;
    const uint8_t len_byte = in[offset++];
    size_t val_len = 0;
    if ((len_byte & 0x80u) == 0) {
        val_len = len_byte;
    } else {
        const uint8_t num_bytes = static_cast<uint8_t>(len_byte & 0x7Fu);
        if (num_bytes == 0 || num_bytes > 4 || offset + num_bytes > in.size()) return false;
        for (uint8_t i = 0; i < num_bytes; ++i) {
            val_len = (val_len << 8) | in[offset++];
        }
    }
    if (offset + val_len > in.size()) return false;
    out.tag = tag;
    out.value = in.subspan(offset, val_len);
    offset += val_len;
    out.tlv = in.subspan(start, offset - start);
    return true;
}

std::string decode_oid(std::span<const uint8_t> bytes) {
    if (bytes.empty()) return {};
    std::string oid = std::to_string(bytes[0] / 40) + "." + std::to_string(bytes[0] % 40);
    uint64_t val = 0;
    for (size_t i = 1; i < bytes.size(); ++i) {
        val = (val << 7) | (bytes[i] & 0x7Fu);
        if ((bytes[i] & 0x80u) == 0) {
            oid += "." + std::to_string(val);
            val = 0;
        }
    }
    return oid;
}

struct ExtractedCertFields {
    std::string sig_oid;
    std::string spki_oid;
    std::span<const uint8_t> tbs_tlv;
    std::span<const uint8_t> sig_bytes;
    std::span<const uint8_t> spki_key_bytes;
};

std::optional<ExtractedCertFields> extract_der_cert_fields(std::span<const uint8_t> cert_der) {
    size_t root_off = 0;
    DerTlv cert_seq;
    if (!read_der_tlv(cert_der, root_off, cert_seq) || cert_seq.tag != 0x30) return std::nullopt;

    size_t c_off = 0;
    DerTlv tbs_seq, sig_alg_seq, sig_bits;
    if (!read_der_tlv(cert_seq.value, c_off, tbs_seq) || tbs_seq.tag != 0x30) return std::nullopt;
    if (!read_der_tlv(cert_seq.value, c_off, sig_alg_seq) || sig_alg_seq.tag != 0x30) return std::nullopt;
    if (!read_der_tlv(cert_seq.value, c_off, sig_bits) || sig_bits.tag != 0x03 || sig_bits.value.empty()) {
        return std::nullopt;
    }

    ExtractedCertFields res;
    res.tbs_tlv = tbs_seq.tlv;
    res.sig_bytes = sig_bits.value.subspan(1);  // skip unused-bits byte

    size_t alg_off = 0;
    DerTlv oid_tlv;
    if (read_der_tlv(sig_alg_seq.value, alg_off, oid_tlv) && oid_tlv.tag == 0x06) {
        res.sig_oid = decode_oid(oid_tlv.value);
    }

    // Walk TBS SEQUENCE: [0] version?, serial, signature, issuer, validity, subject, subjectPublicKeyInfo
    size_t t_off = 0;
    DerTlv field;
    if (!read_der_tlv(tbs_seq.value, t_off, field)) return res;
    if (field.tag == 0xA0) {  // explicit [0] version
        if (!read_der_tlv(tbs_seq.value, t_off, field)) return res;
    }
    // field is serialNumber; skip signature, issuer, validity, subject (4 fields)
    for (int i = 0; i < 4; ++i) {
        if (!read_der_tlv(tbs_seq.value, t_off, field)) return res;
    }
    DerTlv spki_seq;
    if (read_der_tlv(tbs_seq.value, t_off, spki_seq) && spki_seq.tag == 0x30) {
        size_t s_off = 0;
        DerTlv spki_alg, spki_bits;
        if (read_der_tlv(spki_seq.value, s_off, spki_alg) && spki_alg.tag == 0x30) {
            size_t sa_off = 0;
            DerTlv spki_oid;
            if (read_der_tlv(spki_alg.value, sa_off, spki_oid) && spki_oid.tag == 0x06) {
                res.spki_oid = decode_oid(spki_oid.value);
            }
        }
        if (read_der_tlv(spki_seq.value, s_off, spki_bits) && spki_bits.tag == 0x03 && !spki_bits.value.empty()) {
            res.spki_key_bytes = spki_bits.value.subspan(1);
        }
    }
    return res;
}

std::optional<CertificateMeta> parse_tls12_certificate_msg(std::span<const uint8_t> body) {
    if (body.size() < 3) return std::nullopt;
    const uint32_t list_len = read_u24(body, 0);
    if (3u + list_len > body.size()) return std::nullopt;

    std::vector<std::vector<uint8_t>> der_certs;
    size_t pos = 3;
    const size_t end = 3 + list_len;
    while (pos + 3 <= end) {
        const uint32_t cert_len = read_u24(body, pos);
        pos += 3;
        if (pos + cert_len > end) return std::nullopt;
        der_certs.emplace_back(body.begin() + static_cast<ptrdiff_t>(pos),
                               body.begin() + static_cast<ptrdiff_t>(pos + cert_len));
        pos += cert_len;
    }
    return parse_der_certificate_chain(der_certs, "TLS12_CLEARTEXT");
}

}  // namespace

std::optional<CertificateMeta> parse_der_certificate_chain(
    const std::vector<std::vector<uint8_t>>& der_certs,
    std::string_view source) {
    if (der_certs.empty()) return std::nullopt;

    CertificateMeta meta;
    meta.source = std::string(source);

    auto leaf = extract_der_cert_fields(der_certs[0]);
    if (!leaf.has_value()) return std::nullopt;

    meta.leaf_sig_oid = leaf->sig_oid;
    meta.leaf_spki_oid = leaf->spki_oid;
    meta.tbs_cert_b64 = base64_encode(leaf->tbs_tlv);
    meta.signature_b64 = base64_encode(leaf->sig_bytes);

    if (!leaf->sig_oid.empty()) {
        meta.chain_oids.push_back(leaf->sig_oid);
    }

    if (der_certs.size() >= 2) {
        auto issuer = extract_der_cert_fields(der_certs[1]);
        if (issuer.has_value() && !issuer->spki_key_bytes.empty()) {
            meta.issuer_spki_b64 = base64_encode(issuer->spki_key_bytes);
        }
        for (size_t i = 1; i < der_certs.size(); ++i) {
            auto c = extract_der_cert_fields(der_certs[i]);
            if (c.has_value() && !c->sig_oid.empty()) {
                meta.chain_oids.push_back(c->sig_oid);
            }
        }
    } else if (!leaf->spki_key_bytes.empty()) {
        // Self-signed single certificate
        meta.issuer_spki_b64 = base64_encode(leaf->spki_key_bytes);
    }

    return meta;
}

TlsStreamParseResult parse_tls_stream(std::span<const uint8_t> stream_bytes) {
    TlsStreamParseResult result;
    std::vector<uint8_t> handshake_buf;
    std::vector<size_t> rec_end_in_hs;
    std::vector<size_t> rec_end_in_stream;

    size_t offset = 0;
    while (offset + 5 <= stream_bytes.size()) {
        const uint8_t content_type = stream_bytes[offset];
        const uint16_t rec_len = read_u16(stream_bytes, offset + 3);
        if (rec_len > 18432u) {  // TLS 1.3 allows up to 16384 + 256 overhead; allow margin
            result.parse_error = true;
            break;
        }
        if (offset + 5 + rec_len > stream_bytes.size()) {
            break;  // Wait for remaining TCP segments
        }

        if (content_type == kTlsContentHandshake) {
            auto payload = stream_bytes.subspan(offset + 5, rec_len);
            handshake_buf.insert(handshake_buf.end(), payload.begin(), payload.end());
            offset += 5 + rec_len;
            rec_end_in_hs.push_back(handshake_buf.size());
            rec_end_in_stream.push_back(offset);
        } else if (content_type == 0x14) {  // ChangeCipherSpec
            offset += 5 + rec_len;
            if (handshake_buf.empty()) {
                result.bytes_consumed = offset;
            }
        } else if (content_type == 0x17) {  // ApplicationData (encrypted TLS 1.3 handshake/app traffic)
            result.saw_application_data = true;
            offset += 5 + rec_len;
            if (handshake_buf.empty()) {
                result.bytes_consumed = offset;
            }
            break;
        } else {
            // Alert (0x15) or non-TLS traffic
            offset += 5 + rec_len;
            if (handshake_buf.empty()) {
                result.bytes_consumed = offset;
            }
            if (content_type != 0x15) {
                result.parse_error = true;
            }
            break;
        }
    }

    size_t hs_pos = 0;
    size_t last_clean_hs_end = 0;
    std::span<const uint8_t> hs_span(handshake_buf);
    while (hs_pos + 4 <= hs_span.size()) {
        const uint8_t msg_type = hs_span[hs_pos];
        const uint32_t msg_len = read_u24(hs_span, hs_pos + 1);
        if (msg_len > kMaxTlsHandshakeBytes) {
            result.parse_error = true;
            break;
        }
        if (hs_pos + 4 + msg_len > hs_span.size()) {
            break;  // Wait for remaining TLS records / TCP segments
        }
        auto body = hs_span.subspan(hs_pos + 4, msg_len);
        hs_pos += 4 + msg_len;
        last_clean_hs_end = hs_pos;

        ParsedHandshakeMsg parsed;
        parsed.msg_type = msg_type;
        if (msg_type == kTlsHandshakeClientHello) {
            parsed.client_hello = parse_client_hello(body);
        } else if (msg_type == kTlsHandshakeServerHello) {
            parsed.server_hello = parse_server_hello(body);
        } else if (msg_type == kTlsHandshakeCertificate) {
            parsed.certificate = parse_tls12_certificate_msg(body);
        }
        result.messages.push_back(std::move(parsed));
    }

    // Advance stream bytes_consumed only across full TLS records that finished cleanly
    if (last_clean_hs_end > 0) {
        for (size_t i = 0; i < rec_end_in_hs.size(); ++i) {
            if (rec_end_in_hs[i] <= last_clean_hs_end) {
                result.bytes_consumed = std::max(result.bytes_consumed, rec_end_in_stream[i]);
            }
        }
    }

    return result;
}

}  // namespace pqc::edge
