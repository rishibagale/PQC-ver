#include "edge/tls_parser.hpp"
#include "pqc/constants.hpp"
#include "pqc/wire_cursor.hpp"

#include <algorithm>
#include <cstring>
#include <limits>

namespace pqc::edge {
namespace {

void parse_u16_list_prefixed2(std::span<const uint8_t> data, std::vector<uint16_t>& out) {
    WireCursor cur(data);
    auto list_opt = cur.subcursor_u16();
    if (!list_opt || (list_opt->remaining() % 2) != 0) return;
    out.reserve(out.size() + list_opt->remaining() / 2);
    while (auto v = list_opt->be16()) {
        out.push_back(*v);
    }
}

void parse_sni_extension(std::span<const uint8_t> data, std::string& out_sni) {
    WireCursor cur(data);
    auto list_opt = cur.subcursor_u16();
    if (!list_opt) return;
    while (!list_opt->empty()) {
        auto type = list_opt->u8();
        auto len = list_opt->be16();
        if (!type || !len) return;
        auto name_bytes = list_opt->take(*len);
        if (!name_bytes) return;
        if (*type == 0x00 && !name_bytes->empty() && name_bytes->size() <= 255) {
            out_sni = sanitize_utf8(
                std::string_view(reinterpret_cast<const char*>(name_bytes->data()), name_bytes->size()));
            return;
        }
    }
}

void parse_key_share_client(std::span<const uint8_t> data, std::vector<KeyShareEntry>& out) {
    WireCursor cur(data);
    auto list_opt = cur.subcursor_u16();
    if (!list_opt) return;
    while (!list_opt->empty()) {
        auto gid = list_opt->be16();
        auto kx_len = list_opt->be16();
        if (!gid || !kx_len || *kx_len > kMaxKeyShareBytes) return;
        auto kx_bytes = list_opt->take(*kx_len);
        if (!kx_bytes) return;
        out.push_back(KeyShareEntry{
            *gid,
            named_group_label(*gid),
            *kx_len,
            base64_encode(*kx_bytes),
        });
    }
}

std::optional<ClientHelloMeta> parse_client_hello(std::span<const uint8_t> body) {
    WireCursor cur(body);
    auto legacy_ver = cur.be16();
    auto random_span = cur.take(32);
    auto sid_cur = cur.subcursor_u8();
    auto cs_cur = cur.subcursor_u16();
    auto comp_cur = cur.subcursor_u8();
    if (!legacy_ver || !random_span || !sid_cur || !cs_cur || !comp_cur) return std::nullopt;
    if ((cs_cur->remaining() % 2) != 0) return std::nullopt;

    ClientHelloMeta ch;
    ch.legacy_version = *legacy_ver;
    ch.cipher_suites.reserve(cs_cur->remaining() / 2);
    while (auto suite = cs_cur->be16()) {
        ch.cipher_suites.push_back(*suite);
    }

    if (cur.empty()) return ch;
    auto exts_cur = cur.subcursor_u16();
    if (!exts_cur) return std::nullopt;

    while (!exts_cur->empty()) {
        auto ext_type = exts_cur->be16();
        auto ext_len = exts_cur->be16();
        if (!ext_type || !ext_len) return std::nullopt;
        auto ext_body = exts_cur->take(*ext_len);
        if (!ext_body) return std::nullopt;

        switch (*ext_type) {
            case kExtServerName:
                parse_sni_extension(*ext_body, ch.sni);
                break;
            case kExtSupportedGroups:
                parse_u16_list_prefixed2(*ext_body, ch.supported_groups);
                break;
            case kExtSignatureAlgorithms:
                parse_u16_list_prefixed2(*ext_body, ch.signature_algorithms);
                break;
            case kExtSignatureAlgorithmsCert:
                parse_u16_list_prefixed2(*ext_body, ch.signature_algorithms_cert);
                break;
            case kExtSupportedVersions: {
                WireCursor sv(*ext_body);
                if (auto vers = sv.subcursor_u8(); vers && (vers->remaining() % 2) == 0) {
                    while (auto v = vers->be16()) {
                        ch.supported_versions.push_back(*v);
                    }
                }
                break;
            }
            case kExtKeyShare:
                parse_key_share_client(*ext_body, ch.key_shares);
                break;
            default:
                break;
        }
    }
    return ch;
}

std::optional<ServerHelloMeta> parse_server_hello(std::span<const uint8_t> body) {
    WireCursor cur(body);
    auto legacy_ver = cur.be16();
    auto random_bytes = cur.take(32);
    auto sid_cur = cur.subcursor_u8();
    auto cipher = cur.be16();
    auto comp = cur.u8();
    if (!legacy_ver || !random_bytes || !sid_cur || !cipher || !comp) return std::nullopt;

    ServerHelloMeta sh;
    sh.legacy_version = *legacy_ver;
    sh.cipher_suite = *cipher;

    if (std::equal(random_bytes->begin(), random_bytes->end(), kHelloRetryRequestRandom.begin())) {
        sh.is_hello_retry_request = true;
    } else {
        auto tail8 = random_bytes->subspan(24, 8);
        if (std::equal(tail8.begin(), tail8.end(), kDowngradeTls12Sentinel.begin())) {
            sh.downgrade_sentinel = "TLS12";
        } else if (std::equal(tail8.begin(), tail8.end(), kDowngradeTls11Sentinel.begin())) {
            sh.downgrade_sentinel = "TLS11_OR_LOWER";
        }
    }

    if (cur.empty()) {
        sh.negotiated_version = sh.legacy_version;
        return sh;
    }
    auto exts_cur = cur.subcursor_u16();
    if (!exts_cur) return std::nullopt;

    while (!exts_cur->empty()) {
        auto ext_type = exts_cur->be16();
        auto ext_len = exts_cur->be16();
        if (!ext_type || !ext_len) return std::nullopt;
        auto ext_data = exts_cur->take(*ext_len);
        if (!ext_data) return std::nullopt;

        if (*ext_type == kExtSupportedVersions && ext_data->size() == 2) {
            sh.negotiated_version = WireCursor(*ext_data).be16();
        } else if (*ext_type == kExtKeyShare) {
            WireCursor ks(*ext_data);
            if (sh.is_hello_retry_request && ext_data->size() == 2) {
                sh.selected_group = ks.be16();
            } else if (auto gid = ks.be16()) {
                if (auto kx_len = ks.be16(); kx_len && *kx_len <= kMaxKeyShareBytes) {
                    if (auto raw_kx = ks.take(*kx_len)) {
                        sh.selected_group = *gid;
                        sh.key_share = KeyShareEntry{
                            *gid,
                            named_group_label(*gid),
                            *kx_len,
                            base64_encode(*raw_kx),
                        };
                    }
                }
            }
        }
    }

    if (!sh.negotiated_version.has_value()) {
        sh.negotiated_version = sh.legacy_version;
    }
    return sh;
}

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
    if (val_len > in.size() - offset) return false;

    out.tag = tag;
    out.value = in.subspan(offset, val_len);
    offset += val_len;
    out.tlv = in.subspan(start, offset - start);
    return true;
}

// X.690 section 8.19.4 base-128 OID decoder (fixes 2.x second_arc >= 40 and guards shift overflow).
std::string decode_oid(std::span<const uint8_t> bytes) {
    if (bytes.empty()) return {};

    size_t idx = 0;
    uint64_t first_sub = 0;
    while (idx < bytes.size()) {
        if (first_sub > (std::numeric_limits<uint64_t>::max() >> 7)) return {};
        first_sub = (first_sub << 7) | (bytes[idx] & 0x7Fu);
        if ((bytes[idx++] & 0x80u) == 0) break;
        if (idx == bytes.size()) return {};
    }

    std::string oid = (first_sub < 80)
                          ? (std::to_string(first_sub / 40) + "." + std::to_string(first_sub % 40))
                          : ("2." + std::to_string(first_sub - 80));

    uint64_t val = 0;
    bool in_arc = false;
    for (; idx < bytes.size(); ++idx) {
        if (val > (std::numeric_limits<uint64_t>::max() >> 7)) return {};
        val = (val << 7) | (bytes[idx] & 0x7Fu);
        in_arc = true;
        if ((bytes[idx] & 0x80u) == 0) {
            oid += "." + std::to_string(val);
            val = 0;
            in_arc = false;
        }
    }
    if (in_arc) return {};
    return oid;
}

std::string extract_common_name(std::span<const uint8_t> subject_seq_val) {
    size_t rdn_off = 0;
    DerTlv rdn_set;
    while (read_der_tlv(subject_seq_val, rdn_off, rdn_set)) {
        if (rdn_set.tag != 0x31) continue;
        size_t atv_off = 0;
        DerTlv atv_seq;
        while (read_der_tlv(rdn_set.value, atv_off, atv_seq)) {
            if (atv_seq.tag != 0x30) continue;
            size_t item_off = 0;
            DerTlv oid_tlv, val_tlv;
            if (!read_der_tlv(atv_seq.value, item_off, oid_tlv) || oid_tlv.tag != 0x06) continue;
            if (!read_der_tlv(atv_seq.value, item_off, val_tlv)) continue;
            if (decode_oid(oid_tlv.value) == "2.5.4.3" && !val_tlv.value.empty()) {
                if (val_tlv.tag == 0x1Eu && val_tlv.value.size() <= 512) {
                    return utf16be_to_utf8(val_tlv.value);
                }
                if (val_tlv.value.size() <= 255) {
                    if (val_tlv.tag == 0x14u) {
                        return latin1_to_utf8(val_tlv.value);
                    }
                    return sanitize_utf8(std::string_view(
                        reinterpret_cast<const char*>(val_tlv.value.data()), val_tlv.value.size()));
                }
            }
        }
    }
    return {};
}

struct ExtractedCertFields {
    std::string sig_oid;
    std::string spki_oid;
    std::string subject_cn;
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
    if (!read_der_tlv(cert_seq.value, c_off, sig_bits) || sig_bits.tag != 0x03 ||
        sig_bits.value.empty() || sig_bits.value[0] != 0) {
        return std::nullopt;
    }

    ExtractedCertFields res;
    res.tbs_tlv = tbs_seq.tlv;
    res.sig_bytes = sig_bits.value.subspan(1);

    size_t alg_off = 0;
    DerTlv oid_tlv;
    if (read_der_tlv(sig_alg_seq.value, alg_off, oid_tlv) && oid_tlv.tag == 0x06) {
        res.sig_oid = decode_oid(oid_tlv.value);
    }

    // TBS SEQUENCE layout: [0] version?, serialNumber, signature, issuer, validity, subject, spki
    size_t t_off = 0;
    DerTlv field;
    if (!read_der_tlv(tbs_seq.value, t_off, field)) return res;
    if (field.tag == 0xA0) {
        if (!read_der_tlv(tbs_seq.value, t_off, field)) return res;
    }
    // Skip signature, issuer, validity; capture subject (4th field after serialNumber)
    for (int i = 0; i < 4; ++i) {
        if (!read_der_tlv(tbs_seq.value, t_off, field)) return res;
    }
    if (field.tag == 0x30) {
        res.subject_cn = extract_common_name(field.value);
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
        if (read_der_tlv(spki_seq.value, s_off, spki_bits) && spki_bits.tag == 0x03 &&
            !spki_bits.value.empty() && spki_bits.value[0] == 0) {
            res.spki_key_bytes = spki_bits.value.subspan(1);
        }
    }
    return res;
}

std::optional<CertificateMeta> parse_tls12_certificate_msg(std::span<const uint8_t> body) {
    WireCursor cur(body);
    auto list_cur = cur.subcursor_u24();
    if (!list_cur) return std::nullopt;

    std::vector<std::vector<uint8_t>> der_certs;
    while (!list_cur->empty()) {
        auto len = list_cur->be24();
        if (!len) return std::nullopt;
        auto cert_bytes = list_cur->take(*len);
        if (!cert_bytes) return std::nullopt;
        der_certs.emplace_back(cert_bytes->begin(), cert_bytes->end());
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

    meta.subject_cn = leaf->subject_cn;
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
        meta.issuer_spki_b64 = base64_encode(leaf->spki_key_bytes);
    }

    return meta;
}

TlsStreamParseResult parse_tls_stream(std::span<const uint8_t> stream_bytes) {
    TlsStreamParseResult result;
    std::vector<uint8_t> handshake_buf;
    std::vector<size_t> rec_end_in_hs;
    std::vector<size_t> rec_end_in_stream;

    WireCursor rec_cur(stream_bytes);
    while (rec_cur.remaining() >= 5) {
        const auto ct = rec_cur.u8();
        const auto legacy_ver = rec_cur.be16();
        const auto rec_len = rec_cur.be16();
        if (!ct || !legacy_ver || !rec_len) break;
        const uint8_t content_type = *ct;
        const bool valid_tls_hdr =
            (content_type >= 0x14u && content_type <= 0x17u) &&
            ((*legacy_ver >> 8) == 0x03u) &&
            (*rec_len <= 18432u);
        if (!valid_tls_hdr) {
            result.parse_error = true;
            break;
        }
        result.saw_tls_record_header = true;
        auto payload = rec_cur.take(*rec_len);
        if (!payload) {
            // Rewind 5-byte record header so caller retains the partial record for future TCP segments.
            break;
        }

        if (content_type == kTlsContentHandshake) {
            handshake_buf.insert(handshake_buf.end(), payload->begin(), payload->end());
            rec_end_in_hs.push_back(handshake_buf.size());
            rec_end_in_stream.push_back(rec_cur.position());
        } else if (content_type == 0x14u) {
            if (handshake_buf.empty()) result.bytes_consumed = rec_cur.position();
        } else if (content_type == 0x17u) {
            result.saw_application_data = true;
            if (handshake_buf.empty()) result.bytes_consumed = rec_cur.position();
            break;
        } else {
            if (handshake_buf.empty()) result.bytes_consumed = rec_cur.position();
            if (content_type != 0x15u) result.parse_error = true;
            break;
        }
    }

    WireCursor hs_cur(handshake_buf);
    size_t last_clean_hs_end = 0;
    while (hs_cur.remaining() >= 4) {
        const auto msg_type = hs_cur.u8();
        const auto msg_len = hs_cur.be24();
        if (!msg_type || !msg_len) break;
        if (*msg_len > kMaxTlsHandshakeBytes) {
            result.parse_error = true;
            break;
        }
        auto body = hs_cur.take(*msg_len);
        if (!body) break;
        last_clean_hs_end = hs_cur.position();

        ParsedHandshakeMsg parsed;
        parsed.msg_type = *msg_type;
        if (*msg_type == kTlsHandshakeClientHello) {
            parsed.client_hello = parse_client_hello(*body);
        } else if (*msg_type == kTlsHandshakeServerHello) {
            parsed.server_hello = parse_server_hello(*body);
        } else if (*msg_type == kTlsHandshakeCertificate) {
            parsed.certificate = parse_tls12_certificate_msg(*body);
        }
        result.messages.push_back(std::move(parsed));
    }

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
