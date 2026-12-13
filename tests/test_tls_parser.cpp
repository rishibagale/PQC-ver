#include "edge/pcap_reader.hpp"
#include "edge/tcp_reassembler.hpp"
#include "edge/tls_parser.hpp"
#include "pqc/constants.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <optional>
#include <vector>

namespace {

void push_u16(std::vector<uint8_t>& buf, uint16_t v) {
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    buf.push_back(static_cast<uint8_t>(v & 0xFF));
}

void push_u24(std::vector<uint8_t>& buf, uint32_t v) {
    buf.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    buf.push_back(static_cast<uint8_t>(v & 0xFF));
}

void push_u32(std::vector<uint8_t>& buf, uint32_t v) {
    buf.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
    buf.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    buf.push_back(static_cast<uint8_t>(v & 0xFF));
}

std::vector<uint8_t> build_ext(uint16_t type, const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> out;
    push_u16(out, type);
    push_u16(out, static_cast<uint16_t>(payload.size()));
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

std::vector<uint8_t> build_tls_record(uint8_t content_type, const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> rec;
    rec.push_back(content_type);
    push_u16(rec, 0x0303);
    push_u16(rec, static_cast<uint16_t>(payload.size()));
    rec.insert(rec.end(), payload.begin(), payload.end());
    return rec;
}

std::vector<uint8_t> build_client_hello_record(const std::string& sni, uint16_t kx_group, size_t kx_len) {
    std::vector<uint8_t> exts;

    // SNI extension
    {
        std::vector<uint8_t> sni_list;
        sni_list.push_back(0x00);
        push_u16(sni_list, static_cast<uint16_t>(sni.size()));
        sni_list.insert(sni_list.end(), sni.begin(), sni.end());
        std::vector<uint8_t> sni_ext;
        push_u16(sni_ext, static_cast<uint16_t>(sni_list.size()));
        sni_ext.insert(sni_ext.end(), sni_list.begin(), sni_list.end());
        auto e = build_ext(pqc::kExtServerName, sni_ext);
        exts.insert(exts.end(), e.begin(), e.end());
    }
    // supported_versions = 0x0304
    {
        std::vector<uint8_t> sv{2, 0x03, 0x04};
        auto e = build_ext(pqc::kExtSupportedVersions, sv);
        exts.insert(exts.end(), e.begin(), e.end());
    }
    // supported_groups
    {
        std::vector<uint8_t> sg;
        push_u16(sg, 4);
        push_u16(sg, kx_group);
        push_u16(sg, 0x001D);
        auto e = build_ext(pqc::kExtSupportedGroups, sg);
        exts.insert(exts.end(), e.begin(), e.end());
    }
    // signature_algorithms (mldsa87 + ecdsa_secp256r1_sha256)
    {
        std::vector<uint8_t> sa;
        push_u16(sa, 4);
        push_u16(sa, 0x0906);
        push_u16(sa, 0x0403);
        auto e = build_ext(pqc::kExtSignatureAlgorithms, sa);
        exts.insert(exts.end(), e.begin(), e.end());
    }
    // key_share
    {
        std::vector<uint8_t> entry;
        push_u16(entry, kx_group);
        push_u16(entry, static_cast<uint16_t>(kx_len));
        entry.insert(entry.end(), kx_len, 0x11);
        std::vector<uint8_t> ks;
        push_u16(ks, static_cast<uint16_t>(entry.size()));
        ks.insert(ks.end(), entry.begin(), entry.end());
        auto e = build_ext(pqc::kExtKeyShare, ks);
        exts.insert(exts.end(), e.begin(), e.end());
    }

    std::vector<uint8_t> body;
    push_u16(body, 0x0303);
    body.insert(body.end(), 32, 0xAA);  // random
    body.push_back(0);  // sid_len
    push_u16(body, 2);
    push_u16(body, pqc::kCipherAes256GcmSha384);
    body.push_back(1);
    body.push_back(0);
    push_u16(body, static_cast<uint16_t>(exts.size()));
    body.insert(body.end(), exts.begin(), exts.end());

    std::vector<uint8_t> hs;
    hs.push_back(pqc::kTlsHandshakeClientHello);
    push_u24(hs, static_cast<uint32_t>(body.size()));
    hs.insert(hs.end(), body.begin(), body.end());
    return build_tls_record(pqc::kTlsContentHandshake, hs);
}

std::vector<uint8_t> build_server_hello_record(uint16_t version,
                                               uint16_t cipher,
                                               std::optional<uint16_t> selected_group,
                                               size_t kx_len,
                                               bool is_hrr = false,
                                               bool downgrade_tls12 = false) {
    std::vector<uint8_t> exts;
    if (version == pqc::kTlsVersion13) {
        auto e = build_ext(pqc::kExtSupportedVersions, {0x03, 0x04});
        exts.insert(exts.end(), e.begin(), e.end());
    }
    if (selected_group.has_value()) {
        std::vector<uint8_t> ks;
        if (is_hrr) {
            push_u16(ks, *selected_group);
        } else {
            push_u16(ks, *selected_group);
            push_u16(ks, static_cast<uint16_t>(kx_len));
            ks.insert(ks.end(), kx_len, 0x22);
        }
        auto e = build_ext(pqc::kExtKeyShare, ks);
        exts.insert(exts.end(), e.begin(), e.end());
    }

    std::vector<uint8_t> body;
    push_u16(body, 0x0303);
    if (is_hrr) {
        body.insert(body.end(), pqc::kHelloRetryRequestRandom.begin(), pqc::kHelloRetryRequestRandom.end());
    } else {
        std::vector<uint8_t> rnd(32, 0xBB);
        if (downgrade_tls12) {
            std::copy(pqc::kDowngradeTls12Sentinel.begin(),
                      pqc::kDowngradeTls12Sentinel.end(),
                      rnd.begin() + 24);
        }
        body.insert(body.end(), rnd.begin(), rnd.end());
    }
    body.push_back(0);  // sid_len
    push_u16(body, cipher);
    body.push_back(0);  // comp
    if (!exts.empty()) {
        push_u16(body, static_cast<uint16_t>(exts.size()));
        body.insert(body.end(), exts.begin(), exts.end());
    }

    std::vector<uint8_t> hs;
    hs.push_back(pqc::kTlsHandshakeServerHello);
    push_u24(hs, static_cast<uint32_t>(body.size()));
    hs.insert(hs.end(), body.begin(), body.end());
    return build_tls_record(pqc::kTlsContentHandshake, hs);
}

std::vector<uint8_t> make_eth_ipv4_tcp(uint32_t src_ip, uint16_t src_port,
                                       uint32_t dst_ip, uint16_t dst_port,
                                       uint32_t seq, uint8_t flags,
                                       const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> pkt;
    // Ethernet header (14B)
    pkt.insert(pkt.end(), 12, 0x00);
    push_u16(pkt, 0x0800);
    // IPv4 header (20B)
    pkt.push_back(0x45);
    pkt.push_back(0x00);
    push_u16(pkt, static_cast<uint16_t>(20 + 20 + payload.size()));
    push_u16(pkt, 1);
    push_u16(pkt, 0x4000);
    pkt.push_back(64);
    pkt.push_back(6);  // TCP
    push_u16(pkt, 0);
    push_u32(pkt, src_ip);
    push_u32(pkt, dst_ip);
    // TCP header (20B)
    push_u16(pkt, src_port);
    push_u16(pkt, dst_port);
    push_u32(pkt, seq);
    push_u32(pkt, 0);
    pkt.push_back(0x50);
    pkt.push_back(flags);
    push_u16(pkt, 65535);
    push_u16(pkt, 0);
    push_u16(pkt, 0);
    pkt.insert(pkt.end(), payload.begin(), payload.end());
    return pkt;
}

std::vector<uint8_t> der_tlv(uint8_t tag, const std::vector<uint8_t>& val) {
    std::vector<uint8_t> out{tag};
    if (val.size() < 0x80u) {
        out.push_back(static_cast<uint8_t>(val.size()));
    } else {
        std::vector<uint8_t> len_bytes;
        size_t n = val.size();
        while (n > 0) {
            len_bytes.push_back(static_cast<uint8_t>(n & 0xFFu));
            n >>= 8;
        }
        std::reverse(len_bytes.begin(), len_bytes.end());
        out.push_back(static_cast<uint8_t>(0x80u | len_bytes.size()));
        out.insert(out.end(), len_bytes.begin(), len_bytes.end());
    }
    out.insert(out.end(), val.begin(), val.end());
    return out;
}

std::vector<uint8_t> concat_vecs(std::initializer_list<std::vector<uint8_t>> parts) {
    std::vector<uint8_t> out;
    for (const auto& p : parts) {
        out.insert(out.end(), p.begin(), p.end());
    }
    return out;
}

}  // namespace

TEST(TlsParserTest, ReassemblesFragmentedOutOfOrderX25519Mlkem768ClientHello) {
    auto ch = build_client_hello_record("pqc.example.com", 0x11EC, 1216);
    ASSERT_GT(ch.size(), 1250u);

    auto sh = build_server_hello_record(pqc::kTlsVersion13, pqc::kCipherAes256GcmSha384, 0x11EC, 1120);

    std::vector<pqc::HandshakeArtifact> artifacts;
    pqc::edge::TcpReassembler reasm([&](pqc::HandshakeArtifact&& art) {
        artifacts.push_back(std::move(art));
    });

    const uint32_t cli_ip = 0x0A000002;
    const uint32_t srv_ip = 0x5DB8D822;

    // Split ClientHello into 3 segments and deliver segment 2 before segment 1
    const size_t s1 = 500;
    const size_t s2 = 1000;
    auto seg0 = make_eth_ipv4_tcp(cli_ip, 51234, srv_ip, 443, 1000, 0x18,
                                  {ch.begin(), ch.begin() + static_cast<ptrdiff_t>(s1)});
    auto seg1 = make_eth_ipv4_tcp(cli_ip, 51234, srv_ip, 443, 1000 + static_cast<uint32_t>(s1), 0x18,
                                  {ch.begin() + static_cast<ptrdiff_t>(s1), ch.begin() + static_cast<ptrdiff_t>(s2)});
    auto seg2 = make_eth_ipv4_tcp(cli_ip, 51234, srv_ip, 443, 1000 + static_cast<uint32_t>(s2), 0x18,
                                  {ch.begin() + static_cast<ptrdiff_t>(s2), ch.end()});
    auto sh_pkt = make_eth_ipv4_tcp(srv_ip, 443, cli_ip, 51234, 5000, 0x18, sh);

    reasm.ingest_packet({1000000, 1, seg0});
    reasm.ingest_packet({1000100, 1, seg2});  // out of order
    EXPECT_TRUE(artifacts.empty());
    reasm.ingest_packet({1000200, 1, seg1});  // fills gap
    reasm.ingest_packet({1000300, 1, sh_pkt});

    ASSERT_EQ(artifacts.size(), 1u);
    const auto& art = artifacts[0];
    EXPECT_EQ(art.client_hello.sni, "pqc.example.com");
    ASSERT_EQ(art.client_hello.key_shares.size(), 1u);
    EXPECT_EQ(art.client_hello.key_shares[0].group_id, 0x11EC);
    EXPECT_EQ(art.client_hello.key_shares[0].byte_length, 1216u);
    ASSERT_TRUE(art.server_hello.has_value());
    ASSERT_TRUE(art.server_hello->selected_group.has_value());
    EXPECT_EQ(*art.server_hello->selected_group, 0x11ECu);
    EXPECT_EQ(art.server_hello->key_share->byte_length, 1120u);
    EXPECT_EQ(art.certificate.source, "ENCRYPTED_TLS13");
}

TEST(TlsParserTest, DetectsHelloRetryRequestPqcDropAndDowngradeSentinel) {
    auto ch = build_client_hello_record("hrr.example.com", 0x11EC, 1216);
    auto hrr = build_server_hello_record(pqc::kTlsVersion13, pqc::kCipherAes128GcmSha256, 0x001D, 0, true, false);
    auto sh_tls12 = build_server_hello_record(pqc::kTlsVersion12, 0xC02F, std::nullopt, 0, false, true);

    std::vector<pqc::HandshakeArtifact> artifacts;
    pqc::edge::TcpReassembler reasm([&](pqc::HandshakeArtifact&& art) {
        artifacts.push_back(std::move(art));
    });

    const uint32_t cli_ip = 0x0A000005;
    const uint32_t srv_ip = 0x01010101;
    reasm.ingest_packet({2000000, 1, make_eth_ipv4_tcp(cli_ip, 50000, srv_ip, 443, 1, 0x18, ch)});
    reasm.ingest_packet({2000100, 1, make_eth_ipv4_tcp(srv_ip, 443, cli_ip, 50000, 1, 0x18, hrr)});
    reasm.ingest_packet({2000200, 1, make_eth_ipv4_tcp(srv_ip, 443, cli_ip, 50000,
                                                       1 + static_cast<uint32_t>(hrr.size()), 0x19, sh_tls12)});

    ASSERT_EQ(artifacts.size(), 1u);
    EXPECT_TRUE(artifacts[0].had_hello_retry_request);
    EXPECT_TRUE(artifacts[0].hrr_dropped_pqc);
    ASSERT_TRUE(artifacts[0].server_hello.has_value());
    EXPECT_EQ(artifacts[0].server_hello->downgrade_sentinel, "TLS12");
}

TEST(TlsParserTest, ReadsOfflinePcapFile) {
    auto ch = build_client_hello_record("pcap.example.org", 0x0202, 1568);
    auto pkt = make_eth_ipv4_tcp(0x0A000001, 44444, 0x08080808, 443, 100, 0x18, ch);

    const std::string tmp_pcap = "test_offline_pqc.pcap";
    {
        std::ofstream ofs(tmp_pcap, std::ios::binary);
        // Little-endian microsecond PCAP global header (24B)
        const uint32_t magic = 0xa1b2c3d4u;
        const uint16_t maj = 2, min = 4;
        const int32_t tz = 0;
        const uint32_t sig = 0, snap = 65535, link = 1;
        ofs.write(reinterpret_cast<const char*>(&magic), 4);
        ofs.write(reinterpret_cast<const char*>(&maj), 2);
        ofs.write(reinterpret_cast<const char*>(&min), 2);
        ofs.write(reinterpret_cast<const char*>(&tz), 4);
        ofs.write(reinterpret_cast<const char*>(&sig), 4);
        ofs.write(reinterpret_cast<const char*>(&snap), 4);
        ofs.write(reinterpret_cast<const char*>(&link), 4);

        const uint32_t ts_sec = 1700000000u, ts_usec = 123u;
        const uint32_t len = static_cast<uint32_t>(pkt.size());
        ofs.write(reinterpret_cast<const char*>(&ts_sec), 4);
        ofs.write(reinterpret_cast<const char*>(&ts_usec), 4);
        ofs.write(reinterpret_cast<const char*>(&len), 4);
        ofs.write(reinterpret_cast<const char*>(&len), 4);
        ofs.write(reinterpret_cast<const char*>(pkt.data()), static_cast<std::streamsize>(pkt.size()));
    }

    size_t seen = 0;
    std::string err;
    EXPECT_TRUE(pqc::edge::read_offline_pcap(
        tmp_pcap, [&](const pqc::edge::PacketView&) { ++seen; }, err));
    EXPECT_EQ(seen, 1u);
    std::remove(tmp_pcap.c_str());
}

TEST(TlsParserTest, HandlesTcpSequenceWraparoundOutOfOrder) {
    auto ch = build_client_hello_record("wrap.example.com", 0x11EC, 1216);
    auto sh = build_server_hello_record(pqc::kTlsVersion13, pqc::kCipherAes256GcmSha384, 0x11EC, 1120);

    std::vector<pqc::HandshakeArtifact> artifacts;
    pqc::edge::TcpReassembler reasm([&](pqc::HandshakeArtifact&& art) {
        artifacts.push_back(std::move(art));
    });

    const uint32_t cli_ip = 0x0A000008;
    const uint32_t srv_ip = 0x5DB8D822;
    const uint32_t seq_base = 0xFFFFFFE0u;  // Forces 32-bit wrap across segment 0 -> segment 1
    const size_t split1 = 500;
    const size_t split2 = 1000;

    auto seg0 = make_eth_ipv4_tcp(cli_ip, 52001, srv_ip, 8443, seq_base, 0x18,
                                  {ch.begin(), ch.begin() + static_cast<ptrdiff_t>(split1)});
    auto seg1 = make_eth_ipv4_tcp(cli_ip, 52001, srv_ip, 8443,
                                  static_cast<uint32_t>(seq_base + split1), 0x18,
                                  {ch.begin() + static_cast<ptrdiff_t>(split1), ch.begin() + static_cast<ptrdiff_t>(split2)});
    auto seg2 = make_eth_ipv4_tcp(cli_ip, 52001, srv_ip, 8443,
                                  static_cast<uint32_t>(seq_base + split2), 0x18,
                                  {ch.begin() + static_cast<ptrdiff_t>(split2), ch.end()});
    auto sh_pkt = make_eth_ipv4_tcp(srv_ip, 8443, cli_ip, 52001, 0xFFFFFFF0u, 0x18, sh);

    reasm.ingest_packet({1000, 1, seg0});
    reasm.ingest_packet({2000, 1, seg2});  // Across 0xFFFFFFFF wrap boundary
    reasm.ingest_packet({3000, 1, seg1});
    reasm.ingest_packet({4000, 1, sh_pkt});

    ASSERT_EQ(artifacts.size(), 1u);
    EXPECT_EQ(artifacts[0].client_hello.sni, "wrap.example.com");
    EXPECT_EQ(artifacts[0].dst_port, 8443);
    ASSERT_TRUE(artifacts[0].server_hello.has_value());
    EXPECT_EQ(*artifacts[0].server_hello->selected_group, 0x11ECu);
}

TEST(TlsParserTest, DecodesLinuxSll2AndMidStreamNon443Initiator) {
    auto ch = build_client_hello_record("sll2.example.net", 0x11EC, 1216);
    auto sh = build_server_hello_record(pqc::kTlsVersion13, pqc::kCipherAes128GcmSha256, 0x11EC, 1120);

    std::vector<pqc::HandshakeArtifact> artifacts;
    pqc::edge::TcpReassembler reasm([&](pqc::HandshakeArtifact&& art) {
        artifacts.push_back(std::move(art));
    });

    auto wrap_sll2 = [](const std::vector<uint8_t>& eth_frame) {
        std::vector<uint8_t> out(20, 0x00);
        out[0] = 0x08;  // DLT_LINUX_SLL2 EtherType IPv4 at bytes [0..1]
        out[1] = 0x00;
        out.insert(out.end(), eth_frame.begin() + 14, eth_frame.end());
        return out;
    };

    const uint32_t cli_ip = 0xC0A8010A;
    const uint32_t srv_ip = 0x01010102;
    auto sll2_ch = wrap_sll2(make_eth_ipv4_tcp(cli_ip, 45678, srv_ip, 9443, 100, 0x18, ch));
    auto sll2_sh = wrap_sll2(make_eth_ipv4_tcp(srv_ip, 9443, cli_ip, 45678, 200, 0x18, sh));

    // Deliver ServerHello on port 9443 before ClientHello to confirm handshake-type initiator detection
    reasm.ingest_packet({5000, 276, sll2_sh});
    reasm.ingest_packet({6000, 276, sll2_ch});

    ASSERT_EQ(artifacts.size(), 1u);
    EXPECT_EQ(artifacts[0].src_port, 45678);
    EXPECT_EQ(artifacts[0].dst_port, 9443);
    EXPECT_EQ(artifacts[0].client_hello.sni, "sll2.example.net");
}

TEST(TlsParserTest, ExtractsDerSubjectCommonNameAndHighArc2Oids) {
    // 2.16.840.1.101.3.4.3.19 (ML-DSA-87)
    const std::vector<uint8_t> mldsa87_oid{0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13};
    // 2.48.1 -> X.690 first_sub = 40*2 + 48 = 128 (0x81, 0x00), then 0x01
    const std::vector<uint8_t> high_arc_oid{0x81, 0x00, 0x01};
    // 2.5.4.3 (CommonName)
    const std::vector<uint8_t> cn_oid{0x55, 0x04, 0x03};

    auto cn_attr = der_tlv(0x30, concat_vecs({der_tlv(0x06, cn_oid), der_tlv(0x0C, {'p','q','c','.','i','n','t','e','r','n','a','l'})}));
    auto subject_seq = der_tlv(0x30, der_tlv(0x31, cn_attr));
    auto spki = der_tlv(0x30, concat_vecs({
        der_tlv(0x30, der_tlv(0x06, high_arc_oid)),
        der_tlv(0x03, {0x00, 0xAA, 0xBB, 0xCC}),
    }));

    auto tbs = der_tlv(0x30, concat_vecs({
        der_tlv(0xA0, der_tlv(0x02, {0x02})),
        der_tlv(0x02, {0x01}),
        der_tlv(0x30, der_tlv(0x06, mldsa87_oid)),
        subject_seq,
        der_tlv(0x30, {}),
        subject_seq,
        spki,
    }));
    auto cert = der_tlv(0x30, concat_vecs({
        tbs,
        der_tlv(0x30, der_tlv(0x06, mldsa87_oid)),
        der_tlv(0x03, {0x00, 0x11, 0x22, 0x33}),
    }));

    auto parsed = pqc::edge::parse_der_certificate_chain({cert}, "TLS12_CLEARTEXT");
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->subject_cn, "pqc.internal");
    EXPECT_EQ(parsed->leaf_sig_oid, "2.16.840.1.101.3.4.3.19");
    EXPECT_EQ(parsed->leaf_spki_oid, "2.48.1");
}

TEST(TlsParserTest, SanitizesNonUtf8SniAndDecodesLegacyT61AndBmpStringCommonNames) {
    // Non-UTF-8 SNI raw bytes must never throw nlohmann::json::type_error.316
    auto ch = build_client_hello_record(std::string("\xFF\xFE\x80.bad.local", 13), 0x11EC, 1216);
    auto stream_res = pqc::edge::parse_tls_stream(ch);
    ASSERT_EQ(stream_res.messages.size(), 1u);
    ASSERT_TRUE(stream_res.messages[0].client_hello.has_value());
    const std::string ch_json = pqc::safe_json_dump(nlohmann::json(*stream_res.messages[0].client_hello));
    EXPECT_FALSE(ch_json.empty());

    const std::vector<uint8_t> mldsa87_oid{0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13};
    const std::vector<uint8_t> cn_oid{0x55, 0x04, 0x03};

    // 1. T61String (0x14) with ISO-8859-1 byte 0xFC ('u' with umlaut)
    {
        auto cn_attr = der_tlv(0x30, concat_vecs({der_tlv(0x06, cn_oid), der_tlv(0x14, {'m', 0xFC, 'l', 'l'})}));
        auto subject_seq = der_tlv(0x30, der_tlv(0x31, cn_attr));
        auto spki = der_tlv(0x30, concat_vecs({der_tlv(0x30, der_tlv(0x06, mldsa87_oid)), der_tlv(0x03, {0x00, 0x01})}));
        auto tbs = der_tlv(0x30, concat_vecs({der_tlv(0x02, {0x01}), der_tlv(0x30, der_tlv(0x06, mldsa87_oid)),
                                              subject_seq, der_tlv(0x30, {}), subject_seq, spki}));
        auto cert = der_tlv(0x30, concat_vecs({tbs, der_tlv(0x30, der_tlv(0x06, mldsa87_oid)), der_tlv(0x03, {0x00, 0x02})}));
        auto parsed = pqc::edge::parse_der_certificate_chain({cert}, "TLS12_CLEARTEXT");
        ASSERT_TRUE(parsed.has_value());
        EXPECT_EQ(parsed->subject_cn, "m\xC3\xBCll");
        EXPECT_NO_THROW((void)nlohmann::json(*parsed).dump());
    }

    // 2. BMPString (0x1E) UTF-16BE "PQ"
    {
        auto cn_attr = der_tlv(0x30, concat_vecs({der_tlv(0x06, cn_oid), der_tlv(0x1E, {0x00, 'P', 0x00, 'Q'})}));
        auto subject_seq = der_tlv(0x30, der_tlv(0x31, cn_attr));
        auto spki = der_tlv(0x30, concat_vecs({der_tlv(0x30, der_tlv(0x06, mldsa87_oid)), der_tlv(0x03, {0x00, 0x01})}));
        auto tbs = der_tlv(0x30, concat_vecs({der_tlv(0x02, {0x01}), der_tlv(0x30, der_tlv(0x06, mldsa87_oid)),
                                              subject_seq, der_tlv(0x30, {}), subject_seq, spki}));
        auto cert = der_tlv(0x30, concat_vecs({tbs, der_tlv(0x30, der_tlv(0x06, mldsa87_oid)), der_tlv(0x03, {0x00, 0x02})}));
        auto parsed = pqc::edge::parse_der_certificate_chain({cert}, "TLS12_CLEARTEXT");
        ASSERT_TRUE(parsed.has_value());
        EXPECT_EQ(parsed->subject_cn, "PQ");
        EXPECT_NO_THROW((void)nlohmann::json(*parsed).dump());
    }
}

TEST(TlsParserTest, HandlesMidstreamOooAckFirstLateHrrRetryAndIpv4Fragmentation) {
    // 1. Mid-stream OOO ClientHello (seg 2 arrives before seg 1 without SYN) + Ack-first on port 8443
    {
        auto ch = build_client_hello_record("mid-ooo.example", 0x11EC, 1216);
        auto sh = build_server_hello_record(pqc::kTlsVersion13, pqc::kCipherAes256GcmSha384, 0x11EC, 1120);
        const size_t split = 40;
        std::vector<uint8_t> ch1(ch.begin(), ch.begin() + static_cast<ptrdiff_t>(split));
        std::vector<uint8_t> ch2(ch.begin() + static_cast<ptrdiff_t>(split), ch.end());

        std::vector<pqc::HandshakeArtifact> out;
        pqc::edge::TcpReassembler reasm([&](pqc::HandshakeArtifact&& a) { out.push_back(std::move(a)); });

        const uint32_t cli_ip = 0x0A000001;
        const uint32_t srv_ip = 0x0A000002;
        // Server bare ACK first on non-443 port 8443
        reasm.ingest_packet({1000, 1, make_eth_ipv4_tcp(srv_ip, 8443, cli_ip, 50100, 9000, 0x10, {})});
        // Segment 2 of ClientHello arrives BEFORE Segment 1 (no SYN)
        reasm.ingest_packet({2000, 1, make_eth_ipv4_tcp(cli_ip, 50100, srv_ip, 8443, 1000 + static_cast<uint32_t>(split), 0x18, ch2)});
        reasm.ingest_packet({3000, 1, make_eth_ipv4_tcp(cli_ip, 50100, srv_ip, 8443, 1000, 0x18, ch1)});
        // Fragmented IPv4 frame (MF=1) must be ignored rather than corrupting ServerHello stream
        auto bad_frag = make_eth_ipv4_tcp(srv_ip, 8443, cli_ip, 50100, 9000, 0x18, std::vector<uint8_t>(20, 0x99));
        bad_frag[20] = 0x20;
        reasm.ingest_packet({3500, 1, bad_frag});
        // Real ServerHello arrives
        reasm.ingest_packet({4000, 1, make_eth_ipv4_tcp(srv_ip, 8443, cli_ip, 50100, 9000, 0x18, sh)});

        ASSERT_EQ(out.size(), 1u);
        EXPECT_EQ(out[0].src_port, 50100);
        EXPECT_EQ(out[0].dst_port, 8443);
        EXPECT_EQ(out[0].client_hello.sni, "mid-ooo.example");
        ASSERT_TRUE(out[0].server_hello.has_value());
        EXPECT_EQ(out[0].server_hello->selected_group, 0x11EC);
    }

    // 2. Late ClientHello arriving after HRR still detects hrr_dropped_pqc, and RST->classical retry sets pqc_retry_fallback
    {
        auto ch_pqc = build_client_hello_record("hrr-late.example", 0x11EC, 1216);
        auto hrr = build_server_hello_record(pqc::kTlsVersion13, pqc::kCipherAes256GcmSha384, 0x001D, 0, true);
        auto ch_cls = build_client_hello_record("retry.example", 0x001D, 32);
        auto sh_cls = build_server_hello_record(pqc::kTlsVersion13, pqc::kCipherAes128GcmSha256, 0x001D, 32);

        std::vector<pqc::HandshakeArtifact> out;
        pqc::edge::TcpReassembler reasm([&](pqc::HandshakeArtifact&& a) { out.push_back(std::move(a)); }, 2, 15000000ULL);

        const uint32_t cli = 0xC0A8010A;
        const uint32_t srv = 0xC6336401;
        // HRR delivered before ClientHello
        reasm.ingest_packet({10000, 1, make_eth_ipv4_tcp(srv, 443, cli, 41000, 200, 0x18, hrr)});
        reasm.ingest_packet({11000, 1, make_eth_ipv4_tcp(cli, 41000, srv, 443, 100, 0x18, ch_pqc)});
        reasm.flush_all();
        ASSERT_EQ(out.size(), 1u);
        EXPECT_TRUE(out[0].had_hello_retry_request);
        EXPECT_TRUE(out[0].hrr_dropped_pqc);
        out.clear();

        // Cross-flow: PQC attempt RST, followed 1s later by classical-only attempt to same server:443
        reasm.ingest_packet({1000000ULL, 1, make_eth_ipv4_tcp(cli, 42000, srv, 443, 1, 0x18, ch_pqc)});
        reasm.ingest_packet({1010000ULL, 1, make_eth_ipv4_tcp(srv, 443, cli, 42000, 1, 0x04, {})});
        reasm.ingest_packet({2000000ULL, 1, make_eth_ipv4_tcp(cli, 42001, srv, 443, 1, 0x18, ch_cls)});
        reasm.ingest_packet({2010000ULL, 1, make_eth_ipv4_tcp(srv, 443, cli, 42001, 1, 0x18, sh_cls)});
        ASSERT_EQ(out.size(), 2u);
        EXPECT_FALSE(out[0].pqc_retry_fallback);
        EXPECT_TRUE(out[1].pqc_retry_fallback);
        out.clear();

        // Bounded LRU flow eviction (max_flows = 2): 3 concurrent un-emitted flows evict oldest instead of dropping newest
        reasm.ingest_packet({3000000ULL, 1, make_eth_ipv4_tcp(cli, 50001, srv, 443, 1, 0x18, ch_pqc)});
        reasm.ingest_packet({3001000ULL, 1, make_eth_ipv4_tcp(cli, 50002, srv, 443, 1, 0x18, ch_pqc)});
        reasm.ingest_packet({3002000ULL, 1, make_eth_ipv4_tcp(cli, 50003, srv, 443, 1, 0x18, ch_pqc)});
        reasm.flush_all();
        EXPECT_EQ(out.size(), 3u);
    }
}
