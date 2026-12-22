// sc-mww - pcap input, packet decoding and TCP reassembly
// Copyright (C) 2026 Sentricore Limited. Apache License 2.0 (see COPYING).
#include "net.hpp"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <iterator>

namespace mww {

namespace {
constexpr uint32_t kMaxPacket = 262144;
constexpr size_t kMaxEarlySegments = 64;
constexpr size_t kMaxEarlyBytes = 65536;
constexpr size_t kMaxDatagrams = 256;
}

uint32_t PcapReader::fix(uint32_t v) const {
    if (!swap_) return v;
    return (v >> 24) | ((v >> 8) & 0xFF00u) | ((v << 8) & 0xFF0000u) | (v << 24);
}

bool PcapReader::open(std::string& err) {
    uint32_t h[6];
    if (!in_.read(reinterpret_cast<char*>(h), sizeof h)) { err = "input is too short to be a pcap file"; return false; }
    switch (h[0]) {
        case 0xa1b2c3d4u: break;
        case 0xd4c3b2a1u: swap_ = true; break;
        case 0xa1b23c4du: nano_ = true; break;
        case 0x4d3cb2a1u: swap_ = nano_ = true; break;
        case 0x0a0d0d0au: err = "this is a pcapng file; save it as pcap first"; return false;
        default: err = "not a pcap file"; return false;
    }
    link_ = fix(h[5]) & 0xFFFFu;
    if (link_ != 1 && link_ != 101 && link_ != 113 && link_ != 276) {
        err = "unsupported link type " + std::to_string(link_);
        return false;
    }
    return true;
}

int PcapReader::next(double& ts, std::vector<uint8_t>& pkt, std::string& err) {
    uint32_t h[4];
    in_.read(reinterpret_cast<char*>(h), sizeof h);
    if (in_.gcount() == 0) return 0;
    if (in_.gcount() != sizeof h) { err = "file ends inside a packet header"; return -1; }
    const uint32_t len = fix(h[2]);
    if (len > kMaxPacket) { err = "packet length is not believable; the file is damaged"; return -1; }
    ts = fix(h[0]) + fix(h[1]) / (nano_ ? 1e9 : 1e6);
    pkt.resize(len);
    if (len && !in_.read(reinterpret_cast<char*>(pkt.data()), len)) { err = "file ends inside a packet"; return -1; }
    return 1;
}

namespace {

std::string ip4(const uint8_t* p) {
    char s[16];
    std::snprintf(s, sizeof s, "%u.%u.%u.%u", p[0], p[1], p[2], p[3]);
    return s;
}

std::string ip6(const uint8_t* p) {
    std::string s;
    char g[6];
    for (int i = 0; i < 16; i += 2) {
        std::snprintf(g, sizeof g, i ? ":%x" : "%x", (p[i] << 8) | p[i + 1]);
        s += g;
    }
    return s;
}

}  // namespace

Decode decode_packet(uint32_t link, Reader r, Segment& s, Fragment& f) {
    uint16_t type = 0;
    if (link == 1) {
        if (!r.skip(12) || !r.u16(type)) return Decode::Broken;
        for (int i = 0; i < 3 && (type == 0x8100 || type == 0x88a8); ++i)
            if (!r.skip(2) || !r.u16(type)) return Decode::Broken;
    } else if (link == 113) {
        if (!r.skip(14) || !r.u16(type)) return Decode::Broken;
    } else if (link == 276) {
        if (!r.u16(type) || !r.skip(18)) return Decode::Broken;
    } else {
        if (r.left() < 1) return Decode::Broken;
        type = (r.data()[0] >> 4) == 6 ? 0x86dd : 0x0800;
    }

    if (type == 0x0800) {
        if (r.left() < 20) return Decode::Broken;
        const uint8_t* p = r.data();
        const size_t ihl = (p[0] & 15u) * 4u, total = (p[2] << 8) | p[3];
        if ((p[0] >> 4) != 4 || ihl < 20) return Decode::Broken;
        if (p[9] != 6) return Decode::NotTcp;
        s.src = ip4(p + 12);
        s.dst = ip4(p + 16);
        const unsigned part = (p[6] << 8) | p[7];
        f.id = static_cast<uint16_t>((p[4] << 8) | p[5]);
        f.offset = (part & 0x1FFFu) * 8u;
        f.more = part & 0x2000u;
        if (total) {                      // 0 means segmentation offload: use the captured length
            if (total < ihl) return Decode::Broken;
            r.trim(total);
        }
        if (!r.skip(ihl)) return Decode::Broken;
        if (part & 0x3FFFu) {
            s.payload = r;
            return Decode::Fragment;
        }
    } else if (type == 0x86dd) {
        if (r.left() < 40) return Decode::Broken;
        const uint8_t* p = r.data();
        if ((p[0] >> 4) != 6) return Decode::Broken;
        uint8_t kind = p[6];
        const size_t len = (p[4] << 8) | p[5];
        s.src = ip6(p + 8);
        s.dst = ip6(p + 24);
        if (!r.skip(40)) return Decode::Broken;
        if (len) r.trim(len);
        for (int i = 0; i < 8 && (kind == 0 || kind == 43 || kind == 60); ++i) {   // extension headers
            if (r.left() < 8) return Decode::Broken;
            kind = r.data()[0];
            if (!r.skip((r.data()[1] + 1u) * 8u)) return Decode::Broken;
        }
        if (kind == 44) return Decode::Fragment;
        if (kind != 6) return Decode::NotTcp;
    } else {
        return Decode::NotTcp;
    }
    return decode_tcp(r, s);
}

Decode decode_tcp(Reader r, Segment& s) {
    if (r.left() < 20) return Decode::Broken;
    const uint8_t* t = r.data();
    const size_t off = (t[12] >> 4) * 4u;
    s.syn = t[13] & 2;
    s.rst = t[13] & 4;
    if (!r.u16(s.sport) || !r.u16(s.dport) || !r.u32(s.seq)) return Decode::Broken;
    if (off < 20 || !r.skip(off - 8)) return Decode::Broken;
    s.payload = r;
    return Decode::Tcp;
}

Defrag::Result Defrag::add(const Segment& s, const Fragment& f, double ts, std::vector<uint8_t>& whole) {
    const Key key{s.src, s.dst, f.id};
    const size_t n = s.payload.left(), end = f.offset + n;
    if (!n || end > 65535 || (f.more && n % 8) || (parts_.size() >= kMaxDatagrams && !parts_.count(key))) return Result::Failed;
    Parts& p = parts_[key];
    if (p.piece.empty()) p.ts = ts;
    const auto next = p.piece.lower_bound(f.offset);
    if (next != p.piece.end() && next->first == f.offset && next->second.size() == n &&
        std::memcmp(next->second.data(), s.payload.data(), n) == 0)
        return Result::Waiting;                       // the same piece again
    const bool overlap = (next != p.piece.end() && next->first < end) ||
                         (next != p.piece.begin() && std::prev(next)->first + std::prev(next)->second.size() > f.offset);
    if (overlap || (p.total && (end > p.total || !f.more))) { parts_.erase(key); return Result::Failed; }
    if (!f.more) p.total = end;
    p.piece[f.offset].assign(s.payload.data(), s.payload.data() + n);
    p.have += n;
    if (p.total && p.have > p.total) { parts_.erase(key); return Result::Failed; }
    if (!p.total || p.have < p.total) return Result::Waiting;
    whole.clear();
    for (const auto& x : p.piece) whole.insert(whole.end(), x.second.begin(), x.second.end());
    parts_.erase(key);
    return Result::Complete;
}

std::vector<std::pair<std::string, std::string>> Defrag::expire(double before) {
    std::vector<std::pair<std::string, std::string>> out;
    for (auto it = parts_.begin(); it != parts_.end();) {
        if (it->second.ts > before) { ++it; continue; }
        out.emplace_back(std::get<0>(it->first), std::get<1>(it->first));
        it = parts_.erase(it);
    }
    return out;
}

void Stream::syn(uint32_t seq) {
    *this = Stream();
    started_ = true;
    next_ = (1ull << 32) + static_cast<uint32_t>(seq + 1);
}

void Stream::take(uint64_t at, const uint8_t* p, size_t n) {
    if (at + n <= next_) return;                      // already seen
    const size_t old = at < next_ ? static_cast<size_t>(next_ - at) : 0;
    buf.insert(buf.end(), p + old, p + n);
    next_ = at + n;
}

void Stream::drain() {
    while (!early_.empty() && early_.begin()->first <= next_) {
        auto it = early_.begin();
        take(it->first, it->second.data(), it->second.size());
        held_ -= it->second.size();
        early_.erase(it);
    }
}

bool Stream::add(uint32_t seq, Reader d) {
    if (!d.left()) return false;
    if (!started_) {                                  // joined a connection that was already open
        started_ = true;
        next_ = (1ull << 32) + seq;
    }
    const auto delta = static_cast<int32_t>(seq - static_cast<uint32_t>(next_));
    const uint64_t at = next_ + static_cast<int64_t>(delta);
    if (at <= next_) {
        take(at, d.data(), d.left());
        drain();
        return false;
    }
    auto& slot = early_[at];
    if (slot.size() < d.left()) {
        held_ += d.left() - slot.size();
        slot.assign(d.data(), d.data() + d.left());
    }
    if (early_.size() <= kMaxEarlySegments && held_ <= kMaxEarlyBytes) return false;
    jump();
    return true;
}

void Stream::jump() {
    if (early_.empty()) return;
    buf.clear();
    next_ = early_.begin()->first;
    drain();
}

}  // namespace mww
