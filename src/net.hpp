// sc-mww - pcap input, packet decoding and TCP reassembly
// Copyright (C) 2026 Sentricore Limited. Apache License 2.0 (see COPYING).
#pragma once
#include <cstdint>
#include <istream>
#include <map>
#include <string>
#include <tuple>
#include <utility>
#include <vector>
#include "modbus.hpp"

namespace mww {

class PcapReader {
public:
    explicit PcapReader(std::istream& in) : in_(in) {}
    bool open(std::string& err);
    // 1 = packet, 0 = clean end of file, -1 = broken file (err is set)
    int next(double& ts, std::vector<uint8_t>& pkt, std::string& err);
    uint32_t linktype() const { return link_; }
private:
    uint32_t fix(uint32_t v) const;
    std::istream& in_;
    bool swap_ = false, nano_ = false;
    uint32_t link_ = 0;
};

struct Segment {
    std::string src, dst;
    uint16_t sport = 0, dport = 0;
    uint32_t seq = 0;
    bool syn = false, rst = false;
    Reader payload{nullptr, 0};
};

struct Fragment { uint16_t id = 0; size_t offset = 0; bool more = false; };

enum class Decode { Tcp, NotTcp, Fragment, Broken };
// For Decode::Fragment, frag is filled for IPv4 and out.payload holds the piece (empty for IPv6).
Decode decode_packet(uint32_t linktype, Reader pkt, Segment& out, Fragment& frag);
Decode decode_tcp(Reader r, Segment& out);

// Puts IPv4 fragments back together. Overlapping or incomplete packets are given up and reported.
class Defrag {
public:
    enum class Result { Waiting, Complete, Failed };
    Result add(const Segment& s, const Fragment& f, double ts, std::vector<uint8_t>& whole);
    std::vector<std::pair<std::string, std::string>> expire(double before);   // (src, dst) given up
private:
    using Key = std::tuple<std::string, std::string, uint16_t>;
    struct Parts { std::map<size_t, std::vector<uint8_t>> piece; size_t total = 0, have = 0; double ts = 0; };
    std::map<Key, Parts> parts_;
};

// One direction of a TCP connection. Puts bytes in order; memory use is limited.
class Stream {
public:
    void syn(uint32_t seq);
    // Returns true if bytes were lost and the stream had to jump ahead.
    bool add(uint32_t seq, Reader data);
    bool waiting() const { return !early_.empty(); }
    void jump();            // give up on the missing bytes and continue after them
    std::vector<uint8_t> buf;
private:
    void take(uint64_t at, const uint8_t* p, size_t n);
    void drain();
    bool started_ = false;
    uint64_t next_ = 0;
    size_t held_ = 0;
    std::map<uint64_t, std::vector<uint8_t>> early_;
};

}  // namespace mww
