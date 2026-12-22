// sc-mww - follows Modbus conversations, applies the policy, raises alerts
// Copyright (C) 2026 Sentricore Limited. Apache License 2.0 (see COPYING).
#pragma once
#include <deque>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <tuple>
#include <vector>
#include "net.hpp"
#include "policy.hpp"

namespace mww {

struct Change {
    Table table; uint16_t addr; std::string label;
    bool old_known; uint16_t old; bool value_known; uint16_t value;
};

struct Alert {
    std::string id, severity, src, src_name, dst, dst_name, func, what, why, check;
    double ts = 0;
    int unit = -1;
    std::vector<Change> changes;
    unsigned long repeats = 0;           // identical alerts held back since the last one shown
};

struct Stats {
    unsigned long packets = 0, tcp = 0, fragments = 0, broken = 0, requests = 0, writes = 0, malformed = 0,
                  gaps = 0, step_unknown = 0, alerts = 0, held_back = 0;
};

class Engine {
public:
    using Sink = std::function<void(const Alert&)>;
    Engine(const Policy& p, Sink s) : policy_(p), sink_(std::move(s)) {}
    void packet(uint32_t linktype, double ts, const std::vector<uint8_t>& pkt);
    void finish();
    const Stats& stats() const { return st_; }
private:
    using FlowKey = std::tuple<std::string, uint16_t, std::string, uint16_t>;
    struct Pending { Request req; double ts; bool alerted; };
    struct Flow {
        FlowKey key;
        std::string cip, sip;
        uint16_t sport = 0;
        Stream to_plc, from_plc;
        std::map<uint16_t, Pending> pending;
        std::map<uint16_t, std::vector<uint8_t>> from_reply;   // writes already checked from the reply
        double seen = 0;
        double wait_plc = -1, wait_client = -1;
    };
    struct Burst { std::deque<double> times; bool on = false; double start = 0, last = 0; unsigned long count = 0; };
    using ValueKey = std::tuple<std::string, uint16_t, uint8_t, Table, uint16_t>;

    void feed(Flow& f, bool to_plc, uint32_t seq, Reader data);
    void messages(Flow& f, bool to_plc);
    void request(Flow& f, uint16_t tx, uint8_t unit, Reader pdu, bool from_reply = false);
    void check_writes(Flow& f, const Request& q, bool from_reply, bool& alerted);
    void reply(Flow& f, uint16_t tx, uint8_t unit, Reader pdu);
    void burst(const Flow& f);
    void end_bursts(bool all);
    void gap(Flow& f);
    void fragment(const std::string& src, const std::string& dst);
    void sweep();
    void evict();
    Alert make(const Flow& f, const char* id, const char* sev) const;
    void report_held(bool all);
    void raise(Alert a, const std::string& same);

    const Policy& policy_;
    Sink sink_;
    Stats st_;
    double now_ = 0, last_sweep_ = 0, last_idle_ = 0;
    Defrag defrag_;
    std::set<FlowKey> waiting_;          // connections with a missing packet
    std::map<FlowKey, Flow> flows_;
    std::map<ValueKey, uint16_t> values_;
    std::map<std::pair<std::string, std::string>, Burst> bursts_;
    struct Shown { double ts; unsigned long held; Alert last; };
    std::map<std::string, Shown> shown_;
};

}  // namespace mww
