// sc-mww - change policy: who may write what, how much and when
// Copyright (C) 2026 Sentricore Limited. Apache License 2.0 (see COPYING).
#pragma once
#include <cstdint>
#include <istream>
#include <map>
#include <string>
#include <tuple>
#include <vector>
#include "modbus.hpp"

namespace mww {

struct Plc { std::string name, ip; uint16_t port = 502; };

struct Rule {
    std::string writer, plc;
    int unit = -1;                       // -1 = any
    Table table = Table::Holding;
    uint16_t first = 0, last = 0;
    bool has_range = false, has_step = false, has_window = false;
    uint16_t lo = 0, hi = 0, step = 0;
    unsigned days = 0;                   // bit 0 = Sunday
    int from = 0, to = 0;                // minutes after midnight
    int line = 0;
};

enum class Verdict { Ok, UnknownPlc, UnknownWriter, Register, Range, Step, Window };

struct Decision {
    Verdict verdict = Verdict::Ok;
    const Rule* rule = nullptr;          // the closest rule that failed
    bool step_unknown = false;           // allowed, but there was no earlier value to compare
};

class Policy {
public:
    bool load(std::istream& in, std::string& err);
    const Plc* plc(const std::string& ip, uint16_t port) const;
    bool listed(const std::string& ip) const;             // is this address a plc?
    std::string writer(const std::string& ip) const;      // empty if not listed
    std::string label(const std::string& plc, Table t, uint16_t addr) const;
    bool modbus_port(uint16_t port) const;
    Decision check(const std::string& src, const std::string& dst, uint16_t port, uint8_t unit, Table t,
                   uint16_t addr, bool value_known, uint16_t value, bool old_known, uint16_t old, double ts) const;
    int burst_count = 20;
    double burst_window = 10;
    double quiet = 60;
    size_t rules() const { return rules_.size(); }
private:
    bool in_window(const Rule& r, double ts) const;
    bool utc_ = false;
    std::vector<Plc> plcs_;
    std::map<std::string, std::string> writers_;          // ip -> name
    std::vector<Rule> rules_;
    std::map<std::tuple<std::string, Table, uint16_t>, std::string> labels_;
};

}  // namespace mww
