// sc-mww - change policy: who may write what, how much and when
// Copyright (C) 2026 Sentricore Limited. Apache License 2.0 (see COPYING).
#include "policy.hpp"
#include <cmath>
#include <ctime>
#include <sstream>
#include <stdexcept>

namespace mww {

namespace {

long number(const std::string& s, long lo, long hi) {
    if (s.empty() || s.size() > 6 || s.find_first_not_of("0123456789") != std::string::npos)
        throw std::runtime_error("'" + s + "' is not a whole number");
    const long v = std::stol(s);
    if (v < lo || v > hi)
        throw std::runtime_error("'" + s + "' must be from " + std::to_string(lo) + " to " + std::to_string(hi));
    return v;
}

std::pair<uint16_t, uint16_t> span(const std::string& s) {
    const auto dash = s.find('-');
    const long a = number(s.substr(0, dash), 0, 65535);
    const long b = dash == std::string::npos ? a : number(s.substr(dash + 1), 0, 65535);
    if (b < a) throw std::runtime_error("'" + s + "' runs backwards");
    return {static_cast<uint16_t>(a), static_cast<uint16_t>(b)};
}

void check_ip(const std::string& s) {
    if (s.find(':') != std::string::npos) return;         // IPv6: compared as written in the alerts
    std::istringstream in(s);
    std::string part;
    int n = 0;
    while (std::getline(in, part, '.')) {
        number(part, 0, 255);
        if (part.size() > 1 && part[0] == '0') throw std::runtime_error("'" + s + "' is not a valid address");
        ++n;
    }
    if (n != 4 || s.back() == '.') throw std::runtime_error("'" + s + "' is not a valid address");
}

Table table(const std::string& s) {
    if (s == "hr") return Table::Holding;
    if (s == "coil") return Table::Coil;
    throw std::runtime_error("expected 'hr' or 'coil', found '" + s + "'");
}

int day(const std::string& s) {
    static const char* names[] = {"sun", "mon", "tue", "wed", "thu", "fri", "sat"};
    for (int i = 0; i < 7; ++i) if (s == names[i]) return i;
    throw std::runtime_error("'" + s + "' is not a day (use mon, tue, ...)");
}

unsigned days(const std::string& s) {
    if (s == "daily") return 127u;
    const auto dash = s.find('-');
    int a = day(s.substr(0, dash));
    const int b = dash == std::string::npos ? a : day(s.substr(dash + 1));
    unsigned m = 1u << a;
    while (a != b) { a = (a + 1) % 7; m |= 1u << a; }
    return m;
}

int minutes(const std::string& s) {
    if (s.size() != 5 || s[2] != ':') throw std::runtime_error("'" + s + "' is not a time (use HH:MM)");
    const int m = static_cast<int>(number(s.substr(0, 2), 0, 24) * 60 + number(s.substr(3), 0, 59));
    if (m > 1440) throw std::runtime_error("'" + s + "' is after 24:00");
    return m;
}

}  // namespace

bool Policy::load(std::istream& in, std::string& err) {
    std::string raw;
    int n = 0;
    try {
        while (std::getline(in, raw)) {
            ++n;
            raw = raw.substr(0, raw.find('#'));
            std::istringstream l(raw);
            std::vector<std::string> w;
            for (std::string x; l >> x;) w.push_back(x);
            if (w.empty()) continue;
            size_t i = 0;
            auto arg = [&]() -> const std::string& {
                if (++i >= w.size()) throw std::runtime_error("something is missing after '" + w[i - 1] + "'");
                return w[i];
            };
            auto known_plc = [&](const std::string& name) {
                for (const auto& p : plcs_) if (p.name == name) return;
                throw std::runtime_error("no plc named '" + name + "' above this line");
            };
            if (w[0] == "plc") {
                Plc p;
                p.name = arg(); p.ip = arg();
                check_ip(p.ip);
                if (i + 1 < w.size()) {
                    if (arg() != "port") throw std::runtime_error("expected 'port'");
                    p.port = static_cast<uint16_t>(number(arg(), 1, 65535));
                }
                for (const auto& o : plcs_)
                    if (o.name == p.name || (o.ip == p.ip && o.port == p.port))
                        throw std::runtime_error("this plc is already listed");
                plcs_.push_back(p);
            } else if (w[0] == "writer") {
                const std::string name = arg(), ip = arg();
                check_ip(ip);
                if (!writers_.emplace(ip, name).second) throw std::runtime_error("this writer address is already listed");
            } else if (w[0] == "name") {
                const std::string plc = arg();
                known_plc(plc);
                const Table t = table(arg());
                const auto a = static_cast<uint16_t>(number(arg(), 0, 65535));
                std::string text = arg();
                while (i + 1 < w.size()) text += " " + arg();
                labels_[{plc, t, a}] = text;
            } else if (w[0] == "allow") {
                Rule r;
                r.line = n;
                r.writer = arg(); r.plc = arg();
                known_plc(r.plc);
                bool found = false;
                for (const auto& x : writers_) found |= x.second == r.writer;
                if (!found) throw std::runtime_error("no writer named '" + r.writer + "' above this line");
                std::string x = arg();
                if (x == "unit") { r.unit = static_cast<int>(number(arg(), 0, 255)); x = arg(); }
                r.table = table(x);
                std::tie(r.first, r.last) = span(arg());
                while (i + 1 < w.size()) {
                    const std::string o = arg();
                    if (o == "range") { r.has_range = true; std::tie(r.lo, r.hi) = span(arg()); }
                    else if (o == "step") { r.has_step = true; r.step = static_cast<uint16_t>(number(arg(), 0, 65535)); }
                    else if (o == "window") {
                        r.has_window = true;
                        r.days = days(arg());
                        const std::string t = arg();
                        if (t.size() != 11 || t[5] != '-') throw std::runtime_error("expected HH:MM-HH:MM");
                        r.from = minutes(t.substr(0, 5)); r.to = minutes(t.substr(6));
                        if (r.from >= r.to) throw std::runtime_error("window must start before it ends (split it at midnight)");
                    } else throw std::runtime_error("unknown option '" + o + "'");
                }
                rules_.push_back(r);
            } else if (w[0] == "burst") {
                burst_count = static_cast<int>(number(arg(), 2, 100000));
                burst_window = static_cast<double>(number(arg(), 1, 3600));
            } else if (w[0] == "quiet") {
                quiet = static_cast<double>(number(arg(), 0, 86400));
            } else if (w[0] == "time") {
                const std::string z = arg();
                if (z != "utc" && z != "local") throw std::runtime_error("expected 'utc' or 'local'");
                utc_ = z == "utc";
            } else {
                throw std::runtime_error("unknown keyword '" + w[0] + "'");
            }
            if (i + 1 < w.size()) throw std::runtime_error("unexpected '" + w[i + 1] + "'");
        }
        n = 0;
        if (plcs_.empty()) throw std::runtime_error("no plc is listed");
    } catch (const std::exception& e) {
        err = (n ? "line " + std::to_string(n) + ": " : std::string()) + e.what();
        return false;
    }
    return true;
}

const Plc* Policy::plc(const std::string& ip, uint16_t port) const {
    for (const auto& p : plcs_) if (p.port == port && p.ip == ip) return &p;
    return nullptr;
}

bool Policy::listed(const std::string& ip) const {
    for (const auto& p : plcs_) if (p.ip == ip) return true;
    return false;
}

std::string Policy::writer(const std::string& ip) const {
    const auto it = writers_.find(ip);
    return it == writers_.end() ? std::string() : it->second;
}

std::string Policy::label(const std::string& plc, Table t, uint16_t a) const {
    const auto it = labels_.find({plc, t, a});
    return it == labels_.end() ? std::string() : it->second;
}

bool Policy::modbus_port(uint16_t port) const {
    if (port == 502) return true;
    for (const auto& p : plcs_) if (p.port == port) return true;
    return false;
}

bool Policy::in_window(const Rule& r, double ts) const {
    const auto t = static_cast<std::time_t>(std::floor(ts));
    const std::tm* tm = utc_ ? std::gmtime(&t) : std::localtime(&t);
    if (!tm) return false;
    const int m = tm->tm_hour * 60 + tm->tm_min;
    return (r.days >> tm->tm_wday & 1u) && m >= r.from && m < r.to;
}

Decision Policy::check(const std::string& src, const std::string& dst, uint16_t port, uint8_t unit, Table t,
                       uint16_t addr, bool value_known, uint16_t value, bool old_known, uint16_t old, double ts) const {
    Decision d;
    const Plc* p = plc(dst, port);
    if (!p) { d.verdict = Verdict::UnknownPlc; return d; }
    const std::string who = writer(src);
    if (who.empty()) { d.verdict = Verdict::UnknownWriter; return d; }
    d.verdict = Verdict::Register;
    for (const auto& r : rules_) {
        if (r.writer != who || r.plc != p->name || r.table != t || addr < r.first || addr > r.last ||
            (r.unit >= 0 && r.unit != unit))
            continue;
        Verdict v = Verdict::Ok;
        const int jump = value > old ? value - old : old - value;
        if (r.has_range && (!value_known || value < r.lo || value > r.hi)) v = Verdict::Range;
        else if (r.has_step && old_known && (!value_known || jump > r.step)) v = Verdict::Step;
        else if (r.has_window && !in_window(r, ts)) v = Verdict::Window;
        if (v == Verdict::Ok) return {Verdict::Ok, &r, r.has_step && !old_known};
        if (v > d.verdict) { d.verdict = v; d.rule = &r; }
    }
    return d;
}

}  // namespace mww
