// sc-mww - follows Modbus conversations, applies the policy, raises alerts
// Copyright (C) 2026 Sentricore Limited. Apache License 2.0 (see COPYING).
#include "engine.hpp"
#include <algorithm>
#include <cstdio>

namespace mww {

namespace {
constexpr size_t kMaxFlows = 20000, kMaxValues = 1000000, kMaxPending = 256, kMaxShown = 50000, kMaxBursts = 20000;
constexpr double kGapWait = 1.0;         // seconds to wait for a late packet
constexpr double kFragmentWait = 5;
constexpr double kIdleFlow = 7200;

struct Text { const char *id, *sev, *why, *check; };
Text text(Verdict v) {
    switch (v) {
        case Verdict::UnknownPlc:
            return {"MWW-UNKNOWN-PLC", "high", "This device accepts Modbus writes but is not in the policy, so nobody has approved changes to it.",
                    "Find out what the device is. Add it to the policy only if it belongs on this network."};
        case Verdict::UnknownWriter:
            return {"MWW-UNKNOWN-WRITER", "high", "Only listed machines should change this PLC. A write from anywhere else can change the process.",
                    "Find who owns the sending machine and whether this change was planned."};
        case Verdict::Register:
            return {"MWW-REGISTER", "high", "This machine may write to the PLC, but not to this point.",
                    "Ask the operator what they were doing. Compare the point with its known-good value."};
        case Verdict::Range:
            return {"MWW-RANGE", "high", "The new value is outside the approved limits, so the process could run in an unsafe or wasteful state.",
                    "Check the process now, then ask who made the change and why."};
        case Verdict::Step:
            return {"MWW-STEP", "medium", "The value is within limits but moved further in one change than approved.",
                    "Confirm with operations that a change this large was planned."};
        case Verdict::Window:
            return {"MWW-WINDOW", "medium", "The change is a normal one, made outside the approved days or hours.",
                    "Check who was on shift and whether out-of-hours work was agreed."};
        default: return {"", "", "", ""};
    }
}

std::string plural(unsigned long n, const char* one) { return std::to_string(n) + " " + one + (n == 1 ? "" : "s"); }

std::string describe(const Change& c) {
    std::string s = std::string(table_name(c.table)) + " " + std::to_string(c.addr);
    if (!c.label.empty()) s += " (" + c.label + ")";
    if (c.old_known && c.value_known && c.old == c.value) return s + ", which was already " + std::to_string(c.value) + ",";
    if (c.old_known) s += " from " + std::to_string(c.old);
    return s + " to " + (c.value_known ? std::to_string(c.value) : std::string("an unknown value"));
}
}  // namespace

Alert Engine::make(const Flow& f, const char* id, const char* sev) const {
    Alert a;
    a.id = id; a.severity = sev; a.ts = now_;
    a.src = f.cip; a.src_name = policy_.writer(f.cip);
    a.dst = f.sip;
    if (const Plc* p = policy_.plc(f.sip, f.sport)) a.dst_name = p->name;
    return a;
}

void Engine::raise(Alert a, const std::string& same) {
    const std::string key = a.id + "|" + a.src + "|" + a.dst + "|" + same;
    if (shown_.size() >= kMaxShown) { report_held(true); shown_.clear(); }   // may repeat an alert, never hides one
    auto it = shown_.find(key);
    if (it != shown_.end() && now_ - it->second.ts < policy_.quiet) {
        ++it->second.held;
        it->second.last = std::move(a);
        ++st_.held_back;
        return;
    }
    if (it != shown_.end()) a.repeats = it->second.held;
    ++st_.alerts;
    sink_(a);
    shown_[key] = {now_, 0, std::move(a)};
}

// Every held-back alert is reported once its quiet time ends, even if it never happens again.
void Engine::report_held(bool all) {
    for (auto it = shown_.begin(); it != shown_.end();) {
        Shown& s = it->second;
        if (!all && now_ - s.ts < policy_.quiet) { ++it; continue; }
        if (!s.held) { it = shown_.erase(it); continue; }
        s.last.repeats = s.held;
        ++st_.alerts;
        sink_(s.last);
        s.ts = now_; s.held = 0;
        ++it;
    }
}

void Engine::packet(uint32_t link, double ts, const std::vector<uint8_t>& pkt) {
    ++st_.packets;
    now_ = std::max(now_, ts);
    if (now_ - last_sweep_ >= 1) sweep();
    Segment s;
    Fragment frag;
    std::vector<uint8_t> whole;
    Decode got = decode_packet(link, Reader(pkt.data(), pkt.size()), s, frag);
    if (got == Decode::Fragment) {
        ++st_.fragments;
        const auto done = s.payload.left() ? defrag_.add(s, frag, now_, whole) : Defrag::Result::Failed;
        if (done == Defrag::Result::Waiting) return;
        if (done == Defrag::Result::Complete) got = decode_tcp(Reader(whole.data(), whole.size()), s);
    }
    switch (got) {
        case Decode::Tcp: break;
        case Decode::NotTcp: return;
        case Decode::Fragment: fragment(s.src, s.dst); return;
        case Decode::Broken: ++st_.broken; return;
    }
    ++st_.tcp;
    const bool to_plc = policy_.modbus_port(s.dport);
    if (!to_plc && !policy_.modbus_port(s.sport)) return;
    const FlowKey key = to_plc ? FlowKey{s.src, s.sport, s.dst, s.dport} : FlowKey{s.dst, s.dport, s.src, s.sport};
    if (flows_.size() >= kMaxFlows && !flows_.count(key)) evict();
    Flow& f = flows_[key];
    f.seen = now_;
    f.key = key;
    f.cip = std::get<0>(key); f.sip = std::get<2>(key); f.sport = std::get<3>(key);
    if (s.syn) {
        (to_plc ? f.to_plc : f.from_plc).syn(s.seq);
        if (to_plc) { f.pending.clear(); f.from_reply.clear(); }
        ++s.seq;                                          // data can ride on a SYN (TCP Fast Open)
    }
    feed(f, to_plc, s.seq, s.payload);
    if (s.rst) flows_.erase(key);
}

void Engine::feed(Flow& f, bool to_plc, uint32_t seq, Reader data) {
    Stream& st = to_plc ? f.to_plc : f.from_plc;
    double& wait = to_plc ? f.wait_plc : f.wait_client;
    const bool lost = st.add(seq, data);
    if (lost && to_plc) gap(f);
    messages(f, to_plc);
    if (!st.waiting()) wait = -1;
    else if (wait < 0) { wait = now_; waiting_.insert(f.key); }
}

void Engine::gap(Flow& f) {
    ++st_.gaps;
    Alert a = make(f, "MWW-GAP", "low");
    a.what = "Packets from " + f.cip + " to " + f.sip + " are missing from the capture.";
    a.why = "A write in the missing part would not have been checked.";
    a.check = "Check the mirror port for dropped packets, then compare the PLC with its known-good values.";
    raise(std::move(a), "");
}

void Engine::fragment(const std::string& src, const std::string& dst) {
    if (!policy_.listed(dst)) return;
    Alert a;
    a.id = "MWW-GAP"; a.severity = "medium"; a.ts = now_;
    a.src = src; a.src_name = policy_.writer(src); a.dst = dst;
    a.what = src + " sent " + dst + " a packet in IP fragments that could not be put back together.";
    a.why = "Modbus messages are small and never need splitting. It can be used to hide a write.";
    a.check = "Check what software is running on " + src + ", then compare the PLC with its known-good values.";
    raise(std::move(a), "fragment");
}

void Engine::sweep() {
    last_sweep_ = now_;
    for (auto k = waiting_.begin(); k != waiting_.end();) {
        const auto it = flows_.find(*k);
        if (it == flows_.end()) { k = waiting_.erase(k); continue; }
        Flow& f = it->second;
        if (f.wait_plc >= 0 && now_ - f.wait_plc > kGapWait) {
            f.to_plc.jump();
            f.wait_plc = f.to_plc.waiting() ? now_ : -1;
            gap(f);
            messages(f, true);
        }
        if (f.wait_client >= 0 && now_ - f.wait_client > kGapWait) {
            f.from_plc.jump();
            f.wait_client = f.from_plc.waiting() ? now_ : -1;
            messages(f, false);
        }
        k = f.wait_plc < 0 && f.wait_client < 0 ? waiting_.erase(k) : std::next(k);
    }
    if (now_ - last_idle_ >= 60) {
        last_idle_ = now_;
        for (auto it = flows_.begin(); it != flows_.end();)
            it = now_ - it->second.seen > kIdleFlow ? flows_.erase(it) : std::next(it);
    }
    for (const auto& x : defrag_.expire(now_ - kFragmentWait)) fragment(x.first, x.second);
    report_held(false);
    end_bursts(false);
}

void Engine::evict() {
    std::vector<double> seen;
    for (const auto& x : flows_) seen.push_back(x.second.seen);
    std::nth_element(seen.begin(), seen.begin() + seen.size() / 8, seen.end());
    const double cut = seen[seen.size() / 8];
    size_t n = flows_.size() / 8 + 1;
    for (auto it = flows_.begin(); it != flows_.end() && n;)
        if (it->second.seen <= cut) { it = flows_.erase(it); --n; } else ++it;
}

void Engine::finish() {
    for (auto& x : flows_) {
        Flow& f = x.second;
        while (f.to_plc.waiting()) { f.to_plc.jump(); gap(f); messages(f, true); }
    }
    for (const auto& x : defrag_.expire(now_)) fragment(x.first, x.second);
    report_held(true);
    end_bursts(true);
}

void Engine::messages(Flow& f, bool to_plc) {
    auto& b = (to_plc ? f.to_plc : f.from_plc).buf;
    size_t at = 0;
    bool bad = false;
    while (b.size() - at >= 6) {
        const uint8_t* p = b.data() + at;
        const size_t len = (p[4] << 8) | p[5];
        if (p[2] || p[3] || len < 2 || len > 254) { ++at; bad = true; continue; }    // look for the next header
        if (b.size() - at < 6 + len) break;
        const auto tx = static_cast<uint16_t>((p[0] << 8) | p[1]);
        const Reader pdu(p + 7, len - 1);
        if (to_plc) request(f, tx, p[6], pdu); else reply(f, tx, p[6], pdu);
        at += 6 + len;
    }
    b.erase(b.begin(), b.begin() + static_cast<std::ptrdiff_t>(at));
    if (bad && to_plc) {
        ++st_.malformed;
        Alert a = make(f, "MWW-MALFORMED", "medium");
        a.what = f.cip + " sent data to " + f.sip + " that is not valid Modbus/TCP.";
        a.why = "Broken messages can crash some PLCs, or hide a write from monitoring tools.";
        a.check = "Check what software is running on " + f.cip + ".";
        raise(std::move(a), "frame");
    }
}

void Engine::request(Flow& f, uint16_t tx, uint8_t unit, Reader pdu, bool from_reply) {
    if (!from_reply) {
        const auto done = f.from_reply.find(tx);
        if (done != f.from_reply.end()) {             // a late request whose reply was already checked
            const bool same = done->second.size() == pdu.left() && std::equal(done->second.begin(), done->second.end(), pdu.data());
            f.from_reply.erase(done);
            if (same) return;
        }
    }
    ++st_.requests;
    Request q = from_reply ? parse_write_reply(tx, unit, pdu) : parse_request(tx, unit, pdu);
    bool alerted = false;
    const Plc* plc = policy_.plc(f.sip, f.sport);
    const std::string who = policy_.writer(f.cip).empty() ? f.cip : policy_.writer(f.cip) + " (" + f.cip + ")";
    const std::string target = plc ? plc->name + " (" + f.sip + ")" : f.sip;

    if (q.kind == Kind::Malformed || q.kind == Kind::Control) {
        const bool m = q.kind == Kind::Malformed;
        if (m) ++st_.malformed;
        Alert a = make(f, m ? "MWW-MALFORMED" : "MWW-CONTROL", m ? "medium" : "high");
        a.unit = unit;
        a.func = func_name(q.func);
        a.what = who + " sent function " + std::to_string(q.func) + " (" + a.func + ") to " + target + ": " + q.note + ".";
        a.why = m ? "Broken messages can crash some PLCs, or hide a write from monitoring tools."
                  : "This is not a normal read or write. It can stop, reprogram or silence a PLC.";
        a.check = "Ask whether planned engineering work is under way. If not, treat this as an incident.";
        raise(std::move(a), std::to_string(unit) + "/" + std::to_string(q.func) + q.note);
        alerted = true;
    }

    if (q.kind == Kind::Write) check_writes(f, q, from_reply, alerted);

    if (f.pending.size() >= kMaxPending) f.pending.erase(f.pending.begin());
    f.pending[tx] = {std::move(q), now_, alerted};
}

void Engine::check_writes(Flow& f, const Request& q, bool from_reply, bool& alerted) {
    const Plc* plc = policy_.plc(f.sip, f.sport);
    const std::string who = policy_.writer(f.cip).empty() ? f.cip : policy_.writer(f.cip) + " (" + f.cip + ")";
    const std::string target = plc ? plc->name + " (" + f.sip + ")" : f.sip;
    ++st_.writes;
    std::map<Verdict, std::pair<Alert, std::string>> groups;
    for (const Item& it : q.writes) {
        const auto old = values_.find({f.sip, f.sport, q.unit, q.table, it.addr});
        Change c;
        c.table = q.table; c.addr = it.addr;
        c.label = plc ? policy_.label(plc->name, q.table, it.addr) : std::string();
        c.old_known = old != values_.end();
        c.old = c.old_known ? old->second : 0;
        c.value_known = !it.unknown && (!it.masked || c.old_known || it.and_mask == 0);
        c.value = it.masked ? static_cast<uint16_t>((c.old & it.and_mask) | (it.or_mask & ~it.and_mask)) : it.value;
        const Decision d = policy_.check(f.cip, f.sip, f.sport, q.unit, q.table, it.addr, c.value_known, c.value,
                                         c.old_known, c.old, now_);
        if (d.step_unknown) {
            ++st_.step_unknown;
            Alert a = make(f, "MWW-UNCHECKED", "low");
            a.unit = q.unit; a.func = func_name(q.func); a.changes.push_back(c);
            a.what = who + " changed " + describe(c) + " on " + target + ". The earlier value has not been seen.";
            a.why = "The value is within its limits, but the size of the change could not be checked.";
            a.check = "Expected once after start-up. If it repeats, check which unit number is being used.";
            raise(std::move(a), std::to_string(q.unit) + "/" + std::to_string(it.addr));
            alerted = true;
        }
        if (d.verdict == Verdict::Ok) continue;
        auto& g = groups[d.verdict];
        if (g.first.changes.empty()) {
            const Text t = text(d.verdict);
            g.first = make(f, t.id, t.sev);
            g.first.why = t.why; g.first.check = t.check;
            g.first.unit = q.unit; g.first.func = func_name(q.func);
            g.second = std::to_string(q.unit);
            if (d.rule) {
                const Rule& r = *d.rule;
                if (d.verdict == Verdict::Range) g.first.why += " Approved: " + std::to_string(r.lo) + " to " + std::to_string(r.hi) + ".";
                if (d.verdict == Verdict::Step) g.first.why += " Approved: up to " + std::to_string(r.step) + " at a time.";
                g.first.why += " (policy line " + std::to_string(r.line) + ")";
            }
        }
        g.second += "," + std::string(table_name(c.table)) + std::to_string(c.addr) + "=" + (c.value_known ? std::to_string(c.value) : "?");
        g.first.changes.push_back(c);
    }
    for (auto& x : groups) {
        Alert& a = x.second.first;
        const Change& c = a.changes[0];
        const bool same = c.old_known && c.value_known && c.old == c.value;
        a.what = who + (same ? " wrote to " : " changed ") + describe(c);
        if (a.changes.size() > 1) a.what += " and " + plural(a.changes.size() - 1, "more point");
        a.what += " on " + target + ".";
        if (from_reply) a.why += " The request was missing from the capture; this was read from the PLC's reply.";
        raise(std::move(a), x.second.second);
        alerted = true;
    }
    burst(f);
}

void Engine::reply(Flow& f, uint16_t tx, uint8_t unit, Reader pdu) {
    if (!pdu.left()) return;
    if (!f.pending.count(tx)) {                       // the request was not captured, but the PLC confirms the write
        const uint8_t c = pdu.data()[0];
        if ((c == 5 || c == 6 || c == 15 || c == 16 || c == 22) && parse_write_reply(tx, unit, pdu).kind == Kind::Write) {
            if (f.from_reply.size() >= kMaxPending) f.from_reply.erase(f.from_reply.begin());
            f.from_reply[tx].assign(pdu.data(), pdu.data() + pdu.left());
            request(f, tx, unit, pdu, true);
        }
    }
    const auto it = f.pending.find(tx);
    if (it == f.pending.end()) return;
    const Pending p = std::move(it->second);
    f.pending.erase(it);
    const uint8_t func = pdu.data()[0];
    if (unit != p.req.unit || (func & 0x7F) != (p.req.func & 0x7F)) return;
    if (func & 0x80) {
        if (!p.alerted) return;
        Alert a = make(f, "MWW-REJECTED", "low");
        a.unit = unit; a.func = func_name(p.req.func);
        a.what = f.sip + " refused the last request from " + f.cip + " (" + a.func + ").";
        a.why = "The change reported just before this did not take effect.";
        a.check = "Still find out why it was tried.";
        raise(std::move(a), std::to_string(unit) + "/" + std::to_string(func));
        return;
    }
    auto set = [&](uint16_t addr, uint16_t v) {
        if (values_.size() >= kMaxValues) values_.clear();
        values_[{f.sip, f.sport, unit, p.req.table, addr}] = v;
    };
    for (const Item& w : p.req.writes) {
        if (w.unknown) { values_.erase({f.sip, f.sport, unit, p.req.table, w.addr}); continue; }
        if (!w.masked) { set(w.addr, w.value); continue; }
        const auto old = values_.find({f.sip, f.sport, unit, p.req.table, w.addr});
        if (old != values_.end() || w.and_mask == 0)
            set(w.addr, static_cast<uint16_t>(((old != values_.end() ? old->second : 0) & w.and_mask) | (w.or_mask & ~w.and_mask)));
    }
    const auto vals = parse_read_reply(p.req, pdu);
    for (size_t i = 0; i < vals.size(); ++i) set(static_cast<uint16_t>(p.req.read_start + i), vals[i]);
}

void Engine::burst(const Flow& f) {
    if (bursts_.size() >= kMaxBursts) end_bursts(true);
    Burst& b = bursts_[{f.cip, f.sip}];
    b.times.push_back(now_);
    while (now_ - b.times.front() > policy_.burst_window) b.times.pop_front();
    if (b.times.size() > static_cast<size_t>(policy_.burst_count)) b.times.pop_front();
    b.last = now_;
    if (b.on) { ++b.count; return; }
    if (b.times.size() < static_cast<size_t>(policy_.burst_count)) return;
    b.on = true; b.start = b.times.front(); b.count = b.times.size();
    Alert a = make(f, "MWW-BURST", "medium");
    a.what = f.cip + " sent " + std::to_string(b.count) + " writes to " + f.sip + " within " +
             std::to_string(static_cast<int>(policy_.burst_window)) + " seconds, and may still be sending.";
    a.why = "People do not write this fast by hand. It can be a script, a faulty HMI, or someone forcing values.";
    a.check = "Check what is running on " + f.cip + ".";
    ++st_.alerts;
    sink_(a);
}

void Engine::end_bursts(bool all) {
    for (auto it = bursts_.begin(); it != bursts_.end();) {
        Burst& b = it->second;
        while (!b.times.empty() && now_ - b.times.front() > policy_.burst_window) b.times.pop_front();
        const bool slow = b.times.size() * 2 < static_cast<size_t>(policy_.burst_count);
        if (!all && !(b.on && slow) && !b.times.empty()) { ++it; continue; }
        if (b.on) {
            Alert a;
            a.id = "MWW-BURST-END"; a.severity = "info"; a.ts = now_;
            a.src = it->first.first; a.src_name = policy_.writer(a.src); a.dst = it->first.second;
            char secs[32];
            std::snprintf(secs, sizeof secs, "%.1f", b.last - b.start);
            a.what = "The write burst from " + a.src + " to " + a.dst + " ended: " + std::to_string(b.count) + " writes in " + secs + " seconds.";
            a.why = "Total size of the burst.";
            a.check = "Compare the PLC with its known-good values.";
            ++st_.alerts;
            sink_(a);
        }
        b.on = false;
        it = all || b.times.empty() ? bursts_.erase(it) : std::next(it);
    }
}

}  // namespace mww
