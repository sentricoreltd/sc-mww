// sc-mww - Modbus Write Watcher
// Copyright (C) 2026 Sentricore Limited. Apache License 2.0 (see COPYING).
#include <cstdio>
#include <ctime>
#include <fstream>
#include <iostream>
#include "engine.hpp"
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

namespace {

const char* kHelp =
    "sc-mww 0.2.0 - Modbus Write Watcher\n"
    "Checks every Modbus/TCP write against a list of approved changes. Never sends a packet.\n\n"
    "  sc-mww -p POLICY [-r FILE] [--format text|json|both] [--stats]\n\n"
    "  -p, --policy FILE   approved changes (required)\n"
    "  -r, --read FILE     pcap file to read; '-' is standard input (default)\n"
    "  --format FORMAT     text (default), json or both\n"
    "  --stats             print counters at the end\n"
    "  --check             check the policy file and stop\n"
    "  --version, --help\n\n"
    "Live use:  tcpdump -i IFACE -U -s 0 -w - 'tcp port 502 or (vlan and tcp port 502)' | sc-mww -p site.policy\n\n"
    "Exit status: 0 finished, 2 wrong usage, policy or input.\n";

std::string js(const std::string& s) {
    std::string o = "\"";
    char u[8];
    for (const unsigned char c : s) {
        if (c == '"' || c == '\\') { o += '\\'; o += static_cast<char>(c); }
        else if (c < 0x20) { std::snprintf(u, sizeof u, "\\u%04x", c); o += u; }
        else o += static_cast<char>(c);
    }
    return o + "\"";
}

void json(const mww::Alert& a) {
    char ts[40];
    std::snprintf(ts, sizeof ts, "%.6f", a.ts);
    std::cout << "{\"tool\":\"sc-mww\",\"ts\":" << ts << ",\"rule\":" << js(a.id) << ",\"severity\":" << js(a.severity)
              << ",\"src\":" << js(a.src) << ",\"src_name\":" << js(a.src_name) << ",\"dst\":" << js(a.dst)
              << ",\"dst_name\":" << js(a.dst_name);
    if (a.unit >= 0) std::cout << ",\"unit\":" << a.unit;
    if (!a.func.empty()) std::cout << ",\"func\":" << js(a.func);
    if (!a.changes.empty()) {
        std::cout << ",\"changes\":[";
        for (size_t i = 0; i < a.changes.size(); ++i) {
            const auto& c = a.changes[i];
            std::cout << (i ? "," : "") << "{\"table\":" << js(mww::table_name(c.table)) << ",\"addr\":" << c.addr
                      << ",\"name\":" << js(c.label) << ",\"old\":" << (c.old_known ? std::to_string(c.old) : "null")
                      << ",\"new\":" << (c.value_known ? std::to_string(c.value) : "null") << "}";
        }
        std::cout << "]";
    }
    if (a.repeats) std::cout << ",\"repeats\":" << a.repeats;
    std::cout << ",\"what\":" << js(a.what) << ",\"why\":" << js(a.why) << ",\"first_check\":" << js(a.check) << "}\n";
}

void text(const mww::Alert& a) {
    const auto t = static_cast<std::time_t>(a.ts);
    char when[32] = "?";
    if (const std::tm* tm = std::gmtime(&t)) std::strftime(when, sizeof when, "%Y-%m-%d %H:%M:%SZ", tm);
    std::cout << when << " " << a.id << " [" << a.severity << "] " << a.what;
    if (a.repeats) std::cout << " (seen " << a.repeats << " more time" << (a.repeats == 1 ? "" : "s") << " since the last alert)";
    std::cout << "\n    Why: " << a.why << "\n    First check: " << a.check << "\n";
}

int fail(const std::string& m) { std::cerr << "sc-mww: " << m << "\n"; return 2; }

}  // namespace

int main(int argc, char** argv) {
    std::string policy_file, input = "-", format = "text";
    bool stats = false, check = false;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto value = [&](std::string& v) { if (i + 1 >= argc) return false; v = argv[++i]; return true; };
        if (a == "-h" || a == "--help") { std::cout << kHelp; return 0; }
        if (a == "--version") { std::cout << "sc-mww 0.2.0\n"; return 0; }
        if (a == "--stats") stats = true;
        else if (a == "--check") check = true;
        else if (a == "-p" || a == "--policy") { if (!value(policy_file)) return fail(a + " needs a file"); }
        else if (a == "-r" || a == "--read") { if (!value(input)) return fail(a + " needs a file"); }
        else if (a == "--format") {
            if (!value(format) || (format != "text" && format != "json" && format != "both"))
                return fail("--format must be text, json or both");
        } else return fail("unknown option '" + a + "' (see --help)");
    }
    if (policy_file.empty()) return fail("a policy file is required: -p FILE (see --help)");

    std::string err;
    mww::Policy policy;
    std::ifstream pf(policy_file);
    if (!pf) return fail("cannot open " + policy_file);
    if (!policy.load(pf, err)) return fail(policy_file + ": " + err);
    if (check) { std::cout << policy_file << ": OK, " << policy.rules() << " allow lines\n"; return 0; }

    std::ifstream file;
    if (input != "-") {
        file.open(input, std::ios::binary);
        if (!file) return fail("cannot open " + input);
    }
#ifdef _WIN32
    else _setmode(_fileno(stdin), _O_BINARY);
#endif
    mww::PcapReader pcap(input == "-" ? std::cin : file);
    if (!pcap.open(err)) return fail(input + ": " + err);

    mww::Engine engine(policy, [&](const mww::Alert& a) {
        if (format != "text") json(a);
        if (format != "json") text(a);
        std::cout.flush();
    });
    double ts = 0;
    std::vector<uint8_t> pkt;
    int more;
    while ((more = pcap.next(ts, pkt, err)) == 1) engine.packet(pcap.linktype(), ts, pkt);
    engine.finish();
    if (stats) {
        const auto& s = engine.stats();
        std::cerr << "packets " << s.packets << ", tcp " << s.tcp << ", modbus requests " << s.requests << ", writes "
                  << s.writes << ", alerts " << s.alerts << ", held back " << s.held_back << ", malformed " << s.malformed
                  << ", gaps " << s.gaps << ", broken packets " << s.broken << ", fragments " << s.fragments
                  << ", step not checked " << s.step_unknown << "\n";
    }
    if (more < 0) return fail(input + ": " + err);
    if (!std::cout) return fail("cannot write output");
    return 0;
}
