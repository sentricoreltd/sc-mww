// sc-mww - Modbus/TCP decoder
// Copyright (C) 2026 Sentricore Limited. Apache License 2.0 (see COPYING).
#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace mww {

// Bounds-checked view over untrusted bytes. All packet parsing goes through this class.
class Reader {
public:
    Reader(const uint8_t* p, size_t n) : p_(p), n_(n) {}
    size_t left() const { return n_; }
    const uint8_t* data() const { return p_; }
    bool skip(size_t k) { if (k > n_) return false; p_ += k; n_ -= k; return true; }
    bool u8(uint8_t& v) { if (n_ < 1) return false; v = p_[0]; return skip(1); }
    bool u16(uint16_t& v) {
        if (n_ < 2) return false;
        v = static_cast<uint16_t>((p_[0] << 8) | p_[1]);
        return skip(2);
    }
    bool u32(uint32_t& v) {
        uint16_t a, b;
        if (n_ < 4 || !u16(a) || !u16(b)) return false;
        v = (static_cast<uint32_t>(a) << 16) | b;
        return true;
    }
    void trim(size_t k) { if (k < n_) n_ = k; }
private:
    const uint8_t* p_;
    size_t n_;
};

enum class Table { Coil, Holding };
enum class Kind { Read, Write, Control, Other, Malformed };

struct Item {               // one register or coil being written
    uint16_t addr = 0;
    uint16_t value = 0;
    bool masked = false;    // function 22: value = (old & and_mask) | (or_mask & ~and_mask)
    uint16_t and_mask = 0, or_mask = 0;
    bool unknown = false;   // written, but the value was not seen
};

struct Request {
    uint16_t txid = 0;
    uint8_t unit = 0, func = 0;
    Kind kind = Kind::Other;
    Table table = Table::Holding;
    std::vector<Item> writes;
    bool learn = false;     // the reply carries coil or holding values
    uint16_t read_start = 0, read_count = 0;
    std::string note;
};

const char* func_name(uint8_t func);
const char* table_name(Table t);

// pdu starts at the function code.
Request parse_request(uint16_t txid, uint8_t unit, Reader pdu);
// Values carried by a good reply to `req`; empty if there are none or it does not match.
// Rebuilds a write from the PLC's reply, for when the request was not captured.
Request parse_write_reply(uint16_t txid, uint8_t unit, Reader pdu);
std::vector<uint16_t> parse_read_reply(const Request& req, Reader pdu);

}  // namespace mww
