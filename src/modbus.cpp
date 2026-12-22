// sc-mww - Modbus/TCP decoder
// Copyright (C) 2026 Sentricore Limited. Apache License 2.0 (see COPYING).
#include "modbus.hpp"

namespace mww {

const char* table_name(Table t) { return t == Table::Coil ? "coil" : "hr"; }

const char* func_name(uint8_t f) {
    switch (f) {
        case 1: return "READ_COILS";
        case 2: return "READ_DISCRETE_INPUTS";
        case 3: return "READ_HOLDING_REGISTERS";
        case 4: return "READ_INPUT_REGISTERS";
        case 5: return "WRITE_SINGLE_COIL";
        case 6: return "WRITE_SINGLE_REGISTER";
        case 7: return "READ_EXCEPTION_STATUS";
        case 8: return "DIAGNOSTICS";
        case 11: return "GET_COMM_EVENT_COUNTER";
        case 12: return "GET_COMM_EVENT_LOG";
        case 15: return "WRITE_MULTIPLE_COILS";
        case 16: return "WRITE_MULTIPLE_REGISTERS";
        case 17: return "REPORT_SERVER_ID";
        case 20: return "READ_FILE_RECORD";
        case 21: return "WRITE_FILE_RECORD";
        case 22: return "MASK_WRITE_REGISTER";
        case 23: return "READ_WRITE_MULTIPLE_REGISTERS";
        case 24: return "READ_FIFO_QUEUE";
        case 43: return "ENCAPSULATED_INTERFACE";
        default: return "UNASSIGNED_OR_VENDOR";
    }
}

namespace {

bool range_ok(uint16_t start, uint16_t count, uint16_t max) {
    return count >= 1 && count <= max && static_cast<uint32_t>(start) + count <= 65536u;
}

bool read_registers(Reader& r, uint16_t start, uint16_t count, std::vector<Item>& out) {
    for (uint16_t i = 0; i < count; ++i) {
        Item it;
        it.addr = static_cast<uint16_t>(start + i);
        if (!r.u16(it.value)) return false;
        out.push_back(it);
    }
    return true;
}

bool parse_body(Request& q, Reader& r) {
    uint16_t start, count, v;
    uint8_t bytes;
    switch (q.func) {
        case 1: case 2: case 3: case 4:
            q.kind = Kind::Read;
            if (!r.u16(start) || !r.u16(count) || !range_ok(start, count, q.func <= 2 ? 2000 : 125))
                return false;
            q.learn = q.func == 1 || q.func == 3;
            q.table = q.func == 1 ? Table::Coil : Table::Holding;
            q.read_start = start; q.read_count = count;
            return r.left() == 0;
        case 5: case 6: {
            q.kind = Kind::Write;
            q.table = q.func == 5 ? Table::Coil : Table::Holding;
            if (!r.u16(start) || !r.u16(v)) return false;
            if (q.func == 5) {
                if (v != 0 && v != 0xFF00) return false;
                v = v ? 1 : 0;
            }
            Item it; it.addr = start; it.value = v;
            q.writes.push_back(it);
            return r.left() == 0;
        }
        case 15: {
            q.kind = Kind::Write;
            q.table = Table::Coil;
            if (!r.u16(start) || !r.u16(count) || !r.u8(bytes) || !range_ok(start, count, 1968) ||
                bytes != (count + 7) / 8 || r.left() != bytes)
                return false;
            uint8_t b = 0;
            for (uint16_t i = 0; i < count; ++i) {
                if (i % 8 == 0 && !r.u8(b)) return false;
                Item it;
                it.addr = static_cast<uint16_t>(start + i);
                it.value = (b >> (i % 8)) & 1;
                q.writes.push_back(it);
            }
            return true;
        }
        case 16:
            q.kind = Kind::Write;
            return r.u16(start) && r.u16(count) && r.u8(bytes) && range_ok(start, count, 123) &&
                   bytes == count * 2 && r.left() == bytes && read_registers(r, start, count, q.writes);
        case 22: {
            q.kind = Kind::Write;
            Item it; it.masked = true;
            if (!r.u16(it.addr) || !r.u16(it.and_mask) || !r.u16(it.or_mask)) return false;
            q.writes.push_back(it);
            return r.left() == 0;
        }
        case 23: {
            q.kind = Kind::Write;
            uint16_t ws, wc;
            if (!r.u16(start) || !r.u16(count) || !r.u16(ws) || !r.u16(wc) || !r.u8(bytes) ||
                !range_ok(start, count, 125) || !range_ok(ws, wc, 121) || bytes != wc * 2 || r.left() != bytes)
                return false;
            q.learn = true; q.read_start = start; q.read_count = count;
            return read_registers(r, ws, wc, q.writes);
        }
        case 8:
            if (!r.u16(v)) return false;
            if (v == 1) { q.kind = Kind::Control; q.note = "restart communications"; }
            else if (v == 4) { q.kind = Kind::Control; q.note = "force listen-only mode"; }
            else if (v == 10) { q.kind = Kind::Control; q.note = "clear diagnostic counters"; }
            return true;
        case 21:
            q.kind = Kind::Control; q.note = "write file record";
            return true;
        case 7: case 11: case 12: case 17: case 20: case 24: case 43:
            return true;
        default:
            q.kind = Kind::Control; q.note = "function outside the public Modbus set";
            return true;
    }
}

}  // namespace

Request parse_request(uint16_t txid, uint8_t unit, Reader r) {
    Request q;
    q.txid = txid;
    q.unit = unit;
    if (!r.u8(q.func) || !parse_body(q, r)) {
        q.kind = Kind::Malformed;
        q.note = "fields do not match the Modbus specification";
        q.writes.clear();
        q.learn = false;
    }
    return q;
}

Request parse_write_reply(uint16_t txid, uint8_t unit, Reader r) {
    const uint8_t func = r.left() ? r.data()[0] : 0;
    if (func != 15 && func != 16) return parse_request(txid, unit, r);     // 5, 6 and 22: the reply repeats the request
    Request q;
    q.txid = txid;
    q.unit = unit;
    q.func = func;
    q.kind = Kind::Malformed;
    q.table = func == 15 ? Table::Coil : Table::Holding;
    uint16_t addr = 0, count = 0;
    const unsigned most = func == 15 ? 1968 : 123;
    if (!r.skip(1) || !r.u16(addr) || !r.u16(count) || r.left() || !count || count > most || addr + count > 65536u) return q;
    q.kind = Kind::Write;
    for (unsigned i = 0; i < count; ++i) {
        Item it;
        it.addr = static_cast<uint16_t>(addr + i);
        it.unknown = true;                            // the reply gives the place, not the value
        q.writes.push_back(it);
    }
    return q;
}

std::vector<uint16_t> parse_read_reply(const Request& q, Reader r) {
    std::vector<uint16_t> out;
    uint8_t func, bytes;
    if (!q.learn || !r.u8(func) || func != q.func || !r.u8(bytes) || r.left() != bytes) return out;
    if (q.table == Table::Coil) {
        if (bytes != (q.read_count + 7) / 8) return out;
        uint8_t b = 0;
        for (uint16_t i = 0; i < q.read_count; ++i) {
            if (i % 8 == 0 && !r.u8(b)) return {};
            out.push_back((b >> (i % 8)) & 1);
        }
    } else {
        if (bytes != q.read_count * 2) return out;
        uint16_t v;
        while (r.u16(v)) out.push_back(v);
    }
    return out;
}

}  // namespace mww
