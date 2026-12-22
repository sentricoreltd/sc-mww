# sc-mww design

## Problem
A site can see that a Modbus write happened, but not whether that change was allowed.
sc-mww answers one question for every write: was this change to the plant approved?

## What already exists
Suricata's modbus keyword matches function, unit, table, address and written value
(docs.suricata.io, Modbus keyword, read 22 Dec 2026). Register and value matching is therefore not new.
That keyword does not describe:
- the size of the change from the value before it
- approved days and hours
- a deny-by-default list, so each bad case needs its own rule
- one readable change record: who, which register, from what, to what
In our lab comparison (22 Dec 2026), Suricata 8.0.9 caught the same attacks, and a Lua script can add jump and hours checks.
sc-mww is a ready-made check that works beside Suricata, not a replacement for it.

## How it works
packets (pcap file or a tcpdump pipe) -> Ethernet/VLAN/IP/TCP -> stream reassembly -> Modbus
decoder -> last known values -> policy -> alerts (JSON and text)

- Passive. Never sends a packet.
- Deny by default. A write needs an `allow` line that matches writer, PLC, unit, register, value,
  step and time.
- Learns current values from read replies and accepted writes.
- Alerts on the request. If the request was not captured, it uses the PLC's reply (for functions 15 and 16 the
  value is then unknown).
- Says when it could not see (missing packets), and does not stay silent.
- An identical alert within `quiet` seconds is held back, then reported with a count when that time ends.
- Every buffer and table has a fixed limit.

## Alerts
UNKNOWN-PLC, UNKNOWN-WRITER, REGISTER, RANGE, STEP, WINDOW, CONTROL, BURST, BURST-END, REJECTED,
MALFORMED, GAP, UNCHECKED (all prefixed MWW-)

## Known limits
- IPv4 fragments are put back together. Overlapping, incomplete or IPv6 fragments raise MWW-GAP instead.
- PLC replies are used for values and for writes whose request was missed. Other faults in replies are not reported.
- TCP checksums are not checked, so deliberately broken packets can raise false alerts or confuse the stream.
- Reads are not reported, so scanning and reading by an attacker is missed.
- IPv6 addresses in the policy must be written the way the alerts show them (no `::`).
- Someone on an approved machine who makes an approved change is not detected.
- Several small approved steps can add up; the range is the hard limit.
- No encrypted Modbus, no serial Modbus.
