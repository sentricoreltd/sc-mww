# sc-mww - Modbus Write Watcher

**Was this change to the plant approved?** sc-mww answers that question for every Modbus/TCP write it sees.

It listens to a copy of the network traffic and checks each write against a list of approved changes: who sent it,
which register, what value, how big the jump was, and at what time. Anything not on the list raises an alert in plain
words. It never sends a packet.

    2026-12-22 10:00:02Z MWW-RANGE [high] eng (192.0.2.10) changed hr 4 (tank high setpoint) from 3200 to 3900 on plc1 (192.0.2.20).
        Why: The new value is outside the approved limits, so the process could run in an unsafe or wasteful state. Approved: 3000 to 3400. (policy line 11)
        First check: Check the process now, then ask who made the change and why.

All addresses in this repository are documentation examples (RFC 5737).

## Quick start

    sudo apt install g++ cmake make python3 tcpdump
    cmake -S . -B build && cmake --build build
    (cd build && ctest --output-on-failure)
    build/sc-mww -p tests/test.policy --check

Full steps, live use and how to write your own policy: [docs/INSTALL.md](docs/INSTALL.md).

## What it reports

| Alert | Meaning |
|---|---|
| MWW-UNKNOWN-WRITER, MWW-UNKNOWN-PLC | A machine or PLC that is not in the policy |
| MWW-REGISTER | An approved machine wrote to a point it may not change |
| MWW-RANGE, MWW-STEP, MWW-WINDOW | Value outside limits, jump too big, or outside approved hours |
| MWW-CONTROL | Restart, programming or vendor functions |
| MWW-BURST, MWW-BURST-END | Many writes in a short time |
| MWW-REJECTED | The PLC refused the change |
| MWW-MALFORMED, MWW-GAP, MWW-UNCHECKED | Broken messages, missing traffic, or a jump that could not be checked |

## How it was tested

- 36 end-to-end tests and a damaged-packet test, both included here. Run them yourself with `ctest`.
- On Linux with address and undefined-behaviour checks switched on.
- In a lab network with recorded and live Modbus traffic, compared with Zeek and Suricata 8.0.9.

It has **not** been tested with a physical PLC or on a production site yet. Try it on your own network, beside your
existing monitoring, before you rely on it.

## Limits

- It does not replace Suricata, Zeek or a firewall. Suricata found the same attacks in our lab.
- Reading by an attacker is not reported.
- An approved change made from a hacked approved machine is not detected.
- A repeat of the same alert within 60 seconds is held back and reported with a count when that time ends.
- Modbus/TCP only. More in [docs/DESIGN.md](docs/DESIGN.md).

## Coming from 0.1.0

Version 0.2.0 is a complete rewrite in C++. It reads packets, not Zeek logs, and uses a new policy file. Please stop
using 0.1.0: it misses writes made with Modbus functions 22 and 23, can miss a line that is still being written, stops
on some unexpected input, and does not look at the register or value.

## Licence and citing

Apache License 2.0, see [COPYING](COPYING). To cite, see [CITATION.cff](CITATION.cff) or "Cite this repository".

Version 0.2.0: https://doi.org/10.5281/zenodo.25534140
