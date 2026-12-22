# Install and run sc-mww

sc-mww listens to a copy of the network traffic. It never sends anything to a PLC.

## 1. What you need

- Linux (tested on Ubuntu 22.04) and a mirror (SPAN) port that shows the PLC traffic
- A C++17 compiler, CMake 3.16 or newer, Python 3 for the tests, and tcpdump for live use

      sudo apt install g++ cmake make python3 tcpdump

## 2. Build and test

    cmake -S . -B build
    cmake --build build
    (cd build && ctest --output-on-failure)

Both tests must say `Passed`. If one fails, do not use the tool; report it.

## 3. Install (optional)

    sudo cmake --install build

## 4. Write your policy

Start from `tests/test.policy`. Every write that no `allow` line covers raises an alert.

    time utc
    plc pump-plc 192.0.2.20
    writer engineering 192.0.2.10
    name pump-plc hr 4 tank high setpoint
    allow engineering pump-plc hr 4 range 3000-3400 step 100 window mon-fri 08:00-18:00

`hr` is a holding register and `coil` is an on/off output. Addresses start at 0. Many PLC manuals start at 1
or 40001: take 1 or 40001 away. `range`, `step` and `window` are optional. Check the file:

    build/sc-mww -p site.policy --check

## 5. Run

A recorded file (pcap, not pcapng):

    build/sc-mww -p site.policy -r capture.pcap --stats

Live, replacing `eth1` with your mirror port:

    sudo tcpdump -i eth1 -U -s 0 -w - 'tcp port 502 or (vlan and tcp port 502)' | build/sc-mww -p site.policy

Use `--format json` to send alerts to a SIEM.

## 6. Prove it on your own network

1. Run for a day. Normal work should raise no alerts. If it does, correct the policy or find out who made the change.
2. With permission, on a test PLC, write a value outside a `range`. `MWW-RANGE` must appear within seconds.

If you see `MWW-GAP`, the mirror port is dropping packets and writes may be missed.
What the tool cannot detect is listed in DESIGN.md.
