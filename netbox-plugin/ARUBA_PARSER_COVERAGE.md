# Aruba 2530 YA/YB 16.10–16.11 security parser coverage

Scope: observed running configuration, not a CLI command generator. Numeric physical ports and numeric lists/ranges only. Missing parameters remain unknown; do not infer operational status. Existing RAW and SHA-256 remain exact. Unknown syntax still blocks planning and post-Apply verification. No new device queries. All new fields are optional schema-v1 fields.

| Family | Supported additions |
|---|---|
| Port Security | learn-mode continuous/static/configured/port-access/limited-continuous (limited alias); address-limit 1–64 (audit range, not mode-specific configuration validation); action none/send-alarm/send-disable; authorized MAC list; combined options; numeric ranges; explicit removal of listed MACs |
| DHCPv4 Snooping | global/port and VLAN context trust and VLAN selection, MAC verification, Option 82 remote-id and policy, authorized IPv4 servers, rate-limit PPS, max-bindings 1–8192, TFTP database file/delay/timeout |
| ARP Protect | VLAN selection, trusted numeric ports, validation src-mac/dest-mac/ip |
| Loop Protect | cumulative numeric ports and VLANs, port/vlan mode, receiver actions, transmit interval, disable timer, loop-detected trap |
| STP | mode mstp/rapid-pvst; admin/auto edge, BPDU filter/protection, root/TCN/loop guard, point-to-point MAC |

Exact supported negated forms are tested. Uncertain reset syntax, nonnumeric/aggregate identifiers, IPv6 snooping, static source bindings, AAA/RADIUS, advanced STP instances and other unsupported commands remain diagnostic. Firmware can expose different subsets. This is not complete emulation of the CLI. For DHCP rate limit, store the reported positive integer with a generous parsing ceiling; the firmware validates its own range. Do not store credential-bearing URLs. The earlier DHCP/ARP/STP defaults and all write guards remain unchanged.

References (HPE Aruba Networking):
- [2530 Access Security 16.10](https://www.arubanetworks.com/techdocs/AOS-Switch/16.10/Aruba%202530%20Access%20Security%20Guide%20for%20ArubaOS-Switch%2016.10.pdf), advanced threat protection and Port Security chapters.
- [2530 Access Security 16.11](https://arubanetworking.hpe.com/techdocs/AOS-Switch/16.11/Aruba%202530%20Access%20Security%20Guide%20for%20AOS-S%2016.11.pdf).
- [2530 Port Security CLI](https://arubanetworking.hpe.com/techdocs/AOS-S/16.10/ASG/YAYB/content/common%20files/por-sec-com.htm).
- [2530 Option 82](https://arubanetworking.hpe.com/techdocs/AOS-S/16.10/ASG/YAYB/content/common%20files/usi-dhc-sno-wit-opt-82..htm).
- [2530 Advanced Traffic Management 16.11](https://arubanetworking.hpe.com/techdocs/AOS-Switch/16.11/Aruba%202530%20Advanced%20Traffic%20Management%20Guide%20for%20AOS-S%2016.11.pdf), Loop Protection and STP.
- [2530 per-port STP](https://arubanetworking.hpe.com/techdocs/AOS-S/16.11/ATMG/YAYB/content/common%20files/cnf-per-por-spa-tre.htm).

Deploy controller + plugin together, recollect affected snapshots before preview. Tests are synthetic; actual hardware coverage and runtime validation remain necessary.
