# Enterprise topology — Phase 2B: routed OSPF core/distribution

This is the current agreed target architecture. The Batfish snapshot contains four Arista
EOS switches: `core-sw01`, `core-sw02`, `dist-sw01`, and `dist-sw02`. The three access
switches and perimeter/server devices remain future increments.

## Architecture

- **Core:** `core-sw01` and `core-sw02` are Layer-3 switches. Each connects to both
distribution switches. The core pair also has a direct routed link.
- **Distribution:** both distribution switches are Layer-3 routers and participate in
OSPF. `dist-sw01` is the sole departmental/server default gateway and ACL enforcement
point. `dist-sw02` is a routed transit/alternate-path device; it has no departmental SVIs,
VARP, or policy ACLs.
- **Routing:** OSPF process 1, area 0, runs on all six routed links. Department and server
prefixes are originated by `dist-sw01` as passive OSPF networks. Static routes are not used
inside this four-switch fabric.
- **Access:** `access-sw01` (Finance and Marketing), `access-sw02` (Sales), and
`access-sw03` (IT) are planned as Layer-2 switches. In the initial gateway design, their
VLAN trunks terminate on `dist-sw01`. They are not yet in the Batfish snapshot.
- **Perimeter and server zones:** the ASA, ISP, DMZ switch and end hosts remain design-only.

## Routed links and addressing

All inter-switch links are point-to-point routed interfaces. Existing core/distribution /30
allocations are retained. The core-core and distribution-distribution links use /31s:

| Link | Interface A / address | Interface B / address | Subnet |
|---|---|---|---|
| core-sw01 ↔ dist-sw01 | core-sw01 Ethernet1 — `10.0.1.1/30` | dist-sw01 Ethernet49 — `10.0.1.2/30` | `10.0.1.0/30` |
| core-sw01 ↔ dist-sw02 | core-sw01 Ethernet2 — `10.0.1.5/30` | dist-sw02 Ethernet49 — `10.0.1.6/30` | `10.0.1.4/30` |
| core-sw02 ↔ dist-sw01 | core-sw02 Ethernet1 — `10.0.1.9/30` | dist-sw01 Ethernet50 — `10.0.1.10/30` | `10.0.1.8/30` |
| core-sw02 ↔ dist-sw02 | core-sw02 Ethernet2 — `10.0.1.13/30` | dist-sw02 Ethernet50 — `10.0.1.14/30` | `10.0.1.12/30` |
| core-sw01 ↔ core-sw02 | Ethernet46 — `10.0.1.16/31` | Ethernet46 — `10.0.1.17/31` | `10.0.1.16/31` |
| dist-sw01 ↔ dist-sw02 | Ethernet46 — `10.0.1.19/31` | Ethernet46 — `10.0.1.18/31` | `10.0.1.18/31` |

Each routed link runs OSPF area `0.0.0.0`. Router IDs are `10.255.255.1` through
`10.255.255.4`, assigned in device order: core-sw01, core-sw02, dist-sw01, dist-sw02.
No MLAG, VARP, VRRP, HSRP, LACP peer links, or keepalive VLANs are configured.

## VLANs, gateways and ACL enforcement

`dist-sw01` is the only SVI gateway in this initial design:

| VLAN | Name | Subnet | Gateway / dist-sw01 SVI | ACL |
|---:|---|---|---|---|
| 10 | FINANCE | `10.10.10.0/24` | `10.10.10.1/24` | `FINANCE_IN` |
| 20 | MARKETING | `10.20.20.0/24` | `10.20.20.1/24` | `MARKETING_IN` |
| 30 | SALES | `10.30.30.0/24` | `10.30.30.1/24` | `SALES_IN` |
| 40 | IT | `10.40.40.0/24` | `10.40.40.1/24` | `IT_IN` |
| 100 | SERVERS | `10.0.100.0/24` | `10.0.100.1/24` | `SERVER_IN` |

`dist-sw01` advertises these five prefixes into OSPF. `dist-sw02` learns them dynamically
through OSPF and provides alternate routed paths between the core and the distribution
layer. The copilot generates candidate ACL changes only on `dist-sw01`, and Batfish checks
the policy there.

**Known trade-off:** this is not redundant default-gateway service. If `dist-sw01` fails,
the departmental/server SVIs and their ACL enforcement disappear. Access switches are
initially connected at Layer 2 to `dist-sw01`; they cannot be dual-homed as ordinary VLAN
trunks to `dist-sw02` because the distribution-to-distribution link is routed and does not
extend VLANs. Gateway and access-layer redundancy can be added later as a separate design
increment (for example, dual-active L3 gateways with a deliberate first-hop design).

## Perimeter, DMZ, ISP and host address plan (design only)

| Device | Interface / role | Address | Connected network |
|---|---|---|---|
| `fw-asa01` | outside | `203.0.113.1/30` | `203.0.113.0/30` |
| `isp-rtr01` | toward ASA | `203.0.113.2/30` | `203.0.113.0/30` |
| `fw-asa01` | inside | `10.0.2.1/29` | `10.0.2.0/29` |
| `core-sw01` | future inside transit | `10.0.2.2/29` | `10.0.2.0/29` |
| `core-sw02` | future inside transit | `10.0.2.3/29` | `10.0.2.0/29` |
| `fw-asa01` | dmz | `10.0.200.1/24` | `10.0.200.0/24` |
| `isp-rtr01` | Internet test LAN | `198.51.100.1/24` | `198.51.100.0/24` |
| `inet-srv01` | test host | `198.51.100.10/24` | `198.51.100.0/24` |

| Hostname | Role / zone | Address | Default gateway |
|---|---|---|---|
| `srv-web01` | public web / DMZ | `10.0.200.10/24` | `10.0.200.1` |
| `srv-app01` | public application / DMZ | `10.0.200.20/24` | `10.0.200.1` |
| `srv-app02` | internal application / VLAN 100 | `10.0.100.20/24` | `10.0.100.1` |

`203.0.113.0/24` and `198.51.100.0/24` are RFC 5737 documentation ranges for simulation,
not real public allocations.

## Implementation status

| Component | Status |
|---|---|
| Four core/distribution switches | Configured in Batfish with six routed links and OSPF |
| Department/server SVIs and ACLs | Configured only on `dist-sw01` |
| `dist-sw02` | OSPF transit/alternate-path node; no SVIs or ACLs |
| Access switches | Design only; planned L2 trunks to `dist-sw01` |
| ASA, ISP, DMZ switch and hosts | Address plan only |

## Policy automation scope

The copilot supports IPv4 `block` and `allow` policies between configured endpoint
segments. Each endpoint can be a usable host or exact configured subnet. Policies can be
one-way or bidirectional and can match `ip`, `tcp`, `udp`, or all ICMP. TCP/UDP selectors
can include source and/or destination ports. Same-VLAN endpoint pairs are rejected because
SVI ingress ACLs do not control direct Layer-2 host-to-host traffic.

The Streamlit app stores confirmed policy records only in session state. Candidate
configuration is regenerated from the immutable `dist-sw01` baseline and validated in a
temporary Batfish snapshot; no configuration is deployed or persisted automatically.
