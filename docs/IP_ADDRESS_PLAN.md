# Enterprise topology — IP address plan

This plan describes the Phase 2B routed OSPF core/distribution snapshot and future
perimeter/access/server allocations.

## 1. Department and internal server VLANs — configured on dist-sw01 only

`dist-sw01` owns the physical SVI address and default gateway for each segment. There is no
VARP/VRRP virtual address and `dist-sw02` has no departmental/server SVIs.

| VLAN | Segment | Subnet | Planned access switch | Gateway / dist-sw01 SVI |
|---:|---|---|---|---|
| 10 | FINANCE | `10.10.10.0/24` | `access-sw01` | `10.10.10.1/24` |
| 20 | MARKETING | `10.20.20.0/24` | `access-sw01` | `10.20.20.1/24` |
| 30 | SALES | `10.30.30.0/24` | `access-sw02` | `10.30.30.1/24` |
| 40 | IT | `10.40.40.0/24` | `access-sw03` | `10.40.40.1/24` |
| 100 | SERVERS | `10.0.100.0/24` | Internal server segment | `10.0.100.1/24` |

Ingress ACLs `FINANCE_IN`, `MARKETING_IN`, `SALES_IN`, `IT_IN`, and `SERVER_IN` are
configured on the corresponding SVIs on `dist-sw01`. The copilot modifies and validates
only this policy-enforcement node.

## 2. Core/distribution routed links — configured

| Link | Interface A / address | Interface B / address | Subnet |
|---|---|---|---|
| `core-sw01` ↔ `dist-sw01` | Ethernet1 — `10.0.1.1/30` | Ethernet49 — `10.0.1.2/30` | `10.0.1.0/30` |
| `core-sw01` ↔ `dist-sw02` | Ethernet2 — `10.0.1.5/30` | Ethernet49 — `10.0.1.6/30` | `10.0.1.4/30` |
| `core-sw02` ↔ `dist-sw01` | Ethernet1 — `10.0.1.9/30` | Ethernet50 — `10.0.1.10/30` | `10.0.1.8/30` |
| `core-sw02` ↔ `dist-sw02` | Ethernet2 — `10.0.1.13/30` | Ethernet50 — `10.0.1.14/30` | `10.0.1.12/30` |
| `core-sw01` ↔ `core-sw02` | Ethernet46 — `10.0.1.16/31` | Ethernet46 — `10.0.1.17/31` | `10.0.1.16/31` |
| `dist-sw01` ↔ `dist-sw02` | Ethernet46 — `10.0.1.19/31` | Ethernet46 — `10.0.1.18/31` | `10.0.1.18/31` |

All six links are routed point-to-point interfaces running OSPF process 1, area
`0.0.0.0`. Router IDs:

| Device | OSPF router ID |
|---|---|
| `core-sw01` | `10.255.255.1` |
| `core-sw02` | `10.255.255.2` |
| `dist-sw01` | `10.255.255.3` |
| `dist-sw02` | `10.255.255.4` |

The five departmental/server networks are advertised by `dist-sw01` as passive OSPF
networks. Static routes are not used in the four-switch fabric.

## 3. Redundancy model and limitations

There are two routed paths from each core switch into the distribution layer, plus a direct
core-core link and a direct distribution-distribution link. OSPF calculates routes and
reconverges after a routed-link failure. `dist-sw02` can carry transit traffic to/from
`dist-sw01`, but it is not a departmental/server default gateway.

There are no MLAG peer links, MLAG keepalive links, VARP, VRRP, HSRP, or Layer-2 inter-switch
links between the core pair or distribution pair. Ethernet46 is now a routed /31 peer link.

This simple gateway arrangement intentionally has a single gateway/ACL enforcement point.
If `dist-sw01` fails, the departmental/server gateway service is unavailable. Initial access
switch VLAN trunks are planned to terminate on `dist-sw01`; ordinary L2 dual-homing to
`dist-sw02` is not supported by this routed inter-distribution design. Access-layer and
gateway redundancy are future design work.

## 4. Internal application server — address planned, host not yet modeled

| Hostname | Role | VLAN | Address | Default gateway |
|---|---|---:|---|---|
| `srv-app02` | Internal application server | 100 | `10.0.100.20/24` | `10.0.100.1` |

## 5. DMZ address range and hosts — design only

| Item | Value |
|---|---|
| VLAN ID | 200 |
| Subnet | `10.0.200.0/24` |
| ASA DMZ interface / gateway | `10.0.200.1/24` |
| Planned static server allocation | `10.0.200.10`–`10.0.200.99` |

| Hostname | Role | Address | Default gateway |
|---|---|---|---|
| `srv-web01` | Public web server | `10.0.200.10/24` | `10.0.200.1` |
| `srv-app01` | Public application server | `10.0.200.20/24` | `10.0.200.1` |

## 6. Cisco ASA interface addressing — design only

| ASA interface / zone | Address | Connected network | Peer / purpose |
|---|---|---|---|
| `fw-asa01` outside | `203.0.113.1/30` | `203.0.113.0/30` | `isp-rtr01` at `.2/30` |
| `fw-asa01` inside | `10.0.2.1/29` | `10.0.2.0/29` | Future transit to core pair |
| `fw-asa01` dmz | `10.0.200.1/24` | `10.0.200.0/24` | DMZ VLAN 200 |

Planned core-side addresses on the future inside transit are `core-sw01` `10.0.2.2/29`
and `core-sw02` `10.0.2.3/29`. They are not configured in the current snapshot.

## 7. ISP edge and Internet test network — design only

| Device | Interface / role | Address | Network |
|---|---|---|---|
| `isp-rtr01` | Toward ASA | `203.0.113.2/30` | `203.0.113.0/30` |
| `isp-rtr01` | Internet test LAN | `198.51.100.1/24` | `198.51.100.0/24` |
| `inet-srv01` | Test host | `198.51.100.10/24` | `198.51.100.0/24` |

`203.0.113.0/24` (TEST-NET-3) and `198.51.100.0/24` (TEST-NET-2) are RFC 5737
documentation ranges, not real public allocations; they must not be used as real public
allocations.

## 8. Implementation boundary

The Batfish snapshot contains four configured Arista EOS nodes, six routed links, OSPF,
SVIs/ACLs on `dist-sw01`, and a routed-only `dist-sw02`. Access switches, ASA, ISP, DMZ
switch and host nodes remain future increments. Run `python -m unittest -v
tests.test_batfish_live_parse` against the local Batfish container to verify actual parsing,
OSPF route computation and Layer-1 edges before proceeding.
