# Update notes — Phase 2A core and distribution implementation

## Scope

Replaced the former single-node `arista1` Batfish snapshot with four Arista EOS nodes:
`core-sw01`, `core-sw02`, `dist-sw01`, and `dist-sw02`. The actual access switches, ASA, ISP,
DMZ switch and end hosts remain future increments.

## Implemented devices and links

- Added `core-sw01.cfg` and `core-sw02.cfg` with four routed /30 uplinks, static routes to
  the five department/server prefixes, an MLAG peer link and a separate keepalive path.
- Added `dist-sw01.cfg` and `dist-sw02.cfg` with physical SVIs (.2/.3), shared VARP gateway
  addresses (.1), mirrored ingress ACLs, two routed uplinks each, default routes to both
  core switches, an MLAG peer link and a separate keepalive path.
- Added Layer-1 edges for four routed core/distribution links, the two member links for each
  peer port-channel, and one dedicated keepalive link per pair (10 physical edges total).
- VLAN 4093 carries the MLAG peer-link segment. VLAN 4094 is reserved for the dedicated
  keepalive link; it is not carried on the peer-link trunk.

## Policy engine changes

- The inventory now identifies `CORE_NODES`, `DISTRIBUTION_NODES`, and `IMPLEMENTED_NODES`.
- Candidate ACL configuration is regenerated independently from each distribution baseline.
- Every expected policy direction is queried on both distribution switches. A pass requires
  both peers to satisfy the expected action. Per-node results are included for diagnostics.
- Collateral checks are queried per distribution peer, including unrelated ACLs, so changes
  on one peer cannot be hidden by the other.
- Streamlit insertion summaries now show the target node for each ACL change.

## Validation and tests

Offline tests include multi-device inventory/config consistency, duplicated SVI/ACL policy,
VARP gateway symmetry, routed static routes, MLAG VLAN separation, keepalive IP uniqueness,
and Layer-1 topology edges. The live smoke test checks parse status for all four configured
nodes, node presence, Layer-1 edges and sample ACL parser warnings.

The live Batfish smoke test must be run on the user's Docker container to confirm that the
installed Batfish version accepts all MLAG/VARP syntax and initializes the links as expected.
No actual device deployment is performed.

## Explicitly not implemented yet

- `access-sw01`, `access-sw02`, `access-sw03`
- `fw-asa01`, `isp-rtr01`, `dmz-sw01`
- `srv-web01`, `srv-app01`, `srv-app02`, `inet-srv01` as Batfish host nodes
- ASA NAT/security policy and WAN routing


# Update notes — Phase 2B routed OSPF fabric

## Architecture change

Replaced the Phase 2A MLAG/VARP/static-routing design with the agreed simpler gateway
architecture. All four existing switches are Layer-3 devices in an OSPF area-0 fabric.
The four core-to-distribution links remain /30 routed links; the core-core and
distribution-distribution links are now /31 routed links on Ethernet46. MLAG peer links,
keepalive VLANs, VARP and static routes have been removed.

`dist-sw01` is the sole default gateway for VLANs 10, 20, 30, 40 and 100 and the sole ACL
enforcement node. It advertises those connected networks into OSPF as passive interfaces.
`dist-sw02` is a routed transit/alternate-path node and has no departmental/server SVIs or
ACLs. The copilot candidate builder and Batfish policy checks now target `dist-sw01` only.

## Deliberate trade-off

The design does not provide default-gateway or access-uplink redundancy. Initial access VLAN
trunks terminate on `dist-sw01`; a routed link between the distribution switches does not
extend VLANs to `dist-sw02`. A future dual-active gateway design would require a separate
first-hop and access-layer design decision.

## Validation

Updated the topology consistency tests and policy-validator expectations for a single ACL
enforcement node. Offline regression suite: 292 tests passed; 5 live Batfish tests skipped
because the local Batfish API was not reachable in this environment. Live Batfish parsing,
OSPF neighbor formation, route installation and failure convergence remain to be verified
against the user's running Batfish container.
