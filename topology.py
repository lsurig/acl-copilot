import streamlit as st


# Target enterprise drawing. The current Batfish snapshot implements the four
# routed core/distribution switches. Perimeter, DMZ, access and host devices are
# design-only/future increments, shown here to make the intended architecture clear.
# Layout follows the requested hierarchy: Internet -> ISP -> firewall -> core /
# distribution, with the DMZ alongside the core/distribution fabric.
TARGET_TOPOLOGY = r"""
digraph EnterpriseNetwork {
  graph [
    rankdir=TB,
    newrank=true,
    compound=true,
    bgcolor="transparent",
    // Upper bound for the rendered drawing, in inches (Graphviz points / 72).
    // Browsers draw 1 pt as 1.33 px, so the natural 882 x 773 pt layout would
    // be about 1180 x 1030 px; this caps it at about 790 x 690 px (height is the limit).
    size="10,8",
    pad="0.12",
    nodesep="0.22",
    ranksep="0.24",
    splines=polyline,
    outputorder=edgesfirst,
    forcelabels=true,
    fontname="Arial",
    fontsize=14,
    fontcolor="#e2e8f0",
    labelloc="t",
    label="ACL COPILOT · ENTERPRISE NETWORK · ROUTED OSPF CORE / DISTRIBUTION"
  ];

  node [
    shape=box,
    style="rounded,filled",
    fontname="Arial",
    fontsize=10,
    color="#94a3b8",
    fillcolor="#f8fafc",
    fontcolor="#172033",
    penwidth=1.5,
    margin="0.10,0.05"
  ];

  edge [
    color="#64748b",
    penwidth=1.6,
    dir=none,
    fontname="Arial",
    fontsize=8,
    fontcolor="#cbd5e1"
  ];

  // --------------------- Internet / WAN ---------------------
  subgraph cluster_wan {
    label="INTERNET / WAN · TEST-NET ADDRESSES";
    color="#f59e0b";
    fontcolor="#f59e0b";
    style="rounded";
    penwidth=2;
    margin=8;
    fontsize=12;
    labeljust="l";

    inet_srv01 [
      label="inet-srv01\nInternet test server\n198.51.100.10/24\nGW: 198.51.100.1",
      fillcolor="#fff7ed",
      color="#ea580c"
    ];
    internet_external [
      label="Internet\nSimulated external networks",
      fillcolor="#fef3c7",
      color="#f59e0b"
    ];
    isp_rtr01 [
      label="isp-rtr01\nISP edge router\nTo ASA: 203.0.113.2/30\nTest LAN: 198.51.100.1/24",
      fillcolor="#ffedd5",
      color="#ea580c",
      penwidth=2
    ];
    { rank=same; inet_srv01; internet_external; }
    inet_srv01 -> isp_rtr01 [color="#f59e0b"];
    internet_external -> isp_rtr01 [color="#f59e0b"];
  }

  // ------------------------- Link legend -------------------------
  link_legend [
    shape=box,
    style="rounded,filled",
    color="#94a3b8",
    fillcolor="#0f172a",
    fontcolor="#e2e8f0",
    fontsize=9,
    margin="0.18,0.12",
    label="LINK LEGEND\n- - - Dashed: planned / redundant / peer\n──── Solid: primary physical / routed link"
  ];
  { rank=same; inet_srv01; link_legend; }
  inet_srv01 -> link_legend [style=invis, weight=1];

  // ----------------------- Perimeter firewall -----------------------
  subgraph cluster_security {
    label="PERIMETER SECURITY · DESIGN ONLY";
    color="#f87171";
    fontcolor="#f87171";
    style="rounded";
    penwidth=2;
    margin=8;
    fontsize=12;
    labeljust="l";

    fw_asa01 [
      label="fw-asa01\nCisco ASA Firewall\nOutside: 203.0.113.1/30\nInside: 10.0.2.1/29\nDMZ: 10.0.200.1/24\nNAT/PAT · Stateful policy",
      fillcolor="#fee2e2",
      color="#dc2626",
      penwidth=2
    ];
  }

  // ISP is above the firewall; the outside link uses TEST-NET-3 addresses.
  isp_rtr01 -> fw_asa01 [
    color="#f87171",
    penwidth=2.2,
    xlabel=<<table border="0" cellborder="0" cellpadding="2" bgcolor="#e2e8f0"><tr><td><font color="#0f172a" point-size="8">203.0.113.0/30</font></td></tr></table>>
  ];

  // ------------------ Core and DMZ side-by-side ------------------
  subgraph cluster_core {
    label="CORE LAYER (L3) · OSPF AREA 0";
    color="#60a5fa";
    fontcolor="#38bdf8";
    style="rounded";
    penwidth=2;
    margin=8;
    fontsize=12;
    labeljust="l";

    core_sw01 [
      label="core-sw01\nArista EOS · Layer 3\nRouter ID: 10.255.255.1\nTo dist-sw01: 10.0.1.1/30\nTo dist-sw02: 10.0.1.5/30\nFuture ASA transit: 10.0.2.2/29",
      fillcolor="#dbeafe",
      color="#2563eb"
    ];
    core_sw02 [
      label="core-sw02\nArista EOS · Layer 3\nRouter ID: 10.255.255.2\nTo dist-sw01: 10.0.1.9/30\nTo dist-sw02: 10.0.1.13/30\nFuture ASA transit: 10.0.2.3/29",
      fillcolor="#dbeafe",
      color="#2563eb"
    ];
    { rank=same; core_sw01; core_sw02; }
  }

  subgraph cluster_dmz {
    label="DMZ / PUBLIC SERVER FARM · VLAN 200";
    color="#f59e0b";
    fontcolor="#f59e0b";
    style="rounded";
    penwidth=2;
    margin=8;
    fontsize=12;
    labeljust="l";

    dmz_sw01 [
      label="dmz-sw01\nArista EOS · Layer 2\nDMZ subnet: 10.0.200.0/24\nManagement IP: TBD",
      fillcolor="#ffedd5",
      color="#ea580c"
    ];
    srv_web01 [
      label="srv-web01\nPublic web server\n10.0.200.10/24\nGW: 10.0.200.1",
      fillcolor="#fff7ed",
      color="#ea580c"
    ];
    srv_app01 [
      label="srv-app01\nPublic application server\n10.0.200.20/24\nGW: 10.0.200.1",
      fillcolor="#fff7ed",
      color="#ea580c"
    ];
    dmz_sw01 -> srv_web01 [color="#94a3b8"];
    dmz_sw01 -> srv_app01 [color="#94a3b8"];
  }

  // Put the DMZ to the left of the core and distribution fabric. Its switch
  // shares the core rank; its public hosts share the distribution rank.
  { rank=same; dmz_sw01; core_sw01; core_sw02; }
  dmz_sw01 -> core_sw01 [style=invis, weight=100];

  // Planned ASA inside links to both core switches; not in the Batfish snapshot.
  fw_asa01 -> core_sw01 [
    style=dashed,
    color="#f87171",
    penwidth=1.8,
    xlabel=<<table border="0" cellborder="0" cellpadding="2" bgcolor="#e2e8f0"><tr><td><font color="#0f172a" point-size="8">10.0.2.0/29 · planned</font></td></tr></table>>
  ];
  fw_asa01 -> core_sw02 [style=dashed, color="#f87171", constraint=false];

  // Firewall DMZ interface to the DMZ switch (design-only physical connection).
  fw_asa01 -> dmz_sw01 [
    color="#f59e0b",
    penwidth=1.8
  ];

  // --------------------- Distribution layer ---------------------
  subgraph cluster_distribution {
    label="DISTRIBUTION LAYER (L3) · OSPF AREA 0";
    color="#818cf8";
    fontcolor="#818cf8";
    style="rounded";
    penwidth=2;
    margin=8;
    fontsize=12;
    labeljust="l";

    dist_sw01 [
      label="dist-sw01\nArista EOS · Layer 3\nRouter ID: 10.255.255.3\nSVI gateways + ACL enforcement\nVLANs 10 / 20 / 30 / 40 / 100\nCore uplinks: 10.0.1.2/30, 10.0.1.10/30",
      fillcolor="#e0e7ff",
      color="#4f46e5",
      penwidth=2
    ];
    dist_sw02 [
      label="dist-sw02\nArista EOS · Layer 3\nRouter ID: 10.255.255.4\nRouted transit / alternate paths only\nNo departmental or server SVIs\nCore uplinks: 10.0.1.6/30, 10.0.1.14/30",
      fillcolor="#eef2ff",
      color="#6366f1"
    ];
    { rank=same; dist_sw01; dist_sw02; }
  }

  // Core/distribution full-mesh routed links: solid primary L3 paths.
  core_sw01 -> dist_sw01 [color="#64748b"];
  core_sw01 -> dist_sw02 [color="#64748b"];
  core_sw02 -> dist_sw01 [color="#64748b"];
  core_sw02 -> dist_sw02 [color="#64748b"];

  // Peer links are dashed and do not determine vertical rank placement.
  core_sw01 -> core_sw02 [
    style=dashed,
    color="#f59e0b",
    penwidth=1.8,
    label="CORE-CORE · 10.0.1.16/31",
    constraint=false
  ];
  core_sw01 -> core_sw02 [style=invis, weight=150];
  dist_sw01 -> dist_sw02 [
    style=dashed,
    color="#f59e0b",
    penwidth=1.8,
    label="DIST-DIST · 10.0.1.18/31",
    constraint=false
  ];
  dist_sw01 -> dist_sw02 [style=invis, weight=150];

  // ---------------------- Access / server edge ----------------------
  subgraph cluster_access {
    label="ACCESS LAYER (L2) · USER VLANS / DEPARTMENTS · FUTURE";
    color="#34d399";
    fontcolor="#34d399";
    style="rounded";
    penwidth=2;
    margin=8;
    fontsize=12;
    labeljust="l";

    access_sw03 [
      label="access-sw03\nArista EOS · Layer 2\nIT",
      fillcolor="#dcfce7",
      color="#16a34a"
    ];
    access_sw02 [
      label="access-sw02\nArista EOS · Layer 2\nSales",
      fillcolor="#dcfce7",
      color="#16a34a"
    ];
    access_sw01 [
      label="access-sw01\nArista EOS · Layer 2\nFinance + Marketing",
      fillcolor="#dcfce7",
      color="#16a34a"
    ];
    vlan40 [
      label="IT\nVLAN 40 · 10.40.40.0/24\nGW: 10.40.40.1",
      fillcolor="#f8fafc",
      color="#94a3b8"
    ];
    vlan30 [
      label="SALES\nVLAN 30 · 10.30.30.0/24\nGW: 10.30.30.1",
      fillcolor="#f8fafc",
      color="#94a3b8"
    ];
    vlan10 [
      label="FINANCE\nVLAN 10 · 10.10.10.0/24\nGW: 10.10.10.1",
      fillcolor="#f8fafc",
      color="#94a3b8"
    ];
    vlan20 [
      label="MARKETING\nVLAN 20 · 10.20.20.0/24\nGW: 10.20.20.1",
      fillcolor="#f8fafc",
      color="#94a3b8"
    ];

    { rank=same; access_sw03; access_sw02; access_sw01; }
    { rank=same; vlan40; vlan30; vlan10; vlan20; }

    access_sw03 -> vlan40 [color="#94a3b8"];
    access_sw02 -> vlan30 [color="#94a3b8"];
    access_sw01 -> vlan10 [color="#94a3b8"];
    access_sw01 -> vlan20 [color="#94a3b8"];
  }

  subgraph cluster_servers {
    label="INTERNAL SERVER NETWORK";
    color="#34d399";
    fontcolor="#34d399";
    style="rounded";
    penwidth=2;
    margin=8;
    fontsize=12;
    labeljust="l";

    servers [
      label="SERVERS VLAN 100\n10.0.100.0/24\nGW: 10.0.100.1",
      fillcolor="#dcfce7",
      color="#16a34a"
    ];
    srv_app02 [
      label="srv-app02\nInternal application server\n10.0.100.20/24\nGW: 10.0.100.1",
      fillcolor="#f0fdf4",
      color="#16a34a"
    ];
    { rank=same; servers; srv_app02; }
    servers -> srv_app02 [color="#94a3b8"];
  }

  // Planned L2 uplinks and internal server access from the sole SVI gateway.
  // These devices are not present in the current Batfish snapshot.
  dist_sw01 -> access_sw03 [color="#94a3b8"];
  dist_sw01 -> access_sw02 [color="#94a3b8"];
  dist_sw01 -> access_sw01 [color="#94a3b8"];
  dist_sw01 -> servers [color="#94a3b8"];

  // Maintain the requested left-to-right order: DMZ, core/distribution,
  // departmental access, and internal server network.
  { rank=same; access_sw03; servers; }
  access_sw01 -> servers [style=invis, weight=20];
}
"""


def show_topology():
    st.subheader("ACL Copilot — target enterprise network topology")
    # Natural size (capped by the graph's size attribute, about 790 x 690 px) instead
    # of stretching to the column width, which makes it taller than the screen.
    st.graphviz_chart(TARGET_TOPOLOGY, width="content")

    with st.expander("Link addressing and topology notes", expanded=False):
        st.markdown(
            """
**Routed core/distribution links (OSPF area 0)**

| Connection | Addressing |
|---|---|
| core-sw01 Ethernet1 ↔ dist-sw01 Ethernet49 | 10.0.1.1/30 ↔ 10.0.1.2/30 |
| core-sw01 Ethernet2 ↔ dist-sw02 Ethernet49 | 10.0.1.5/30 ↔ 10.0.1.6/30 |
| core-sw02 Ethernet1 ↔ dist-sw01 Ethernet50 | 10.0.1.9/30 ↔ 10.0.1.10/30 |
| core-sw02 Ethernet2 ↔ dist-sw02 Ethernet50 | 10.0.1.13/30 ↔ 10.0.1.14/30 |
| core-sw01 Ethernet46 ↔ core-sw02 Ethernet46 | 10.0.1.16/31 ↔ 10.0.1.17/31 |
| dist-sw01 Ethernet46 ↔ dist-sw02 Ethernet46 | 10.0.1.19/31 ↔ 10.0.1.18/31 |

**Departmental access LANs (gateways on dist-sw01)**

| Access switch | VLAN / department | Subnet | Default gateway |
|---|---|---|---|
| access-sw01 | VLAN 10 · Finance | 10.10.10.0/24 | 10.10.10.1 |
| access-sw01 | VLAN 20 · Marketing | 10.20.20.0/24 | 10.20.20.1 |
| access-sw02 | VLAN 30 · Sales | 10.30.30.0/24 | 10.30.30.1 |
| access-sw03 | VLAN 40 · IT | 10.40.40.0/24 | 10.40.40.1 |

**Design notes**

- `dist-sw01` owns all departmental and server SVIs, default gateways and ACL enforcement.
- `dist-sw02` provides routed transit only; it has no departmental/server SVIs.
- Access VLAN trunks initially terminate on `dist-sw01`.
- The perimeter firewall connects to the ISP router on its outside interface and has planned routed inside links to both core switches.
- The firewall DMZ interface connects to the DMZ Layer-2 switch; the DMZ hosts use `10.0.200.1` as their default gateway.
- Firewall inside-link IP addressing and corresponding core routing are an address-plan/design item, not implemented in the current Batfish snapshot.
- Access switches, firewall, ISP, DMZ and endpoint devices are future increments, not part of the current Batfish snapshot.
- No MLAG, VARP or VRRP is implemented. This is routed path redundancy, not gateway redundancy.
            """
        )

    st.caption(
        "Current Batfish implementation: four Arista switches, six routed links and OSPF area 0. "
        "Access switches, firewall, ISP, DMZ and hosts are shown as planned future increments. "
        "See TARGET_TOPOLOGY.md and IP_ADDRESS_PLAN.md."
    )
