from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Vlan:
    vlan_id: int
    subnet: str
    acl_name: str
    label: str
    # Layer-3 SVI address configured as the default gateway for this segment.
    # This is inventory metadata used to prevent treating the router interface
    # itself as an ordinary end host in an ACL endpoint.
    gateway: str | None = None


# Departmental VLANs.
VLANS = {
    10: Vlan(10, "10.10.10.0/24", "FINANCE_IN", "Finance", gateway="10.10.10.1"),
    20: Vlan(20, "10.20.20.0/24", "MARKETING_IN", "Marketing", gateway="10.20.20.1"),
    30: Vlan(30, "10.30.30.0/24", "SALES_IN", "Sales", gateway="10.30.30.1"),
    40: Vlan(40, "10.40.40.0/24", "IT_IN", "IT", gateway="10.40.40.1"),
}

# The server segment also has an ingress ACL so a server host can be used as
# the source endpoint of a policy. The baseline ACL permits all traffic until
# a candidate deny rule is inserted.
SERVER_VLAN = Vlan(100, "10.0.100.0/24", "SERVER_IN", "Servers", gateway="10.0.100.1")

# All L3 segments whose endpoints can be referenced by the PoC.
SEGMENTS = {**VLANS, SERVER_VLAN.vlan_id: SERVER_VLAN}

HOSTS = {
    # Host endpoints within the implemented policy scope (VLAN 100).
    "srv-app02": "10.0.100.20",
}

DESTINATIONS = {
    "server subnet": SERVER_VLAN.subnet,
    "server network": SERVER_VLAN.subnet,
    "servers": SERVER_VLAN.subnet,
}

CORE_NODES = ("core-sw01", "core-sw02")
DISTRIBUTION_NODES = ("dist-sw01", "dist-sw02")
# Only dist-sw01 owns the departmental/server SVIs and ingress ACLs.
POLICY_NODES = ("dist-sw01",)
IMPLEMENTED_NODES = CORE_NODES + DISTRIBUTION_NODES
BATFISH_NODE = ",".join(POLICY_NODES)
PROJECT_ROOT = Path(__file__).resolve().parent
DATA_DIR = PROJECT_ROOT / "data"
BASE_SNAPSHOT_PATH = PROJECT_ROOT / "network" / "snapshot"
BASE_SNAPSHOT_NAME = "baseline"
NETWORK_NAME = "acl-copilot"
