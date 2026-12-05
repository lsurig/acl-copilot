"""Live OSPF verification for the ACL Copilot Phase 2B snapshot.

Run from the project root while the local Batfish API is running:
    python check_ospf.py

The script loads the project's immutable baseline snapshot into Batfish,
checks OSPF session compatibility, and verifies that core-sw01 learns the
five departmental/server prefixes via OSPF.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from pybatfish.client.session import Session

from inventory import BASE_SNAPSHOT_NAME, BASE_SNAPSHOT_PATH, NETWORK_NAME

EXPECTED_ESTABLISHED_SESSION_ROWS = 12
CORE_NODE = "core-sw01"
EXPECTED_OSPF_PREFIXES = {
    "10.10.10.0/24",  # Finance
    "10.20.20.0/24",  # Marketing
    "10.30.30.0/24",  # Sales
    "10.40.40.0/24",  # IT
    "10.0.100.0/24",  # Servers
}


def main() -> int:
    snapshot_path = Path(BASE_SNAPSHOT_PATH)
    if not snapshot_path.is_dir():
        print(f"ERROR: Batfish snapshot directory not found: {snapshot_path.resolve()}")
        print("Run this script from the project root.")
        return 2

    host = os.getenv("BATFISH_HOST", "localhost")
    print("=== Phase 2B OSPF verification ===")
    print(f"Batfish host: {host}")
    print(f"Network: {NETWORK_NAME}")
    print(f"Snapshot: {BASE_SNAPSHOT_NAME}")

    try:
        bf = Session(host=host)
        bf.set_network(NETWORK_NAME)
        bf.init_snapshot(
            str(snapshot_path),
            name=BASE_SNAPSHOT_NAME,
            overwrite=True,
        )

        # Batfish reports one row per local OSPF interface/session endpoint.
        # Six bidirectional adjacencies therefore appear as twelve rows.
        sessions = bf.q.ospfSessionCompatibility().answer(
            snapshot=BASE_SNAPSHOT_NAME
        ).frame()
        print("\n=== OSPF session compatibility ===")
        if sessions.empty:
            print("ERROR: Batfish returned no OSPF session rows.")
            return 1

        print(sessions.to_string(index=False))
        if "Session_Status" not in sessions.columns:
            print("ERROR: Session_Status column missing from Batfish response.")
            return 1

        statuses = sessions["Session_Status"].astype(str).str.upper()
        established_count = int((statuses == "ESTABLISHED").sum())
        non_established = sessions.loc[statuses != "ESTABLISHED"]
        print(f"\nEstablished OSPF session rows: {established_count}")
        print(f"Expected established rows: {EXPECTED_ESTABLISHED_SESSION_ROWS}")

        sessions_ok = (
            established_count == EXPECTED_ESTABLISHED_SESSION_ROWS
            and non_established.empty
        )
        if not non_established.empty:
            print("Non-established OSPF rows:")
            print(non_established.to_string(index=False))

        # Query OSPF-learned routes on core-sw01. The OSPF protocol specifier
        # includes OSPF intra-area/inter-area route families.
        routes = bf.q.routes(
            nodes=CORE_NODE,
            protocols="OSPF",
        ).answer(snapshot=BASE_SNAPSHOT_NAME).frame()
        print(f"\n=== OSPF routes on {CORE_NODE} ===")

        if routes.empty:
            print("ERROR: No OSPF routes returned on core-sw01.")
            return 1

        print(routes.to_string(index=False))
        if "Network" not in routes.columns:
            print("ERROR: Network column missing from Batfish routes response.")
            return 1

        learned_prefixes = set(routes["Network"].astype(str))
        missing_prefixes = sorted(EXPECTED_OSPF_PREFIXES - learned_prefixes)
        print("\nExpected departmental/server prefixes:")
        for prefix in sorted(EXPECTED_OSPF_PREFIXES):
            state = "PRESENT" if prefix in learned_prefixes else "MISSING"
            print(f"  {prefix}: {state}")

        routes_ok = not missing_prefixes
        if missing_prefixes:
            print("Missing expected OSPF prefixes:")
            for prefix in missing_prefixes:
                print(f"  {prefix}")

        print("\n=== RESULT ===")
        print(f"OSPF sessions: {'PASS' if sessions_ok else 'FAIL'}")
        print(f"Core OSPF routes: {'PASS' if routes_ok else 'FAIL'}")
        overall_ok = sessions_ok and routes_ok
        print(f"Overall: {'PASS' if overall_ok else 'FAIL'}")
        return 0 if overall_ok else 1

    except Exception as exc:
        print(f"ERROR: {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
