"""Demonstrate independent Batfish rejection of an overbroad ACL candidate."""

from batfish_validator import BatfishValidator

# Deliberately overbroad candidate: deny all TCP from IT to Sales.
candidate_intent = {
    "action": "block",
    "source_vlan": 40,
    "destination": "department vlan",
    "destination_vlan": 30,
    "protocol": "tcp",
    "source_port": None,
    "destination_port": None,
}

# Independent operator expectation: deny only TCP destination port 443.
expected_spec = {
    "action": "block",
    "source_endpoint": {"type": "subnet", "address": "10.40.40.0/24"},
    "destination_endpoint": {"type": "subnet", "address": "10.30.30.0/24"},
    "direction": "one_way",
    "protocol": "tcp",
    "source_port": None,
    "destination_port": {"operator": "eq", "start": 443, "end": 443},
}


def main() -> int:
    result = BatfishValidator().validate(candidate_intent, expected_spec=expected_spec)
    print("\n=== NEGATIVE BATFISH VALIDATION ===")
    print("Candidate: Block all TCP traffic from IT to Sales")
    print("Expected:  Block only TCP destination port 443")
    print("\nChecks:")
    for name, passed in result["checks"].items():
        print(f"  {name}: {'PASS' if passed else 'FAIL'}")
    print(f"\nOverall validation: {'PASSED' if result['passed'] else 'REJECTED'}")
    print("\nCollateral examples:")
    collateral = result["collateral_examples"]
    print(collateral.to_string(index=False) if not collateral.empty else "  No collateral examples found.")
    # This is an expected rejection; return success only when Batfish catches it.
    return 0 if not result["passed"] and not result["checks"].get("no_collateral_change", True) else 1


if __name__ == "__main__":
    raise SystemExit(main())
