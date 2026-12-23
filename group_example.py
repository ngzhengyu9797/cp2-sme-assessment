"""Demonstrate the original grouping routine on two reduced directory records."""
import json
from pathlib import Path
from normalize_assessment import group_records, InputError

data = json.loads(Path(__file__).with_name("evidence.json").read_text(encoding="utf-8"))
rows = [r for r in data["reconciliation"] if r["finding_id"] == "CP2-F0041"]
# Reconstruct only the fields the grouping routine uses. The URL is a placeholder.
records = []
for row in rows:
    records.append(dict(
        source_record_id=row["source_record_id"], source_file="report.json",
        source_locator={"41": "$.alerts[25]", "44": "$.alerts[28]"}[row["source_record_id"]],
        record_kind="candidate", title="Directory Browsing", asset_id="A02",
        source_tool="ZAP", service="http", protocol="tcp", port=80,
        url="http://example.invalid/directory/", parameter="", parameter_location="",
        cwe=["548"], cve=[], method="GET"))
groups = group_records(records, {})
assert len(groups) == 1 and len(groups[0][2]) == 2
print("Source IDs:", ", ".join(r["source_record_id"] for r in groups[0][2]))
print("Groups:", len(groups), "| Saved finding:", rows[0]["finding_id"])
print("Review:", rows[0]["disposition"], "(from the saved ledger)")
try:
    group_records([records[0], records[0]], {})
except InputError:
    print("Repeated source identity rejected: PASS")
else:
    raise AssertionError("The duplicate-identity check failed")

