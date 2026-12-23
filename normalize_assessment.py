# Source for inspection. Lab addresses replaced by documentation addresses.
"""Collate the CP2 v2 assessment from the saved Nmap, ZAP and Ubuntu inputs."""

import argparse
from collections import defaultdict
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
from urllib.parse import parse_qs, urlsplit, urlunsplit
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[1]
T12 = "evidence/TASK-12"
FREEZE = f"{T12}/baseline-freeze.json"
INPUTS = f"{T12}/manual-input-freeze.json"
SCHEMA = "evidence/TASK-07/schema.json"
REVIEW = f"{T12}/full01-review/reviewed-baseline.json"
IDENTITIES = f"{T12}/baseline-identity-map.json"
ZAP_ID = "20261117-v2baseline01/zap-v2main02"
ASSETS = {"A02": "192.0.2.20", "A03": "192.0.2.30"}
ARRAY_FIELDS = ("cwe", "cve", "raw_evidence", "contributors", "threat_links", "mitigation_links")
SOURCE_REF_FIELDS = ("source_file", "source_locator", "source_record_id")
CVE = re.compile(r"CVE-\d{4}-\d{4,}")


class InputError(ValueError):
    """An input was unreadable, incomplete or inconsistent."""


def require(condition, message):
    if not condition:
        raise InputError(message)


def compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def file_sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (ValueError, OSError) as exc:
        raise InputError(f"Invalid or unreadable JSON: {path}") from exc


def read_xml(path):
    try:
        raw = path.read_bytes()
        require(b"<!ENTITY" not in raw.upper(), f"Unexpected entity declaration: {path}")
        return ET.fromstring(raw)
    except (ET.ParseError, OSError) as exc:
        raise InputError(f"Invalid or unreadable XML: {path}") from exc


def source_identity(record):
    return tuple(record[field] for field in SOURCE_REF_FIELDS)


def json_list(data, key):
    require(isinstance(data, dict) and isinstance(data.get(key), list), f"Missing or invalid array: {key}")
    require(all(isinstance(item, dict) for item in data[key]), f"Non-object record in {key}")
    return data[key]


def field(data, key, types=str):
    value = data.get(key)
    require(type(value) in (types if isinstance(types, tuple) else (types,)) and value != "",
            f"Missing or invalid field: {key}")
    return value


def optional_text(data, key):
    value = data.get(key)
    require(value is None or isinstance(value, str), f"Invalid text field: {key}")
    return value or None


def canonical_url(url):
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    require(scheme in {"http", "https"} and parts.hostname and parts.username is None,
            "Invalid HTTP URL or URL with user info")
    host = parts.hostname
    netloc = f"[{host}]" if ":" in host else host
    default_port = {"http": 80, "https": 443}[scheme]
    if parts.port is not None and parts.port != default_port:
        netloc += f":{parts.port}"
    return urlunsplit((scheme, netloc, parts.path, parts.query, ""))


class FrozenInputs:
    def __init__(self, root, entries):
        self.root = root.resolve()
        self.entries = {item["path"]: item for item in entries}
        require(len(self.entries) == len(entries), "Duplicate path in input manifest")
        for name, item in self.entries.items():
            path = self.path(name)
            require(path.is_file() and path.stat().st_size == item["bytes"] and file_sha(path) == item["sha256"],
                    f"Input integrity failure: {name}")

    def path(self, name):
        path = (self.root / name).resolve()
        require(path.is_relative_to(self.root), f"Path outside workspace: {name}")
        return path

    def reference(self, name, locator, record_id):
        require(name in self.entries, f"Contributor absent from input manifest: {name}")
        return {"source_record_id": str(record_id), "source_file": name,
                "source_sha256": self.entries[name]["sha256"], "source_locator": locator}


def new_record(schema, source, tool, asset, run_id, title, **fields):
    record = dict.fromkeys(schema["required"])
    record.update({key: [] for key in ARRAY_FIELDS})
    record.update(source, source_tool=tool, asset_id=asset, host=ASSETS[asset],
                  run_id=run_id, phase="baseline", title=title, missing_reasons={}, **fields)
    return record


def cite(name, locator):
    return f"{name}#{locator}"


def verify_zap_mirror(path, alerts):
    root = read_xml(path)
    mirrored = root.findall("alert")
    require(root.tag == "alerts" and len(mirrored) == len(root) == len(alerts), "ZAP XML instance count differs")
    for row, native in zip(mirrored, alerts):
        require(len({node.tag for node in row}) == len(row) and {node.tag for node in row} == set(native),
                "ZAP XML fields differ from JSON")
        for node in row:
            value = native[node.tag]
            if isinstance(value, dict):
                # The native export represents each entry as a tag/key/value triplet.
                require(all(child.tag == "tag" and [item.tag for item in child] == ["key", "value"]
                            for child in node), f"Invalid ZAP XML mapping: {node.tag}")
                actual = {child.findtext("key"): child.findtext("value", "") for child in node}
                require(len(actual) == len(node) and actual == value, f"ZAP XML mapping differs: {node.tag}")
            else:
                require(not len(node) and (node.text or "") == ("" if value is None else str(value)),
                        f"ZAP XML value differs: {node.tag}")


def parameter_location(alert, message, url, parameter):
    vector = optional_text(alert, "inputVector")
    if vector in ("querystring", "form"):
        return {"querystring": "query", "form": "form"}[vector]
    if not parameter:
        return None
    if "cookie:" + parameter in (optional_text(alert, "other") or ""):
        return "response_cookie"
    if parameter.casefold() in {"x-frame-options", "x-content-type-options"}:
        return "response_header"
    if parameter in parse_qs(url.query, keep_blank_values=True):
        return "query"
    if parameter in parse_qs(optional_text(message, "requestBody") or "", keep_blank_values=True):
        return "form"
    return None


def parse_zap(alerts, messages, files, schema, report, message_report):
    messages_by_id = {}
    for i, message in enumerate(messages):
        mid = str(field(message, "id", (str, int)))
        require(mid not in messages_by_id, f"Duplicate ZAP message ID: {mid}")
        messages_by_id[mid] = (i, message)
    records = []
    ids = set()
    for i, alert in enumerate(alerts):
        record_id = str(field(alert, "id", (str, int)))
        require(record_id not in ids, f"Duplicate native ZAP source ID: {record_id}")
        ids.add(record_id)
        mid = str(field(alert, "messageId", (str, int)))
        require(mid in messages_by_id, f"Missing message reference for ZAP alert {record_id}")
        message_index, message = messages_by_id[mid]
        url = field(alert, "url")
        canonical_url(url)
        parts = urlsplit(url)
        matched_assets = [asset for asset, host in ASSETS.items() if host == parts.hostname]
        require(len(matched_assets) == 1, f"ZAP alert {record_id} has an out-of-scope host")
        method = field(alert, "method")
        require(method == field(message, "requestHeader").split(" ", 1)[0],
                f"ZAP request method differs for alert {record_id}")
        source = files.reference(report, f"$.alerts[{i}]", record_id)
        msg = files.reference(message_report, f"$.messages[{message_index}]", "message:" + mid)
        stamp = str(field(message, "timestamp", (str, int)))
        require(stamp.isdecimal(), f"Invalid native timestamp for ZAP alert {record_id}")
        parameter = optional_text(alert, "param")
        location = parameter_location(alert, message, parts, parameter)
        record = new_record(schema, source, "ZAP", matched_assets[0], ZAP_ID, field(alert, "alert"),
                            protocol="tcp", port=parts.port or (443 if parts.scheme == "https" else 80),
                            service=parts.scheme, url=url, parameter=parameter, parameter_location=location,
                            method=method, scanner_severity=optional_text(alert, "risk"),
                            observed_timestamp=stamp, record_kind="candidate")
        cwe = str(alert.get("cweid", ""))
        if cwe.isdecimal() and int(cwe) > 0:
            record["cwe"] = [cwe]
        else:
            record["missing_reasons"]["cwe"] = "No valid CWE supplied; native sentinel preserved in source: " + cwe
        record["cve"] = sorted(set(CVE.findall(str(alert.get("cve") or ""))))
        if not record["cve"]:
            record["missing_reasons"]["cve"] = "Not supplied by this native ZAP alert; no CVE guessed."
        if record["scanner_severity"] is None:
            record["missing_reasons"]["scanner_severity"] = "Not supplied by the native alert."
        if parameter is None:
            record["missing_reasons"]["parameter"] = "Not applicable: response/page-wide source alert has no named parameter."
        if location is None:
            record["missing_reasons"]["parameter_location"] = (
                "Not applicable to an unnamed parameter." if parameter is None else
                "Not established from native input vector/recorded parameter evidence.")
        record["contributors"] = [source, msg]
        record["raw_evidence"] = [cite(ref["source_file"], ref["source_locator"]) for ref in (source, msg)]
        records.extend(split_cves(record))
    return records


def split_cves(record):
    if len(record["cve"]) <= 1:
        return [record]
    return [dict(record, cve=[cve], source_record_id=f"{record['source_record_id']}::{cve}")
            for cve in record["cve"]]


def parse_fallback(conditions, files, schema, report):
    records = []
    seen = set()
    for i, condition in enumerate(conditions):
        parent_id = field(condition, "assessment_condition_id")
        asset = field(condition, "asset_id")
        require(asset in ASSETS and parent_id not in seen, f"Invalid asset or repeated vendor condition: {parent_id}")
        seen.add(parent_id)
        if not field(condition, "native_condition_result", bool):
            continue
        below = [p for p in json_list(condition, "package_results") if field(p, "state") == "BELOW_VENDOR_FIXED_VERSION"]
        members = field(condition, "cves", list)
        require(below and members and all(isinstance(c, str) and CVE.fullmatch(c) for c in members) and
                len(set(members)) == len(members), f"Invalid true vendor condition: {parent_id}")
        locator = f"$.definition_asset_conditions[{i}]"
        source = files.reference(report, locator, parent_id)
        inventory_path = field(condition, "platform_inventory_path")
        inventory = files.reference(inventory_path, "$", "inventory:" + asset)
        require(inventory["source_sha256"] == field(condition, "platform_inventory_sha256"),
                f"Vendor condition inventory hash mismatch: {parent_id}")
        stamp = field(read_json(files.path(inventory_path)), "ended_utc")
        require(datetime.fromisoformat(stamp).utcoffset() is not None, f"Inventory timestamp lacks offset: {asset}")
        definition = field(condition, "definition_id")
        corpus = files.reference(field(condition, "corpus_path"), f"definition[@id='{definition}']", definition)
        require(corpus["source_sha256"] == field(condition, "corpus_sha256"), f"Vendor corpus hash differs: {parent_id}")
        packages = []
        for package in below:
            ref = files.reference(field(package, "source_path"), field(package, "source_locator"),
                                  "package:" + field(package, "binary_name"))
            require(ref["source_sha256"] == field(package, "source_sha256"), f"Package hash differs: {parent_id}")
            packages.append(ref)
        for cve in members:
            record = new_record(schema, source, "Ubuntu USN package comparison", asset, "20261117-fallback01",
                                f"{field(condition, 'title')} — {cve}", cve=[cve],
                                scanner_severity=optional_text(condition, "native_vendor_severity"),
                                observed_timestamp=stamp, record_kind="candidate")
            record["source_record_id"] = f"{parent_id}::{cve}"
            record["missing_reasons"].update(
                cwe="Not supplied by selected native vendor-condition record.",
                url="Package-level condition; no affected application URL established.",
                parameter="Not applicable to package-level source.",
                parameter_location="Not applicable to package-level source.",
                method="Not applicable to package-level source.",
                port="No CVE-specific listener attribution before component/applicability review.",
                protocol="Package/source condition does not establish a transport.",
                service="Selected binaries span roles; no common exposed-service assertion before review.")
            if record["scanner_severity"] is None:
                record["missing_reasons"]["scanner_severity"] = "Not supplied by the vendor condition."
            record["raw_evidence"] = [cite(report, locator), cite(inventory_path, "$")]
            record["contributors"] = [source, inventory, *packages, corpus]
            records.append(record)
    return records


def parse_nmap(root, files, schema, path, role, asset, phase):
    finish = root.find("./runstats/finished")
    totals = root.find("./runstats/hosts")
    require(root.tag == "nmaprun" and root.get("scanner") == "nmap" and finish is not None
            and finish.get("exit") == "success" and totals is not None, "Nmap native completion missing or failed")
    epoch = root.get("start", "")
    require(epoch.isdecimal(), "Nmap missing native start time")
    stamp = datetime.fromtimestamp(int(epoch), timezone.utc).isoformat()
    run_id = f"20261103-baseline01/{role}/{phase}"
    hosts = root.findall("host")
    require(totals.get("up", "").isdecimal() and int(totals.get("up")) ==
            sum(h.find("status") is not None and h.find("status").get("state") == "up" for h in hosts),
            "Nmap host summary disagrees with host records")
    records, diagnostics = [], []
    for hi, host in enumerate(hosts, 1):
        status = host.find("status")
        require(status is not None and status.get("state") in {"up", "down", "unknown"}, "Nmap host status missing")
        require(any(a.get("addr") == ASSETS[asset] for a in host.findall("address")), "Nmap unexpected host")
        for pi, port in enumerate(host.findall("./ports/port"), 1):
            state = port.find("state")
            require(state is not None and state.get("state"), "Nmap port state missing")
            if state.get("state") != "open":
                continue
            protocol = port.get("protocol", "").lower()
            port_id = port.get("portid", "")
            require(protocol and port_id.isdecimal() and 1 <= int(port_id) <= 65535, "Invalid open Nmap port")
            service = port.find("service")
            service_name = service.get("name") if service is not None else None
            location = f"./host[{hi}]/ports/port[{pi}]"
            record_id = f"NMAP-{role}-{phase}-{protocol}-{port_id}"
            port_title = f"Open {protocol.upper()} {port_id} service observation: {service_name or 'unknown'}"
            observations = [(location, record_id, port_title, False)]
            for si, script in enumerate(port.findall("script"), 1):
                sid = script.get("id")
                require(sid, "Nmap NSE script ID missing")
                sloc = f"{location}/script[{si}]"
                if not script.get("output", "").strip() and not len(script):
                    diagnostics.append(dict(locator=sloc, script=sid, status="UNAVAILABLE_DIAGNOSTIC"))
                    continue
                observations.append((sloc, f"{record_id}::{sid}", f"Nmap {sid} observation", True))
            for locator, rid, title, script in observations:
                ref = files.reference(path, locator, rid)
                record = new_record(schema, ref, "Nmap", asset, run_id, title,
                                    port=int(port_id), protocol=protocol, service=service_name,
                                    observed_timestamp=stamp, record_kind="observation")
                prefix = "Native script result" if script else "Native service observation"
                record["missing_reasons"].update(
                    cve=f"{prefix} supplies no CVE.", cwe=f"{prefix} supplies no CWE.",
                    scanner_severity=("Native script observation supplies no severity." if script else
                                      "Nmap supplies no severity for this observation."),
                    url=("Request URI not established from this native XML script node alone." if script else
                         "No specific URL in the native port/service node."),
                    parameter=("No specific input parameter supplied." if script else "Not applicable to service observation."),
                    parameter_location=("No specific input parameter supplied." if script else
                                        "Not applicable to service observation."),
                    method=("Request method not supplied by this native XML script node alone." if script else
                            "Not applicable to service observation."))
                if not service_name:
                    record["missing_reasons"]["service"] = "No service name supplied by the native port node."
                record["raw_evidence"] = [cite(path, locator)]
                record["contributors"] = [ref]
                records.append(record)
    return records, diagnostics


def derive_key(record, semantic=None):
    kind = record["record_kind"]
    title = " ".join(record["title"].split()).casefold()
    service = (record["service"] or "").casefold()
    service_key = [record["asset_id"], (record["protocol"] or "").lower(), record["port"], service]
    semantic = semantic or title
    web_key = []
    if record["url"]:
        if not record["method"] or (record["parameter"] and not record["parameter_location"]):
            return None
        web_key = [canonical_url(record["url"]), record["parameter"] or "<page-wide>",
                   sorted(set(record["cwe"])), record["method"], record["parameter_location"] or "<not-applicable>"]
    if record["cve"]:
        if len(record["cve"]) != 1 or not all(service_key):
            return None
        # Web instances with the same CVE may still be distinct request surfaces.
        return compact(["cve", record["cve"][0], *service_key, *web_key])
    if web_key:
        return compact(["web", record["asset_id"], *web_key, semantic]) if record["cwe"] else None
    if all(service_key) and title:
        prefix = "observation" if kind == "observation" else "service"
        return compact([prefix, title, *service_key])
    return None


def semantic_qualifier(alert):
    if str(alert.get("pluginId")) != "10031":
        return None
    sinks = re.findall(r"\[([^]]+)\]", optional_text(alert, "other") or "")
    if len(sinks) < 2:
        return ""  # The attribute ambiguity needs review before a merge.
    title = " ".join(field(alert, "alert").split()).casefold()
    return f"{title}|{sinks[0]}:{sinks[1]}"


def member_order(record):
    # Match the frozen preference for a full port scan over its safe-phase repeat.
    primary = 0 if record["source_file"].endswith("/tcp-services.xml") else 1
    path, locator, rid = source_identity(record)
    position = re.split(r"(\d+)", locator)
    return primary, path, tuple(int(x) if i % 2 else x for i, x in enumerate(position)), rid


def group_records(records, semantics):
    buckets = defaultdict(list)
    seen = set()
    for record in records:
        identity = source_identity(record)
        require(identity not in seen, f"Repeated source identity: {identity}")
        seen.add(identity)
        semantic = semantics.get(identity)
        canonical = None if semantic == "" else derive_key(record, semantic)
        unresolved = ["unresolved", record["asset_id"], record["source_tool"], *identity]
        buckets[(canonical or compact(unresolved), canonical)].append(record)
    return [(identity, canonical, sorted(members, key=member_order))
            for (identity, canonical), members in sorted(buckets.items())]


def attach_review(groups, reviewed, identity_map):
    review_by_key = {g["identity_key"]: g for g in reviewed}
    require(len(review_by_key) == len(reviewed) and
            set(review_by_key) == {key for key, _, _ in groups} == set(identity_map),
            "Automatically derived group keys disagree with frozen identities")
    normalized = []
    for key, canonical, members in groups:
        review = review_by_key[key]
        representative = members[0]
        expected_ids = [(r["source"], r["id"], r["source_sha256"]) for r in review["contributors"]]
        actual_ids = [(cite(r["source_file"], r["source_locator"]), r["source_record_id"], r["source_sha256"])
                      for r in members]
        require(actual_ids == expected_ids, f"Group members disagree with frozen review: {review['finding_id']}")
        require(identity_map[key] == review["finding_id"] and canonical == review["canonical_key"],
                f"Stable ID or canonical key drift: {review['finding_id']}")
        contributors = {source_identity(ref): ref for member in members for ref in member["contributors"]}
        disposition = review["disposition"]
        require((disposition == "Observation") == (representative["record_kind"] == "observation"),
                f"Observation/candidate mismatch: {review['finding_id']}")
        normalized.append(dict(
            representative, finding_id=identity_map[key], canonical_key=canonical,
            validation_status=None if disposition == "Observation" else disposition,
            raw_evidence=review["source_references"], contributors=list(contributors.values()),
            reviewer=review["reviewer"], review_timestamp=review["review_utc"],
            review_rationale=review["reason"] + (" " + review["key_qualification"] if review["key_qualification"] else "")))
    return normalized


def coverage(path, count, diagnostics=()):
    status = "VALID_WITH_DIAGNOSTIC" if diagnostics else "VALID_NONEMPTY" if count else "VALID_EMPTY"
    return {"path": path, "status": status, "records": count, "diagnostics": list(diagnostics)}


def collate(files, schema):
    paths = [p for p, item in files.entries.items() if item["role"] == "primary"]
    records, results, semantics = [], [], {}
    for path in sorted(paths):
        local = files.path(path)
        if "/TASK-09/" in path and local.suffix == ".xml":
            role = local.parent.name.removeprefix("task09-").removesuffix("01")
            require(role in {"server", "desktop"}, f"Unknown Nmap target: {path}")
            asset = {"server": "A02", "desktop": "A03"}[role]
            rows, diagnostics = parse_nmap(read_xml(local), files, schema, path, role, asset, local.stem)
            results.append(coverage(path, len(rows), diagnostics))
        elif "/TASK-10/" in path and local.name == "report.json":
            sibling = str(Path(path).parent.as_posix())
            messages = f"{sibling}/messages-redacted.json"
            mirror = f"{sibling}/report.xml"
            controller = f"{sibling}/result.json"
            require(all(name in files.entries for name in (messages, mirror, controller)), "Missing sealed ZAP supporting file")
            alerts = json_list(read_json(local), "alerts")
            result = read_json(files.path(controller))
            require(result.get("all_pass") is True and result.get("alert_records") == len(alerts),
                    "ZAP acquisition incomplete or alert count differs")
            verify_zap_mirror(files.path(mirror), alerts)
            rows = parse_zap(alerts, json_list(read_json(files.path(messages)), "messages"), files, schema, path, messages)
            semantics.update({source_identity(r): semantic_qualifier(alerts[int(re.search(r"\d+", r["source_locator"])[0])])
                              for r in rows})
            results.append(coverage(path, len(rows)))
            results.append({"path": mirror, "status": "VERIFIED_MIRROR", "records": 0, "mirrored_alerts": len(alerts)})
        elif path == "evidence/TASK-11/fallback-assessment.json":
            conditions = json_list(read_json(local), "definition_asset_conditions")
            rows = parse_fallback(conditions, files, schema, path)
            result = coverage(path, len(rows))
            result["true_parent_conditions"] = sum(c["native_condition_result"] for c in conditions)
            result["false_conditions"] = len(conditions) - result["true_parent_conditions"]
            results.append(result)
        else:
            raise InputError(f"No parser for primary source: {path}")
        records.extend(rows)
    return records, results, semantics


def json_out(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")


def cell(value):
    return compact(value) if isinstance(value, (list, dict)) else "" if value is None else str(value)


def schema_csv(path, schema, rows):
    headers = schema["required"]
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(headers)
        writer.writerows([cell(row[key]) for key in headers] for row in rows)


def run(out, collation_only=False):
    out = out.resolve()
    require(not out.exists(), f"Choose a new output directory: {out}")
    manifest = read_json(ROOT / INPUTS)
    files = FrozenInputs(ROOT, manifest["files"])
    schema = read_json(files.path(SCHEMA))
    rows, results, semantics = collate(files, schema)
    normalized = None
    if not collation_only:
        freeze = read_json(ROOT / FREEZE)
        require(freeze["input_files"] == manifest["files"] and freeze["input_set_id"] == manifest["input_set_id"]
                and file_sha(ROOT / INPUTS) == freeze["input_manifest"]["sha256"], "Input manifest differs from baseline freeze")
        reviewed = FrozenInputs(ROOT, [r for r in freeze["reviewed_outputs"] if r["path"] in {IDENTITIES, REVIEW}])
        require(set(reviewed.entries) == {IDENTITIES, REVIEW}, "Missing sealed reviewed group or ID map")
        normalized = attach_review(group_records(rows, semantics), read_json(reviewed.path(REVIEW)),
                                   read_json(reviewed.path(IDENTITIES)))
        require(len(rows) == freeze["source_instances"] and len(normalized) == freeze["reviewed_groups"],
                "Baseline population count drift")
    out.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=out.parent) as temp:
        stage = Path(temp).resolve() / "results"
        stage.mkdir()
        json_out(stage / "source-records.json", rows)
        schema_csv(stage / "source-records.csv", schema, rows)
        json_out(stage / "source-coverage.json", results)
        if normalized is not None:
            json_out(stage / "normalized-findings.json", normalized)
            schema_csv(stage / "normalized-findings.csv", schema, normalized)
        stage.rename(out)
    return len(rows), len(normalized) if normalized is not None else None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path, help="New output directory")
    parser.add_argument("--collation-only", action="store_true", help="Export source rows without review or grouping")
    args = parser.parse_args()
    try:
        records, groups = run(args.out, args.collation_only)
    except (InputError, OSError, KeyError, TypeError, ValueError, OverflowError) as exc:
        parser.exit(1, f"FAILED_INPUT_OR_OUTPUT: {exc}\n")
    print(f"PASS: {records} source records, {groups if groups is not None else 'no reviewed'} groups")


if __name__ == "__main__":
    main()
