"""Reproduce the report metrics from the sanitised assessment ledgers. Offline only."""

import argparse
import csv
import json
import statistics
from collections import Counter
from pathlib import Path

# Submission edition. The calculations below use reduced, offline ledgers.
INPUT = Path(__file__).with_name("evidence.json")
DATA = json.loads(INPUT.read_text(encoding="utf-8"))


def read_rows(key):
    return DATA[key]


read_json = read_rows

# The methodological review matched the positive case and field to the exact accepted
# group below. P05 has direct transport evidence but no confirmed ZAP finding.
CASE_LINKS = {
    "GT-P01": ("CP2-F0046", "SQL Injection"),
    "GT-P02": ("CP2-F0054", "Cross Site Scripting (Reflected)"),
    "GT-P03": ("CP2-F0063", "Cross Site Scripting (Persistent)"),
    "GT-P04": ("CP2-F0041", "Directory Browsing"),
}


def calculate():
    rows = []
    def add(rq, metric, value, unit, source, note="", numerator="", denominator=""):
        rows.append(dict(rq=rq, metric=metric, value=value, unit=unit,
                         numerator=numerator, denominator=denominator,
                         evidence_path="evidence.json#" + source, interpretation=note))

    def ratio(rq, metric, numerator, denominator, source, note=""):
        value = f"{100 * numerator / denominator:.6f}" if denominator else "N/A"
        add(rq, metric, value, "percent", source, note, numerator, denominator)

    baseline_rows = read_rows("baseline")
    baseline = {row["finding_id"]: row for row in baseline_rows}
    assert len(baseline) == len(baseline_rows)
    source_rows = read_rows("reconciliation")
    assert set(baseline) == {row["finding_id"] for row in source_rows}
    assert all(row["disposition"] == (baseline[row["finding_id"]]["validation_status"]
                                     or "Observation") for row in source_rows)

    confirmed = {fid: row for fid, row in baseline.items() if row["validation_status"] == "Confirmed"}
    add("RQ1", "confirmed_groups", len(confirmed), "groups", "baseline")
    for (asset, service, tool), count in sorted(Counter((row["asset_id"], row["service"],
                                                       row["source_tool"])
                                                      for row in confirmed.values()).items()):
        add("RQ1", f"confirmed_{asset}_{service}_{tool}", count, "groups", "baseline")
    for title, count in sorted(Counter(row["title"] for row in confirmed.values()).items()):
        add("RQ1", "confirmed_type", count, "groups", "baseline", title)
    for tool in sorted({row["source_tool"] for row in baseline.values()}):
        add("RQ1", f"source_records_{tool}",
            sum(baseline[row["finding_id"]]["source_tool"] == tool for row in source_rows),
            "records", "reconciliation")
    add("RQ1", "reviewed_groups", len(baseline), "groups", "baseline")

    cases = read_json("cases")["cases"]
    positives = {case["case_id"] for case in cases if case["kind"] == "positive"}
    assert set(CASE_LINKS) <= positives
    for case_id, (finding, title) in CASE_LINKS.items():
        assert confirmed[finding]["title"] == title
        assert confirmed[finding]["source_tool"] == "ZAP"
        add("RQ2", case_id, finding, "confirmed group ID", "baseline")
    ratio("RQ2", "configured_positive_detection", len(CASE_LINKS), len(positives), "cases")
    ratio("RQ2", "zap_eligible_positive_detection", len(CASE_LINKS), len(positives), "cases")
    ratio("RQ2", "nmap_eligible_web_positive_detection", 0, 0, "cases",
          "The frozen profile confirms exposure, not application-level cases.")
    ratio("RQ2", "fallback_eligible_web_positive_detection", 0, 0, "cases",
          "Advisory applicability is a separate coverage domain.")

    candidates = [row for row in source_rows if row["disposition"] != "Observation"]
    candidate_groups = {row["finding_id"] for row in candidates}
    counts = Counter(row["disposition"] for row in candidates)
    ratio("RQ2", "rejected_records", counts["Rejected"], len(candidates), "reconciliation")
    ratio("RQ2", "rejected_among_decided_records", counts["Rejected"],
          counts["Confirmed"] + counts["Rejected"], "reconciliation")
    ratio("RQ2", "unconfirmed_records", counts["Unconfirmed"], len(candidates), "reconciliation")
    ratio("RQ2", "repeated_candidate_memberships",
          len(candidates) - len(candidate_groups), len(candidates), "reconciliation")
    ratio("RQ2", "repeated_all_memberships",
          len(source_rows) - len(baseline), len(source_rows), "reconciliation")
    for tool in ("ZAP", "Ubuntu USN package comparison"):
        included = [row for row in candidates if baseline[row["finding_id"]]["source_tool"] == tool]
        outcomes = Counter(row["disposition"] for row in included)
        duplicates = len(included) - len({row["finding_id"] for row in included})
        for status in ("Confirmed", "Rejected", "Unconfirmed"):
            add("RQ2", f"{tool}: {status} records", outcomes[status], "records", "reconciliation")
        ratio("RQ2", f"{tool}: rejected records", outcomes["Rejected"], len(included), "reconciliation")
        ratio("RQ2", f"{tool}: repeated memberships", duplicates, len(included), "reconciliation")

    ranked_rows = read_rows("rankings")
    assert {row["finding_id"] for row in ranked_rows} == set(confirmed)
    ranked = [row for row in ranked_rows if all(row["rank_" + x] for x in "abc")]
    sort_rules = {
        "a": lambda row: (-float(row["cvss_base"]), row["finding_id"]),
        "b": lambda row: (-int(row["pre_score"]), -float(row["cvss_base"]), row["finding_id"]),
        "c": lambda row: (-int(row["post_score"]), -float(row["cvss_base"]), row["finding_id"]),
    }
    for order, key in sort_rules.items():
        assert all(int(row["rank_" + order]) == rank
                   for rank, row in enumerate(sorted(ranked, key=key), 1))
    add("RQ3", "common_ranked_groups", len(ranked), "groups", "rankings")
    add("RQ3", "excluded_rank_groups", len(confirmed) - len(ranked), "groups", "rankings")
    for before, after in ("bc", "ab", "ac"):
        delta = [abs(int(row["rank_" + after]) - int(row["rank_" + before])) for row in ranked]
        add("RQ3", f"mean_absolute_rank_change_{before}_{after}",
            f"{statistics.mean(delta):.6f}" if delta else "N/A", "places", "rankings",
            numerator=sum(delta), denominator=len(delta))
        k = min(5, len(ranked))
        members = [{row["finding_id"] for row in ranked if int(row["rank_" + stage]) <= k}
                   for stage in (before, after)]
        add("RQ3", f"top_{k}_entrants_{before}_{after}", len(members[1] - members[0]),
            "groups", "rankings")
        add("RQ3", f"top_{k}_exits_{before}_{after}", len(members[0] - members[1]),
            "groups", "rankings")
    contextual_rows = [row for row in ranked_rows if row["pre_band"] and row["post_band"]]
    ratio("RQ3", "contextual_band_changes", sum(row["pre_band"] != row["post_band"]
                                               for row in contextual_rows),
          len(contextual_rows), "rankings")
    links = read_rows("links")
    add("RQ3", "supported_finding_threat_links", len(links), "links", "links")
    add("RQ3", "linked_scenarios", len({row["threat_id"] for row in links}), "scenarios", "links")
    unmatched = Counter(row["kind"] for row in read_rows("unmatched"))
    for kind, count in sorted(unmatched.items()):
        add("RQ3", "unmatched_" + kind, count, "records", "unmatched")

    recommendations = read_rows("recommendations")
    reviewed = read_rows("recommendation_review")
    assert {row["finding_id"] for row in recommendations} == set(confirmed)
    assert {row["recommendation_id"] for row in reviewed} == {
        row["recommendation_id"] for row in recommendations if row["rule_id"]}
    add("RQ4", "rules", len(read_rows("rules")), "rules", "rules")
    ratio("RQ4", "recommendation_mapping", len(reviewed), len(recommendations), "recommendations")
    rating = Counter(row["rating"] for row in reviewed)
    ratio("RQ4", "recommendations_rated_correct", rating["Correct"], len(reviewed), "recommendation_review")
    add("RQ4", "partially_correct_recommendations", rating["Partially correct"],
        "recommendations", "recommendation_review")
    add("RQ4", "incorrect_recommendations", rating["Incorrect"], "recommendations", "recommendation_review")

    post = read_rows("post")
    frozen_post = {row["finding_id"]: row for row in post if row["baseline_status"] == "Confirmed"}
    assert set(confirmed) == set(frozen_post)
    comparison = Counter(row["outcome"] for row in frozen_post.values())
    for outcome in ("closed", "unchanged", "reduced", "worsened"):
        add("RQ4", "matched_" + outcome, comparison[outcome], "findings", "post")
    newly_documented = [row for row in post if row["finding_id"] not in baseline
                        and row["post_validation"].startswith("Confirmed")]
    add("RQ4", "newly_documented_confirmed", len(newly_documented), "findings", "post",
        "One separately observed footer already existed in baseline evidence.")
    remaining = len(confirmed) - comparison["closed"]
    add("RQ4", "matched_remaining_confirmed", remaining, "findings", "post")
    add("RQ4", "post_ledger_confirmed", remaining + len(newly_documented), "findings", "post")
    ratio("RQ4", "matched_findings_reduction", comparison["closed"], len(confirmed), "post")
    ratio("RQ4", "as_recorded_ledger_count_difference",
          len(confirmed) - remaining - len(newly_documented), len(confirmed), "post",
          "Includes the newly documented pre-existing condition; not a matched scan effect.")
    designated = [row for row in frozen_post.values() if row["role"] == "designated"]
    clone = read_json("clone")
    assert clone["all_pass"]
    assert {row["mitigation"] for row in designated} == {change["plan"] for change in clone["changes"]}
    ratio("RQ4", "designated_changes_successfully_closed",
          sum(row["outcome"] == "closed" for row in designated), len(designated), "post")
    attempts = clone["attempt_history"]
    accepted = [attempt for attempt in attempts if attempt["state"] == "accepted"]
    assert {attempt["plan"] for attempt in accepted} == {row["mitigation"] for row in designated}
    ratio("RQ4", "execution_success_including_failed_m03", len(accepted), len(attempts), "clone",
          "Counts the separate rolled-back M03 execution.")
    add("RQ4", "accepted_functional_gates", sum(all(gate["checks"].values())
                                               for gate in clone["functional_gates"]),
        "gates", "clone", denominator=len(clone["functional_gates"]))
    risk = read_rows("risk")
    matched_risk = [row for row in risk if row["finding_id"] in frozen_post
                    and row["initial_context"] and row["residual_context"]]
    assert all(int(row["initial_l"]) * int(row["initial_i"]) == int(row["initial_context"])
               and (row["outcome"] == "closed" and row["residual_context"] == "0"
                    or int(row["residual_l"]) * int(row["residual_i"]) == int(row["residual_context"]))
               for row in matched_risk)
    initial = sum(int(row["initial_context"]) for row in matched_risk)
    residual = sum(int(row["residual_context"]) for row in matched_risk)
    add("RQ4", "matched_scored_groups", len(matched_risk), "groups", "risk")
    add("RQ4", "matched_initial_contextual_sum", initial, "rubric points", "risk")
    add("RQ4", "matched_residual_contextual_sum", residual, "rubric points", "risk")
    ratio("RQ4", "matched_scored_contextual_reduction", initial - residual, initial, "risk")
    add("RQ4", "unmeasurable_all_post_contextual_reduction", "N/A", "percent", "risk",
        "Scores are unavailable for 15 baseline confirmed groups and the previously present footer.")
    for stage in ("initial", "residual"):
        add("RQ4", f"{stage}_contextual_high_or_critical", sum(
            row[stage + "_band"] in {"High", "Critical"} for row in risk), "findings", "risk")
    for stage in ("baseline", "post"):
        base_scores = [float(row[stage + "_cvss_base"]) for row in risk if row[stage + "_cvss_base"]]
        add("RQ4", f"{stage}_cvss_scores_available", len(base_scores), "findings", "risk")
        add("RQ4", f"{stage}_cvss_high_or_critical", sum(score >= 7.0 for score in base_scores),
            "findings", "risk")
    nmap = read_json("network")["nmap"]
    add("RQ4", "matched_nmap_phases", sum(row["commands_match"] and row["run_complete"]
                                         and row["ports_and_services_equal"] for row in nmap),
        "phases", "network", denominator=len(nmap))
    for side, count in sorted(Counter(row["observed"] for row in read_rows("passive")).items()):
        add("RQ4", "passive_" + side, count, "mapped groups", "passive",
            "Session observations depend on the traffic each session saw.")

    workflow = read_rows("workflow")
    for row in workflow:
        if row["metric"] in {"elapsed_seconds", "copy_paste", "exports", "wall_time",
                             "median_wall_time", "export_rows", "source_membership_coverage",
                             "native_parent_coverage", "primary_file_coverage",
                             "potential_group_repeats_candidates", "potential_group_repeats_all",
                             "duplicate_source_identity_rows", "applicable_field_completeness",
                             "exact_all_submitted_value_agreement_to_student",
                             "exact_all_submitted_value_agreement", "candidate_groups",
                             "stable_id_agreement", "confirmed", "human_end_to_end_python_wall_time"}:
            label = ": ".join(value for value in (row["stage"], row["method"], row["run"], row["metric"])
                              if value)
            add("RQ5", label, row["value"], row["unit"], "workflow", row["notes"],
                row["numerator"], row["denominator"])
    return rows


def self_check(rows):
    index = {row["metric"]: str(row["value"]) for row in rows}
    expected = {
        "confirmed_groups": "28", "configured_positive_detection": "80.000000",
        "rejected_records": "15.254237", "repeated_candidate_memberships": "1.694915",
        "nmap_eligible_web_positive_detection": "N/A", "mean_absolute_rank_change_b_c": "0.000000",
        "mean_absolute_rank_change_a_b": "0.800000", "matched_closed": "4",
        "post_ledger_confirmed": "25", "matched_initial_contextual_sum": "77",
        "matched_residual_contextual_sum": "40", "matched_nmap_phases": "6",
        "execution_success_including_failed_m03": "75.000000",
        "passive_Both sessions": "29", "passive_Post-fix session only": "1",
    }
    assert all(index.get(label) == value for label, value in expected.items()), index
    for run in range(1, 4):
        prefix = f"collation: Python process: run-{run}: "
        assert index[prefix + "exact_all_submitted_value_agreement_to_student"] == "100.000000"
        assert index[f"full-workflow: Parser plus saved Codex review: run-{run}: stable_id_agreement"] == "100.000000"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="Directory for regenerated analysis outputs")
    config = parser.parse_args()
    rows = calculate()
    self_check(rows)
    config.out.mkdir(parents=True, exist_ok=True)
    with (config.out / "metrics.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    print(f"Verified {len(rows)} metrics from {len(DATA)} data sections.")
    for row in rows:
        if row["metric"] in {"confirmed_groups", "reviewed_groups", "configured_positive_detection",
                             "common_ranked_groups", "matched_closed", "matched_remaining_confirmed",
                             "matched_initial_contextual_sum", "matched_residual_contextual_sum"}:
            print(f'{row["rq"]}  {row["metric"]:<34} {row["value"]} {row["unit"]}')


if __name__ == "__main__":
    main()
