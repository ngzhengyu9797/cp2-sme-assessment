# Network Vulnerability Assessment and Threat Modeling for Small Business Environments

This Capstone Project 2 submission lets a reader check the report calculations offline and follow two scanner records into one reviewed finding. The study used an isolated three-VM lab and synthetic data.

## Run the examples

Download the repository, extract it and open a terminal in the extracted directory. Use Python 3.11 or later with the standard library. On Windows, substitute `py` for `python` if needed. Leave assertions enabled.

```sh
python group_example.py
python analysis.py --out results
```

The first command passes two reduced records to the original grouping function. IDs 41 and 44 describe the same directory and form one group. Its saved review ID is CP2-F0041. Repeating the very same source identity instead triggers the input check.

The second command checks the saved ledgers, recalculates 142 metrics and writes `results/metrics.csv`. Each evidence path names a section in `evidence.json`. An empty score means evidence was insufficient. A zero residual score is assigned to a verified closure.

| File | Role |
| --- | --- |
| `normalize_assessment.py` | Project parser and grouping source with lab addresses replaced. The example imports its grouping function. Running the whole parser directly requires the private archive. |
| `group_example.py` | Submission example using the two saved source identities, reconstructed grouping fields and a placeholder URL. |
| `evidence.json` | Fifteen reduced data sections including the case definitions, 70 source memberships, 66 groups, review decisions, ranks, mitigation outcomes, 34 passive observations and saved timing results. |
| `analysis.py` | Submission edition of the project analysis. The input reader and output locations were adapted to the reduced data. The calculations and self-checks are retained. |

## Check the results

- RQ1 and RQ2. The 66 groups include 28 confirmed findings. Four of five predefined positive cases matched accepted ZAP findings. Cleartext login was verified separately. One case changes the percentage by 20 points.
- RQ3. Five findings had both scores, eight had only contextual scores and 15 lacked both. The five comparable ranks stayed the same after STRIDE linkage.
- RQ4. Four matched findings closed, leaving 24. A previously present footer brought the post ledger to 25. The contextual sum fell from 77 to 40 across 13 scored findings. Passive sessions saw different requests.
- RQ5. The saved benchmark covers one student submission and three timed Python collation runs. The reported spreadsheet time and process timings measure different work. Running this package recalculates the report metrics from recorded values. It does not repeat the original benchmark.

Codex assisted with implementation, technical review and preparation of these files. The calculations use saved review decisions. Reproducing them cannot establish independent human agreement. Private scanner messages, credentials, packet captures, VM images and the student workbook are excluded.

