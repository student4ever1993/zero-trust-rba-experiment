# Zero Trust Sign-In Experiment (Risk-Based Authentication)

> This repository is one component of a university group mini-project,
> *"Zero Trust Security Assessment of a Unified National E-Government Portal: The Case of Oman."*
> It contains the data experiment that answers one of the project's research questions.
> The full report (threat model, CISA Zero Trust maturity scoring, risk register and
> recommendations) is not part of this repository.

## Research question

**RQ3:** How does context-aware (risk-based) sign-in change our ability to catch account
takeovers compared with a password-only policy, and how often does it flag legitimate
sign-ins as suspicious?

## What the experiment does

The script replays **31.3 million sign-in attempts** from the public
[RBA dataset](https://www.kaggle.com/datasets/dasgroup/rba-dataset) of Wiefling et al. (2022)
in time order. It then applies four sign-in policies to every sign-in that had a correct password:

| Policy | Rule |
|---|---|
| **P0** Perimeter | Password only. Never asks for extra verification. |
| **P1** Zero Trust: context | Asks for a second factor if **any** context feature is new for the user. |
| **P1-strict** | Asks for a second factor only if **two or more** features are new. |
| **P2** Context + threat intelligence | P1, plus a check against a known attack-IP list (upper bound). |

The context features are **country, network (ASN) and device type**. For each user, the
script learns them only from that user's earlier legitimate sign-ins. IP address and browser
version were tested and left out, because in this dataset they change on about 40% of
legitimate sign-ins. First sign-ins (no history to compare against) are excluded and
reported separately.

## Results

Evaluated on 9,236,903 sign-ins (86 account takeovers, 9,236,817 legitimate sign-ins):

| Policy | Detection rate | Challenge rate | Precision |
|---|---|---|---|
| P0 Perimeter (password only) | 0.00% | 0.00% | n/a |
| P1 Zero Trust: context | 87.21% | 16.21% | 0.005% |
| P1-strict (two or more new features) | 81.40% | 3.17% | 0.024% |
| P2 Context and threat intelligence (upper bound) | 89.53% | 20.60% | 0.004% |

- **Detection rate:** share of account takeovers that were challenged.
- **Challenge rate:** share of legitimate sign-ins that were challenged (cost to users).
- **Precision:** share of challenged sign-ins that were account takeovers.

A password alone stops none of the takeovers, because the attackers already had the password.
A simple context check catches most of them, and **P1-strict gives the best balance**: it detects
about 81% of takeovers while challenging only about 3% of legitimate sign-ins.

Full numbers are in [`results.csv`](results.csv). The write-up used in the report is in
[`results_section.txt`](results_section.txt).

## How to reproduce

```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt

# Download rba-dataset.csv (~9 GB) from Kaggle:
# https://www.kaggle.com/datasets/dasgroup/rba-dataset

.venv/bin/python rba_experiment.py path/to/rba-dataset.csv
# quick test on a subset:
.venv/bin/python rba_experiment.py path/to/rba-dataset.csv --nrows 2000000
```

A full run takes about 5 minutes; 16 GB of RAM or more is recommended. Use `--nrows` on smaller machines.

## Limitations

- The dataset is **synthesized** from a commercial (non-government) SSO service in Norway, so
  the results show the likely effect of the control, not the performance of any real portal.
- The policies are simple rules ("is this value new for this user?"), not a full risk-scoring
  model such as the one Wiefling et al. evaluated, so detection is lower than in their study.
- P2 is an upper bound because the attack-IP labels in the dataset are complete and correct.

## Dataset and citation

The dataset is licensed under CC BY 4.0 and is not included in this repository. Source:

> S. Wiefling, P. R. Jørgensen, S. Thunem, and L. Lo Iacono, "Pump Up Password Security!
> Evaluating and Enhancing Risk-Based Authentication on a Real-World Large-Scale Online
> Service," *ACM Transactions on Privacy and Security*, 2022. doi:10.1145/3546069
