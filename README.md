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

## Dataset

*Login Data Set for Risk-Based Authentication* (v1.0.0) by Wiefling et al., published on Zenodo:
[doi:10.5281/zenodo.6782156](https://doi.org/10.5281/zenodo.6782156), licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). It is synthesized from more than
33 million sign-ins to a large Norwegian single sign-on service. The data is not included in
this repository; download `rba-dataset.zip` (about 1.1 GB) from the Zenodo record.

Columns used: `Login Timestamp`, `User ID`, `Country`, `ASN`, `Browser Name and Version`,
`OS Name and Version`, `Device Type`, `Login Successful`, `Is Attack IP`, `Is Account Takeover`.

## Method

**Sampling.** A first pass over the file finds every user with at least one account-takeover
(ATO) sign-in. All ATO users are kept, plus a 5% random sample of the other users
(`random.Random(42).sample(sorted(other_users), round(0.05 * len(other_users)))`). Sampling is by
user, so each sampled user keeps their complete sign-in history. A second pass loads only the
sampled users. The file is read in chunks (directly from inside the ZIP if a ZIP is given).

**History.** Each user's sign-ins are sorted by time (the original row order breaks ties). A
user's history at a sign-in is the set of their *earlier* sign-ins that were successful and not
ATO, so attackers cannot add to it. Sign-ins with an incorrect password are excluded, because
every rule acts only after the password has been accepted. Sign-ins with an empty history are
also excluded (there is nothing to compare them with); the script reports how many there are and
how many of them are ATO.

**Features.** A feature is *new* when its value has not appeared in the user's history:

- **country**;
- **network** (ASN);
- **device** = (device type, browser name, OS name), with versions removed (every trailing
  token that starts with a digit is dropped, e.g. `Chrome Mobile 81.0.4044` → `Chrome Mobile`,
  `Mac OS X 10.14.6` → `Mac OS X`).

**Rules.**

| Rule | Challenges a sign-in when |
|---|---|
| P0 | never (password only) |
| P1 | any of the three features is new |
| P1-strict | two or more features are new |
| P2 | P1, or the IP is flagged `Is Attack IP` (upper bound: the dataset's attack-IP labels are complete and correct) |
| Single signals | new country; new ASN; new device; attack IP |
| Risk score | the score is above a threshold (see below) |
| P1 by history length | P1, evaluated separately for users with 1–2, 3–9 and 10+ earlier history sign-ins |

**Risk score** (simplified from Freeman et al., NDSS 2016). For each feature *f*,
p(v | user) = (count of v in history + 1) / (history length + k + 1), where *k* is the number of
distinct values of *f* in the history (add-one smoothing over the seen values plus one bin for
unseen values). The score is the sum over the three features of −log p. The AUC compares ATO
with legitimate sign-ins (ties count ½). Thresholds are chosen so that at most 5% and at most 1%
of legitimate sign-ins score above them; the rows report the challenge rate actually reached.

**Metrics** (for every rule):

- **Detection rate** = challenged ATO / all ATO, with a 95% Wilson confidence interval.
- **Challenge rate** = challenged legitimate / all legitimate sign-ins.
- **Precision** = TP / (TP + 20 × FP): legitimate sign-ins are weighted by 1/0.05 = 20, the
  inverse sampling fraction, to estimate precision on the full population.

## Results

The table below is generated from [`results.csv`](results.csv) by the script; nothing in it is
typed by hand. "ATO challenged" and "Legit. challenged" are counts in the sample (legitimate
counts are not weighted). The sample sizes and the other run counts are printed to the console.

<!-- RESULTS:START (generated from results.csv by rba_experiment.py) -->
| Rule | Detection (95% CI) | Challenge rate | Precision (weighted) | AUC | ATO challenged | Legit. challenged |
|---|---|---|---|---|---|---|
| P0: password only | 0.0% (0.0%–4.3%) | 0.00% | n/a |  | 0 / 86 | 0 / 469,385 |
| P1: any feature new | 87.2% (78.5%–92.7%) | 25.06% | 0.003% |  | 75 / 86 | 117,616 / 469,385 |
| P1-strict: two or more features new | 81.4% (71.9%–88.2%) | 5.28% | 0.014% |  | 70 / 86 | 24,798 / 469,385 |
| P2: P1 or attack IP (upper bound) | 89.5% (81.3%–94.4%) | 29.19% | 0.003% |  | 77 / 86 | 137,014 / 469,385 |
| Signal: new country | 80.2% (70.6%–87.3%) | 0.73% | 0.100% |  | 69 / 86 | 3,432 / 469,385 |
| Signal: new ASN | 86.0% (77.2%–91.8%) | 10.16% | 0.008% |  | 74 / 86 | 47,675 / 469,385 |
| Signal: new device | 43.0% (33.1%–53.6%) | 19.78% | 0.002% |  | 37 / 86 | 92,854 / 469,385 |
| Signal: attack IP | 54.7% (44.2%–64.7%) | 4.85% | 0.010% |  | 47 / 86 | 22,742 / 469,385 |
| Risk score: threshold for 5% legit. challenge | 53.5% (43.0%–63.7%) | 4.96% | 0.010% | 0.892 | 46 / 86 | 23,277 / 469,385 |
| Risk score: threshold for 1% legit. challenge | 32.6% (23.6%–43.0%) | 1.00% | 0.030% | 0.892 | 28 / 86 | 4,693 / 469,385 |
| P1, history 1-2 earlier sign-ins | 94.9% (83.1%–98.6%) | 39.54% | 0.003% |  | 37 / 39 | 62,315 / 157,594 |
| P1, history 3-9 earlier sign-ins | 90.6% (75.8%–96.8%) | 24.68% | 0.003% |  | 29 / 32 | 43,478 / 176,132 |
| P1, history 10+ earlier sign-ins | 60.0% (35.7%–80.2%) | 8.72% | 0.004% |  | 9 / 15 | 11,823 / 135,659 |
<!-- RESULTS:END -->

## How to run

```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt

# Download rba-dataset.zip from https://doi.org/10.5281/zenodo.6782156, then:
.venv/bin/python rba_experiment.py path/to/rba-dataset.zip
# or, if you extracted it:
.venv/bin/python rba_experiment.py path/to/rba-dataset.csv
```

The script writes `results.csv`, regenerates the results table in this README (pass
`--readme ''` to skip that), and prints the run summary: dataset size, ATO counts, sample size,
exclusions, evaluated sign-ins, the seed and the Python and pandas versions. It reads the file
twice in chunks of 1,000,000 rows (`--chunksize`), so it runs on a laptop.

## Limitations

- The dataset is **synthesized** from a commercial (non-government) SSO service in Norway, so
  the results show the likely effect of the controls, not the performance of any real portal.
- There are few ATO sign-ins, so detection rates have wide confidence intervals; compare rules
  through the intervals, not only the point estimates.
- All ATO users are kept but only 5% of other users, so precision is estimated by weighting
  legitimate sign-ins by 20. The legitimate sign-ins of ATO users are weighted the same way.
- The risk score is a simplified version of Freeman et al.'s model: it uses only the user's own
  history, with no population-level or attacker model.
- P2 and the attack-IP signal are upper bounds, because the dataset's attack-IP labels are
  complete and correct, which no real threat-intelligence list is.

## References

- S. Wiefling, P. R. Jørgensen, S. Thunem, and L. Lo Iacono, "Pump Up Password Security!
  Evaluating and Enhancing Risk-Based Authentication on a Real-World Large-Scale Online
  Service," *ACM Transactions on Privacy and Security*, 2022. doi:10.1145/3546069
- S. Wiefling et al., *Login Data Set for Risk-Based Authentication*, Zenodo, 2022.
  doi:10.5281/zenodo.6782156 (CC BY 4.0)
- D. Freeman, S. Jain, M. Dürmuth, B. Biggio, and G. Giacinto, "Who Are You? A Statistical
  Approach to Measuring User Authenticity," *NDSS*, 2016.
