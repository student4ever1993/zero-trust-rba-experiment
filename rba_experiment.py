#!/usr/bin/env python3
"""
rba_experiment.py - Data experiment for RQ3: risk-based sign-in rules on the
public RBA dataset of Wiefling et al. (Zenodo, doi:10.5281/zenodo.6782156,
CC BY 4.0).

Usage:
    python rba_experiment.py path/to/rba-dataset.zip      # or the extracted rba-dataset.csv

Method (see README.md for the full description):
  1. Pass 1 over the file: find every user with at least one account-takeover
     (ATO) sign-in.
  2. Keep all ATO users plus a 5% random sample of the other users
     (random.Random(42)); each sampled user keeps the complete sign-in history.
  3. Pass 2: load the sampled users' sign-ins, sort each user's sign-ins by time.
     A user's history = their EARLIER sign-ins that were successful and not ATO.
  4. Evaluate only sign-ins with a correct password and a non-empty history.
  5. Features: country, network (ASN), device = (device type, browser name,
     OS name), versions removed. A feature is "new" if its value is not in the
     user's history.
  6. Rules: P0, P1, P1-strict, P2, single signals, a probabilistic risk score
     (simplified from Freeman et al., NDSS 2016) and P1 by history length.

Outputs:
  results.csv  one row per rule
  README.md    the results table between the RESULTS markers is regenerated
               from results.csv
"""
import argparse
import math
import os
import platform
import random
import re
import sys
import time
import zipfile

import numpy as np
import pandas as pd

SEED = 42
SAMPLE_FRACTION = 0.05
LEGIT_WEIGHT = 1 / SAMPLE_FRACTION  # inverse sampling fraction = 20
Z95 = 1.959963984540054

COL_TIME = "Login Timestamp"
COL_USER = "User ID"
COL_COUNTRY = "Country"
COL_ASN = "ASN"
COL_BROWSER = "Browser Name and Version"
COL_OS = "OS Name and Version"
COL_DEVICE = "Device Type"
COL_OK = "Login Successful"
COL_ATTACK_IP = "Is Attack IP"
COL_ATO = "Is Account Takeover"
ALL_COLS = [COL_TIME, COL_USER, COL_COUNTRY, COL_ASN, COL_BROWSER, COL_OS,
            COL_DEVICE, COL_OK, COL_ATTACK_IP, COL_ATO]

FEATURES = ["country", "asn", "device"]

HERE = os.path.dirname(os.path.abspath(__file__))
README_START = "<!-- RESULTS:START (generated from results.csv by rba_experiment.py) -->"
README_END = "<!-- RESULTS:END -->"


# ---------------------------------------------------------------- reading

def read_chunks(path, usecols, chunksize):
    """Yield DataFrame chunks of the CSV, read directly from a ZIP if given one."""
    kw = dict(usecols=usecols, chunksize=chunksize, dtype=str, keep_default_na=False)
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            members = [m for m in zf.namelist() if m.lower().endswith(".csv")]
            if len(members) != 1:
                sys.exit(f"Expected exactly one CSV in {path}, found {members}")
            with zf.open(members[0]) as f:
                yield from pd.read_csv(f, **kw)
    else:
        yield from pd.read_csv(path, **kw)


def to_bool(s):
    return s.str.strip().str.lower().isin(["true", "1"]).to_numpy()


def log(msg):
    print(msg, file=sys.stderr, flush=True)


# Remove the version from "Browser Name and Version" / "OS Name and Version":
# drop every trailing whitespace-separated token that starts with a digit,
# e.g. "Chrome Mobile 81.0.4044" -> "Chrome Mobile", "Mac OS X 10.14.6" -> "Mac OS X".
_VERSION_SUFFIX = re.compile(r"(\s+\d\S*)+$")


def strip_version(s):
    return s.str.strip().str.replace(_VERSION_SUFFIX, "", regex=True)


# ---------------------------------------------------------------- pass 1

def pass1(path, chunksize):
    """Count rows, users and ATO attempts; return the set of all users and of ATO users."""
    users, ato_users = set(), set()
    n_rows = n_ato = n_ato_ok = 0
    t0 = time.time()
    for ch in read_chunks(path, [COL_USER, COL_OK, COL_ATO], chunksize):
        ato = to_bool(ch[COL_ATO])
        ok = to_bool(ch[COL_OK])
        u = ch[COL_USER].to_numpy()
        users.update(u)
        ato_users.update(u[ato])
        n_rows += len(ch)
        n_ato += int(ato.sum())
        n_ato_ok += int((ato & ok).sum())
        log(f"  pass 1: {n_rows:,} rows ({time.time() - t0:.0f}s)")
    return dict(users=users, ato_users=ato_users, n_rows=n_rows,
                n_ato=n_ato, n_ato_ok=n_ato_ok)


# ---------------------------------------------------------------- pass 2

def pass2(path, chunksize, sampled):
    """Load all sign-ins of the sampled users, keeping the original row order."""
    parts, offset = [], 0
    t0 = time.time()
    for ch in read_chunks(path, ALL_COLS, chunksize):
        keep = ch[COL_USER].isin(sampled).to_numpy()
        sub = ch[keep]
        parts.append(pd.DataFrame({
            "row": np.arange(offset, offset + len(ch))[keep],
            "user": sub[COL_USER].to_numpy(),
            "time": pd.to_datetime(sub[COL_TIME], format="ISO8601").to_numpy(),
            "country": sub[COL_COUNTRY].str.strip().to_numpy(),
            "asn": sub[COL_ASN].str.strip().to_numpy(),
            "device": (sub[COL_DEVICE].str.strip() + "|" + strip_version(sub[COL_BROWSER])
                       + "|" + strip_version(sub[COL_OS])).to_numpy(),
            "ok": to_bool(sub[COL_OK]),
            "attack_ip": to_bool(sub[COL_ATTACK_IP]),
            "ato": to_bool(sub[COL_ATO]),
        }))
        offset += len(ch)
        log(f"  pass 2: {offset:,} rows read ({time.time() - t0:.0f}s)")
    df = pd.concat(parts, ignore_index=True)
    # Sort each user's sign-ins by time; the original row order breaks ties.
    return df.sort_values(["user", "time", "row"], kind="mergesort").reset_index(drop=True)


# ---------------------------------------------------------------- features

def compute_features(df):
    """Walk through each user's sign-ins in time order.

    For every sign-in, compare it with the user's history (earlier sign-ins that
    were successful and not ATO) and record: history length, which features are
    new, and the risk score sum_f -log p(value_f | user), where
    p(v | user) = (count of v in history + 1) / (history length + k + 1),
    k = number of distinct values of f in the history (add-one smoothing over the
    k seen values plus one bin for unseen values).
    """
    n = len(df)
    n_hist = np.zeros(n, dtype=np.int64)
    new = {f: np.zeros(n, dtype=bool) for f in FEATURES}
    score = np.zeros(n, dtype=np.float64)

    users = df["user"].to_numpy()
    cols = {f: df[f].to_numpy() for f in FEATURES}
    learn = df["ok"].to_numpy() & ~df["ato"].to_numpy()

    prev_user = None
    hist_n = 0
    counts = None
    for i in range(n):
        if users[i] != prev_user:
            prev_user = users[i]
            hist_n = 0
            counts = {f: {} for f in FEATURES}
        n_hist[i] = hist_n
        s = 0.0
        for f in FEATURES:
            c = counts[f].get(cols[f][i], 0)
            new[f][i] = c == 0
            s -= math.log((c + 1) / (hist_n + len(counts[f]) + 1))
        score[i] = s
        if learn[i]:
            hist_n += 1
            for f in FEATURES:
                v = cols[f][i]
                counts[f][v] = counts[f].get(v, 0) + 1

    df["n_hist"] = n_hist
    for f in FEATURES:
        df["new_" + f] = new[f]
    df["n_new"] = sum(new[f].astype(np.int8) for f in FEATURES)
    df["score"] = score
    return df


# ---------------------------------------------------------------- metrics

def wilson(k, n, z=Z95):
    if n == 0:
        return float("nan"), float("nan")
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


def metrics(rule, challenged, ato, auc=float("nan")):
    challenged = np.asarray(challenged, dtype=bool)
    n_ato, n_legit = int(ato.sum()), int((~ato).sum())
    tp = int((challenged & ato).sum())
    fp = int((challenged & ~ato).sum())
    lo, hi = wilson(tp, n_ato)
    w_fp = LEGIT_WEIGHT * fp
    return {
        "rule": rule,
        "detection": tp / n_ato if n_ato else float("nan"),
        "ci_low": lo,
        "ci_high": hi,
        "challenge": fp / n_legit if n_legit else float("nan"),
        "precision": tp / (tp + w_fp) if (tp + w_fp) else float("nan"),
        "auc": auc,
        "tp": tp, "fp": fp, "n_ato": n_ato, "n_legit": n_legit,
    }


def auc_score(score, ato):
    """AUC = P(score of a random ATO > score of a random legitimate sign-in), ties count 1/2."""
    ranks = pd.Series(score).rank(method="average").to_numpy()
    n_pos, n_neg = int(ato.sum()), int((~ato).sum())
    return (ranks[ato].sum() - n_pos * (n_pos + 1) / 2) / (n_pos * n_neg)


def threshold_for(legit_scores, target):
    """Smallest threshold t such that the share of legitimate scores > t is at most target."""
    s = np.sort(legit_scores)
    cand = np.unique(s)
    share_above = 1 - np.searchsorted(s, cand, side="right") / len(s)
    return cand[np.argmax(share_above <= target)]


# ---------------------------------------------------------------- README

def fmt_pct(x, digits=2):
    return "n/a" if pd.isna(x) else f"{100 * x:.{digits}f}%"


def results_table(res):
    lines = ["| Rule | Detection (95% CI) | Challenge rate | Precision (weighted) | AUC | ATO challenged | Legit. challenged |",
             "|---|---|---|---|---|---|---|"]
    for r in res.itertuples(index=False):
        det = "n/a" if pd.isna(r.detection) else f"{fmt_pct(r.detection, 1)} ({fmt_pct(r.ci_low, 1)}–{fmt_pct(r.ci_high, 1)})"
        auc = "" if pd.isna(r.auc) else f"{r.auc:.3f}"
        lines.append(f"| {r.rule} | {det} | {fmt_pct(r.challenge)} | {fmt_pct(r.precision, 3)} | {auc} "
                     f"| {r.tp:,} / {r.n_ato:,} | {r.fp:,} / {r.n_legit:,} |")
    return "\n".join(lines)


def update_readme(results_csv, readme):
    """Regenerate the table between the RESULTS markers in README.md from results.csv."""
    res = pd.read_csv(results_csv)
    with open(readme, encoding="utf-8") as f:
        text = f.read()
    a, b = text.index(README_START), text.index(README_END)
    text = text[:a + len(README_START)] + "\n" + results_table(res) + "\n" + text[b:]
    with open(readme, "w", encoding="utf-8") as f:
        f.write(text)


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("data", help="rba-dataset.zip (from Zenodo) or the extracted rba-dataset.csv")
    ap.add_argument("--chunksize", type=int, default=1_000_000)
    ap.add_argument("--out", default=HERE, help="folder for results.csv (default: next to this script)")
    ap.add_argument("--readme", default=os.path.join(HERE, "README.md"),
                    help="README whose results table is regenerated ('' to skip)")
    args = ap.parse_args()

    log("Pass 1: finding account-takeover users ...")
    p1 = pass1(args.data, args.chunksize)
    other = p1["users"] - p1["ato_users"]
    sampled_other = random.Random(SEED).sample(sorted(other), round(SAMPLE_FRACTION * len(other)))
    sampled = p1["ato_users"] | set(sampled_other)

    log("Pass 2: loading sampled users ...")
    df = pass2(args.data, args.chunksize, sampled)
    log("Computing features ...")
    df = compute_features(df)

    # Only sign-ins with a correct password are evaluated.
    ok = df[df["ok"]]
    no_hist = ok["n_hist"] == 0
    ev = ok[~no_hist]
    ato = ev["ato"].to_numpy()
    attack_ip = ev["attack_ip"].to_numpy()
    n_new = ev["n_new"].to_numpy()
    score = ev["score"].to_numpy()

    rows = [
        metrics("P0: password only", np.zeros(len(ev), bool), ato),
        metrics("P1: any feature new", n_new >= 1, ato),
        metrics("P1-strict: two or more features new", n_new >= 2, ato),
        metrics("P2: P1 or attack IP (upper bound)", (n_new >= 1) | attack_ip, ato),
        metrics("Signal: new country", ev["new_country"], ato),
        metrics("Signal: new ASN", ev["new_asn"], ato),
        metrics("Signal: new device", ev["new_device"], ato),
        metrics("Signal: attack IP", attack_ip, ato),
    ]
    auc = auc_score(score, ato)
    for target in (0.05, 0.01):
        t = threshold_for(score[~ato], target)
        rows.append(metrics(f"Risk score: threshold for {target:.0%} legit. challenge", score > t, ato, auc))
    hist = ev["n_hist"].to_numpy()
    for label, lo, hi in (("1-2", 1, 2), ("3-9", 3, 9), ("10+", 10, None)):
        m = (hist >= lo) if hi is None else (hist >= lo) & (hist <= hi)
        rows.append(metrics(f"P1, history {label} earlier sign-ins", n_new[m] >= 1, ato[m]))

    res = pd.DataFrame(rows)
    os.makedirs(args.out, exist_ok=True)
    results_csv = os.path.join(args.out, "results.csv")
    res.to_csv(results_csv, index=False)
    if args.readme:
        update_readme(results_csv, args.readme)

    print("\n=== Dataset ===")
    print(f"Rows (sign-ins):                         {p1['n_rows']:,}")
    print(f"Users:                                   {len(p1['users']):,}")
    print(f"ATO users:                               {len(p1['ato_users']):,}")
    print(f"ATO attempts:                            {p1['n_ato']:,}")
    print(f"ATO attempts with correct password:      {p1['n_ato_ok']:,}")
    print("\n=== Sample ===")
    print(f"Seed:                                    {SEED}")
    print(f"Sampled users (all ATO + {SAMPLE_FRACTION:.0%} of others):  {len(sampled):,} "
          f"({len(p1['ato_users']):,} ATO + {len(sampled_other):,} others)")
    print(f"Sampled sign-ins:                        {len(df):,}")
    print(f"  excluded, incorrect password:          {int((~df['ok']).sum()):,}")
    print(f"  excluded, no earlier history:          {int(no_hist.sum()):,} "
          f"(of which ATO: {int(ok['ato'][no_hist].sum()):,})")
    print(f"Evaluated legitimate sign-ins:           {int((~ato).sum()):,}")
    print(f"Evaluated ATO sign-ins:                  {int(ato.sum()):,}")
    print(f"Legitimate sign-ins from attack IPs:     {int((attack_ip & ~ato).sum()):,}")
    print(f"Risk-score AUC (ATO vs legitimate):      {auc:.4f}")
    print("\n=== Environment ===")
    print(f"Python {platform.python_version()}, pandas {pd.__version__}, numpy {np.__version__}")
    print("\n=== Results ===")
    with pd.option_context("display.width", 200, "display.max_columns", 20):
        print(res.to_string(index=False))
    print(f"\nWrote {results_csv}" + (f" and updated {args.readme}" if args.readme else ""))


if __name__ == "__main__":
    main()
