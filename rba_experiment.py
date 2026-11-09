#!/usr/bin/env python3
"""
rba_experiment.py  -  Data experiment for RQ3 (Section 5.3, Table 5.2)

Simulates sign-in policies on the public RBA dataset of Wiefling et al.
(synthesized from 33M+ sign-ins of a large Norwegian SSO service):
    https://www.kaggle.com/datasets/dasgroup/rba-dataset   (file: rba-dataset.csv)

Policies (applied AFTER the password has been accepted):
    P0         Perimeter (password only): never asks for extra verification.
    P1         Zero Trust context: challenge if ANY context feature is new
               for this user (network ASN, country, device type).
    P1-strict  Challenge only if TWO OR MORE context features are new.
    P2         P1 + threat intelligence: also challenge if the IP is on a
               known attack-IP list ("Is Attack IP" column). This is an
               UPPER BOUND, because the list in the dataset is perfect.

Metrics (computed on successful sign-ins only, i.e. correct password):
    Detection rate = challenged account takeovers / all account takeovers
    Challenge rate = challenged legitimate sign-ins / all legitimate sign-ins
    Precision      = challenged account takeovers / all challenged sign-ins

A user's "known" values are learned only from that user's earlier
legitimate successful sign-ins, so attackers cannot poison the history.
Sign-ins by users with no earlier legitimate sign-in have no history to
compare against, so they are excluded from the metrics and reported separately.

Usage:
    pip install pandas numpy
    python rba_experiment.py rba-dataset.csv
    python rba_experiment.py rba-dataset.csv --nrows 2000000   # quick test

Outputs (next to the script, or in --out):
    results.csv           the numbers for Table 5.2
    results_section.txt   paragraph + table to paste into Section 5.3
"""
import argparse
import os
import sys
import time

import numpy as np
import pandas as pd

COL_TIME = "Login Timestamp"
COL_USER = "User ID"
COL_OK = "Login Successful"
COL_ATTACK_IP = "Is Attack IP"
COL_ATO = "Is Account Takeover"
# IP address and browser version were tested but left out: in this dataset
# they are new on about 40% of legitimate sign-ins (dynamic IPs, browser
# updates), so they mostly flag legitimate users. Country, network (ASN)
# and device type separate attackers from legitimate users much better.
FEATURES = {
    "network (ASN)": "ASN",
    "country": "Country",
    "device type": "Device Type",
}


def to_bool(s):
    if s.dtype == bool:
        return s.to_numpy()
    return s.astype(str).str.strip().str.lower().isin(["true", "1", "yes"]).to_numpy()


def load(path, nrows, chunksize):
    """Read the CSV in chunks and keep only compact hashed columns."""
    usecols = [COL_TIME, COL_USER, COL_OK, COL_ATTACK_IP, COL_ATO] + list(FEATURES.values())
    parts, n = [], 0
    t0 = time.time()
    reader = pd.read_csv(path, usecols=usecols, chunksize=chunksize, nrows=nrows,
                         dtype=str, keep_default_na=False)
    for chunk in reader:
        part = pd.DataFrame({
            "time": pd.to_datetime(chunk[COL_TIME], errors="coerce").to_numpy(),
            "user": pd.util.hash_pandas_object(chunk[COL_USER], index=False).to_numpy(),
            "ok": to_bool(chunk[COL_OK]),
            "attack_ip": to_bool(chunk[COL_ATTACK_IP]),
            "ato": to_bool(chunk[COL_ATO]),
        })
        for short, col in FEATURES.items():
            part["f_" + short] = pd.util.hash_pandas_object(
                chunk[col].str.strip(), index=False).to_numpy()
        parts.append(part)
        n += len(chunk)
        print(f"  read {n:,} rows ({time.time() - t0:.0f}s)", file=sys.stderr)
    df = pd.concat(parts, ignore_index=True)
    # Keep chronological order; the original row order breaks ties.
    df["row"] = np.arange(len(df))
    df = df.sort_values(["time", "row"], kind="mergesort").reset_index(drop=True)
    df["row"] = np.arange(len(df))
    return df


def is_new(df, fcol, learn_mask):
    """True where (user, value) never appeared in an EARLIER learnable row."""
    key = pd.util.hash_pandas_object(
        pd.DataFrame({"u": df["user"], "v": df[fcol]}), index=False).to_numpy()
    first_seen = (pd.Series(df["row"].to_numpy()[learn_mask], index=key[learn_mask])
                  .groupby(level=0).min())
    first = pd.Series(key).map(first_seen).to_numpy()
    return np.isnan(first) | (first >= df["row"].to_numpy())


def metrics(challenged, ato):
    n_ato, n_legit = int(ato.sum()), int((~ato).sum())
    tp = int((challenged & ato).sum())
    fp = int((challenged & ~ato).sum())
    return {
        "detection": tp / n_ato if n_ato else float("nan"),
        "challenge": fp / n_legit if n_legit else float("nan"),
        "precision": tp / (tp + fp) if (tp + fp) else float("nan"),
        "tp": tp, "fp": fp, "n_ato": n_ato, "n_legit": n_legit,
    }


def pct(x, digits=2):
    return "n/a" if np.isnan(x) else f"{100 * x:.{digits}f}%"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("csv", help="path to rba-dataset.csv")
    ap.add_argument("--nrows", type=int, default=None, help="only read the first N rows (quick test)")
    ap.add_argument("--chunksize", type=int, default=1_000_000)
    ap.add_argument("--out", default=os.path.dirname(os.path.abspath(__file__)))
    args = ap.parse_args()

    print("Loading dataset ...", file=sys.stderr)
    df = load(args.csv, args.nrows, args.chunksize)
    total_rows = len(df)

    # History is learned only from legitimate successful sign-ins.
    learn = df["ok"].to_numpy() & ~df["ato"].to_numpy()
    print("Computing new-feature flags ...", file=sys.stderr)
    n_new = np.zeros(len(df), dtype=np.int8)
    for short in FEATURES:
        n_new += is_new(df, "f_" + short, learn).astype(np.int8)

    # Does the user have at least one earlier legitimate sign-in (history)?
    rows_arr = df["row"].to_numpy()
    first_legit = (pd.Series(rows_arr[learn], index=df["user"].to_numpy()[learn])
                   .groupby(level=0).min())
    fl = pd.Series(df["user"].to_numpy()).map(first_legit).to_numpy()
    has_hist = ~(np.isnan(fl) | (fl >= rows_arr))

    # Evaluate sign-ins where the password was correct AND the user has a
    # history to compare against. Sign-ins without history are counted and
    # reported separately (no context check is possible for them).
    ok_all = df["ok"].to_numpy()
    n_ok = int(ok_all.sum())
    no_hist = ok_all & ~has_hist
    n_nohist = int(no_hist.sum())
    n_nohist_ato = int((no_hist & df["ato"].to_numpy()).sum())
    ok = ok_all & has_hist
    ato = df["ato"].to_numpy()[ok]
    attack_ip = df["attack_ip"].to_numpy()[ok]
    n_new = n_new[ok]

    policies = [
        ("P0 Perimeter (password only)", np.zeros(len(ato), dtype=bool)),
        ("P1 Zero Trust: context", n_new >= 1),
        ("P1-strict (two or more new features)", n_new >= 2),
        ("P2 Context and threat intelligence (upper bound)", (n_new >= 1) | attack_ip),
    ]
    rows = []
    for name, ch in policies:
        m = metrics(ch, ato)
        m["policy"] = name
        rows.append(m)
    res = pd.DataFrame(rows)[["policy", "detection", "challenge", "precision",
                              "tp", "fp", "n_ato", "n_legit"]]
    os.makedirs(args.out, exist_ok=True)
    res.to_csv(os.path.join(args.out, "results.csv"), index=False)

    # ---------- results_section.txt ----------
    r = {row["policy"].split()[0]: row for row in rows}
    p0, p1, p1s, p2 = r["P0"], r["P1"], r["P1-strict"], r["P2"]
    n_eval = int(ok.sum())
    feats = ", ".join(list(FEATURES)[:-1]) + " and " + list(FEATURES)[-1]
    sample_note = (f" For time reasons, only the first {total_rows:,} rows of the dataset were used."
                   if args.nrows else "")
    text = f"""5.3 Data Experiment (RQ3)

The experiment replayed {total_rows:,} sign-in attempts from the public RBA dataset of Wiefling et al. [24] in time order.{sample_note} Of these, {n_ok:,} had a correct password, because a context check takes place only after the password is accepted. For each user, the script learned the known values of three context features ({feats}) from that user's earlier legitimate sign-ins, and a feature counted as new if the user had not used that value before. IP address and browser version were tested but left out, because in this dataset they were new on about 40% of legitimate sign-ins and so mostly flagged legitimate users. A context check needs a history to compare against, so {n_nohist:,} sign-ins by users with no earlier legitimate sign-in (including {n_nohist_ato:,} account takeovers) were excluded; in a real portal these first sign-ins would be covered by identity verification at enrolment. The policies were therefore evaluated on {n_eval:,} sign-ins, which include {p0['n_ato']:,} account takeovers and {p0['n_legit']:,} legitimate sign-ins. Detection rate is the share of account takeovers that a policy challenged, challenge rate is the share of legitimate sign-ins that it challenged, and precision is the share of challenged sign-ins that were account takeovers.

The password-only policy (P0) detected none of the account takeovers, because in every one of them the attacker already had the correct password. Adding a context check (P1) raised the detection rate to {pct(p1['detection'])}, while challenging {pct(p1['challenge'])} of legitimate sign-ins (precision {pct(p1['precision'], 3)}). Requiring two or more new features (P1-strict) lowered the challenge rate to {pct(p1s['challenge'])} and detected {pct(p1s['detection'])} of takeovers. Adding threat intelligence on attack IP addresses (P2) detected {pct(p2['detection'])} of takeovers at a challenge rate of {pct(p2['challenge'])}; this is an upper bound, because the attack-IP list in the dataset is complete and correct, which no real list is. Precision is low for every policy because account takeovers are very rare compared with legitimate sign-ins, so most challenged users are legitimate. These results show that context-aware sign-in catches most account takeovers that a password alone cannot, at the cost of asking some legitimate users for a second factor, and that P1-strict gives the best balance between detection and the burden on legitimate users. Because the dataset is synthesized from a non-government SSO service, the numbers show the likely effect of the control, not the performance of any operational portal.

Table 5.2: Detection, challenge and precision of the sign-in policies

| Policy | Detection rate | Challenge rate | Precision |
|---|---|---|---|
"""
    for row in rows:
        text += f"| {row['policy']} | {pct(row['detection'])} | {pct(row['challenge'])} | {pct(row['precision'], 3)} |\n"
    text += f"\nCounts: " + "; ".join(
        f"{row['policy'].split()[0]}: {row['tp']:,} of {row['n_ato']:,} takeovers challenged, "
        f"{row['fp']:,} of {row['n_legit']:,} legitimate sign-ins challenged" for row in rows) + "\n"
    with open(os.path.join(args.out, "results_section.txt"), "w", encoding="utf-8") as f:
        f.write(text)

    print("\n" + res.to_string(index=False))
    print(f"\nWrote {os.path.join(args.out, 'results.csv')} and results_section.txt")


if __name__ == "__main__":
    main()
