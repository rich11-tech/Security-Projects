# Log Anomaly Detector

In this project I look for suspicious login activity (brute force, credential
stuffing and account takeover) in login logs. I use an Isolation Forest, a
machine learning model that looks for unusual data, and I compare it honestly
with the simple rule a sysadmin would write first.

> **The data is simulated.** I use `src/generate_logs.py` to create synthetic
> logs with labelled attacks added. My results show that the pipeline works, not
> how it would perform on a real network. To test it properly, I would point
> `--data` at real logs with the same columns.

## What it does
1. **Simulate:** I create 14 days of logins for 200 users, plus three types of
   attack (`src/generate_logs.py`).
2. **Engineer features:** I group the logins by IP address and 10-minute window.
   For each window I measure the event count, failures, failure ratio, distinct
   users targeted, distinct countries, off-hours ratio, share of logins from a
   country unusual for that user, and number of *successful* unusual-country
   logins (`src/features.py`).
3. **Detect:** I run an unsupervised Isolation Forest, which never sees the
   labels while it is being fitted. I only use the labels afterwards to check
   the results (`src/detect.py`).

## Run it
```bash
python -m venv .venv && source .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python src/generate_logs.py          # writes data/auth_logs.csv
python src/detect.py                 # prints metrics + top alerts
pytest -q                            # unit tests
```

## Results (seed 42: 7,493 events, 6,947 windows, 22 contain an attack)
| Method                               | Precision | Recall | F1    | Alerts |
|--------------------------------------|-----------|--------|-------|--------|
| Rule baseline (failures>=10 or users>=10) | 1.000 | 0.591  | 0.743 | 13     |
| Isolation Forest                     | 0.583     | 0.636  | 0.609 | 24     |
| **Hybrid: forest OR takeover rule**  | 0.688     | 1.000  | 0.815 | 32     |

The Isolation Forest's ROC-AUC is **0.983**. This measures how well it ranks
attacks above normal activity, whatever threshold I pick.

## What I learned (the interesting part)
- **A simple rule beat my ML model on precision.** The rule never raised a false
  alarm, but it missed small or slow attacks (recall 59%).
- **The forest ranks attacks well (AUC 0.98) but misses a whole type.** The eight
  "valid login from a new country at 3am" attacks are single events with no
  failures, so they look normal in a window of one event. The
  `n_success_foreign` feature did not fix this. I think the reason is that an
  Isolation Forest struggles to separate several identical rare rows, but I have
  not tested that explanation.
- **Using both works best.** Adding one rule for successful off-hours logins from
  an unusual country took recall to 100%, but cost some precision. Real detection
  systems also combine rules and ML.
- **Thresholds matter.** With `contamination=0.01` the model flags fewer than 1%
  of windows, because many windows tie on score at the cut-off. I would set the
  number of alerts to what an analyst can actually review.

## Recommended actions (my addition)
I added a suggested first step for an analyst to each alert:

- **Urgent:** a login from an unusual country succeeded, so secure the account
- **Block:** 10 or more failed logins, so block the IP address and check the targeted accounts
- **Review:** unusual activity that may be a false alarm

On the simulated data this gave me 13 urgent, 8 block and 11 review alerts.
One limit is that I judge each 10-minute window separately, so the same
attacker can get different priorities in different windows.

## Limitations
- My data is synthetic. Real logs have shared IPs (NAT, VPNs), people moving
  between networks and genuine travel, which would all raise false positives.
- I work out each user's "normal country" from the whole dataset, which is a mild
  form of leakage. A production version would use a rolling baseline from the
  training period.
- I group windows by source IP, so I would also need a per-user view to catch an
  attack on one account from many IPs.

## Ideas to extend it
- I could add a per-user view and combine it with the current one.
- I could replace the forest with an autoencoder or one-class SVM and compare.
- I could test it on a public dataset such as CIC-IDS or the LANL authentication
  data.
- I could build a small Streamlit dashboard that shows the alert queue.

## Mapping to frameworks
I mapped brute force and credential stuffing to MITRE ATT&CK T1110 (Brute Force),
and account takeover with valid credentials to T1078 (Valid Accounts).

*Built with AI assistance. I tested it, extended it and can explain how it works.*
