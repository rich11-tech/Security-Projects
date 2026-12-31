# Phishing URL Classifier

In this project I classify a URL as likely phishing or benign using only the text
of the URL (lexical features). I compare different models and show where they
fail.

> **The bundled data is synthetic, so the scores below are a smoke test, not a
> result.** I use `src/make_sample_data.py` to build URLs from templates that
> copy common phishing traits, so any model learns them easily. To measure real
> performance I would need a real labelled dataset (instructions further down).

## What it does
- `src/features.py`: turns each URL into 18 lexical features, such as URL/host
  length, subdomain count, hyphens, digit ratio, `@` symbol, IP-address host,
  punycode (`xn--`), HTTPS, path depth, host entropy, suspicious keywords and
  risky TLDs.
- `src/train.py`: trains a majority-class baseline, logistic regression and a
  random forest. It reports precision, recall, F1, ROC-AUC and false positives /
  negatives, prints feature importances and example mistakes, and saves the
  model.
- `src/predict.py`: scores URLs from the command line or a file.

Two design choices matter most to me:

1. **I split by host, not by row.** The same website often appears many times in
   a dataset. A random split puts it in both train and test, which inflates the
   scores (leakage). `split_by_host` keeps each host on one side only.
2. **I use a baseline and look at the mistakes.** The majority-class baseline
   shows what "doing nothing" scores, and the script prints misclassified URLs so
   I can see *why* the model fails.

## Run it
```bash
python -m venv .venv && source .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python src/make_sample_data.py        # synthetic data -> data/urls_sample.csv
python src/train.py                   # train + compare models
python src/predict.py "http://paypal.secure-login.shop-abc.xyz/verify"
pytest -q
```

## Smoke-test output on the synthetic sample (seed 0)
| Model | Precision | Recall | F1 | ROC-AUC | False pos | False neg |
|---|---|---|---|---|---|---|
| Majority-class baseline | 0.494 | 1.000 | 0.661 | 0.500 | 411 | 0 |
| Logistic regression | 0.955 | 0.950 | 0.953 | 0.960 | 18 | 20 |
| Random forest | 0.949 | 0.970 | 0.959 | 0.966 | 21 | 12 |

My scores cap near 0.96 because the sample deliberately includes 3% flipped
labels (real datasets are noisy too). Many of the "mistakes" it prints are those
flipped labels, such as an obvious phishing URL labelled benign. This taught me to
check label quality before blaming the model.

## Use a real dataset
Put a CSV at `data/urls.csv` with columns `url,label` (1 = phishing, 0 =
benign), then run `python src/train.py --data data/urls.csv`.

These are places I would get data from (check each source's licence and terms
before use):

- Phishing URLs: PhishTank and OpenPhish publish feeds of verified phishing URLs.
- Benign URLs: the Tranco top-sites list, or a labelled phishing-URL dataset
  from Kaggle or the UCI repository.

These are the pitfalls I would watch for:

- **Benign lists contain mostly bare domains** (`example.com`), while phishing
  feeds contain full paths. A model can learn "has a path = phishing" and look
  brilliant while learning nothing useful. I would sample benign URLs with
  realistic paths, or drop the path from both classes and compare.
- **Class imbalance:** real traffic is overwhelmingly benign. I would report
  precision and recall, check the trade-off at different thresholds, and think
  about what false positives cost a user.
- **Time:** phishing campaigns change fast. I would train on older data and test
  on newer data.

## Trying to fool the model (my addition)
I tested the trained random forest with three PayPal-style links to see if I
could get a fake one past it. A score of 0.50 or more is flagged as phishing.

| Link | Really is | Score | Result |
|---|---|---|---|
| `https://paypal.secure-login.shop-abc.com/verify` | Fake | 0.96 | Caught |
| `https://paypal.shop-abc.com/` | Fake | 0.33 | **Missed** |
| `https://www.paypal.com/signin` | Real | 0.05 | Correctly allowed |

The second link got through. It is short, uses `https` and `.com`, and has no
suspicious words like "login" or "verify". The real owner of that link is
`shop-abc.com`, because the name just before the `.com` shows who owns the site.
Anyone can put "paypal" in front of a domain they own, and none of my 18
features check for that.

**Next step:** I would add a feature that spots a well-known brand name on a
domain the brand does not own, then retrain and test these links again.

## Limitations
- My model only sees the URL text. It never sees page content, certificates,
  domain age or reputation, which are the strongest real-world signals.
- Attackers can adapt to my features (for example by using HTTPS and clean paths
  on a compromised legitimate site).
- This is not a production filter. I would treat the score as a triage signal.

## Ideas to extend it
- I could add character n-gram TF-IDF features and compare them with the
  hand-built ones.
- I could add a threshold-selection step and plot a precision-recall curve.
- I could test robustness by changing phishing URLs (add HTTPS, shorten the path)
  and measuring how much recall drops. This is adversarial ML in miniature.
- I could wrap the predictor in a small Flask or FastAPI endpoint.
- I could add SHAP explanations for individual predictions.

## Mapping to frameworks
I mapped phishing to MITRE ATT&CK T1566 (Phishing).

*Built with AI assistance. I tested it, extended it and can explain how it works.*
