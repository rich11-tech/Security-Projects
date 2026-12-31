import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from features import FEATURE_NAMES, extract, host_of, url_features  # noqa: E402
from make_sample_data import generate  # noqa: E402
from train import split_by_host  # noqa: E402


def test_feature_values():
    f = url_features("http://192.168.0.1/login?id=1")
    assert f["has_ip_host"] == 1 and f["uses_https"] == 0 and f["n_keywords"] == 1
    g = url_features("https://paypal.secure-login.shop-abc.xyz/verify")
    assert g["n_subdomains"] == 2 and g["risky_tld"] == 1 and g["n_host_hyphens"] == 2
    assert url_features("http://good.com@evil.xyz/x")["has_at"] == 1


def test_handles_missing_scheme_and_junk():
    assert url_features("example.com/path")["host_len"] == len("example.com")
    assert len(url_features("http://[::1]:99999/")) == len(FEATURE_NAMES)   # bad port, no crash
    assert extract(["", "   "]).shape == (2, len(FEATURE_NAMES))


def test_split_has_no_host_overlap():
    df = generate(600, seed=1)
    tr, te = split_by_host(df, seed=1)
    assert not (set(tr.url.map(host_of)) & set(te.url.map(host_of)))
    assert len(tr) + len(te) == len(df)


def test_sample_data_is_balanced_and_reproducible():
    a, b = generate(200, seed=2), generate(200, seed=2)
    assert a.equals(b)
    assert 0.4 < a.label.mean() < 0.6
