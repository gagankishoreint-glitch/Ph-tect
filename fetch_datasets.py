"""
Fetch the public real-world corpora used to train Ph-tect's v3 models.

The datasets are deliberately kept OUT of git (see .gitignore: data/raw/).
This script shallow-clones the public GitHub mirrors that redistribute them:

  URLs
  ----
  * Kaggle "Phishing Site URLs" (549,346 good/bad URLs), mirrored in
    Bhavya-Annabattula/phishing-detection-website.
  * URL-Phish (116,600 URLs with labels), from
    UmmeHabibaMoushi/leakage-resistant-phishing-url-detection.

  Email
  -----
  * rokibulroni/Phishing-Email-Dataset, a redistribution of the classic
    research corpora: CEAS-08, Enron, Ling-Spam, Nazario phishing,
    Nigerian Fraud and SpamAssassin.

Usage:
    python fetch_datasets.py            # clone anything missing
    python fetch_datasets.py --check    # report what is present

Set PH_DATASET_DIR to use a different root (default: <repo>/data/raw).
Trainers also look in /tmp/datasets as a convenience for shared sandboxes.
"""

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
DATA_ROOT = os.environ.get("PH_DATASET_DIR", os.path.join(ROOT, "data", "raw"))

REPOS = [
    ("url549k", "https://github.com/Bhavya-Annabattula/phishing-detection-website.git",
     os.path.join("phishing_site_urls.csv", "phishing_site_urls.csv")),
    ("urlphish116k", "https://github.com/UmmeHabibaMoushi/leakage-resistant-phishing-url-detection.git",
     os.path.join("data", "Dataset.csv")),
    ("emails", "https://github.com/rokibulroni/Phishing-Email-Dataset.git",
     "CEAS_08.csv"),
]

# Candidate roots the trainers search, in order.
SEARCH_ROOTS = [DATA_ROOT, "/tmp/datasets"]


def locate(relative_candidates):
    """Return the first existing path among root/relative candidates."""
    for root in SEARCH_ROOTS:
        for rel in relative_candidates:
            path = os.path.join(root, rel)
            if os.path.exists(path):
                return path
    return None


def dataset_paths():
    """Canonical locations of every training file (None when missing)."""
    return {
        "url_kaggle549": locate([
            os.path.join("url549k", "phishing_site_urls.csv", "phishing_site_urls.csv")]),
        "url_phish116": locate([
            os.path.join("urlphish116k", "data", "Dataset.csv")]),
        "email_ceas08": locate([os.path.join("emails", "CEAS_08.csv")]),
        "email_enron": locate([os.path.join("emails", "Enron.csv")]),
        "email_ling": locate([os.path.join("emails", "Ling.csv")]),
        "email_nazario": locate([os.path.join("emails", "Nazario.csv")]),
        "email_nigerian": locate([os.path.join("emails", "Nigerian_Fraud.csv")]),
        "email_spamassassin": locate([os.path.join("emails", "SpamAssasin.csv")]),
    }


def main(check_only=False):
    os.makedirs(DATA_ROOT, exist_ok=True)
    for name, url, sentinel in REPOS:
        dest = os.path.join(DATA_ROOT, name)
        present = os.path.exists(os.path.join(dest, sentinel)) or \
            locate([os.path.join(name, sentinel)]) is not None
        if present:
            print(f"✅ {name}: present")
            continue
        if check_only:
            print(f"❌ {name}: MISSING ({url})")
            continue
        print(f"⬇️  Cloning {name} from {url} ...")
        result = subprocess.run(
            ["git", "clone", "--depth", "1", url, dest],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if result.returncode != 0:
            print(result.stdout[-2000:])
            print(f"⚠️  Clone failed for {name}; trainers will use any other available corpora.")
        else:
            print(f"✅ {name}: cloned into {dest}")

    print("\nDataset files:")
    for key, path in dataset_paths().items():
        size = f"{os.path.getsize(path) / 1e6:.1f} MB" if path else "missing"
        print(f"  {key:<22} {size:<10} {path or ''}")


if __name__ == "__main__":
    main(check_only="--check" in sys.argv)
