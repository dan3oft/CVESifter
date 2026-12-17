import gzip
import json
import time
from pathlib import Path

import pandas as pd
import requests


class NVD:
    def __init__(self, host_url, save_dir):
        self.host_url = host_url
        self.save_dir = Path(save_dir)
        self.save_dir.mkdir(parents=True, exist_ok=True)
        self.headers = {"User-Agent": "Mozilla/5.0"}

    # Make a seperate download file function to remove redundancy, we will still be using a lot through this class and other files (maybe)
    def _download_file(self, url, filename):
        file_path = self.save_dir / filename

        with requests.get(url, headers=self.headers, stream=True) as response:
            if response.status_code == 200:
                with open(file_path, "wb") as file:
                    file.writelines(response.iter_content(chunk_size=8192))
                print(f"Saved {filename} to {file_path}")
            else:
                print(f"Skipped {filename}, Status {response.status_code}")

    # Function to download year by year cve archives
    def download_data(self, initial_year, last_year):
        for year in range(initial_year, last_year + 1):
            filename = f"nvdcve-2.0-{year}.json.gz"
            full_url = f"{self.host_url}{filename}"
            self._download_file(full_url, filename)
            time.sleep(1)

    # Function to download modified NVD data
    def download_modified(self):
        filename = "nvdcve-2.0-modified.json.gz"
        full_url = f"{self.host_url}{filename}"
        self._download_file(full_url, filename)

    # Open the file at path using gzip
    def read_feed(self, path):
        with gzip.open(path, "rt", encoding="utf-8") as f:
            data = json.load(f)
        return data["vulnerabilities"]

    def cve_df(self, items):
        rows = []
        for item in items:
            cve = item["cve"]

            for lang in cve["descriptions"]:
                if lang["lang"] == "en":
                    description = lang["value"]

            row = {
                "cve_id": cve["id"],
                "source_identifier": cve["sourceIdentifier"],
                "published": cve["published"],
                "last_modified": cve["lastModified"],
                "vuln_status": cve["vulnStatus"],
                "description": description,
            }
            rows.append(row)
        cve_df = pd.DataFrame(rows)
        return cve_df

    def cvss_df(self, items):
        rows = []
        for item in items:
            cve = item["cve"]
            metrics = cve.get("metrics", {})

            cvss_keys = [
                "cvssMetricV40",
                "cvssMetricV31",
                "cvssMetricV30",
                "cvssMetricV2",
            ]
            for key in cvss_keys:
                metric_list = metrics.get(key)
                if metric_list:
                    vector = metric_list[0].get("cvssData", {}).get("vectorString")
                    version = metric_list[0].get("cvssData", {}).get("version")
                    base_score = metric_list[0].get("cvssData", {}).get("baseScore")
                    base_severity = (
                        metric_list[0].get("cvssData", {}).get("baseSeverity")
                    )
                    source = metric_list[0].get("source")
                    type = metric_list[0].get("type")

            row = {
                "cve_id": cve["id"],
                "source": source,
                "type": type,
                "version": version,
                "vector": vector,
                "base_score": base_score,
                "severity": base_severity,
            }

            rows.append(row)

        cvss_df = pd.DataFrame(rows)
        return cvss_df


def main():
    nvd = NVD("https://nvd.nist.gov/feeds/json/cve/2.0/", "data/raw/nvd")
    items = nvd.read_feed("data/raw/nvd/nvdcve-2.0-2026.json.gz")

    cve_data = nvd.cve_df(items)
    print("CVE Dataframe")
    print("-" * 50)
    print(cve_data.head(5))
    print("-" * 50)

    print("CVSS Dataframe")
    print("-" * 50)
    cvss_data = nvd.cvss_df(items)
    print(cvss_data.head(5))
    print("-" * 50)


if __name__ == "__main__":
    main()
