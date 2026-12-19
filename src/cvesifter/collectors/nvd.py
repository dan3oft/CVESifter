import gzip
import json
import time
from pathlib import Path

import duckdb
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

        with requests.get(
            url, headers=self.headers, stream=True, timeout=60
        ) as response:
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


def cve_df(items):
    rows = []
    for item in items:
        cve = item["cve"]

        description = None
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


def cvss_df(items):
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
            for metric in metrics.get(key, []):
                cvss_data = metric.get("cvssData", {})
                row = {
                    "cve_id": cve["id"],
                    "source": metric.get("source"),
                    "type": metric.get("type"),
                    "version": cvss_data.get("version"),
                    "vector": cvss_data.get("vectorString"),
                    "base_score": cvss_data.get("baseScore"),
                    "severity": cvss_data.get("baseSeverity")
                    or metric.get("baseSeverity"),
                }
                rows.append(row)

    cvss_df = pd.DataFrame(rows)
    return cvss_df


def cwe_df(items):
    rows = []
    for item in items:
        cve = item["cve"]

        weaknesses = cve.get("weaknesses", [])
        for weakness in weaknesses:
            for desc in weakness["description"]:
                row = {
                    "cve_id": cve["id"],
                    "source": weakness["source"],
                    "type": weakness["type"],
                    "cwe_id": desc["value"],
                }
                rows.append(row)

    cwe_df = pd.DataFrame(rows)
    return cwe_df


def cpe_df(items):
    rows = []
    for item in items:
        cve = item["cve"]

        for config_no, config in enumerate(cve.get("configurations", [])):
            for node_no, node in enumerate(config["nodes"]):
                for match in node["cpeMatch"]:
                    parts = match["criteria"].split(":")
                    row = {
                        "cve_id": cve["id"],
                        "config_no": config_no,
                        "node_no": node_no,
                        "vulnerable": match["vulnerable"],
                        "cpe": match["criteria"],
                        "vendor": parts[3],
                        "product": parts[4],
                        "version_start_including": match.get("versionStartIncluding"),
                        "version_start_excluding": match.get("versionStartExcluding"),
                        "version_end_including": match.get("versionEndIncluding"),
                        "version_end_excluding": match.get("versionEndExcluding"),
                    }
                    rows.append(row)
    cpe_df = pd.DataFrame(rows)
    return cpe_df


def nvd_ref_df(items):
    rows = []
    for item in items:
        cve = item["cve"]
        references = cve.get("references", [])
        for ref in references:
            row = {
                "cve_id": cve["id"],
                "url": ref["url"],
                "source": ref["source"],
                "tags": ref.get("tags", []),
            }

            rows.append(row)

    nvd_ref = pd.DataFrame(rows)
    return nvd_ref


def main():
    con = duckdb.connect("data/cvesifter.duckdb")
    nvd = NVD("https://nvd.nist.gov/feeds/json/cve/2.0/", "data/raw/nvd")

    parsers = {
        "cve": cve_df,
        "cvss_official": cvss_df,
        "cwe_official": cwe_df,
        "cpe_match": cpe_df,
        "nvd_reference": nvd_ref_df,
    }

    tables = {name: [] for name in parsers}

    for year in range(2002, 2027):
        print("Reading", year)
        items = nvd.read_feed(f"data/raw/nvd/nvdcve-2.0-{year}.json.gz")
        for name, parser in parsers.items():
            tables[name].append(parser(items))

    for name, parts in tables.items():
        df = pd.concat(parts, ignore_index=True)
        con.execute(f"CREATE OR REPLACE TABLE {name} AS SELECT * FROM df")
        print("Saved", name, len(df), "rows.")
    con.close()


if __name__ == "__main__":
    main()
