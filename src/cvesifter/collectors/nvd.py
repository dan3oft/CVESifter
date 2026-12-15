import time
from pathlib import Path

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


NVD = NVD("https://nvd.nist.gov/feeds/json/cve/2.0/", "data/raw/nvd")
NVD.download_data(2002, 2026)
