#!/usr/bin/env python3

import subprocess
import hashlib
import os
import time
from tqdm import tqdm
from importlib.resources import files

# NET – NET Enumeration Tool
# Copyright (C) 2026 NET Contributors
#
# This program is free software: you can redistribute it
# and/or modify it under the terms of the GNU General Public
# License as published by the Free Software Foundation,
# version 2 only.
#
# This program is distributed in the hope that it will be
# useful, but WITHOUT ANY WARRANTY.

PACKAGE = files("src")
NVD = PACKAGE / "nvd"
CVES = NVD / "cves"
LINK_PREFIX = "https://nvd.nist.gov/feeds/json/TYPE/2.0/"
UPTODATE = True
NUMFILES = 0
NUMUPDATED = 0
NUMUNCHANGED = 0
CPES_UPDATED = False
CPEMATCH_UPDATED = False
CVES_UPDATED = False
VERBOSE = True


def polite_print(text: str):

    if VERBOSE:
        print(text, flush=True)


def range_by_arg(iterable):

    if VERBOSE:
        return range(len(iterable))
    return tqdm(range(len(iterable)))


def check_nvdcpe_nvdcpematch():
    global \
        UPTODATE, \
        NUMFILES, \
        NUMUPDATED, \
        NUMUNCHANGED, \
        CPES_UPDATED, \
        CPEMATCH_UPDATED, \
        CVES_UPDATED

    names = find("*.meta*", str(NVD))
    NUMFILES += len(names)
    zipfiles = []

    for name_idx in range_by_arg(names):
        name = names[name_idx]
        absolute_path = NVD / name
        polite_print(f"[+] Checking {name} for updates.")
        file_hash = get_file_hash(absolute_path)
        delete(name, NVD)

        if "cpematch" in name:
            data_type = "cpematch"
            data_name = "nvdcpematch-2.0"
        else:
            data_type = "cpe"
            data_name = "nvdcpe-2.0"

        link = LINK_PREFIX.replace("TYPE", data_type) + data_name
        meta_link = link + ".meta"

        subprocess.run(["wget", meta_link], cwd=NVD, capture_output=True, check=True)

        new_hash = get_file_hash(name)

        if file_hash != new_hash:
            if UPTODATE:
                UPTODATE = False

            if data_type == "cpematch":
                CPEMATCH_UPDATED = True

            elif data_type == "cpe":
                CPES_UPDATED = True

            data_link = link + ".zip"
            dirname = f"{data_name}-chunks"
            zipname = f"{data_name}.zip"
            zipfiles.append(zipname)

            polite_print(f"[+] {name} has changed: acquiring updated data.")
            polite_print(f"[+] Deleting old data: {dirname}")

            delete(dirname, NVD, "directory")

            polite_print(f"[+] Downloading updated data: {data_link}")

            download(data_link, NVD)

            polite_print(f"[+] Extracting: {zipname}")
            unzip(zipname, NVD)
            NUMUPDATED += 1

        else:
            polite_print(f"[+] {name} is up to date!")
            NUMUNCHANGED += 1

    if not UPTODATE:
        polite_print(f"[+] Cleaning up directory: {NVD}")
        for file in zipfiles:
            delete(file, NVD)


def find(file: str, cwd: str, depth: int = 1) -> list:

    names = subprocess.run(
        [
            "find",
            cwd,
            "-maxdepth",
            str(depth),
            "-name",
            file,
        ],
        capture_output=True,
        text=True,
        check=True,
        cwd=cwd,
    ).stdout

    return [name.strip() for name in names.split("\n") if name != ""]


def check_cves() -> None:
    global UPTODATE, NUMFILES, NUMUPDATED, NUMUNCHANGED, CVES_UPDATED
    link = LINK_PREFIX.replace("TYPE", "cve")
    names = find("*meta", CVES, 1)
    NUMFILES += len(names)
    cves_up_to_date = True

    for name_idx in range_by_arg(names):
        name = names[name_idx]

        meta_hash = get_file_hash(name)
        meta_link = link + f"/{name.split('/')[-1]}"
        polite_print(f"[+] Checking {name} for updates.")

        delete(name, CVES)
        download(meta_link, CVES)

        new_meta_hash = get_file_hash(name)

        if meta_hash != new_meta_hash:
            if UPTODATE:
                UPTODATE = False
            if not CVES_UPDATED:
                CVES_UPDATED = True
            cves_up_to_date = False
            data_name = name.replace(".meta", ".json")
            data_link = link + f"/{data_name.split('/')[-1]}.zip"

            polite_print(f"[+] {name} has been updated: acquiring new data.")
            polite_print(f"[+] Deleting old data: {data_name}")

            delete(data_name, CVES)

            polite_print(f"[+] Downloading updated data: {data_link}")
            download(data_link, CVES)

            polite_print(f"[+] Extracting: {data_name}")
            unzip(data_name, CVES)

            NUMUPDATED += 1
        else:
            polite_print(f"[+] {name} is up to date!")
            NUMUNCHANGED += 1

    if not cves_up_to_date:
        polite_print(f"[+] Cleaning up directory: {CVES}")
        zip_files = find("*.zip", CVES)
        for file in zip_files:
            delete(file, CVES)


def delete(filepath: str, cwd, filetype: str = "file") -> None:

    if filetype == "file":
        subprocess.run(
            [
                "rm",
                filepath,
            ],
            capture_output=True,
            check=False,
            cwd=cwd,
        )

    elif filetype == "directory":
        subprocess.run(
            [
                "rm",
                "-r",
                filepath,
            ],
            capture_output=True,
            check=True,
            cwd=cwd,
        )


def unzip(filepath: str, cwd) -> None:

    subprocess.run(
        [
            "unzip",
            filepath,
        ],
        capture_output=True,
        text=True,
        check=True,
        cwd=cwd,
    )


def download(link: str, cwd) -> None:

    subprocess.run(
        [
            "wget",
            link,
        ],
        capture_output=True,
        check=True,
        cwd=cwd,
    )


def sha256sum(string_to_hash: str):
    return hashlib.sha256(string_to_hash.encode()).hexdigest()


def get_file_hash(filepath: str):
    with open(filepath, "r") as file:
        file_content = file.read()

    return sha256sum(file_content)


def update_data_main():
    print("Beginning NVD sync:")
    print("\nChecking NVDCPEs, and NVDCPEmatch:")
    check_nvdcpe_nvdcpematch()
    print("\n\nChecking CVEs:")
    check_cves()
    print()

    print(f"{NUMUPDATED} files updated of {NUMFILES} files.")
    print("\nUpdating ExploitDB.")
    try:
        subprocess.run(
            ["searchsploit", "--update"], capture_output=False, text=True, check=False
        )
        print(
            "About to run 'apt update' and 'apt full-upgrade', press Ctrl+c within 5 seconds to interrupt and cancel."
        )
        time.sleep(5)
        subprocess.run(
            ["apt", "update", "-y"], capture_output=False, text=True, check=False
        )
        subprocess.run(
            ["apt", "full-upgrade", "-y"], capture_output=False, text=True, check=False
        )
        print("Succesfully ran 'apt update' and 'apt upgrade'.")
    except Exception as e:
        print(f"Error occured during Searchsploit update: {type(e)}: {e}.")

    return CPES_UPDATED, CPEMATCH_UPDATED, CVES_UPDATED


# https://nvd.nist.gov/feeds/json/cpematch/2.0/nvdcpematch-2.0.zip #CPE Match 2.0 JSON feed
# https://nvd.nist.gov/feeds/json/cpe/2.0/nvdcpe-2.0.zip #CPE Dictionary
# https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-YEAR.json.zip #Year schema


def first_time():

    PACKAGE = os.path.dirname(os.path.abspath(__file__))
    NVD = PACKAGE + "/nvd"
    CVES = NVD + "/cves"
    links = [
        "https://nvd.nist.gov/feeds/json/cpematch/2.0/nvdcpematch-2.0",
        "https://nvd.nist.gov/feeds/json/cpe/2.0/nvdcpe-2.0",
    ]
    filenames = ["nvdcpematch-2.0", "nvdcpe-2.0"]

    subprocess.run(
        [
            "mkdir",
            "nvd",
        ],
        cwd=os.path.abspath(str(PACKAGE)),
        check=False,
        capture_output=False,
    )

    for index, link in enumerate(links):
        zip_link = link + ".zip"
        meta_link = link + ".meta"
        zip_file = filenames[index] + ".zip"
        meta_file = filenames[index] + ".meta"

        print(f"[+] Downloading: {zip_link} as: {zip_file}.")
        download(zip_link, NVD)

        print(f"[+] Downloading: {meta_link} as: {meta_file}.")
        download(meta_link, NVD)

        print(f"[+] Extracting: {zip_file}.")
        unzip(zip_file, NVD)

        print(f"[+] Deleting: {zip_file}.")
        delete(zip_file, NVD)

    subprocess.run(
        [
            "mkdir",
            "cves",
        ],
        capture_output=False,
        check=True,
        cwd=NVD,
    )

    # Will need to be updated to the next year, since upper limit of range is exclusive.
    for year in range(2002, 2027):
        link_prefix = f"https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}"
        filename_prefix = f"nvdcve-2.0-{year}"
        json_link = link_prefix + ".json.zip"
        json_filename = filename_prefix + ".json.zip"
        meta_link = link_prefix + ".meta"
        meta_filename = filename_prefix + ".meta"

        print(f"[+] Downloading: {meta_link} as: {meta_filename}.")
        download(meta_link, CVES)

        print(f"[+] Downloading: {json_link} as: {json_filename}.")
        download(json_link, CVES)

        print(f"[+] Extracting: {json_filename}.")
        unzip(json_filename, CVES)

        print(f"[+] Deleting: {json_filename}.")
        delete(json_filename, CVES)


"""
#!/bin/bash

LINKS=("https://nvd.nist.gov/feeds/json/cpematch/2.0/nvdcpematch-2.0" "https://nvd.nist.gov/feeds/json/cpe/2.0/nvdcpe-2.0")
FILENAMES=("nvdcpematch-2.0" "nvdcpe-2.0")

mkdir "nvd"
cd "nvd"

for index in "${!LINKS[@]}"; do

  echo "[+] Downloading: ${LINKS[$index]}.zip as: ${FILENAMES[$index]}.zip"
  wget -q "${LINKS[$index]}.zip"

  echo "[+] Downloading ${LINKS[$index]}.meta as ${FILENAMES[$index]}.meta"
  wget -q "${LINKS[$index]}.meta"

  echo "[+] Extracting: ${FILENAMES[$index]}.zip"
  unzip -q "${FILENAMES[$index]}.zip"

done

echo "[+] Cleaning up directory: $(pwd)"
rm ./*.zip

echo "[+] Creating directory: cves"
mkdir "cves"
cd "cves"

for year in {2002..2026}; do

  LINK="https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-$year"
  FILENAME="nvdcve-2.0-$year"

  echo "[+] Downloading: $LINK.json.zip as: $FILENAME.json.zip"
  wget -q "$LINK.json.zip"

  echo "[+] Downloading $LINK.meta as $FILENAME.meta"
  wget -q "$LINK.meta"

  echo "[+] Extracting: $FILENAME.json.zip"
  unzip -q "$FILENAME.json.zip"

done

echo "[+] Cleaning up directory"
rm ./*.zip
echo "[+] Done!"
"""
