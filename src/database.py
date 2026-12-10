#!/usr/bin/env python3

# NET – NET Enumeration Tool
# Copyright (C) 2026 Benjamin Novak
#
# This program is free software: you can redistribute it
# and/or modify it under the terms of the GNU General Public
# License as published by the Free Software Foundation,
# version 2 only.
#
# This program is distributed in the hope that it will be
# useful, but WITHOUT ANY WARRANTY.


import argparse
import sqlite3
import json
import subprocess
import time
import sys
import os
import yaml
from datetime import datetime
from . import wordforce
from . import update_data
from tqdm import tqdm
from itertools import repeat
from importlib.resources import files
import logging

PACKAGE = files("src")
DB_FILEPATH = PACKAGE / "database.sqlite"
NVD = PACKAGE / "nvd"
CVES = NVD / "cves"
CPE = NVD / "nvdcpe-2.0-chunks"
CPEMATCH = NVD / "nvdcpematch-2.0-chunks"
# PORTDATA = PACKAGE / "port_data"
NMAP_MAC_PREFIXES = str(PACKAGE / "nmap-mac-prefixes")
NMAP_SERVICES = str(PACKAGE / "nmap-services")
# MAC_OUI = PORTDATA / "macvendorcheckoui.json"
OUI_PRESENT = False

dblog = logging.getLogger(__name__)


def get_macvendorscheckoui_json(filepath):
    """Function to read data from macvendorcheck-oui.json and
    return useful values"""

    with open(filepath, "r") as f:
        data = f.read()
    j_data = json.loads(data)
    j_data = list(map(lambda a: list(a.values())[:2], j_data))

    return j_data


def load_two_column_txt(filepath, start_line: int = 7, delimiter=" ") -> list:
    """Function used to read the nmap mac prefixes file"""

    with open(filepath, "r") as f:
        lines = f.readlines()[start_line:]

    dblog.debug(
        "[%s] load_two_column_txt has been called. with args of: %s, %s.\n first line is: %s",
        time.process_time(),
        filepath,
        str(start_line),
        lines[0],
    )

    for index, line in enumerate(lines):
        line = line.strip("\n ").split(delimiter)
        lines[index] = [line[0], " ".join(line[1:])]

    return lines


def load_tsv(filepath):
    """Function to load first two fields in tsv files like nmap-services
    and nmap-mac-prefixes"""

    with open(filepath, "r") as f:
        lines = f.readlines()[22:]
        lines = list(map(lambda a: a.split("\t")[:2], lines))

    return lines


def load_txt(data_filepath: str) -> list[str]:
    """Function to return lists of data loaded from space delimited
    txt files"""

    with open(data_filepath, "r") as f:
        data = f.readlines()

    return list(map(lambda a: a.strip("\n"), data))


class DatabaseTable:
    """Sqlite table superclass for other tables to inherits methods and properties from.
    db_filepath: filepath for database file, can be relative or absolute."""

    def __init__(
        self,
        table_name: str,
        columns: list,
        db_filepath: str = DB_FILEPATH,
        clean_slate: bool = False,
        quiet=False,
        non_numeric_pk: bool = False,
        composite_pk: bool = False,
        auto_increment_pk=False,
        types=None,
    ):

        # pretty please don't inject me!

        self.name = table_name
        self.db_filepath = db_filepath
        self.columns = columns
        self.quiet = quiet
        self.columnstring = ", ".join(columns)
        self.non_numeric_pk = non_numeric_pk
        self.composite_pk = composite_pk
        self.auto_increment_pk = auto_increment_pk
        self.types = types

        if clean_slate:
            self.km()

            connection = sqlite3.connect(self.db_filepath)
            cursor = connection.cursor()

            if not self.quiet:
                print(
                    f"[+] {self.db_filepath}: Attempting to create table: {self.name}."
                )

            if self.types != None:
                newstring = self.columnstring.split(", ")
                for index, type_value in enumerate(self.types):
                    newstring[index] = f"{newstring[index]} {type_value}"

                newstring = ", ".join(newstring)

            else:
                newstring = self.columnstring

            try:
                if composite_pk:
                    query = f"CREATE TABLE {self.name}({newstring}, PRIMARY KEY({self.columns[0]}, {self.columns[1]}));"

                elif not non_numeric_pk:
                    if self.auto_increment_pk:
                        query = f"CREATE TABLE {self.name}(ID INTEGER, {newstring}, PRIMARY KEY('ID' AUTOINCREMENT));"
                    else:
                        query = f"CREATE TABLE {self.name}(ID INTEGER PRIMARY KEY,{newstring});"

                else:
                    query = f"CREATE TABLE {self.name}({newstring});"

                cursor.execute(query)

                if not self.quiet:
                    print(
                        f"[+] {self.db_filepath}: Succesfully created table: {self.name}."
                    )

            except sqlite3.OperationalError as e:
                if not self.quiet:
                    print(
                        f"[+] {self.db_filepath}: Could not create table {self.name}: {type(e)}: {e}"
                    )

            if not non_numeric_pk:
                self.columns.insert(0, "ID")
                self.columnstring = ", ".join(columns)

            connection.commit()
            cursor.close()
            connection.close()

        dblog.debug(
            "[%s] DatabaseTable __init__ has been called with:\n filepath: %s\n name: %s\n columns: %s",
            time.process_time(),
            self.db_filepath,
            self.name,
            self.columnstring,
        )

    def __str__(self):
        return f"<DatabaseTable object: {self.name}>"

    def populate(self, data: list, force: bool = False):
        """Method to populate itself using a list of lists, length of list argument is number of arguments/columns.
        each list within the list passed as argument must be the same length"""

        if not self.quiet:
            print(f"[+] {self.db_filepath}: Attempting to populate table: {self.name}.")

        numrecords = self.count_records()
        if numrecords > 0 and not force:
            if not self.quiet:
                print(
                    f"[+] Table: {self.name} is not empty, containing {numrecords} records.\nAre you sure you want to continue?"
                )
                wait = True

            while wait:
                print("'y': yes, 'n':no, 'q':quit.")
                choice = input()

                match choice.strip():
                    case "y":
                        print(
                            f"[+] {self.db_filepath}: Continuing population for {self.name}."
                        )
                        wait = False
                    case "n":
                        print(f"Not populating {self.name}.")
                        return
                    case "q":
                        print("Quitting.")
                        sys.exit()
                    case _:
                        print("Invalid selection, please try again")

        if force and not self.quiet:
            print(
                f"[+] {self.db_filepath}: Continuing population for table {self.name} - force parameter is present."
            )

        if not force and not self.quiet:
            print(
                f"[+] {self.db_filepath}: Warning: Not populating {self.name}, table is not empty, and force parameter is false."
            )

        if not self.non_numeric_pk:
            length = list(
                range(self.count_records(), len(data[0]) + self.count_records())
            )
            data.insert(0, length)

        oldstring = self.columnstring

        self.columnstring = ", :".join(self.columns)
        self.columnstring = ":" + self.columnstring

        connection = sqlite3.connect(self.db_filepath)
        cursor = connection.cursor()

        query = f"INSERT INTO {self.name} VALUES({self.columnstring});"

        dblog.debug(
            "[%s] %s is populating: first row of values are:",
            time.process_time(),
            self.name,
        )

        for i, entry in enumerate(data):
            dblog.debug(
                "%s: %s",
                str(i),
                str(entry[0]),
            )

        for row in range(len(data[0])):
            row_dict = {}
            for col in range(len(data)):
                row_dict[self.columns[col]] = data[col][row]

            cursor.execute(query, row_dict)

        connection.commit()
        cursor.close()
        connection.close()

        self.columnstring = oldstring
        if not self.quiet:
            print(
                f"[+] {self.db_filepath}: {self.name} has: {self.count_records()} records."
            )

    def get(self, target_column: str, where_column: str, where_values: list) -> list:

        messy_list = list(
            map(
                self.query_value,
                repeat(target_column),
                repeat(where_column),
                where_values,
            )
        )
        return wordforce.clean_lists(messy_list)

    def count_records(self) -> int:
        """Function to return the amount of records within the table"""

        connection = sqlite3.connect(self.db_filepath)
        cursor = connection.cursor()

        query = f"SELECT COUNT(*) FROM {self.name}"
        result = cursor.execute(query).fetchone()[0]

        cursor.close()
        connection.close()
        return result

    def km(self):
        """Function to drop the instance's sqlite table"""

        if not self.quiet:
            print(f"[+] {self.db_filepath}: Attempting to drop table: {self.name}.")

        connection = sqlite3.connect(self.db_filepath)
        cursor = connection.cursor()

        query = f"DROP TABLE {self.name}"

        try:
            cursor.execute(query)
            if not self.quiet:
                print(
                    f"[+] {self.db_filepath}: Succesfully dropped table: {self.name}."
                )

        except sqlite3.OperationalError as e:
            if not self.quiet:
                print(
                    f"[+] {self.db_filepath}: Error when dropping table: {self.name}: {e}."
                )

        connection.commit()
        cursor.close()
        connection.close()

    def create_idx(self, column_name) -> None:
        """Create an index on a given table's column to allow for faster queries"""

        connection = sqlite3.connect(self.db_filepath)
        cursor = connection.cursor()

        if not self.quiet:
            print(
                f"[+] {self.db_filepath}: Creating index in table: {self.name} on column: {column_name}."
            )
        dblog.debug(
            "[%s] DatabaseTable: %s at %s:\nAttempting to create index on column: %s",
            time.process_time(),
            self.name,
            self.db_filepath,
            column_name,
        )

        query = f"CREATE INDEX idx_{column_name} on {self.name}({column_name});"
        cursor.execute(query)

        connection.commit()

        if not self.quiet:
            print(
                f"[+] {self.db_filepath}: Succesfully created index in table: {self.name} on column: {column_name}."
            )

        cursor.close()
        connection.close()

    def query_value(
        self,
        target_column: str,
        where_column: str,
        where_value: str,
        operator: str = "LIKE",
        no_cleaning: bool = False,
    ) -> list:
        """Query a table for a record's value from a given column where that column meets the value"""

        #        print(f"query_value method has been called for {self.name}")
        connection = sqlite3.connect(self.db_filepath)
        cursor = connection.cursor()

        query = f"SELECT {target_column} FROM {self.name} WHERE ({where_column} {operator} :val) ;"
        data = {"val": where_value}

        result = cursor.execute(query, data).fetchall()

        cursor.close()
        connection.close()

        if result is not None:
            if len(result) != 0:
                if not no_cleaning:
                    return wordforce.clean_lists(result)
                else:
                    return result

        else:
            return None


class MACAddiesTable(DatabaseTable):
    """Child of DatabaseTable superclass to be queried for manufacturer
    given the a MAC address by splitting into half and converting
    to required format before returning manufacturer"""

    def __init__(
        self,
        db_filepath: str = DB_FILEPATH,
        clean_slate: bool = False,
        quiet: bool = True,
    ):

        super().__init__(
            "MACS",
            ["PREFIX", "VENDOR"],
            db_filepath=db_filepath,
            clean_slate=clean_slate,
            quiet=quiet,
        )

        if clean_slate:
            self.create_idx("PREFIX")

    def format_mac(self, mac: str) -> str:
        """Split mac arg in half, remove colons, and convert
        to uppercase"""

        mac = mac.split(":")
        mac = mac[:3]
        mac = "".join(mac).upper()
        return mac

    def manufacturer(self, mac) -> str:
        """Return manufacturer when mac arg is in correct format,
        which is done by format_mac method"""

        mac = self.format_mac(mac)
        connection = sqlite3.connect(self.db_filepath)
        cursor = connection.cursor()

        query = f"SELECT VENDOR FROM {self.name} WHERE PREFIX LIKE :prefix ;"
        data = {"prefix": mac}

        result = cursor.execute(query, data).fetchone()

        cursor.close()
        connection.close()
        if result[0] is None:
            return "UNKNOWN"
        else:
            return result[0]


class ServiceTable(DatabaseTable):
    """Table class to retrieve service guesses based on port and protocol.
    Uses Nmap services file.
    service column has to be first column, port column has to be second"""

    def find_service(self, port: int, proto: str = "TCP") -> str:
        """Return service that corresponds to a given port and protocol"""

        dblog.debug(
            "[%s] find_service has been called for %s with args: %s, %s.",
            time.process_time(),
            self.name,
            str(port),
            proto,
        )

        connection = sqlite3.connect(self.db_filepath)
        cursor = connection.cursor()

        port_query = str(port) + "/" + proto.upper()
        query = f"SELECT SERVICE FROM {self.name} WHERE (PORT LIKE :p);"
        data = {"p": port_query}

        dblog.debug(
            "[%s] find_service for: %s is using data value for query:",
            time.process_time(),
            self.name,
        )
        log_iterables(data)

        result = cursor.execute(query, data).fetchone()

        dblog.debug("did we make it here?")

        dblog.debug(
            "[%s] find_service for %s, is returning values:",
            time.process_time(),
            self.name,
        )

        log_iterables(result)

        cursor.close()
        connection.close()

        if result is not None:
            return result[0].upper()
        else:
            return "UNKNOWN"


class CPETable(DatabaseTable):
    def __init__(
        self,
        clean_slate: bool = False,
        quiet: bool = True,
    ):
        super().__init__(
            table_name="CPE",
            columns=["CPE_ID", "CPE_NAME_ID", "TITLE"],
            db_filepath=DB_FILEPATH,
            non_numeric_pk=True,
            clean_slate=clean_slate,
            quiet=quiet,
            types=["TEXT PRIMARY KEY", "TEXT", "TEXT"],
        )

    def insert_chunk(self, filepath: str) -> None:

        data_house = []

        cpe_dict = get_json(filepath)
        cpe_entries = cpe_dict["products"]

        for entry in cpe_entries:
            entry = entry["cpe"]

            if not entry["deprecated"]:
                cpe_id = entry["cpeName"]
                cpe_name_id = entry["cpeNameId"]
                titles = entry["titles"]

                for title_entry in titles:
                    if title_entry["lang"] == "en":
                        title = title_entry["title"]
                        break

                data = {
                    "cpe_id": cpe_id,
                    "cpe_name_id": cpe_name_id,
                    "title": title,
                }

                data_house.append(data)

        return data_house

    def insert(self, query, chunk):
        try:
            connection = sqlite3.connect(self.db_filepath)
            cursor = connection.cursor()
            data_house = self.insert_chunk(chunk)
            cursor.executemany(query, data_house)
            connection.commit()
            cursor.close()
            connection.close()
        except Exception as e:
            dblog.exception(
                "[%s] Exception occured in DatabaseTable: %s insert: %s: %s.",
                time.process_time(),
                self.name,
                type(e),
                str(e),
            )

    def populate(self, force: bool = False) -> None:
        query = f"INSERT INTO {self.name} ({self.columnstring}) VALUES(:cpe_id, :cpe_name_id, :title);"
        connection = sqlite3.connect(self.db_filepath)
        cursor = connection.cursor()
        data_street = []

        cpe_index = get_index("*.json", str(CPE))
        numrecords = self.count_records()
        print(
            f"[+] {self.db_filepath}: Attempting to load data for table: {self.name} from {len(cpe_index)} chunks."
        )

        if numrecords == 0 or force:
            for index, chunk in enumerate(cpe_index.values()):
                data_street = self.insert_chunk(chunk)
                cursor.executemany(query, data_street)
                print(
                    f"\r[+] Loading: [{round(index / len(cpe_index.values()) * 100)}%]",
                    end="",
                    flush=True,
                )

            print(
                f"\r[+] {self.db_filepath}: Succesfully loaded data for table: {self.name}, committing data to disk."
            )

        else:
            print(
                f"[+] {self.db_filepath}: Warning: Not populating table: {self.name}, table is not empty, with {self.count_records()} records, and force parameter is not present"
            )

        connection.commit()
        print(
            f"[+] {self.db_filepath}: {self.name} has: {self.count_records()} records."
        )
        cursor.close()
        connection.close()


class CPEMatchTable(DatabaseTable):
    def __init__(self, clean_slate: bool = False, quiet: bool = True):

        super().__init__(
            table_name="CPEMATCH",
            columns=["NAME_ID", "MCID", "VSI", "VEE"],
            composite_pk=True,
            db_filepath=DB_FILEPATH,
            clean_slate=clean_slate,
            quiet=quiet,
            types=["TEXT", "TEXT", "TEXT", "TEXT"],
        )

        if clean_slate:
            self.create_idx("NAME_ID")

    def insert_chunk(self, filepath: str):

        data_house = []
        cpematch_json = get_json(str(CPEMATCH / filepath))
        matchstring_list = cpematch_json["matchStrings"]

        for matchstring in matchstring_list:
            if matchstring["matchString"]["status"] == "Active":
                match_criteria_id = matchstring["matchString"]["matchCriteriaId"]

                if "matches" in matchstring["matchString"]:
                    matches = matchstring["matchString"]["matches"]
                else:
                    continue

                for entry in matches:
                    try:
                        name_id = entry["cpeNameId"]

                    except (TypeError, AttributeError):
                        continue

                    data = {
                        "name_id": name_id,
                        "mcid": match_criteria_id,
                    }

                    data_house.append(data)

        return data_house

    def insert(self, query, chunk):
        connection = sqlite3.connect(self.db_filepath)
        cursor = connection.cursor()
        data_house = self.insert_chunk(chunk)
        cursor.executemany(query, data_house)
        connection.commit()
        cursor.close()
        connection.close()

    def populate(self, force: bool = False):

        data_street = []
        connection = sqlite3.connect(self.db_filepath)
        cursor = connection.cursor()

        query = f"INSERT INTO {self.name}(NAME_ID, MCID) VALUES(:name_id, :mcid) ON CONFLICT(NAME_ID,MCID) DO NOTHING;"

        record_count = self.count_records()
        if force or record_count == 0:
            cpematch_index = get_index("*.json", str(CPEMATCH))
            if not self.quiet:
                print(
                    f"[+] {self.db_filepath}: Attempting to load data for table: {self.name} from {len(cpematch_index)} chunks."
                )

                for index, filepath in enumerate(cpematch_index):
                    data_street = self.insert_chunk(filepath)
                    cursor.executemany(query, data_street)
                    print(
                        f"\r[+] Loading: [{round((index / len(cpematch_index)) * 100)}%]",
                        end="",
                        flush=True,
                    )

            if not self.quiet:
                print(
                    f"\r[+] {self.db_filepath}: Succesfully loaded data for table: {self.name}, committing to disk."
                )

        else:
            print(
                f"[+] {self.db_filepath}: Warning: Not populating {self.name}, table has {record_count} records present."
            )

        connection.commit()
        print(
            f"[+] {self.db_filepath}: {self.name} has: {self.count_records()} records."
        )
        cursor.close()
        connection.close()


class MatchCriteriaIDTable(DatabaseTable):
    def __init__(
        self,
        db_filepath: str = DB_FILEPATH,
        clean_slate: bool = False,
        quiet: bool = True,
    ):

        table_name = "MCIDs"
        columns = ["MCID", "VSI", "VEE"]
        types = ["TEXT PRIMARY KEY", "TEXT", "TEXT"]

        super().__init__(
            table_name=table_name,
            columns=columns,
            types=types,
            db_filepath=db_filepath,
            non_numeric_pk=True,
            clean_slate=clean_slate,
            quiet=quiet,
        )

    def insert_chunk(self, filepath: str):

        data_house = []
        cpematch_json = get_json(str(CPEMATCH / filepath))
        matchstring_list = cpematch_json["matchStrings"]

        for matchstring in matchstring_list:
            if matchstring["matchString"]["status"] == "Active":
                match_criteria_id = matchstring["matchString"]["matchCriteriaId"]

                if "versionStartIncluding" in matchstring["matchString"]:
                    version_start = matchstring["matchString"]["versionStartIncluding"]
                else:
                    version_start = "N/A"

                if "versionEndExcluding" in matchstring["matchString"]:
                    version_end = matchstring["matchString"]["versionEndExcluding"]
                else:
                    version_end = "N/A"

                data = {
                    "mcid": match_criteria_id,
                    "vsi": version_start,
                    "vee": version_end,
                }

                data_house.append(data)

        return data_house

    def populate(self, force: bool = False):

        data_street = []
        connection = sqlite3.connect(self.db_filepath)
        cursor = connection.cursor()

        query = f"INSERT INTO {self.name}(MCID, VSI, VEE) VALUES(:mcid, :vsi, :vee) ON CONFLICT(MCID) DO NOTHING;"

        record_count = self.count_records()
        if force or record_count == 0:
            cpematch_index = get_index("*.json", str(CPEMATCH))
            if not self.quiet:
                print(
                    f"[+] {self.db_filepath}: Attempting to load data for table: {self.name} from {len(cpematch_index)} chunks."
                )
                for index, filepath in enumerate(cpematch_index):
                    data_street.extend(self.insert_chunk(filepath))
                    cursor.executemany(query, data_street)
                    print(
                        f"\r[+] Loading: [{round((index / len(cpematch_index)) * 100)}%]",
                        end="",
                        flush=True,
                    )

            if not self.quiet:
                print(
                    f"\r[+] {self.db_filepath}: Succesfully loaded data for table: {self.name}, committing to disk."
                )

        else:
            print(
                f"[+] {self.db_filepath}: Warning: Not populating {self.name}, table has {record_count} records present."
            )

        connection.commit()
        print(
            f"[+] {self.db_filepath}: {self.name} has: {self.count_records()} records."
        )
        cursor.close()
        connection.close()


class Match2CVETable(DatabaseTable):
    def __init__(self, quiet: bool = False, clean_slate: bool = True):

        table_name = "MATCH2CVE"
        columns = ["MCID", "CVE_ID"]

        super().__init__(
            table_name=table_name,
            columns=columns,
            types=["TEXT", "TEXT"],
            composite_pk=True,
            db_filepath=DB_FILEPATH,
            clean_slate=clean_slate,
            quiet=quiet,
        )

    def insert_chunk(self, filepath: str):

        data_house = []
        statuses_to_ignore = ("Rejected", "Deferred", "Undergoing Analysis", "Received")

        chunk_json = get_json(str(CVES / filepath))
        chunk_vulnerabilities = chunk_json["vulnerabilities"]

        for cve in chunk_vulnerabilities:
            cve_entry = cve["cve"]

            if cve_entry["vulnStatus"] in statuses_to_ignore:
                continue

            cve_id = cve_entry["id"]

            if "configurations" in cve_entry:
                matchlist = cve_entry["configurations"][0]["nodes"][0]["cpeMatch"]
            else:
                continue

            for match in matchlist:
                if match["vulnerable"]:
                    mcid = match["matchCriteriaId"]
                    data = {"mcid": mcid, "cve_id": cve_id}
                    data_house.append(data)

        return data_house

    def populate(self, force: bool = False):

        connection = sqlite3.connect(self.db_filepath)
        cursor = connection.cursor()
        query = f"INSERT INTO {self.name}(MCID, CVE_ID) VALUES(:mcid, :cve_id) ON CONFLICT(MCID, CVE_ID) DO NOTHING;"
        chunks = get_index("*.json", str(CVES))
        record_count = self.count_records()
        print(
            f"[+] {self.db_filepath}: Attempting to load data for table: {self.name} from {len(chunks)} chunks."
        )

        if record_count == 0 or force == True:
            for index, chunk in enumerate(chunks):
                data_street = self.insert_chunk(chunk)
                cursor.executemany(query, data_street)
                print(
                    f"[+] Loading: [{round(index / len(chunks) * 100)}%]\r",
                    end="",
                    flush=True,
                )
                self.insert_chunk(str(CVES / chunk))

            print(
                f"[+] {self.db_filepath} Succesfully loaded data for table: {self.name}, committing to disk."
            )
        else:
            print(
                f"[+] {self.db_filepath}: Warning: not populating table: {self.name} table is not empty, with {record_count} records."
            )

        connection.commit()
        print(
            f"[+] {self.db_filepath}: {self.name} has: {self.count_records()} records."
        )

        cursor.close()
        connection.close()


class CVETable(DatabaseTable):
    def __init__(
        self,
        clean_slate: bool = False,
        quiet: bool = True,
        full_data: bool = False,
    ):

        columns = ["CVE_ID", "CVSS", "TITLE"]
        types = [
            "TEXT PRIMARY KEY",
            "REAL",
            "TEXT",
        ]

        if full_data:
            columns.append("DATA")
            types.append("TEXT")

        super().__init__(
            table_name="CVEs",
            columns=columns,
            db_filepath=DB_FILEPATH,
            non_numeric_pk=True,
            clean_slate=clean_slate,
            quiet=quiet,
            types=types,
        )
        self.full_data = full_data

    def insert_chunk(self, filepath: str):

        statuses_to_ignore = ("Rejected", "Deferred", "Undergoing Analysis", "Received")

        chunk_json = get_json(filepath)
        chunk_vulnerabilities = chunk_json["vulnerabilities"]

        data_street = []

        for cve in chunk_vulnerabilities:
            cve_entry = cve["cve"]

            if cve_entry["vulnStatus"] in statuses_to_ignore:
                continue

            cve_id = cve_entry["id"]

            title = "N/A"
            title_list = cve_entry["descriptions"]

            for title_entry in title_list:
                if title_entry["lang"] == "en":
                    title = title_entry["value"]
            try:
                cvss = float(
                    list(cve_entry["metrics"].values())[0][0]["cvssData"]["baseScore"]
                )

            except Exception as e:
                cvss = 0.0

            if "configurations" in cve_entry:
                matchlist = cve_entry["configurations"][0]["nodes"][0]["cpeMatch"]
            else:
                continue

            data = {"cve_id": cve_id, "cvss": cvss, "title": title}

            if self.full_data:
                full_data = json.dumps(cve_entry)
                data["full_data"] = full_data

            data_street.append(data)

        return data_street

    def populate(self, force: bool = False):
        """I get that it's weird to call it data_street, if it is the same
        as a house, the original plan was to load it into memory as a data_street
        and then executemany() on that and commit() (terrible idea)."""

        connection = sqlite3.connect(self.db_filepath)
        cursor = connection.cursor()

        if self.full_data:
            query = f"INSERT INTO {self.name}(CVE_ID, CVSS, TITLE, DATA) VALUES(:cve_id, :cvss, :title, :full_data);"
        else:
            query = f"INSERT INTO {self.name}(CVE_ID, CVSS, TITLE) VALUES(:cve_id, :cvss, :title);"

        chunks = get_index("*.json", str(CVES))
        record_count = self.count_records()
        print(
            f"[+] {self.db_filepath}: Attempting to load data for table: {self.name} from {len(chunks)} chunks."
        )

        if record_count == 0 or force == True:
            for index, chunk in enumerate(chunks):
                print(
                    f"[+] Loading: [{round(index / len(chunks) * 100)}%]\r",
                    end="",
                    flush=True,
                )
                data_street = self.insert_chunk(str(CVES / chunk))
                cursor.executemany(query, data_street)

            print(
                f"[+] {self.db_filepath}: Succesfully loaded data for table: {self.name}, committing to disk."
            )
        else:
            print(
                f"[+] {self.db_filepath}: Warning: not populating table: {self.name} table is not empty, with {record_count} records."
            )

        connection.commit()
        print(
            f"[+] {self.db_filepath}: {self.name} has: {self.count_records()} records."
        )
        cursor.close()
        connection.close()

    def query_value(self, mcid: str, title: bool = False, data: bool = False):

        connection = sqlite3.connect(self.db_filepath)
        cursor = connection.cursor()
        value_string = "CVE_ID, CVSS"

        if title:
            value_string += ", TITLE"

        if data:
            value_string += ", FULL_DATA"

        query = f"SELECT {value_string} FROM CVEs WHERE MATCHES LIKE :matches;"
        data = {"matches": mcid}

        result = cursor.execute(query, data).fetchall()

        cursor.close()
        connection.close()

        return result


class HistoryTable(DatabaseTable):
    def __init__(self, quiet=True, clean_slate=False):

        super().__init__(
            table_name="HISTORY",
            columns=["DATE", "ARGS", "DATA"],
            types=["TEXT", "TEXT", "TEXT"],
            auto_increment_pk=True,
            db_filepath=DB_FILEPATH,
            quiet=quiet,
            clean_slate=clean_slate,
        )

    def update_scan(self, scan_data, sys_argv):
        date = datetime.now()

        query = f"INSERT INTO {self.name}(DATE, ARGS, DATA) VALUES(:date, :args, :scan_data);"
        data = {"date": date, "args": sys_argv, "scan_data": scan_data}

        connection = sqlite3.connect(self.db_filepath)
        cursor = connection.cursor()

        cursor.execute(query, data)

        connection.commit()
        cursor.close()
        connection.close()

    def show_data(self):

        query = f"SELECT ID, DATE, ARGS FROM {self.name};"
        connection = sqlite3.connect(self.db_filepath)
        cursor = connection.cursor()

        results = cursor.execute(query).fetchall()
        if results is not None and len(results) != 0:
            print("Index:  Date:                           Arguments:")
            for index, result in enumerate(results):
                if index != 0:
                    print()
                for index, field in enumerate(result):
                    print(f"{str(field).replace('\n', '')}\t", end="")

        else:
            print("No history to show.")

        cursor.close()
        connection.close()

    def read_history(self, index: int, filepath=None, format=None):

        query = f"SELECT DATA FROM {self.name} WHERE (ID is :id);"
        data = {"id": index}

        connection = sqlite3.connect(self.db_filepath)
        cursor = connection.cursor()

        results = cursor.execute(query, data).fetchone()

        cursor.close()
        connection.close()

        if results is not None and len(results) != 0:
            scan = results[0]
        else:
            print(f"No scan found for index: {index}.")

        if format is None or format.lower() == "ugly":
            scan = wordforce.ugly_print(scan)
        elif format.lower() == "json":
            scan = json.dumps(json.loads(scan), indent=4)
        elif format.lower() == "yaml":
            scan = yaml.safe_dump(json.loads(scan), sort_keys=False)

        if filepath is None:
            subprocess.run(["less"], input=scan, check=True, text=True)

        elif type(filepath) == str:
            try:
                filepath = os.path.abspath(filepath)
                with open(filepath, "w") as f:
                    f.write(scan)
            except Exception as e:
                print(f"Error occured: {type(e)}: {e}")
                sys.exit()


class CacheTable(DatabaseTable):
    def __init__(
        self,
        table_name: str,
        columns: list,
        types: list,
        clean_slate: bool = False,
        quiet: bool = True,
    ):

        super().__init__(
            table_name=table_name,
            columns=columns,
            types=types,
            clean_slate=clean_slate,
            quiet=quiet,
            non_numeric_pk=True,
            db_filepath=DB_FILEPATH,
        )

    def check_existence(self, string_to_check: str):
        hash = update_data.sha256sum(string_to_check)

        connection = sqlite3.connect(self.db_filepath)
        cursor = connection.cursor()

        query = f"SELECT {self.columns[1]} FROM {self.name} WHERE ({self.columns[0]} LIKE :hashed_entry);"

        data = {"hashed_entry": hash}

        results = cursor.execute(query, data).fetchone()

        if results is not None:
            results = wordforce.clean_lists(results)

        cursor.close()
        connection.close()

        return results

    def update_entry(self, string_to_enter: str, values: str):

        hash = update_data.sha256sum(string_to_enter)

        connection = sqlite3.connect(self.db_filepath)
        cursor = connection.cursor()

        query = f"INSERT INTO {self.name}({self.columns[0]}, {self.columns[1]}) VALUES(:first_col, :second_col);"
        data = {"first_col": hash, "second_col": values}

        cursor.execute(query, data)

        connection.commit()

        cursor.close()
        connection.close()


class CPEMemoryTable(CacheTable):
    def __init__(
        self,
        quiet: bool = True,
        clean_slate: bool = False,
    ):

        name = "CPE_MEMORY"
        columns = ["VPA", "CPE"]
        types = ["TEXT PRIMARY KEY", "TEXT"]

        super().__init__(
            table_name=name,
            columns=columns,
            types=types,
            clean_slate=clean_slate,
            quiet=quiet,
        )


class CVEMemoryTable(CacheTable):
    def __init__(
        self,
        quiet: bool = True,
        clean_slate: bool = False,
    ):

        name = "CVE_MEMORY"
        columns = ["VPV", "CVEs"]
        types = ["TEXT PRIMARY KEY", "TEXT"]

        super().__init__(
            table_name=name,
            columns=columns,
            types=types,
            quiet=quiet,
            clean_slate=clean_slate,
        )

    def insert_cves(self, string_to_insert, cves: list):
        self.update_entry(string_to_insert, json.dumps(cves))

    def check_cves(self, vpv):
        cves = self.check_existence(vpv)
        output = []
        if cves is not None:
            output = cves[0]

        return output

    def update_cves(self, vpv: str, cves: list):

        connection = sqlite3.connect(self.db_filepath)
        cursor = connection.cursor()

        query = f"UPDATE {self.name} SET (CVEs = ?) WHERE (VPV = ?);"
        data = (json.dumps(cves), vpv)

        cursor.execute(query, data)

        connection.commit()
        cursor.close()
        connection.close()


def split_and_capitalise_fields(data: list) -> tuple:
    """Function to take a list of lists as argument, and
    return a tuple of two lists, each containing the
    first and second values, capitalised, from each list
    inside the argument"""

    first_field = []
    second_field = []

    for line in data:
        first_field.append(line[0].upper())
        second_field.append(line[1].upper())

    return first_field, second_field


def log_iterables(elements) -> None:
    """Function to log values in iterables to external file"""

    if type(elements) == dict:
        for k, v in elements.items():
            dblog.debug("[+] %s: %s", str(k), json.dumps(v, indent=4))
            dblog.debug("")

        return

    if len(elements) == 0:
        dblog.debug("\n\n")

    for index, element in enumerate(elements):
        dblog.debug("[%s] %s: %s", time.process_time(), str(index), json.dumps(element))


def get_index(target: str, directory: str) -> dict:

    directory = directory.strip() + "/"
    target = target.strip()
    try:
        filepaths = subprocess.run(
            [
                "find",
                directory,
                "-type",
                "f",
                "-name",
                target,
            ],
            capture_output=True,
            check=True,
            text=True,
            cwd=directory,
        ).stdout.split()

        path_dict = {}
        for filepath in filepaths:
            path_dict[filepath.split("/")[-1]] = filepath

    except Exception as e:
        dblog.exception(
            "[%s] Exception in get_index: %s: %s\nSubprocess results: %s",
            time.process_time(),
            type(e),
            str(e),
            str(filepaths),
        )

    return path_dict


def get_contents(filepath: str) -> str:

    with open(filepath, "r") as file_object:
        contents = file_object.read()

    return contents


def get_json(filepath: str) -> str:

    with open(filepath, "r") as f:
        contents = f.read()

    return json.loads(contents)


def db_nvd_main(
    update_cpe: bool = False,
    update_cpematch: bool = False,
    update_cves: bool = False,
    history_cleanliness: bool = False,
    quiet: bool = True,
    slate_cleanliness: bool = False,
):

    if not quiet:
        print("[+] Undergoing NVD database initialisation.")

    cpe_table = CPETable(clean_slate=update_cpe, quiet=quiet)
    cpematch_table = CPEMatchTable(clean_slate=update_cpematch, quiet=quiet)
    matchcriteriaid_table = MatchCriteriaIDTable(clean_slate=update_cves, quiet=quiet)
    mcid2cve_table = Match2CVETable(clean_slate=update_cves, quiet=quiet)
    cve_table = CVETable(clean_slate=update_cves, quiet=quiet)
    history_table = HistoryTable(quiet=quiet, clean_slate=history_cleanliness)

    service_table = ServiceTable(
        "SERVICES",
        ["SERVICE", "PORT"],
        clean_slate=slate_cleanliness,
        quiet=quiet,
    )

    mac_table = MACAddiesTable(clean_slate=slate_cleanliness, quiet=quiet)

    if update_cpe:
        cpe_table.populate()

    if update_cpematch:
        cpematch_table.populate()
        matchcriteriaid_table.populate()

    if update_cves:
        mcid2cve_table.populate()
        cve_table.populate()

    if slate_cleanliness:
        service_data = load_tsv(NMAP_SERVICES)
        services, ports = split_and_capitalise_fields(service_data)

        dblog.debug(
            "[%s] about to begin ServiceTable population, first service: %s, first port: %s",
            time.process_time(),
            str(services[0]),
            str(ports[0]),
        )
        service_table.populate([services, ports])
        service_table.create_idx("PORT")

        # Load macvendorcheck-oui data from external file, if present.
        #        if OUI_PRESENT:
        #            oui_data = get_macvendorscheckoui_json(MAC_OUI)
        #            oui_prefixes, oui_vendors = split_and_capitalise_fields(oui_data)
        #            mac_table.populate([oui_prefixes, oui_vendors])

        # Also add in some mac addresses from nmap.
        nmap_macs = load_two_column_txt(NMAP_MAC_PREFIXES)
        nmap_prefixes, nmap_vendors = split_and_capitalise_fields(nmap_macs)
        mac_table.populate([nmap_prefixes, nmap_vendors], force=True)

    if not quiet:
        print("[+] Done!")

    return (
        service_table,
        mac_table,
        cpe_table,
        cpematch_table,
        cve_table,
        mcid2cve_table,
        matchcriteriaid_table,
        history_table,
    )


def clear_history():

    HistoryTable(clean_slate=True, quiet=False)


def show_history():
    history_table = HistoryTable(clean_slate=False, quiet=True)
    history_table.show_data()


def clear_cache():
    print("[+] Undergoing database cache clearing.")
    cpe_memory_table = CPEMemoryTable(clean_slate=False, quiet=False)
    cve_memory_table = CVEMemoryTable(clean_slate=False, quiet=False)
    cve_memory_table.km()
    cpe_memory_table.km()

    print("[+] Done!")


def fast_cves(cpe: str, by_version: str = "unfussed", title=None):

    dblog.debug(
        "[%s] fast_cve has been called with cpe: %s",
        time.process_time(),
        cpe,
    )

    if title is not None:
        query = """SELECT DISTINCT CVEs.CVE_ID, CVEs.CVSS, CVEs.TITLE FROM CPE
        JOIN CPEMATCH ON CPE.CPE_NAME_ID=CPEMATCH.NAME_ID
        JOIN MATCH2CVE ON CPEMATCH.MCID=MATCH2CVE.MCID
        JOIN CVEs ON MATCH2CVE.CVE_ID=CVEs.CVE_ID
        WHERE (CPE_ID LIKE :cpe);"""

    elif by_version == "unfussed":
        query = """SELECT DISTINCT CVEs.CVE_ID, CVEs.CVSS FROM CPE
        JOIN CPEMATCH ON CPE.CPE_NAME_ID=CPEMATCH.NAME_ID
        JOIN MATCH2CVE ON CPEMATCH.MCID=MATCH2CVE.MCID
        JOIN CVEs ON MATCH2CVE.CVE_ID=CVEs.CVE_ID
        WHERE (CPE_ID LIKE :cpe);"""

    elif by_version == "no_versions":
        query = """SELECT DISTINCT CVEs.CVE_ID, CVEs.CVSS, MCIDs.VSI, MCIDs.VEE FROM CPE
        JOIN CPEMATCH ON CPE.CPE_NAME_ID=CPEMATCH.NAME_ID
        JOIN MATCH2CVE ON CPEMATCH.MCID=MATCH2CVE.MCID
        JOIN CVEs ON MATCH2CVE.CVE_ID=CVEs.CVE_ID
        JOIN MCIDs on CPEMATCH.MCID=MCIDs.MCID
        WHERE (CPE_ID LIKE :cpe AND MCIDs.VSI is "N/A");"""

    elif by_version == "version_only":
        query = """SELECT DISTINCT CVEs.CVE_ID, CVEs.CVSS, MCIDs.VSI, MCIDs.VEE FROM CPE
        JOIN CPEMATCH ON CPE.CPE_NAME_ID=CPEMATCH.NAME_ID
        JOIN MATCH2CVE ON CPEMATCH.MCID=MATCH2CVE.MCID
        JOIN CVEs ON MATCH2CVE.CVE_ID=CVEs.CVE_ID
        JOIN MCIDs on CPEMATCH.MCID=MCIDs.MCID
        WHERE (CPE_ID LIKE :cpe AND MCIDs.VSI != "N/A");"""

    data = {"cpe": cpe}
    connection = sqlite3.connect(DB_FILEPATH)
    cursor = connection.cursor()
    results = cursor.execute(query, data).fetchall()

    return results


def slow_cves(cpe: str, versions: None):
    """Deprecated. Don't use."""

    if versions is None and wordforce.find_numeric(cpe.split(":")[-1]) is None:
        return
    elif versions is None:
        version = wordforce.find_numeric(cpe.split(":")[-1])
        cpe = ":".join(cpe.split(":")[:-1])
        versionful_cpe = cpe + ":" + version
    elif type(versions) == list:
        version = wordforce.get_longest(versions)
        versionful_cpe = cpe + ":" + version
    elif type(versions) == str:
        version = versions
        versionful_cpe = cpe + ":" + version

    output = []
    results = fast_cves(cpe, by_version="version_only")
    for index, value in enumerate(results):
        _cve, _cvss, vsi, vee = value
        vsi_match = True
        vee_match = True

        if vsi == "N/A" and vee == "N/A":
            continue
        elif vsi != "N/A" and vee != "N/A":
            vsi_match_info = wordforce.smart_match(vsi, version)
            vee_match_info = wordforce.smart_match(version, vee)
            if vsi_match_info["Confidence"] < 0:
                vsi_match = False
            if vee_match_info["Confidence"] < 0:
                vee_match = False

        elif vsi != "N/A":
            vsi_match_info = wordforce.smart_match(version, vsi)
            if vsi_match_info["Confidence"] < 0:
                vsi_match = False

        if vsi_match and vee_match:
            output.append(value)

        if versionful_cpe[-1] != "%":
            versionful_cpe += "%"

        output.extend(fast_cves(versionful_cpe, by_version="no_versions"))

    filtered_cves = wordforce.filter_cves(results, cvss=0.0)


def read_history():

    history_parser = argparse.ArgumentParser()

    history_parser.add_argument("scan_index", type=int, help="Index of scan to show.")

    history_parser.add_argument(
        "-w", "--write", type=str, help="Filepath of file to write report to."
    )

    history_parser.add_argument(
        "-f",
        "--format",
        type=str,
        help="Format to read or write report from. Options are 'yaml', 'json', "
        "or 'ugly' (default). Options are case insensitive.",
    )

    history_args = history_parser.parse_args()

    history_table = HistoryTable(quiet=True, clean_slate=False)
    if not history_args.write:
        history_table.read_history(history_args.scan_index, format=history_args.format)
    else:
        history_table.read_history(
            history_args.scan_index,
            filepath=history_args.write,
            format=history_args.format,
        )


def query_test():

    by_version = "unfussed"

    cpe = "cpe:2.3:a:apache:%"
    if by_version == "unfussed":
        query = """SELECT DISTINCT CVEs.CVE_ID, CVEs.CVSS FROM CPE
        JOIN CPEMATCH ON CPE.CPE_NAME_ID=CPEMATCH.NAME_ID
        JOIN MATCH2CVE ON CPEMATCH.MCID=MATCH2CVE.MCID
        JOIN CVEs ON MATCH2CVE.CVE_ID=CVEs.CVE_ID
        WHERE (CPE_ID LIKE :cpe);"""

    elif by_version == "no_versions":
        query = """SELECT DISTINCT CVEs.CVE_ID, CVEs.CVSS, MCIDs.VSI, MCIDs.VEE FROM CPE
        JOIN CPEMATCH ON CPE.CPE_NAME_ID=CPEMATCH.NAME_ID
        JOIN MATCH2CVE ON CPEMATCH.MCID=MATCH2CVE.MCID
        JOIN CVEs ON MATCH2CVE.CVE_ID=CVEs.CVE_ID
        JOIN MCIDs on CPEMATCH.MCID=MCIDs.MCID
        WHERE (CPE_ID LIKE :cpe AND MCIDs.VSI is "N/A");"""

    elif by_version == "version_only":
        query = """SELECT DISTINCT CVEs.CVE_ID, CVEs.CVSS, MCIDs.VSI, MCIDs.VEE FROM CPE
        JOIN CPEMATCH ON CPE.CPE_NAME_ID=CPEMATCH.NAME_ID
        JOIN MATCH2CVE ON CPEMATCH.MCID=MATCH2CVE.MCID
        JOIN CVEs ON MATCH2CVE.CVE_ID=CVEs.CVE_ID
        JOIN MCIDs on CPEMATCH.MCID=MCIDs.MCID
        WHERE (CPE_ID LIKE :cpe AND MCIDs.VSI != "N/A");"""

    data = {"cpe": cpe}
    connection = sqlite3.connect(DB_FILEPATH)
    cursor = connection.cursor()
    results = cursor.execute(query, data).fetchall()
    for result in results:
        print(result)
