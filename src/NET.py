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
import subprocess
import os
import sys
import json
import time
import asyncio
import socket
import logging
import nmap
import yaml
from . import database
from . import wordforce

from itertools import repeat
from dns import resolver, reversename
from ipaddress import *
from importlib.resources import files
from scapy.all import *
from concurrent.futures import ThreadPoolExecutor


cool_art = """      
       ░███    ░██  ░██████████████████████
      ░████   ░██  ░██          ░██    
     ░██░██  ░██  ░██          ░██    
    ░██ ░██ ░██  ░████████    ░██    
   ░██  ░██░██  ░██          ░██    
  ░██   ░████  ░██          ░██  
 ░██    ░██   ░██████████  ░██    \n
"""
OUTPUT_FORMATS = []
WHERE_AM_I = os.path.dirname(os.path.abspath(__file__))
netlog = logging.getLogger(__name__)
logging.basicConfig(
    filename=f"{WHERE_AM_I}/net.log",
    encoding="utf-8",
    level=logging.CRITICAL,
)

netlog.debug("\n\n\n\n\n\n\nBEGINNING SCRIPT EXECUTION AT: %s", time.process_time())

parsing_object = argparse.ArgumentParser(
    prog="NET.py",
    usage="%(prog)s [options] [targets]",
    epilog="Written by Benjamin Novak. Version 1.0.0. Copyright 2026 Benjamin Novak",
)

parsing_object.add_argument(
    "target",
    help="Target to scan, or file to read from,"
    " depending on whether -r argument is present."
    " Can specify multiple of chosen type if separated"
    " by commas.",
)


parsing_object.add_argument(
    "-d",
    "--discovery-only",
    help="Perform host discovery only, no scanning or enumeration.",
    action="store_true",
)

parsing_object.add_argument(
    "-dT",
    "--discovery-thoroughness",
    type=int,
    help="Alters thoroughness when conducting host discovery, from 0-6"
    ". 0 means no host discovery, scan regardless, 6 is most thorough,"
    " but takes longer.",
)

parsing_object.add_argument(
    "-dD",
    "--detailed-discovery",
    action="store_true",
    help="Show detailed host discovery information.",
)


parsing_object.add_argument(
    "-f",
    "--format",
    type=str,
    help="Specify the report output format, whether to command line or file,"
    " acceptable values are: 'all' <- (unless printing to command_line), "
    "'json', 'ugly','yaml'.",
)

parsing_object.add_argument(
    "-l",
    "--local-network",
    action="store_true",
    help="Show local network / routing info in report.",
)

parsing_object.add_argument(
    "-L",
    "--limit-cves",
    type=str,
    help="Set the maximum amount of CVEs to show to LIMIT_CVES,"
    "default is 20, enter 'all' for no limit",
)

parsing_object.add_argument(
    "--min-cvss",
    type=float,
    help="Apply CVE filtering to return CVEs with a CVSS above MIN_CVSS, default is 8.0 (inclusive)",
)

parsing_object.add_argument(
    "--max-cvss",
    type=float,
    help="Apply CVE filtering to return CVEs with a CVSS below MAX_CVSS. (exclusive)",
)

parsing_object.add_argument(
    "--min-year",
    type=int,
    help="Apply CVE filtering to return CVEs above MIN_YEAR. (inclusive)",
)
parsing_object.add_argument(
    "--max-year",
    type=int,
    help="Apply CVE filtering to return CVEs only up to MAX_YEAR. (exclusive)",
)

parsing_object.add_argument(
    "-n",
    "--nmap-processes",
    type=int,
    help="Maximum number of nmap subprocesses to run simultaneously. "
    "Each uses approximately 100MB of memory",
)

parsing_object.add_argument(
    "-nC", "--no-cves", action="store_true", help="Don't query database for CVEs."
)

parsing_object.add_argument(
    "-nE",
    "--no-exploits",
    action="store_true",
    help="Don't search for any exploits.",
)

parsing_object.add_argument(
    "--no-searchsploit-matching",
    action="store_true",
    help="Don't use searchsploit on software name and version as a source of potential exploit discovery.",
)

parsing_object.add_argument(
    "--no-exploits-by-cve",
    action="store_true",
    help="Don't query searchsploit for exploits on returned CVEs.",
)

parsing_object.add_argument(
    "-w", "--write", type=str, help="Filepath to write report to."
)

parsing_object.add_argument(
    "-p", "--port-range", help="Range of ports to scan. Enter 'all' for 1-65535."
)

parsing_object.add_argument(
    "-P", "--port-scan-only", help="No service enumeration", action="store_true"
)

parsing_object.add_argument(
    "-r",
    "--read-from",
    help="Specify that you would like to read from the filepath provided as argument.",
    action="store_true",
)

parsing_object.add_argument(
    "-R",
    "--rdns",
    action="store_true",
    help="Recursively forward and reverse lookup addresses to try discover more hosts."
    " (not very useful)",
)

parsing_object.add_argument(
    "-s", "--speed", type=int, help="Nmap speed, from 0 to 5, default is 3."
)


parsing_object.add_argument(
    "-t",
    "--threads",
    type=int,
    help="Number of threads to perform host discovery, and port scanning with.",
)

parsing_object.add_argument(
    "--title", action="store_true", help="Show titles for returned CVEs."
)

parsing_object.add_argument(
    "-T",
    "--socket-timeout",
    type=float,
    help="Set connection timeout to TIMEOUT seconds for socket connections"
    " during port scanning. Default is 2 seconds",
)

parsing_object.add_argument(
    "--discovery-timeout",
    type=float,
    help="Set connection timeout to DISCOVERY_TIMEOUT for connections during"
    " host discovery phase. Default is 2 seconds",
)

parsing_object.add_argument(
    "-v",
    "--verbose",
    help="Prints live scan information to command line. (clears terminal)",
    action="store_true",
)

args = parsing_object.parse_args()

NAME = "NET Enumeration Tool (NET)"
VERSION = "1.0.0"
NUMTHREADS = 3000
SOCKET_TIMEOUT = 2.0
DISCOVERY_TIMEOUT = 2.0
PORTRANGE = None
SCAN_STRING = "Scanning top 1000 most common TCP ports."
EXPLOIT_SOURCES = []
START_TIME = time.time()
PACKAGE = files("src")
DB_FILEPATH = PACKAGE / "database.sqlite"


def log_iterables(elements) -> None:
    """Function to log values in iterables to external file"""
    try:
        if elements is None:
            netlog.debug("None")
            return

        if type(elements) == dict:
            for k, v in elements.items():
                netlog.debug("[+] %s: %s", str(k), str(v))
                netlog.debug("")

            return

        if len(elements) == 0:
            netlog.debug("\n\n")

        for index, element in enumerate(elements):
            if index == (len(elements) - 1):
                element = f"{element}\n\n"

            netlog.debug("[%s] %s: %s", time.process_time(), str(index), str(element))
    except Exception as e:
        netlog.exception(
            "Exception occured whilst trying to perform log_iterables function: %s: %s",
            type(e),
            str(e),
        )
        netlog.debug(
            "logging as string instead:\n%s",
            json.dumps(elements, indent=4),
        )


class LAN:
    """Class to house information relevant to networking to allow for optimal routing during network scanning."""

    def __init__(self):
        netlog.debug("[%s] Beginning LAN object instantiation.", time.process_time())
        dgw, interfaces, subnets, my_addies = get_routes()
        self.dgw = dgw
        self.default_iface = self.dgw[2]
        self.dgw = arp_scan(dgw[1])
        self.interfaces = interfaces
        self.my_addies = my_addies
        self.subnets = subnets
        self.hosts = get_arpables(self.subnets)
        self.links = get_links()
        self.collate()

        netlog.debug(
            "[%s] LAN object has been instantiated succesfully.\n", time.process_time()
        )

    def get_info(self) -> str:
        """Returns relevant information in dictionary format."""

        my_information = {}
        my_information["Default Gateway"] = self.dgw
        my_information["Default Interface"] = self.default_iface
        my_information["Interfaces"] = self.links
        my_information = {"LAN Information": my_information}

        return my_information

    def contains(self, address: str) -> bool:
        """Checks if an address is contained within self.hosts attribute"""
        return address in self.hosts

    def get_arpables(self) -> set:
        """Instantiates ip address objects from subnet CIDR ranges."""

        hosts = set()
        for subnet in subnets:
            network = ip_network(subnet, strict=False).hosts()

            hosts.union(set(map(str, network)))

        return hosts

    def collate(self) -> None:
        middleman = {}
        for ip, interface in self.interfaces.items():
            l2_info = self.links.get(interface)
            middleman.update(
                {
                    interface: {
                        "Type": l2_info["type"],
                        "MAC": l2_info["MAC"],
                        "Broadcast": l2_info["broadcast"],
                        "CIDR": ip,
                        "Self": self.my_addies.get(str(interface)),
                    }
                }
            )

        default = middleman.get(self.default_iface)
        default["Gateway"] = {"IP": self.dgw[0], "MAC": self.dgw[1]}

        self.links = middleman


class Target:
    """Class that represents address, domain, or CIDR range arguments passed to the scanner.
    For example, the CIDR range 192.168.1.0/24 is a target object, but the 254 addresses
    would each be instantiated as a Host object"""

    def __init__(self, name, network, databases):

        netlog.debug(
            "[%s] Attempting to instantiate Target object with name of %s.",
            str(time.process_time()),
            name,
        )
        self.name = name
        self.ipv4 = []
        self.ipv6 = []
        self.network = network
        self.databases = databases
        self.services = databases[0]
        self.macs = databases[1]
        netlog.debug(
            "[%s] Target object succesfully instantiated with name attribute: %s\n",
            time.process_time(),
            str(self.name),
        )

    def __str__(self) -> str:
        return f"<class: 'Target', name: '{self.name}'>"

    def get_info(self) -> dict:
        """Returns relevant information in dictionary format"""
        my_information = {}
        my_information["Name"] = self.name
        my_information["Number of addresses scanned"] = str(len(self.ipv4))
        my_information["Host(s) Details"] = [
            host.get_info() for host in self.ipv4 if host.alive
        ]

        if len(my_information["Host(s) Details"]) == 0:
            my_information["Host(s) Details"] = "No hosts are alive."

        return my_information

    async def resolve(self) -> None:
        """Instantiate host objects through create_hosts method, depending on type of target
        passed, whether address, CIDR range, or domain"""
        netlog.debug(
            "[%s] Target object: %s has called resolve method\n",
            time.process_time(),
            self.name,
        )
        if "/" in self.name:
            try:
                net = ip_network(self.name, strict=False)
                hosts = list(net.hosts())
                self.create_hosts(hosts)
                netlog.debug(
                    "[%s] Target object %s is calling create_hosts method with version of :%s,and addresses of:  %s",
                    time.process_time(),
                    self.name,
                    version,
                    hosts,
                )
                return

            except Exception as e:
                netlog.info(
                    "[%s] Error occurred when trying to instantiate Host object by treating %s as CIDR range: %s",
                    time.process_time(),
                    self.name,
                    str(e),
                )
        else:
            try:
                netlog.debug(
                    "[%s] Attempting to instantiate ipaddress object with IP: %s ",
                    time.process_time(),
                    self.name,
                )
                ip = ip_address(self.name)
                netlog.debug(
                    "[%s] Target: %s: Succesfully instantiated ipaddress object with: %s",
                    time.process_time(),
                    self.name,
                    str(ip),
                )

                self.create_hosts([ip])
                return

            except Exception as e:
                netlog.debug(
                    "[%s] Could not instantiate Host object by treating %s as an IP address. Trying as domain.",
                    time.process_time(),
                    self.name,
                )

                task1 = asyncio.create_task(forward_lookup(self.name, "A"))
                await task1
                ips = []
                try:
                    for ip in task1.result():
                        ips.append(ip_address(ip))
                except TypeError:
                    polite_print(
                        f"Could not resolve: {self.name} removing from scan targets"
                    )
                    netlog.debug(
                        "[%s] Could not instantiate Host object by treating %s as a domain name, removing from scan targets.\n",
                        time.process_time(),
                        self.name,
                    )

                    return

                self.create_hosts(ips)

    async def address_expansion(self) -> None:
        """Function to use rDNS and lookup pointers in attempt to find more addresses"""

        ipv4_addies = [host.address for host in self.ipv4]
        ipv6_addies = [host.address for host in self.ipv6]

        async with asyncio.TaskGroup() as tg:
            task1 = tg.create_task(recursive_reversive(ipv4_addies, "A"))
            task2 = tg.create_task(recursive_reversive(ipv6_addies, "AAAA"))

        if task1.result() != []:
            self.create_hosts(task1.result(), 4)

        if task2.result() != []:
            self.create_hosts(task2.result(), 6)

    def create_hosts(self, addresses: list) -> None:
        """Instantiate Host objects from list of addresses"""

        log_iterables(addresses)

        if addresses is None:
            netlog.info(
                "[%s] Target %s: address list is empty, exiting function.\n",
                time.process_time(),
                self.name,
            )
            return

        if len(addresses) != 0:
            for address in addresses:
                host = Host(str(address), self)

                if address.version == 4:
                    self.ipv4.append(host)

                elif address.version == 6:
                    self.ipv6.append(host)

    def give_hosts(self, version: list[str]) -> list:

        output = []

        if 4 in version:
            output.extend(self.ipv4)

        if 6 in version:
            output.extend(self.ipv6)

        return output


class PortInformation:
    """Class to act as ports attribute of Host class. Stores and organises port information,
    as well as conducting scans"""

    def __init__(self, parent):

        self.parent = parent
        self.open = {}
        self.filtered = []
        self.closed = []
        self.range = self.parent.portrange
        self.cves = {}

    def add(self, port: int, proto: str = "TCP") -> None:
        """Function to add an open port to self.open attribute"""
        service = self.parent.parent.services.find_service(port, proto)
        self.open[str(port)] = {"SERVICE": service}

    def clean_fields(self) -> None:
        """Function to split the value in the 'script' field that is output from the nmap
        scan on newlines, if present"""

        netlog.debug(
            "[%s] PortInformation instance of Host: %s is beginning clean_fields function.",
            time.process_time(),
            self.parent.address,
        )

        for port in self.open:
            if "script" in self.open[port]:
                for key, value in self.open[port]["script"].items():
                    if "\n" in value:
                        # expression for element in iterable
                        value = [
                            element.strip() for element in value.strip().split("\n")
                        ]
                        self.open[port]["script"][key] = value

            marked_for_death = []

            for field in self.open[port]:
                if self.open[port][field] == "":
                    marked_for_death.append(field)

            for field in marked_for_death:
                self.open[port].pop(field)

        netlog.debug(
            "[%s] PortInformation instance of Host: %s is exiting clean_fields function.",
            time.process_time(),
            self.parent.address,
        )

    def nmap_scan_me(
        self,
        nmap_args: str = "-T5 -sC -sV -sS -O -Pn -n",
        exploit_sources: list = EXPLOIT_SOURCES,
    ) -> None:
        netlog.debug(
            "[%s] PortInformation instance of Host: %s is entering nmap_scan_me function",
            time.process_time(),
            self.parent.address,
        )

        with ThreadPoolExecutor(max_workers=1) as ports_scan_man:
            self.parent.gather_nmap_args()
            netlog.debug(
                "[%s] PortInformation instance of Host: %s, has succesfully gathered nmap args: %s",
                time.process_time(),
                self.parent.address,
                self.parent.nmap_arg,
            )
            nm = nmap.PortScanner()

            netlog.debug(
                "[%s] PortInformation instance of Host: %s has succesfully instantiated nmap object",
                time.process_time(),
                self.parent.address,
            )
            try:
                future = ports_scan_man.submit(nm.scan, self.parent.nmap_arg)
                netlog.debug(
                    "[%s] PortInformation instance of Host: %s has begun the nmap scan and created a future instance.",
                    time.process_time(),
                    self.parent.address,
                )
                scan_result = future.result()

            except Exception as e:
                netlog.debug(
                    "[%s] Error occured in nmap_scan_me function of PortInformation instance of Host: %s. type: %s, error: %s",
                    time.process_time(),
                    self.parent.address,
                    str(type(e)),
                    str(e),
                )
            scan_result = scan_result["scan"]
            if (
                "osmatch" in scan_result[self.parent.address]
                and type(scan_result[self.parent.address]["osmatch"]) == list
            ):
                if len(scan_result[self.parent.address]["osmatch"]) != 0:
                    self.parent.os_guess = scan_result[self.parent.address]["osmatch"][
                        0
                    ]
                else:
                    self.parent.os_guess = "Could not accurately estimate OS type"

            for port in self.open:
                self.open[port] = scan_result[self.parent.address]["tcp"][int(port)]

        netlog.debug(
            "[%s] PortInformation instance of Host: %s has finished nmap scan and is moving onto clean fields function",
            time.process_time(),
            self.parent.address,
        )
        self.clean_fields()

    def slow_cves(self):

        for port in self.open:
            if "cpe" in self.open[port]:
                cpes = self.open[port]["cpe"]
            else:
                continue

            if "version" in self.open[port]:
                version = self.open[port]["version"]
                no_version_field = False
            else:
                no_version_field = True

            if no_version_field:
                if cpes[-1].isnumeric():
                    cpes = wordforce.format_nmap_cpe(cpes, strip_versions=False)
                    version = cpe.split(":")[-1]
                else:
                    continue

            else:
                cpes = wordforce.format_nmap_cpe(cpes, version, strip_versions=True)

            netlog.debug(
                "[%s] PortInformation instance of Host: %s, is going to iterate through database.query_test with args:",
                time.process_time(),
                self.parent.address,
            )

            log_iterables(cpes)

            for cpe in cpes:
                cves = database.slow_cves(cpe, version)

                if cves is not None and len(cves) > 0:
                    if "CVEs" in self.open[port]:
                        self.open[port]["CVEs"][cpe] = cves
                    else:
                        self.open[port]["CVEs"] = {cpe: cves}

                    return

    def query_cves(self):

        for port in self.open:
            if "cpe" in self.open[port]:
                cpe = self.open[port]["cpe"]
                version = self.open[port].get("version")
                if version:
                    version = wordforce.find_best_version(version, wildcard=True)
                    if len(cpe.split(":")) == 4:
                        cpes = wordforce.format_nmap_cpe(cpe, version)
                        netlog.debug(
                            "[%s] PortInformation instance of Host: %s, has undergone wordforce.format_nmap_cpe for a versionless CPE of: %s, returning:",
                            time.process_time(),
                            self.parent.address,
                            cpe,
                        )
                        log_iterables(cpes)

                    elif len(cpe.split(":")) > 4:
                        cpe_version = cpe.split(":")[-1]
                        cpe_version = wordforce.find_best_version(cpe_version)
                        cpe = cpe.split(":")
                        cpe[-1] = cpe_version
                        cpe = ":".join(cpe)
                        cpes = wordforce.format_nmap_cpe(cpe)
                        netlog.debug(
                            "[%s] PortInformation instance of Host: %s, has undergone wordforce.format_nmap_cpe for versionful CPE of: %s, returning:",
                            time.process_time(),
                            self.parent.address,
                            cpe,
                        )
                else:
                    if len(cpe.split(":")) == 4:
                        netlog.debug(
                            "[%s] PortInformation instance of Host: %s, is skipping CVE querying for versionless CPE of: %s, due to lack of version field presence",
                            time.process_time(),
                            self.parent.address,
                            cpe,
                        )
                        continue
                    else:
                        cpes = wordforce.format_nmap_cpe(cpe)
                        cpe = cpe[0]

                netlog.debug(
                    "[%s] PortInformation of Host: %s, is about to call fast_cve with arg:",
                    time.process_time(),
                    self.parent.address,
                )
                log_iterables(cpes)
                for index, value in enumerate(cpes):
                    if args.title:
                        cves = database.fast_cves(value, title=True)
                    else:
                        cves = database.fast_cves(value)

                    netlog.debug(
                        "[%s] PortInformation instance of Host: %s's fast_cve query for CPE of: %s, has returned:",
                        time.process_time(),
                        self.parent.address,
                        cpe,
                    )
                    log_iterables(cves)
                    if not args.min_cvss:
                        args.min_cvss = 8.0

                    if cves is not None and len(cves) != 0:
                        cves = wordforce.filter_cves(
                            cves, year=args.min_year, cvss=args.min_cvss
                        )
                        if cves is None or len(cves) == 0:
                            continue

                        cves = wordforce.filter_cves(
                            cves,
                            year=args.max_year,
                            cvss=args.max_cvss,
                            year_operator="lt",
                            cvss_operator="lt",
                        )
                        if cves is not None and len(cves) > 0:
                            if "CVEs" not in self.open[port]:
                                self.open[port]["CVEs"] = {value: cves}
                            else:
                                self.open[port]["CVEs"][value] = cves

                            if not args.limit_cves:
                                self.open[port]["CVEs"][value] = self.open[port][
                                    "CVEs"
                                ][value][:20]
                            elif args.limit_cves.isnumeric():
                                self.open[port]["CVEs"][value] = self.open[port][
                                    "CVEs"
                                ][value][: int(args.limit_cves)]

                        break

    def searchsploit_match(self):

        for port in self.open:
            if "version" not in self.open[port] or "product" not in self.open[port]:
                continue
            else:
                versions = [wordforce.find_best_version(self.open[port]["version"])]

            product = self.open[port]["product"]
            if "/" in product:
                products = product.split("/")
            else:
                products = [product]

            exploits = {}
            for product in products:
                temp = wordforce.match_exploits(product, versions)

                if len(temp) != 0:
                    netlog.debug(
                        "[%s] searchsploit_match for PortInformation instance of Host: %s, with product of: %s, and version of %s, is returning:",
                        time.process_time(),
                        self.parent.address,
                        self.open[port]["product"],
                        self.open[port]["version"],
                    )
                    log_iterables(temp)
                    exploits = exploits | temp
                    self.open[port]["Searchsploit Matching"] = exploits
                    break

    def find_cve_exploits(self) -> None:

        netlog.debug(
            "[%s] PortInformation instance of Host: %s is entering find_cve_exploits function.",
            time.process_time(),
            self.parent.address,
        )

        flags = ["--json", "--id"]

        for port in self.open:
            if "CVEs" in self.open[port]:
                for cpe in self.open[port]["CVEs"]:
                    for cve_index, cve_entry in enumerate(self.open[port]["CVEs"][cpe]):
                        cve = cve_entry["CVE"]
                        netlog.debug(
                            "[%s] Performing searchsploit check for %s",
                            time.process_time(),
                            cve,
                        )
                        exploits = json.loads(
                            subprocess.run(
                                [
                                    "searchsploit",
                                    *flags,
                                    "--cve",
                                    cve,
                                ],
                                capture_output=True,
                                text=True,
                                check=True,
                            ).stdout
                        )

                        netlog.debug(
                            "[%s] Searchsploit results: %s",
                            time.process_time(),
                            json.dumps(exploits),
                        )
                        valid_exploits = {}

                        if len(exploits["RESULTS_EXPLOIT"]) != 0:
                            for index, exploit in enumerate(
                                exploits["RESULTS_EXPLOIT"]
                            ):
                                valid_exploits[
                                    exploits["RESULTS_EXPLOIT"][index]["Title"]
                                ] = exploits["RESULTS_EXPLOIT"][index]["EDB-ID"]

                            self.open[port]["CVEs"][cpe][cve_index]["Exploits"] = (
                                valid_exploits
                            )

                            netlog.debug(
                                "[%s] Searchsploit has found an exploit for cve: %s:\n%s",
                                time.process_time(),
                                cve,
                                json.dumps(valid_exploits, indent=4),
                            )

        netlog.debug(
            "[%s] PortInformation instance of Host: %s is exiting find_cve_exploits function",
            time.process_time(),
            self.parent.address,
        )

    def sort_open(self) -> None:
        keyray = []
        for key in self.open:
            keyray.append(int(key))

        keyray = sorted(keyray)
        sorted_dict = {}
        for key in keyray:
            sorted_dict[str(key)] = self.open[str(key)]

        self.open = sorted_dict

    def get_info(self) -> dict:
        if args.discovery_only:
            return "No ports were scanned."
        my_information = {}
        my_information["Port stats:"] = (
            f"{len(self.open)} open, {len(self.closed)} closed, {len(self.filtered)} filtered."
        )
        my_information["Open port information"] = self.open
        return my_information


class Host:
    def __init__(self, address: str, parent: Target):

        self.address = str(address)
        self.parent = parent
        self.interface = None
        self.in_subnet = self.am_i_arpable()

        self.alive = False
        self.status = {}
        self.portrange = [0, 1025]
        self.ports = PortInformation(self)
        self.os_guess = None

        if not self.in_subnet:
            self.interface = self.parent.network.default_iface

        self.interface_information = self.parent.network.links[str(self.interface)]
        self.mac = self.interface_information["MAC"]
        self.source_ip = self.interface_information["Self"]
        self.gateway_mac = self.interface_information["Gateway"]["MAC"]
        self.gateway_ip = self.interface_information["Gateway"]["IP"]
        self.nmap_arg = f" -T{args.speed} -sC -sV -sS -O -Pn -n {self.address} -p"
        netlog.debug(
            "[%s] Host: %s nmap arg: %s",
            time.process_time(),
            self.address,
            self.nmap_arg,
        )

    def __str__(self) -> None:
        return f"<class: 'Host', address: '{self.address}'>"

    def discover_me(self, discovery_thoroughness: int) -> None:
        netlog.debug(
            "[%s] Host %s has begun phase one of discovery.\ndiscovery_thoroughness is: %s",
            time.process_time(),
            self.address,
            str(discovery_thoroughness),
        )

        if self.in_subnet:
            status_update = self.arp_me()
            self.status["ARP"] = status_update

            if status_update["Responded"]:
                netlog.debug(
                    "[%s] Host %s is entering discovery phase 2 with succesful ARP response.",
                    time.process_time(),
                    self.address,
                )

                self.alive = True
                polite_print(f"{self.address} is alive.")
                if args.detailed_discovery:
                    self.discover_me_phase_two(
                        status_update["MAC ADDRESS"], discovery_thoroughness
                    )
                return

        netlog.debug(
            "[%s] Host %s is entering discovery phase 2 with no ARP response.",
            time.process_time(),
            self.address,
        )

        self.discover_me_phase_two(self.gateway_mac, discovery_thoroughness)

    def check_ping_result(self, pingray: list, proto: str) -> None:
        """Takes ping result lists from discover_me_phase_two, and updates the host
        object based on its result in order to determine whether or not a host in_subnet
        up, RTTs feel very incorrect, but not quite sure why."""

        replied = False
        numreplied = 0
        rttvar = 0.0

        for result in pingray:
            if result is not None:
                if result["Responded"] == True:
                    rttvar += float(result["RTT"])
                    numreplied += 1
                    replied = True

        if replied:
            self.status[proto] = {
                "Responded": True,
                "RTT": f"{round((rttvar / numreplied) * 1000, 3)} ms",
            }
            if not self.alive:
                self.alive = True
                polite_print(f"{self.address} is alive.")
        else:
            self.status[proto] = {"Responded": False}

    def discover_me_phase_two(self, mac: str, discovery_thoroughness: int) -> None:
        """Function to conduct different pings on a given host.
        The reason that it is phase 2, is because the MAC
        address that your box is sending to will change extending
        on whether you are in the same subnet as the host"""

        netlog.debug(
            "[%s] discovery phase 2 has been called for host: %s, with args mac: %s, discovery_thoroughness: %s",
            time.process_time(),
            self.address,
            mac,
            str(discovery_thoroughness),
        )

        protos = ("ICMP", "UDP", "TCP")

        udports = (53, 67, 68, 69, 123, 161)[:discovery_thoroughness]
        tcports = (22, 69, 80, 139, 443, 445)[:discovery_thoroughness]
        seq = range(discovery_thoroughness)

        icmpingray = []
        udpingray = []
        tcpingray = []

        with ThreadPoolExecutor(max_workers=NUMTHREADS) as disco_man_p2:
            for index in range(len(udports)):
                icmpingray.append(disco_man_p2.submit(self.icmping_me, mac, seq[index]))
                udpingray.append(
                    disco_man_p2.submit(self.udping_me, mac, udports[index])
                )
                tcpingray.append(
                    disco_man_p2.submit(self.tcping_me, mac, tcports[index])
                )

        pingray = [icmpingray, udpingray, tcpingray]

        for ray_index, ray in enumerate(pingray):
            temp = []
            for index, task in enumerate(ray):
                temp.append(ray[index].result())

            pingray[ray_index] = temp
            self.check_ping_result(pingray[ray_index], protos[ray_index])

    def am_i_alive(self) -> None:
        """Function to iterate through self.status dict, which contains
        responses to pings of different protocols, and check if the
        host has responded to any, if so, update host.alive to true,
        else, leave as false"""

        for proto_response in self.status:
            if self.status[proto_response]["Responded"]:
                self.alive = True
                break

    def single_port(self, port: int, recursion_index: int = 0) -> None:
        """Function to try to establish a socket TCP connection to the host
        on a given port, returning the result of the connection attempt."""

        socket_object = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        socket_object.settimeout(3)

        if recursion_index > 3:
            self.ports.closed.append(port)
            return

        connection = socket_object.connect_ex((self.address, port))
        if connection == 111:
            self.ports.closed.append(port)
        elif connection == 11:
            self.ports.filtered.append(port)
        elif connection == 0:
            self.ports.add(port)
            polite_print(f"{self.address}:{port}: OPEN")
        else:
            dblog.WARNING(
                "[%s] Unknown branch of single_port is executing for Host: %s, on port %s",
                time.proces_time(),
                self.address,
                str(port),
            )
            print(f"{self.address}:{port}: {connection}")
            netlog.warning(
                "[%s] Host: %s connection result on port %s: %s",
                time.process_time(),
                self.parent.address,
                str(port),
                str(connection),
            )
            time.sleep(SOCKET_TIMEOUT)
            recursion_index += 1
            self.single_port(port, recursion_index=recursion_index)

    def icmping_me(self, dest_mac: str, seq: int) -> dict:
        """Perform ICMP ping against Host object's address attribute, and
        return result for determining whether host is up or not as part of
        host discovery phase."""

        netlog.debug(
            "[%s] Host: %s: Undergoing ICMP ping, seq: %s.",
            time.process_time(),
            self.address,
            seq,
        )

        frame = Ether(src=self.mac, dst=dest_mac)

        packet = frame / IP(src=self.source_ip, dst=self.address)

        ping = packet / ICMP(seq=seq) / Raw(load=b"X" * 32)

        start_time = time.time()
        response = srp1(ping, verbose=False, timeout=DISCOVERY_TIMEOUT)
        end_time = time.time()
        rtt = end_time - start_time

        if response is not None:
            if "echo-reply" in str(response):
                return {"Responded": True, "RTT": rtt}

        status_update = {"Responded": False}

        netlog.debug("[%s] Host %s: ICMP: %s", time.process_time(), self.address, seq)
        return status_update

    def tcping_me(self, dest_mac: str, dport: int):

        socket_object = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        socket_object.settimeout(DISCOVERY_TIMEOUT)
        try:
            start_time = time.time()
            socket_object.connect((self.address, dport))
            end_time = time.time()
            rtt = end_time - start_time
            return {"Responded": True, "RTT": rtt}

        except Exception as e:
            netlog.debug(
                "[%s] Host %s: TCP %s: %s",
                time.process_time(),
                self.address,
                str(dport),
                str(e),
            )
            return {"Responded": False}

    def udping_me(self, dest_mac: str, dport: int) -> dict:
        """Function to perform UDP ping against Host object's address attribute,
        for use when determining if host is up or not as part of host discovery
        phase."""
        netlog.debug(
            "[%s] Host %s: Undergoing UDP ping.", time.process_time(), self.address
        )

        frame = Ether(src=self.mac, dst=dest_mac)

        packet = frame / IP(src=self.source_ip, dst=self.address)

        datagram = packet / UDP(sport=RandShort(), dport=dport)
        start_time = time.time()
        response = srp1(datagram, timeout=DISCOVERY_TIMEOUT, verbose=False)
        end_time = time.time()
        rtt = round(((end_time - start_time) * 1000), 3)

        if response is not None:
            netlog.debug(
                "[%s] udping for host %s: %s",
                time.process_time(),
                self.address,
                str(response),
            )
            if "unreachable" not in str(response):
                return {"Responded": True, "RTT": rtt, "Flags": str(response.flags)}

        return {"Responded": False}

    def arp_me(self) -> dict:
        """Function to perform ARP request against IP address of Host object's
        address attribute, address is within subnet, as checked by am_i_arpable"""

        netlog.debug(
            "[%s] Host %s: Undergoing ARP request.", time.process_time(), self.address
        )
        frame = Ether(src=self.mac, dst="ff:ff:ff:ff:ff:ff")

        arp = frame / ARP(
            hwsrc=self.mac,
            hwdst="00:00:00:00:00:00",
            psrc=self.source_ip,
            pdst=self.address,
            op=1,
        )

        start_time = time.time()
        ans, _uans = srp(arp, verbose=False, timeout=1, iface=str(self.interface))
        end_time = time.time()
        rtt = round((end_time - start_time) * 100, 3)

        status_update = {}
        if ans is not None:
            for query_answer in ans:
                mac = str(query_answer.answer.hwsrc)
                status_update = {
                    "Responded": True,
                    "MAC ADDRESS": mac,
                    "MANUFACTURER": self.parent.macs.manufacturer(mac),
                    "RTT": f"{rtt} ms",
                }
                return status_update

        return {"Responded": False}

    def am_i_arpable(self) -> bool:

        netlog.debug(
            "[%s] Host: %s : am_i_arpable: %s",
            time.process_time(),
            self.address,
            self.parent.network.contains(self.address),
        )

        in_subnet = self.parent.network.contains(self.address)

        if in_subnet:
            for iface, link in self.parent.network.links.items():
                if ip_address(self.address) in ip_network(link["CIDR"]):
                    self.interface = iface

        return in_subnet

    def gather_nmap_args(self) -> None:
        self.ports.sort_open()
        open_ports = list(self.ports.open.keys())
        self.nmap_arg = self.nmap_arg + ",".join(open_ports)

    def get_info(self) -> None:
        my_information = {}
        my_information["Address"] = self.address
        # my_information["In Subnet"] = self.in_subnet
        my_information["Parent"] = self.parent.name

        if not args.port_scan_only or args.discovery_only:
            my_information["OS Guess"] = self.os_guess

        if args.discovery_thoroughness != 0:
            if args.detailed_discovery:
                my_information["Host Discovery"] = self.status

            elif "ARP" in self.status:
                if "MAC ADDRESS" in self.status["ARP"]:
                    my_information["MAC ADDRESS"] = (
                        f"{self.status['ARP']['MAC ADDRESS']}, by: {self.status['ARP']['MANUFACTURER']}"
                    )

        if not args.discovery_only and not args.port_scan_only:
            my_information["Ports"] = self.ports.get_info()

        elif not args.discovery_only and args.port_scan_only:
            # most janky code ever written?
            my_information["Stats"] = self.ports.get_info()["Port stats:"]
            my_information["Ports"] = [
                f"{port}: {service['SERVICE']}"
                + (" " * (20 - len(service["SERVICE"])) + "OPEN")
                for port, service in self.ports.get_info()[
                    "Open port information"
                ].items()
            ]

        if "Ports" in my_information and len(my_information["Ports"]) == 0:
            my_information.pop("Ports")

        return my_information


async def recursive_reversive(addresses: list[str], rdtype: str) -> list[str]:
    """Function to perform rDNS and lookup pointers in an attempt to find more
    more target addresses."""

    netlog.debug(
        "[%s] recursive_reversive function has been called with record type of: %s, and addresses:",
        time.process_time(),
        rdtype,
    )
    log_iterables(addresses)
    output = []

    task = asyncio.create_task(reverse_lookup(addresses))
    await task
    pointers = task.result()
    netlog.debug(
        "[%s] The length of the pointers list returned by recursive_reversive function's reverse_lookup is : %d",
        time.process_time(),
        len(pointers),
    )
    netlog.debug("[%s] The values contained are:", time.process_time())
    log_iterables(pointers)
    task = asyncio.create_task(multi_forward(pointers, rdtype))
    await task
    resolved = task.result()
    netlog.debug(
        "[%s] The length of the list of resolved pointers returned by recursive reversive function's forward lookup is %d",
        time.process_time(),
        len(resolved),
    )
    netlog.debug("[%s] The values contained are:", time.process_time())
    log_iterables(resolved)

    new = []
    for index, address in enumerate(resolved):
        if address not in addresses:
            netlog.debug(
                "[%s] recursive_reversive function is adding %s to new addresses.\n",
                time.process_time(),
                str(address),
            )
            new.append(address)

    if len(new) > 0:
        netlog.debug(
            "%[s] recursive_reversive function is beginning recursion on: ",
            time.process_time(),
        )
        log_iterables(new)

        output.extend(new)
        task = asyncio.create_task(recursive_reversive(new, rdtype))
        await task
        output.extend(task.result())

    return output


async def forward_lookup(domain: str, rdtype: str) -> list[str]:
    """Returns a list of records for the associated domain as string"""

    try:
        records = resolver.resolve(domain, rdtype, lifetime=3)

        if records is not None:
            return [record.to_text() for record in records]

    except (resolver.NXDOMAIN, resolver.NoAnswer, Exception) as e:
        return None


async def multi_forward(targets: list[str], rdtype: str) -> list[str]:
    """Perform multiple forward lookups on a list of targets"""

    records = []
    for target in targets:
        task = asyncio.create_task(forward_lookup(target, rdtype))

        await task
        record = task.result()

        if record is not None:
            records.append(record)

    return records


async def reverse_lookup(addresses: list[str]) -> list[str]:
    """Returns a list of pointers for the associated address as string"""

    pointers = []
    for address in addresses:
        try:
            ptr = reversename.from_address(address)
            pointers.append(ptr)

        except (resolver.NXDOMAIN, resolver.NoAnswer, Exception) as e:
            print(f"Could not perform reverse dns query for {address}:{e}")

    return pointers


def arp_scan(
    target: str,
) -> list[str]:
    """Performs an arp request to the target supplied as argument, returning IP and MAC address.
    Only is used for LAN class to find MAC address of default gateway."""

    arp_request = ARP(pdst=target)
    response = sr1(arp_request, timeout=3, verbose=False)

    if response is not None:
        return (response.psrc, response.hwsrc)


def get_routes() -> tuple[dict]:
    """Performs ip route subprocess, and parses information for use by LAN class."""

    try:
        routes = subprocess.run(["ip", "-j", "r"], capture_output=True)

    except:
        return [
            False,
            "Error occured whilst attempting to run ip route.\n"
            "Maybe you are not running Linux, or not using ip?",
        ]

    routes = json.loads(routes.stdout.decode())

    interfaces = {}
    subnets = []
    my_addresses = {}

    for route in routes:
        network = route.get("dst")
        my_addresses.update({route.get("dev"): route.get("prefsrc")})
        if network != "default":
            interfaces.update({network: route.get("dev")})
            subnets.append(network)

        else:
            default_gateway = (
                network,
                route.get("gateway"),
                route.get("dev"),
                route.get("prefsrc"),
            )

    return default_gateway, interfaces, subnets, my_addresses


def get_arpables(subnets: list) -> list:
    """Returns all hosts reachable in local subnets returned from get_routes"""

    hosts = set()
    for subnet in subnets:
        network = ip_network(subnet, strict=False).hosts()

        hosts.update(list(map(str, network)))

    return hosts


def read_targets(filepath: str) -> list:
    """Read a list of targets from external file, and return addresses."""

    with open(filepath, "r") as f:
        lines = f.readlines()

    lines = [line.strip() for line in lines]

    return lines


def initialise_targets(target_list: list[str], lan_object, databases) -> list[Target]:
    """Initialises a list of Target instances from addresses, given LAN instance, and
    DatabaseTable / children instances."""

    targets = list(map(Target, target_list, repeat(lan_object), repeat(databases)))
    return targets


def file_descriptors(pid: int) -> tuple:
    """Returns file descriptor limits for the process."""

    limits = subprocess.run(
        ["cat", f"/proc/{pid}/limits"], capture_output=True
    ).stdout.decode()
    limits = limits.split("\n")

    maxopenfiles = None
    for index, line in enumerate(limits):
        if "Max open files" in line:
            maxopenfiles = line

    stringray = []
    buffer = []
    for i in maxopenfiles:
        if i != " ":
            buffer.append(i)
        else:
            if len(buffer) != 0:
                stringray.append("".join(buffer))
            buffer = []

    soft_limit = stringray[3]
    hard_limit = stringray[4]

    return int(soft_limit), int(hard_limit)


def increase_file_descriptor_limits(pid) -> tuple:
    """Increases file descriptor limits for the process. There is probably some reason
    that makes it silly to do this so aggressively, but I was running into so many issues
    trying to scan, but being limited by file descriptors for the process, making it both
    very unreliable, and very slow."""
    soft_limit, hard_limit = file_descriptors(pid)

    if soft_limit < 10000000 or hard_limit < 10000000:
        up_fds = subprocess.run(
            ["prlimit", "--pid", str(pid), "--nofile=10000000:10000000"],
            capture_output=True,
            text=True,
        ).stdout

    return file_descriptors(pid)


def get_links() -> dict:
    """Runs ip link subprocess and parses information for use by LAN instance."""

    links = json.loads(
        subprocess.run(["ip", "-j", "l"], capture_output=True, text=True).stdout
    )

    ifaces = {}
    up_links = [link for link in links if "UP" in link["flags"]]

    for link in up_links:
        ifaces[link["ifname"]] = {}
        ifaces[link["ifname"]].update({"type": link["link_type"]})

        if "address" in link:
            ifaces[link["ifname"]].update({"MAC": (link["address"])})
            ifaces[link["ifname"]].update({"broadcast": (link["broadcast"])})

    return ifaces


def parse_port_range(port_argument) -> tuple:
    """Function to interpet the port range argument, whether
    argument is range or series of ranges, or top-x-most common"""

    port_argument = port_argument.strip()

    if port_argument == "all":
        return range(65536), "Scanning all TCP ports"

    elif "more" in port_argument:
        try:
            port_path = PACKAGE.joinpath("more_ports.csv")
            file = port_path.read_text()
            file = file.split(",")
            ports = [
                int(port.strip()) for port in file if type(port) == str and port != ""
            ]

        except FileNotFoundError as e:
            print(f"Error occured when trying to read more_ports.csv: {type(e)}: {e}")
            netlog.exception(
                "[%s] FileNotFoundError in parse_port_range argument: %s: %s",
                time.process_time(),
                type(e),
                str(e),
            )
            sys.exit()

        return ports, "Scanning approximately 8K most common TCP ports."

    else:
        ports = []
        split_argument = port_argument.split(",")

        for potential_range in split_argument:
            if "-" in potential_range:
                try:
                    split_range = [
                        int(port.strip()) for port in potential_range.split("-")
                    ]

                    if len(split_range) != 2:
                        print(
                            f"Cannot parse --port-range argument: {potential_range} is invalid."
                        )
                        netlog.warning(
                            "[%s] Exiting NET, parse_port range detected invalid argument in %s.",
                            time.process_time(),
                            potential_range,
                        )
                        sys.exit()

                    else:
                        ports.extend(range(split_range[0], split_range[1] + 1))

                except Exception as e:
                    print(
                        f"Error occured when trying to parse --port-range: {type(e)}: {e}."
                    )
                    netlog.exception(
                        "[%s] Error occured in parse_port range: %s: %s",
                        time.process_time(),
                        type(e),
                        str(e),
                    )
                    sys.exit()

            else:
                potential_range = potential_range.strip()
                if potential_range.isnumeric():
                    try:
                        port = int(potential_range)
                        ports.append(port)
                    except ValueError:
                        print(
                            f"Cannot parse --port-range argument: {potential_range} is not an integer"
                        )
                        sys.exit()

                else:
                    print(
                        f"Cannot parse --port-range argument: {potential_range} is not numeric."
                    )
                    sys.exit()

        return (
            ports,
            f"Scanning roughly (depending on argument range intervals): {min(ports)}-{max(ports)}",
        )


def final_output(data: dict, filepath=None) -> None:

    if args.write:
        if "json" in OUTPUT_FORMATS:
            write_json(data, filepath)

        if "yaml" in OUTPUT_FORMATS:
            write_yaml(data, filepath)

        if "ugly" in OUTPUT_FORMATS:
            write_ugly(data, filepath)

    else:
        if OUTPUT_FORMATS[0] == "ugly":
            print(wordforce.ugly_print(json.dumps(data, indent=4)))

        elif OUTPUT_FORMATS[0] == "json":
            print(json.dumps(data, indent=4))

        elif OUTPUT_FORMATS[0] == "yaml":
            yaml.safe_dump(data, sys.stdout, sort_keys=False)

        else:
            netlog.warning(
                "[%s] Your logic is wrong. this branch should never execute man :thumbsdown",
                time.process_time(),
            )
    sys.exit()


def report(lan: LAN, targets: list) -> dict:
    """Returns report dictionary of relevant class instance information."""

    information = {}
    if args.local_network:
        information["LAN"] = lan.get_info()
    target_info = [target.get_info() for target in targets]
    information["Targets"] = target_info

    return information


def timeout_check(timeout: float, arg_type: str) -> None:
    """Function to print out a warning message, if strange timeout values are set."""

    if timeout > 10.0:
        print(
            f"Warning: {arg_type} value: {timeout} is very high, scan may take longer."
        )

    elif timeout < 1.0:
        print(
            f"Warning: {arg_type} value: {timeout} is very low, scan results may be"
            " inaccurate due to false negatives."
        )

    if (
        args.socket_timeout
        and args.discovery_only
        and arg_type == "--discovery-timeout"
    ):
        print(
            f"Warning: --socket-timeout: {SOCKET_TIMEOUT} provided,"
            " but --discovery-only / -d is also set, so no port scanning will be"
            " conducted.\nDid you perhaps mean --discovery-timeout?"
        )


def input_checking() -> int:
    """Validates input arguments, and sets defaults if absent."""

    global EXPLOIT_SOURCES
    global PORTRANGE
    global NUMTHREADS
    global OUTPUT_FORMATS
    global SCAN_STRING
    global SOCKET_TIMEOUT
    global DISCOVERY_TIMEOUT

    if args.socket_timeout:
        SOCKET_TIMEOUT = args.socket_timeout
    if args.discovery_timeout:
        DISCOVERY_TIMEOUT = args.discovery_timeout

    if args.format:
        formats = [format.strip().lower() for format in args.format.split(",")]

        formats = set(formats)
        acceptable_formats = ("json", "yaml", "ugly", "all")

        for format in formats:
            if format in acceptable_formats:
                OUTPUT_FORMATS.append(format)
            else:
                print(f"Error: '{format}' is not a supported format type, skipping.")

    if ("all" in OUTPUT_FORMATS or len(OUTPUT_FORMATS) > 1) and not args.write:
        print(
            "Cannot output in multiple output formats to command line. "
            "Specify output file name with -w flag. Suffixes are handled"
            " automatically."
        )
        parsing_object.print_help()
        sys.exit()

    if (
        args.limit_cves
        and not args.limit_cves.isnumeric()
        and "all" not in args.limit_cves
    ):
        print(f"{args.limit_cves} is not a valid argument.")
        parsing_object.print_help()
        sys.exit()

    if len(OUTPUT_FORMATS) == 0:
        OUTPUT_FORMATS = ["ugly"]

    elif "all" in OUTPUT_FORMATS:
        OUTPUT_FORMATS = ["json", "yaml", "ugly"]

    if args.threads:
        if args.threads < 0:
            print("Script cannot execute with a negative number of threads.")
            print_help()
            sys.exit()

        elif args.threads > 10000:
            print(
                f"Thread argument is very high: {args.threads}, may increase resource demand with"
                " negligible speed increase."
            )
            NUMTHREADS = args.threads

        else:
            NUMTHREADS = args.threads

    if args.speed:
        if args.speed > 5 or args.speed < 0:
            print(f"Speed argument is outside of acceptable range 0-5: {args.speed}")
            parsing_object.print_help()
            sys.exit()
    else:
        args.speed = 3

    if args.discovery_thoroughness:
        try:
            dt = int(args.discovery_thoroughness)
            netlog.debug(
                "[%s] value of dt during input checking function: %s",
                time.process_time(),
                str(dt),
            )

            if dt > 6 or dt < 0:
                raise Exception(
                    "Discovery Thoroughness argument is not within range of 0-6."
                )

        except Exception as e:
            print(f"Error occured: {e}")
            parsing_object.print_help()
            sys.exit()
    else:
        dt = 2
        netlog.debug(
            "[%s] conditional for presence of args.discovery_thoroughness has evalutated to false, value of dt is : %s",
            time.process_time(),
            str(dt),
        )

    if not args.nmap_processes:
        args.nmap_processes = 10

    if args.port_range:
        PORTRANGE, SCAN_STRING = parse_port_range(args.port_range)

    else:
        try:
            port_path = PACKAGE.joinpath("default_port_range.csv")
            with open(port_path, "r") as f:
                file = ",".join(f.readlines()[1:])
            file = file.split(",")
            PORTRANGE = [int(port.strip()) for port in file if type(port) == str]

        except FileNotFoundError as e:
            print(
                f"Error occured: Could not find file for default port range: {type(e)}: {e}"
            )
            netlog.exception(
                "[%s] FileNotFoundError occured in input_checking function "
                "when trying to assign default port range: %s: %s",
                time.process_time(),
                type(e),
                str(e),
            )
            sys.exit()

    args.discovery_thoroughness = dt

    if not args.no_searchsploit_matching:
        EXPLOIT_SOURCES.append("searchsploit")

    if args.no_exploits:
        EXPLOIT_SOURCES = []


def finish(lan: LAN, targets: list) -> None:
    """Function to generate a report in the specified format, and location, according to args."""

    scan_time = time.time() - START_TIME
    print(f"{len(targets)} targets scanned in {round(scan_time, 3)} seconds.")

    result = report(lan, targets)
    history_table = database.HistoryTable(clean_slate=False, quiet=True)
    sys_argv = " ".join(sys.argv)
    scan_data = json.dumps(result)

    history_table.update_scan(scan_data, sys_argv)

    if args.write:
        filepath = os.path.abspath(args.write)
        final_output(result, filepath)
    else:
        final_output(result)


def polite_print(text: str) -> None:
    """polite_print function, does not print if quiet argument is present."""

    if args.verbose:
        print(text, flush=True)


def check_root() -> bool:
    return os.geteuid() == 0


def write_json(data: dict, filepath: str) -> None:

    with open(f"{filepath}.json", "w") as f:
        f.write(json.dumps(data, indent=4))


def write_yaml(data: dict, filepath: str) -> None:

    with open(f"{filepath}.yaml", "w") as f:
        yaml.safe_dump(data, f, sort_keys=False)


def write_ugly(data: dict, filepath: str) -> None:

    netlog.debug(
        "[%s] Entering write_ugly function, with filepath arg: %s",
        time.process_time(),
        filepath,
    )

    with open(f"{filepath}.ug", "w") as f:
        try:
            f.write(wordforce.ugly_print(json.dumps(data, indent=4)))
        except Exception as e:
            netlog.exception(
                "[%s] Exception in write_ugly: %s: %s",
                time.process_time(),
                type(e),
                str(e),
            )


def print_cool_art() -> None:

    for character in cool_art:
        print(character, end="", flush=True)
        time.sleep(0.0005)


async def main():
    input_checking()
    if not check_root():
        print("You need root privileges to run this script.\nExiting.")
        sys.exit()

    if args.verbose:
        subprocess.run(["clear"])
        print_cool_art()

    print(f"{NAME}, Version: {VERSION}. Copyright (C) 2026 Benjamin Novak.")
    polite_print(f"Using database located at: '{DB_FILEPATH}'.")
    timeout_check(SOCKET_TIMEOUT, "--timeout")
    timeout_check(DISCOVERY_TIMEOUT, "--discovery-timeout")

    # Initialise LAN object with basic networking information
    lan = LAN()

    polite_print(SCAN_STRING)

    netlog.debug(
        "[%s] PORTRANGE RANGE: %d-%d.",
        time.process_time(),
        min(PORTRANGE),
        max(PORTRANGE),
    )

    # Get process ID to allow for an increase of default file descriptor limits
    PID = os.getpid()

    # Initialise database table objects to allow for MAC, Service, and CVE queries
    DB = database.db_nvd_main()

    # Increase the allowed amount of file descriptors for this process.
    _soft_limit, _hard_limit = file_descriptors(PID)
    _new_soft, _new_hard = increase_file_descriptor_limits(PID)

    # Acquire targets from input file, or stdin depending on arguments.
    if args.read_from:
        lines = []
        files = args.target.split(",")
        for file in files:
            lines.extend(read_targets(file.strip()))

    else:
        lines = [victim.strip() for victim in args.target.split(",")]

    targets = initialise_targets(lines, lan, DB)

    async with asyncio.TaskGroup() as tg:
        # Create Host objects from Target objects
        [tg.create_task(target.resolve()) for target in targets]

    # Attempt to create more Host objects by recursively spamming DNS and rDNS, if args allow.
    # Basically useless though.
    if args.rdns:
        async with asyncio.TaskGroup() as tg:
            [tg.create_task(target.address_expansion()) for target in targets]

    host_container = []
    for target in targets:
        host_container.extend(target.give_hosts([4, 6]))

    # Check if hosts are in the same subnet as the local box
    (host.am_i_arpable() for host in host_container)

    netlog.debug(
        "[%s] THE LENGTH OF THE HOST CONTAINER IS: %s",
        time.process_time(),
        str(len(host_container)),
    )
    log_iterables(host_container)

    if args.discovery_thoroughness != 0:
        polite_print(f"Undergoing host discovery for {len(host_container)} host(s):")
        with ThreadPoolExecutor(max_workers=NUMTHREADS) as disco_man:
            _responses = disco_man.map(
                lambda host: host.discover_me(args.discovery_thoroughness),
                host_container,
            )

        alive_hosts = [host for host in host_container if host.alive]

        netlog.debug(
            "[%s] Alive hosts remaining when host discovery has occured:",
            time.process_time(),
        )
        log_iterables(alive_hosts)

    else:
        for host in host_container:
            host.alive = True

        alive_hosts = host_container

    if args.discovery_only:
        finish(lan, targets)

    polite_print(f"\nUndergoing port scan for {len(alive_hosts)} host(s):")

    with ThreadPoolExecutor(max_workers=NUMTHREADS) as scan_man:
        for host in alive_hosts:
            scan_man.map(host.single_port, PORTRANGE)

    if args.port_scan_only:
        finish(lan, targets)

    nmap_hosts = []

    for host in alive_hosts:
        if len(host.ports.open) > 0:
            nmap_hosts.append(host)

    polite_print(
        f"\nUndergoing nmap service enumeration for {len(nmap_hosts)} host(s)."
    )
    netlog.debug("[%s] Undergoing nmap scan for hosts:", time.process_time())
    log_iterables(nmap_hosts)

    with ThreadPoolExecutor(max_workers=args.nmap_processes) as nmap_scan_man:
        _a = [nmap_scan_man.submit(host.ports.nmap_scan_me) for host in nmap_hosts]

    polite_print("Completed nmap service enumeration.\n")

    if not args.no_exploits:
        polite_print("Querying for CVEs:")

    begun_exploits = False
    for host in nmap_hosts:
        if not args.no_cves:
            host.ports.query_cves()

        if not begun_exploits:
            begun_exploits = True
            polite_print("CVE querying completed.\n")
            polite_print("Matching exploits:")

        if not args.no_searchsploit_matching and not args.no_exploits:
            host.ports.searchsploit_match()

        if not args.no_exploits and not args.no_exploits_by_cve:
            host.ports.find_cve_exploits()

    polite_print("CVE and Exploit matching completed.")

    finish(lan, targets)


try:
    asyncio.run(main())

except KeyboardInterrupt:
    print("See ya!")
    sys.exit()
