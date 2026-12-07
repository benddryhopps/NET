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


from . import database
from . import update_data
from importlib.resources import files
import logging


init_log = logging.getLogger(__name__)
logging.basicConfig(
    filename="/usr/local/src/net/net_project/init.log",
    encoding="UTF-8",
    level=logging.DEBUG,
)

PACKAGE = files("net_project")
DB_FILEPATH = PACKAGE / "database.sqlite"
ORGANISED_CVES = PACKAGE / "CVE.json"
CONFIG = PACKAGE / "config.json"


def sync_database():
    update_cpe, update_cpematch, update_cves = update_data.update_data_main()
    if update_cpe or update_cpematch or update_cves:
        database.db_nvd_main(
            update_cpe=update_cpe,
            update_cpematch=update_cpematch,
            update_cves=update_cves,
            slate_cleanliness=True,
            quiet=False,
        )


def local_rebuild():
    database.db_nvd_main(
        update_cpe=True,
        update_cpematch=True,
        update_cves=True,
        slate_cleanliness=True,
        quiet=False,
    )
