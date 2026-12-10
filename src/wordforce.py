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


import json
import time
import logging
import subprocess

RATINGS = [
    "Unsure",
    "Somewhat certain",
    "Fairly certain",
    "Pretty certain",
    "Very certain",
    "Extremely certain",
]

wordlog = logging.getLogger(__name__)


def sentence_mutation(
    sentence: str,
    delimiters=None,
    minimum_length: int = 0,
    join_char: str = " ",
    case: str = "upper",
) -> list:
    """Function to return a list of every possible combination of every
    word from a sentence of every possible amount of words"""

    start_from = 0
    if case == "upper":
        sentence = sentence.upper()
        if delimiters is not None:
            delimiters = [delimiter.upper() for delimiter in delimiters]

    elif case == "lower":
        sentence = sentence.lower()
        if delimiters is not None:
            delimiters = [delimiter.lower() for delimiter in delimiters]

    if delimiters is not None:
        for delimiter in delimiters:
            sentence = sentence.replace(delimiter, " ")

    sentence = sentence.strip().split(" ")
    output = []

    for word in sentence:
        output.append([word])

    for index in range(len(sentence) - 1):
        operation_start = len(sentence) ** index
        if index == minimum_length and minimum_length != 0:
            start_from = operation_start

        elif minimum_length == 0:
            start_from = 0

        wordlog.debug(
            "[%s] Sentence mutation, start_from value is %s",
            time.process_time(),
            str(start_from),
        )

        if operation_start == 1:
            operation_start = 0

        for product in output[operation_start:]:
            for mutator in sentence:
                output.append([mutator, *product])

    output = list(map(join_char.join, output[start_from:]))

    return output


def version_neatening(
    u_version: str, db_version: str, searchsploit: bool = False
) -> dict:
    """Function to iterate through both u_version, and db_version
    and return a dictionary that contains the first occurence of a version
    string from each."""

    if not searchsploit:
        db_version = db_version[2:]
    wordlog.debug(
        "[%s] version_neatening has been called with u_version: %s, and db_version: %s.",
        time.process_time(),
        u_version,
        db_version,
    )

    version_list = [u_version, db_version]
    arglist = ["u_version", "db_version"]
    comparison = {"confidence": 0}

    for index, version in enumerate(version_list):
        comparison[arglist[index]] = {"initial": version}

        found_a_number = False

        start_idx = -1
        end_idx = -1

        for char_idx, character in enumerate(version):
            if character.isdigit():
                if found_a_number == False:
                    start_idx = char_idx
                    found_a_number = True

                elif found_a_number:
                    continue

            elif character == ".":
                continue

            else:
                if found_a_number:
                    end_idx = char_idx
                    comparison[arglist[index]]["numeric"] = version[start_idx:end_idx]
                    break
                else:
                    continue

        if not found_a_number:
            wordlog.debug(
                "[%s] version_neatening is about to raise an exception, args u_version: %s, db_version: %s.",
                time.process_time(),
                u_version,
                db_version,
            )
            raise Exception("No numeric values to compare against")

        if end_idx == -1:
            comparison[arglist[index]]["numeric"] = version[start_idx:]

        wordlog.debug(
            "[%s] version_neatening is returning:\n%s",
            time.process_time(),
            json.dumps(comparison, indent=4),
        )

    return comparison


def version_trimming(comparison: dict) -> dict:

    wordlog.debug(
        "[%s] version_trimming has been called with args:\n%s",
        time.process_time(),
        json.dumps(comparison, indent=3),
    )

    neat_u = [u.strip() for u in comparison["u_version"]["numeric"].split(".")]
    neat_db = [db.strip() for db in comparison["db_version"]["numeric"].split(".")]

    if neat_u[-1] == "":
        neat_u = neat_u[:-1]

    if neat_db[-1] == "":
        neat_db = neat_db[:-1]

    u_length = len(neat_u)
    db_length = len(neat_db)
    if u_length > db_length:
        comparison["u_version"]["numeric"] = neat_u[:db_length]

    else:
        comparison["db_version"]["numeric"] = neat_db[:u_length]
        comparison["confidence"] = comparison["confidence"] - 1

    wordlog.debug(
        "[%s] version_trimming is returning:\n%s",
        time.process_time(),
        json.dumps(comparison, indent=3),
    )

    comparison["u_version"]["numeric"] = neat_u
    comparison["db_version"]["numeric"] = neat_db

    return comparison


def version_comparison(comparison: dict) -> dict:
    """Function to compare the now formatted versions returned
    from the previous functions that are called as part of
    smart_match to determine which is older, and whether or not
    a CVE may apply to a version of software as a result."""

    wordlog.debug(
        "[%s] version_comparison function has been called with args:",
        time.process_time(),
    )

    for i, v in comparison.items():
        wordlog.debug("%s", str(i))
        if type(v) in (list, set, tuple):
            for b in v:
                wordlog.debug("%s", str(v))
        else:
            wordlog.debug("%s: %s", str(i), str(v))

    confidence = comparison["confidence"]

    neat_u = comparison["u_version"]["numeric"]
    neat_db = comparison["db_version"]["numeric"]

    for segment_idx, segment in enumerate(neat_u):
        if int(segment) < int(neat_db[segment_idx]):
            confidence += 3
            break
        if int(segment) > int(neat_db[segment_idx]):
            confidence -= 3
            break

        else:
            confidence += 1

    comparison["confidence"] = confidence

    wordlog.debug(
        "[%s] version_comparison is returning:\n%s",
        time.process_time(),
        json.dumps(comparison, indent=3),
    )

    return comparison


def confidence_translation(confidence: int):
    """Function to return a human readable confidence rating if
    versions are deemed to be a match"""

    try:
        if confidence >= 0 and (confidence < (len(RATINGS) - 1)):
            return RATINGS[confidence]

        elif confidence > len(RATINGS):
            return RATINGS[-1]

        else:
            return "No match."

    except Exception as e:
        wordlog.exception(
            "[%s] Exception in confidence_translation with arg %s: %s: %s",
            time.process_time(),
            str(confidence),
            type(e),
            str(e),
        )


def check_exclusions(db_version: str) -> dict:

    db_version = db_version.strip().upper()
    components = {"initial": db_version}

    if "EXCLUD" in db_version:
        components["exclusion present"] = True
        components["pre-exclusion"] = db_version.split("EXCLUD")[0]
        components["post-exclusion"] = db_version.split("EXCLUD")[1]
    else:
        components["exclusion present"] = False

    return components


def format_exclusions(u_version: str, excluded_version: str) -> dict:

    return {"u_version": u_version, "db_version": excluded_version}


def compare_exclusions(comparison: dict) -> dict:

    not_excluded = False
    u_version = comparison["u_version"]["numeric"]
    db_version = comparison["db_version"]["numeric"]
    iteration_counter = 0

    for segment_idx, segment in enumerate(u_version):
        if int(db_version[segment_idx]) == int(segment):
            iteration_counter += 1
        else:
            not_excluded = True
            break

    if not_excluded:
        comparison["confidence"] = -1
    else:
        comparison["confidence"] += iteration_counter

    return comparison


def smart_match(u_version: str, db_version: str, searchsploit: bool = False) -> dict:
    """Function to parse version information returned from database
    queries (db_version arg), and compare against the version
    detected in nmap's service fingerprinting (u_version)."""

    initial_u_version = u_version
    initial_db_version = db_version
    components = check_exclusions(initial_db_version)
    output = {
        "Match": False,
        "Confidence": "",
        "Excluded": False,
        "Exclusion Confidence": "",
        "Vulnerable version": initial_db_version[:],
    }

    if components["exclusion present"]:
        db_version = components["pre-exclusion"]
        excluded_version = components["post-exclusion"]

        formatted_exclusions = format_exclusions(u_version, excluded_version)

        try:
            neatened_exclusions = version_neatening(
                formatted_exclusions["u_version"], formatted_exclusions["db_version"]
            )
        except Exception as e:
            wordlog.warning(
                "[%s] Exception occured in wordforce.smart_match: %s: %s with args u_version: %s, and db_version: %s.",
                time.process_time(),
                type(e),
                str(e),
                u_version,
                db_version,
            )

            return None

        trimmed_exclusions = version_trimming(neatened_exclusions)

        compared_exclusions = compare_exclusions(trimmed_exclusions)

        compared_exclusions["confidence"] = confidence_translation(
            compared_exclusions["confidence"]
        )

        if (
            compared_exclusions["confidence"] != "No match."
            and len(initial_u_version) > 1
        ):
            output["Excluded"] = True
            output["Exclusion Confidence"] = compared_exclusions["confidence"]

        else:
            output.pop("Excluded")
            output.pop("Exclusion Confidence")

    else:
        output.pop("Excluded")
        output.pop("Exclusion Confidence")

    try:
        neatened_versions = version_neatening(
            initial_u_version, initial_db_version, searchsploit=True
        )
    except Exception as e:
        wordlog.warning(
            "[%s] Exception occured in wordforce.smart_match: %s: %s, with args u_version: %s, db_version: %s.",
            time.process_time(),
            type(e),
            str(e),
            u_version,
            db_version,
        )

        return None

    trimmed_versions = version_trimming(neatened_versions)
    compared_versions = version_comparison(trimmed_versions)
    if compared_versions["confidence"] > -1:
        wordlog.debug(
            "[%s] Smart Match: Confidence value for %s, and %s is: %s.",
            time.process_time(),
            initial_u_version,
            initial_db_version,
            str(compared_versions["confidence"]),
        )

        output["Match"] = True

    output["Confidence"] = compared_versions["confidence"]

    wordlog.debug(
        "[%s] Smart Match is returning values after having_been called with args u_version: %s, db_version: %s:",
        time.process_time(),
        u_version,
        db_version,
    )

    log_iterables(output)

    return output


def check_string_presence(string_to_check: str, container: list) -> tuple:
    """Function to check if a string is present as a substring of an
    element in a list of strings. This serves to help see if the mutations
    of the detected software version may be present within the version
    vulnerable to a given CVE. Also returns an integer based off of the
    amount of words present in the mutation, helping gauge specificity/
     confidence if mutation is present as a substring"""

    wordlog.debug(
        "[%s] check_string_presence has been called with args: string_to_check: %s, container:",
        time.process_time(),
        string_to_check,
    )
    log_iterables(container)

    matches = []
    scores = []
    for member in container:
        if string_to_check.upper() in member.upper():
            matches.append(member)
            scores.append(len(string_to_check.split(" ")))

    if len(matches) > 0:
        wordlog.debug(
            "[%s] check_string_presence: returning potential matches. matches:",
            time.process_time(),
        )
        log_iterables(matches)

        wordlog.debug(
            "[%s] check_string_presence: scores for above matches:",
            time.process_time(),
        )

        log_iterables(scores)
        return matches, scores
    else:
        wordlog.debug("[%s]check_string_presence: no matches were found.")
        return None, None


def link_cves(
    confidence_to_version_names: dict, version_names: list, cves: list, cvss: list
) -> dict:
    """Function to link the version matches to the cves and cvsses by index, and return in a
    dictionary ordered by confidence"""

    wordlog.debug(
        "[%s] link_cves has been called, confidence_to_version_names arg:",
        time.process_time(),
    )
    log_iterables(confidence_to_version_names)
    output = {}

    for confidence, names in confidence_to_version_names.items():
        names = list(names)
        output[confidence] = {}

        for name in names:
            linked_cve = cves[version_names.index(name)]
            linked_cvss = cvss[version_names.index(name)]

            output[confidence][linked_cve] = {
                "CVSS": str(linked_cvss),
                "Vulnerable version": name[2:],
            }

    bad_keys = []
    for k, v in output.items():
        if len(v) == 0:
            bad_keys.append(k)

    for key in bad_keys:
        output.pop(key)

    if len(output) == 0:
        output = None

    wordlog.debug(
        "[%s] link_cves is returning values:",
        time.process_time(),
    )
    log_iterables(output)
    return output


def simple_match(
    u_version_name: str,
    db_version_names: list,
    db_version_ids: list,
    cves: list,
    cvss: list,
) -> tuple:
    """Function to return a set of unique version ids, where the version
    name that corresponds to the id contains a substring of the mutated
    version string of the version of software running on the host detected
    by nmap"""

    wordlog.debug(
        "[%s] simple_match has been called with u_version: %s, and db_version_names:",
        time.process_time(),
        u_version_name,
    )
    log_iterables(db_version_names)

    mutations = sentence_mutation(u_version_name, substitute_periods=True)

    matches = []
    specificity = []

    for mutation in mutations:
        presence, word_count = check_string_presence(mutation, db_version_names)

        if presence is not None:
            for index, match in enumerate(presence):
                matches.append(db_version_names[db_version_names.index(match)])
                specificity.append(word_count[index])

    most_accurate = find_highest(matches, specificity)
    confidence_to_version_names = simple_format(most_accurate)

    linked = link_cves(confidence_to_version_names, db_version_names, cves, cvss)

    wordlog.debug(
        "[%s] simple_match is going to return values:",
        time.process_time(),
    )

    log_iterables(linked)

    return linked


def simple_format(match_scores: dict) -> list:
    """Returns a dictionary where each key is a confidence rating
    and each value is a list of version names that correspond to that
    confidence rating."""

    wordlog.debug(
        "[%s] simple_format has been called with args:",
        time.process_time(),
    )

    log_iterables(match_scores)

    ratings = {}
    for conf_level in RATINGS:
        ratings[conf_level] = []

    for match, score in match_scores.items():
        if score != 0:
            score -= 1
        ratings[confidence_translation(score)].append(match)

    wordlog.debug(
        "[%s] simple_format is returning:",
        time.process_time(),
    )

    log_iterables(ratings)
    return ratings


def find_highest(matches: list, specificity: list) -> dict:
    """Function to iterate through list of matches, and add value to dict
    as key with score as value if not in the dictionary or if the integer
    in specificity list is greater than that of value to the match key in
    the dict"""

    wordlog.debug(
        "[%s] find_highest has been caleld with args: matches:",
        time.process_time(),
    )
    log_iterables(matches)

    wordlog.debug(
        "[%s] find_highest specificity arg:",
        time.process_time(),
    )
    log_iterables(specificity)

    pile = {}

    for idx, match in enumerate(matches):
        if (match not in pile) or (specificity[idx] > pile[match]):
            pile[match] = specificity[idx]

    wordlog.debug(
        "[%s] find_highest is returning:",
        time.process_time(),
    )
    log_iterables(pile)

    return pile


def clean_lists(some_list: list):
    """Recursive function to return non-iterable elements from
    iterables with variable depths, like sql queries"""

    clean = []
    work = []
    work.extend(some_list)
    stuff_to_clean = True

    i = 0
    while stuff_to_clean:
        i += 1

        if stuff_to_clean == False:
            return clean

        if len(work) == 0:
            stuff_to_clean = False

        for index, element in enumerate(work):
            if type(element) not in (str, int, float) and element is not None:
                work.extend(element)
                work.pop(index)
                break

            elif element is not None:
                clean.append(work.pop(index))

            else:
                work.pop(index)

    return clean


def match_exploits(
    software: str,
    u_versions: list,
    flag_argument: str = "No flags",
):
    """Function to intelligently match software and
    versions to exploits from searchsploit"""

    wordlog.debug(
        "[%s] match_exploits has been called with args: software: %s, u_versions: %s, flag_argument: %s",
        time.process_time(),
        software,
        json.dumps(u_versions),
        flag_argument,
    )

    output = {}
    flags = ["--json", "--id", "--strict", "-e", "-t"]
    if flag_argument != "No flags":
        try:
            split_args = [flag.strip() for flag in flag_argument.split(",")]
            flags.extend(split_args)

        except Exception as e:
            wordlog.exception(
                "[%s] Exception in match_exploits during flag parsing of argument: %s: %s: %s",
                time.process_time(),
                flag_argument,
                type(e),
                str(e),
            )

    software_words = software.replace("/", " ").split(" ")
    software_queries = list(
        reversed(
            sentence_mutation(
                software, delimiters=["/"], minimum_length=(len(software_words) // 2)
            )
        )
    )

    wordlog.debug(
        "[%s] software_queries returned by sentence mutation during match_exploits with software arg of: %s, and u_versions of:",
        time.process_time(),
        software,
    )
    log_iterables(u_versions)
    log_iterables(software_queries)

    exploits = []
    for software_word in software_words:
        exploit_batch = json.loads(
            subprocess.run(
                [
                    "searchsploit",
                    *flags,
                    str(software_word),
                ],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
        )
        exploits.extend(exploit_batch["RESULTS_EXPLOIT"])

    leave_loop = False

    for software_query in software_queries:
        if leave_loop:
            break
        wordlog.debug(
            "[%s] wordforce.match-exploits is undergoing comparison for software_query: %s",
            time.process_time(),
            software_query,
        )

        for index, exploit in enumerate(exploits):
            for u_version in u_versions:
                title = exploit["Title"].lower().split(" ")
                split_query = software_query.lower().split(" ")

                if (
                    title[: len(split_query)] == split_query
                    and title[len(split_query)][0].isnumeric()
                ):
                    db_version = title[len(split_query)]

                    try:
                        comparison = version_comparison(
                            version_trimming(
                                version_neatening(
                                    u_version, db_version, searchsploit=True
                                )
                            )
                        )
                    except Exception as e:
                        wordlog.exception(
                            "[%s] Exception occured during match_exploit: %s: %s",
                            time.process_time(),
                            type(e),
                            str(e),
                        )

                        continue
                    if comparison["confidence"] > -1:
                        output[" ".join(title).upper()] = exploit["EDB-ID"]
                        leave_loop = True
                        wordlog.debug(
                            "[%s] wordforce.match_exploits: setting leave_loop to True",
                            time.process_time(),
                        )
                        break
    wordlog.debug(
        "[%s] match_exploits, is returning variable of type %s, with value of:",
        time.process_time(),
        type(output),
    )

    return output


def log_iterables(iterable) -> None:
    """Function to log values in iterables to external file"""

    if iterable is None:
        wordlog.debug("0: None")
        return

    if type(iterable) == dict:
        for k, v in iterable.items():
            wordlog.debug("[+] %s: %s", str(k), str(v))
            wordlog.debug("")

        return

    if len(iterable) == 0:
        wordlog.debug("\n\n")

    for index, element in enumerate(iterable):
        if index == (len(iterable) - 1):
            element = f"{element}\n\n"

        wordlog.debug("[%s] %s: %s", time.process_time(), str(index), str(element))


def filter_cves(
    data: None,
    year: None,
    cvss: None,
    year_operator: str = "gt",
    cvss_operator: str = "gt",
) -> dict:
    """Function to filter CVE results by year and CVSS"""

    if type(data[0]) == dict:
        buffer = []
        for index, entry in enumerate(data):
            buffer.append([])
            buffer[index].append(entry["CVE"])
            buffer[index].append(entry["CVSS"])
            title = entry.get("Title")
            if title:
                buffer[index].append(title)

        data = buffer

    filtered = []
    output = []
    if year is None and cvss is None:
        for entry in data:
            cve = entry[0]
            cvss_score = entry[1]
            buffer = {"CVE": cve, "CVSS": cvss_score}
            if len(entry) > 2:
                buffer["Title"] = entry[2]
            output.append(buffer)

        return output

    elif year is None and cvss is not None:
        for entry in data:
            if (float(entry[1]) >= cvss and cvss_operator == "gt") or (
                float(entry[1]) < cvss and cvss_operator == "lt"
            ):
                filtered.append(entry)

    elif year is not None and cvss is not None:
        for entry in data:
            year_number = int(entry[0].split("-")[1])
            if (year_number >= year and year_operator == "gt") or (
                year_number < year and year_operator == "lt"
            ):
                filtered.append(entry)

    elif year is not None and cvss is not None:
        for entry in data:
            year_number = int(entry[0].split("-")[1])
            float_cvss = float(entry[1])

            if (
                (year_operator == "gt" and year_number >= year)
                or (year_operator == "lt" and year_number < year)
            ) and (
                (cvss_operator == "lt" and float_cvss < cvss)
                or (cvss_operator == "gt" and float_cvss >= cvss)
            ):
                filtered.append(entry)

    for entry in filtered:
        cve = entry[0]
        cvss_score = entry[1]
        buffer = {"CVE": cve, "CVSS": cvss_score}
        if len(entry) > 2:
            buffer["Title"] = entry[2]
        output.append(buffer)

    return output


def construct_cpe(vp_amalgamation: str, version: str, wildcard: bool = True) -> list:

    output = []
    if "tomcat" in vp_amalgamation.lower():
        return [f"cpe:2.3:a:apache:tomcat:{version}%"]
    if "ceph" in vp_amalgamation.lower():
        return ["invalidstringtocauseittofail"]

    prod_combos = sentence_mutation(
        sentence=vp_amalgamation, join_char="_", delimiters=["/"], case="lower"
    )

    if len(vp_amalgamation.split(" ")) < 4:
        prod_combos = list(reversed(prod_combos))

    if wildcard:
        wc_str = "%"
    else:
        wc_str = ""

    for vendor in prod_combos:
        for product in prod_combos:
            output.append(f"cpe:2.3:a:{vendor}:{product}:{version}{wc_str}")

    return output


def version_format(version: str, wildcard: bool = False) -> list:
    """Function to run the value in the 'version' field returned
    by nmap through before using for exploit matching or database
    querying."""

    output = []
    range_buffer = []

    if " - " in version:
        low, high = version.split(" - ")
        output.append(find_numeric(low.strip()))
        output.append(find_numeric(high.strip()))

    elif "-" in version:
        output.append(find_numeric(version.split("-")[0]))

    else:
        output.append(find_numeric(version))

    wordlog.debug(
        "[%s] version_format output list before wildcard concatenation when called with version: %s:",
        time.process_time(),
        version,
    )
    log_iterables(output)

    if wildcard:
        for index, element in enumerate(output):
            output[index] = element + "%"

    return output


def find_best_version(version, wildcard: bool = False):

    wordlog.debug(
        "[%s] find_best_version has been called with version of: %s",
        time.process_time(),
        version,
    )
    versions = version_format(version, wildcard=wildcard)
    version = get_longest(versions)
    return version


def format_nmap_cpe(
    cpe: str, version: str = "no_versions_here", strip_versions: bool = False
) -> list:

    output = []

    if len(cpe.split(":")) > 4:
        versionless = False

    elif len(cpe.split(":")) == 4:
        versionless = True

        if version == "no_versions_here":
            return []

    cpe = cpe.replace("/", "").split(":")
    cpe.insert(1, "2.3")
    cpe = ":".join(cpe)

    if versionless:
        if not strip_versions:
            cpe = cpe + ":"
            versions = version_format(version, wildcard=True)

            for formatted_version in versions:
                output.append(cpe + formatted_version)
        else:
            output.append(cpe + "%")

    else:
        if not strip_versions:
            cpe = cpe + "%"
        else:
            cpe = cpe.split(":")[:-1]

        output = [cpe]

    return output


def find_numeric(string_to_check: str) -> str:

    start_index = -1
    end_index = -1

    for char_idx, character in enumerate(string_to_check):
        if character.isnumeric():
            if start_index == -1:
                start_index = char_idx

        elif character == ".":
            continue

        else:
            if start_index == -1:
                continue

            else:
                end_index = char_idx
                break

    if start_index == -1:
        return None

    elif end_index == -1:
        return string_to_check[start_index:]

    return string_to_check[start_index:end_index]


def get_longest(iterable_arg):

    longest = 0
    value = None
    for i, v in enumerate(iterable_arg):
        if len(v) > longest:
            value = v

    return value


def ugly_print(stringarg: str, recursion_index: int = 0) -> str:
    """Pretty terrible function I wrote to try make JSON more easily readable for me."""

    data = json.loads(stringarg)
    output = ""

    no_newline = False
    if type(data) == dict:
        for i, v in data.items():
            if i == "Address":
                n = "\n\n"
            elif i.isnumeric():
                n = "\n"
            elif i == "CVE":
                output += f"{' ' * recursion_index * 3}{i}: {v[4:]}"
                continue
            elif i == "CVSS":
                output += f"     CVSS: {v}\n"
                continue
            elif i == "Title":
                output += f"{' ' * recursion_index * 3}{i}: {v}\n\n"
                continue
            else:
                n = ""

            if type(v) in (dict, tuple, list, set):
                output += f"{n}{' ' * recursion_index * 3}{i}:\n"
                output += ugly_print(json.dumps(v), recursion_index + 1)

            elif type(v) in (int, str, float, bool):
                if recursion_index > 0:
                    output += f"{n}{' ' * recursion_index * 3}{i}: {v}\n"
                else:
                    output += f"{n}{i}: {v}\n"

    elif type(data) in (tuple, list, set):
        for v in data:
            if type(v) in (dict, tuple, list, set):
                output += ugly_print(json.dumps(v), recursion_index + 1)

            elif type(v) in (str, int, float, bool):
                if recursion_index > 0:
                    output += f"{' ' * recursion_index * 3}{v}\n"

                else:
                    print(str(v) + "\n")

    return output
