#!/usr/bin/env python3
"""Check that a list of domains publish secure SPF and DMARC records.

Usage:
    spf_check.py example.com example.org
    spf_check.py -f domains/domains.txt
    spf_check.py -f domains/domains.txt --strict    # treat warnings as failures
    spf_check.py -f domains/domains.txt --dns-server 1.1.1.1 --dns-server 9.9.9.9
    spf_check.py -f domains/domains.txt --log-dir /var/log/spf-check

SPF passes when the domain has exactly one SPF record that ends in "-all",
needs at most 10 DNS lookups, and only includes domains that have a valid
SPF record themselves. "~all" and the "ptr" mechanism give a warning.

DMARC passes when the domain has exactly one DMARC record with "p=reject".
"p=quarantine", "sp=none" and "pct" below 100 give a warning.

Every run also writes its output to a new log file in ./logs/ (change with
--log-dir, turn off with --no-log).

Exit code: 0 if every domain passes, 1 otherwise.
"""

import argparse
import ipaddress
import os
import sys
from datetime import datetime, timezone

import dns.exception
import dns.resolver

MAX_LOOKUPS = 10  # SPF fails with an error if checking it needs more DNS lookups than this
MECHANISMS = {"all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"}
LOOKUP_MECHANISMS = {"include", "a", "mx", "ptr", "exists"}  # each costs one DNS lookup

# What each final SPF "all" means. "-all" (reject) is the only fully secure one.
SPF_POLICY_PROBLEMS = {
    "~": ("WARN", "SPF policy is ~all: unauthorized mail is only marked as suspicious, use -all to reject it"),
    "?": ("FAIL", "SPF policy is ?all: offers no protection"),
    "+": ("FAIL", "SPF policy is +all: every server on the internet may send mail for this domain"),
    None: ("FAIL", "SPF record has no 'all' at the end, so it offers no protection"),
}

# What each DMARC "p=" policy means. "reject" is the only fully secure one.
DMARC_POLICY_PROBLEMS = {
    "quarantine": ("WARN", "DMARC policy is quarantine: failing mail goes to spam, use p=reject to block it"),
    "none": ("FAIL", "DMARC policy is none: failing mail is still delivered"),
}

# Terminal color codes for each level: red, yellow and green.
COLORS = {"ERROR": "\033[31m", "FAIL": "\033[31m", "WARN": "\033[33m", "PASS": "\033[32m"}
RESET_COLOR = "\033[0m"

# Only use colors in a terminal, so files and pipes get plain text.
# Setting the NO_COLOR environment variable turns colors off (see https://no-color.org).
USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def get_records(name, version):
    """Return the TXT records of `name` that start with the given version tag, e.g. "v=spf1"."""
    try:
        answers = dns.resolver.resolve(name, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []

    records = []
    for answer in answers:
        # Long TXT records are split into several strings; join them back together.
        text = b"".join(answer.strings).decode(errors="replace").strip()
        # The version tag is the first word, ended by a space (SPF) or a ";" (DMARC).
        first_word = text.lower().replace(";", " ").split()[:1]
        if first_word == [version]:
            records.append(text)
    return records


def get_single_record(name, version, label, problems):
    """Return the one matching record at `name`, or None (adding a problem) unless there is exactly one."""
    records = get_records(name, version)
    if len(records) == 1:
        return records[0]
    if not records:
        problems.append(("FAIL", f"{name} has no {label} record"))
    else:
        problems.append(("FAIL", f"{name} has {len(records)} {label} records, only one is allowed"))
    return None


# ---------------------------------------------------------------- SPF


def check_spf(domain):
    """Check the domain's SPF record. Returns (the record or None, list of problems)."""
    problems = []
    record = get_single_record(domain, "v=spf1", "SPF", problems)
    if record is None:
        return None, problems

    counter = {"lookups": 0}
    policy = evaluate_spf(domain, record, problems, counter, [domain])

    if counter["lookups"] > MAX_LOOKUPS:
        problems.append(("FAIL", f"SPF needs more than {MAX_LOOKUPS} DNS lookups, so SPF checks will error out"))
    if policy != "-":
        problems.append(SPF_POLICY_PROBLEMS[policy])
    return record, problems


def evaluate_spf(domain, record, problems, counter, chain):
    """Go through one SPF record term by term, following includes and redirects.

    Adds DNS lookups to counter["lookups"] and any issues to `problems`.
    `chain` lists the domains already visited, to detect loops.
    Returns the qualifier of the record's final "all" ("-", "~", "?" or "+"),
    or None if the record has no "all".
    """
    redirect = None

    for term in record.split()[1:]:  # skip the leading "v=spf1"
        # Modifiers look like "name=value". Only "redirect=" matters for security.
        if "=" in term:
            if term.lower().startswith("redirect="):
                redirect = term.split("=", 1)[1]
            continue

        # Mechanisms look like "[qualifier]name[:value][/prefix]", e.g. "-all" or "include:_spf.example.com".
        qualifier = term[0] if term[0] in "+-~?" else "+"
        name, _, value = term.lstrip("+-~?").partition(":")
        name = name.split("/")[0].lower()

        if name not in MECHANISMS:
            problems.append(("FAIL", f"Unknown mechanism '{term}' in SPF of {domain}"))
            continue
        if name in LOOKUP_MECHANISMS:
            counter["lookups"] += 1
        if name == "ptr":
            problems.append(("WARN", f"'{term}' in SPF of {domain}: the ptr mechanism is deprecated"))
        if name == "include":
            if follow_spf(value, problems, counter, chain) == "+":
                problems.append(("FAIL", f"include:{value} ends in +all, so it lets anyone send mail"))
        if name == "all":
            return qualifier  # terms after "all" are never evaluated

    # A redirect is only used when the record has no "all" of its own.
    if redirect:
        counter["lookups"] += 1
        return follow_spf(redirect, problems, counter, chain)
    return None


def follow_spf(target, problems, counter, chain):
    """Fetch and evaluate the SPF record of an include or redirect target. Returns its policy."""
    if "%" in target:
        return None  # macros are filled in per message, so they can't be checked here
    if counter["lookups"] > MAX_LOOKUPS:
        return None  # already over the limit; no need to look any further
    if target in chain:
        problems.append(("FAIL", "SPF include loop: " + " -> ".join(chain + [target])))
        return None

    record = get_single_record(target, "v=spf1", "SPF", problems)
    if record is None:
        return None
    return evaluate_spf(target, record, problems, counter, chain + [target])


# ---------------------------------------------------------------- DMARC


def check_dmarc(domain):
    """Check the domain's DMARC record. Returns (the record or None, list of problems)."""
    problems = []
    record = get_single_record(f"_dmarc.{domain}", "v=dmarc1", "DMARC", problems)
    if record is None:
        return None, problems

    # Turn "v=DMARC1; p=reject; pct=100" into {"v": "dmarc1", "p": "reject", "pct": "100"}.
    tags = {}
    for part in record.split(";"):
        name, _, value = part.partition("=")
        tags[name.strip().lower()] = value.strip().lower()

    policy = tags.get("p")
    if policy in DMARC_POLICY_PROBLEMS:
        problems.append(DMARC_POLICY_PROBLEMS[policy])
    elif policy != "reject":
        problems.append(("FAIL", "DMARC record has no valid p= policy"))

    if tags.get("sp") == "none":
        problems.append(("WARN", "DMARC sp=none: subdomains are not protected"))
    if tags.get("pct", "100") != "100":
        problems.append(("WARN", f"DMARC pct={tags['pct']}: the policy only applies to part of the mail"))
    return record, problems


# ---------------------------------------------------------------- report


def check_domain(domain):
    """Run the SPF and DMARC checks. Returns ({"SPF": record, "DMARC": record}, list of problems)."""
    try:
        spf_record, spf_problems = check_spf(domain)
        dmarc_record, dmarc_problems = check_dmarc(domain)
    except dns.exception.DNSException as error:
        return {}, [("ERROR", f"DNS query failed: {error}")]
    return {"SPF": spf_record, "DMARC": dmarc_record}, spf_problems + dmarc_problems


def overall_status(problems):
    """Return the most serious level in the problem list, or PASS if there are none."""
    for level in ("ERROR", "FAIL", "WARN"):
        if any(problem_level == level for problem_level, _ in problems):
            return level
    return "PASS"


def read_domains(args):
    """Collect domains from the command line and the -f file, skipping blanks, comments and duplicates."""
    lines = list(args.domains)
    if args.file:
        with open(args.file, encoding="utf-8") as file:
            lines += file.read().splitlines()

    domains = []
    for line in lines:
        domain = line.split("#")[0].strip().rstrip(".").lower()
        if domain and domain not in domains:
            domains.append(domain)
    return domains


def use_dns_servers(servers):
    """Send all DNS queries to the given server IP addresses instead of the system's resolver."""
    resolver = dns.resolver.Resolver(configure=False)  # don't read the system settings
    resolver.nameservers = servers
    dns.resolver.default_resolver = resolver  # used by every dns.resolver.resolve() call


def dns_server(value):
    """Argument type for --dns-server: accept only a valid IPv4 or IPv6 address."""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise argparse.ArgumentTypeError(f"'{value}' is not a valid IP address")


def dns_servers_in_use():
    """Return the DNS servers that all queries go to, as text for the log."""
    try:
        servers = dns.resolver.get_default_resolver().nameservers
    except dns.resolver.NoResolverConfiguration:
        return "none configured"
    return ", ".join(str(server) for server in servers)


def colorize(level, text):
    """Return the text in the color for the given level (ERROR, FAIL, WARN or PASS)."""
    if not USE_COLOR:
        return text
    return f"{COLORS[level]}{text}{RESET_COLOR}"


def open_log_file(log_dir):
    """Create the log directory if needed and open a new log file named after the current UTC time."""
    os.makedirs(log_dir, exist_ok=True)
    # UTC, so names sort correctly and don't depend on the machine's time zone. "Z" marks UTC.
    name = datetime.now(timezone.utc).strftime("spf-check_%Y-%m-%d_%H-%M-%SZ.log")
    return open(os.path.join(log_dir, name), "a", encoding="utf-8")


def output(log_file, text, level=None):
    """Print a line on screen (in the level's color, if given) and write it without color to the log file.

    `log_file` is None when logging is turned off with --no-log.
    """
    print(colorize(level, text) if level else text)
    if log_file:
        log_file.write(text + "\n")


def main():
    """Parse the command line, check every domain, print a report and return the exit code."""
    parser = argparse.ArgumentParser(description="Check domains for secure SPF and DMARC records.")
    parser.add_argument("domains", nargs="*", help="domains to check")
    parser.add_argument("-f", "--file", help="file with one domain per line")
    parser.add_argument("--strict", action="store_true", help="treat warnings (such as ~all) as failures")
    parser.add_argument("--dns-server", action="append", type=dns_server, metavar="IP",
                        help="DNS server to query instead of the system default (can be given more than once)")
    # --log-dir and --no-log can't be used together.
    log_options = parser.add_mutually_exclusive_group()
    log_options.add_argument("--log-dir", default="logs",
                             help="directory for the log files (default: ./logs). Not needed in Docker, where ./logs is mounted")
    log_options.add_argument("--no-log", action="store_true", help="only print the results, don't write a log file")
    args = parser.parse_args()

    domains = read_domains(args)
    if not domains:
        parser.error("no domains given")
    if args.dns_server:
        use_dns_servers(args.dns_server)

    log_file = None
    if not args.no_log:
        try:
            log_file = open_log_file(args.log_dir)
        except OSError as error:
            parser.error(f"cannot write log file: {error}")

    # astimezone() adds the local time zone, e.g. "2026-12-09 11:26:48 CET (UTC+0100)".
    output(log_file, f"spf-check run at {datetime.now().astimezone():%Y-%m-%d %H:%M:%S %Z (UTC%z)}")
    source = "set with --dns-server" if args.dns_server else "system default"
    output(log_file, f"DNS servers: {dns_servers_in_use()} ({source})")

    failed = False
    for domain in domains:
        records, problems = check_domain(domain)
        status = overall_status(problems)

        output(log_file, f"[{status}] {domain}", level=status)
        for label, record in records.items():
            if record:
                output(log_file, f"    {label}: {record}")
        for level, message in problems:
            output(log_file, f"    {level}: {message}")

        if status in ("ERROR", "FAIL") or (status == "WARN" and args.strict):
            failed = True

    if log_file:
        log_file.close()
        print(f"Log written to {log_file.name}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
