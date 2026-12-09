# spf-check

Checks a list of domains for secure **SPF** and **DMARC** records, the DNS
records that stop other people from sending email in your domain's name.

For each domain the script prints `PASS`, `WARN`, `FAIL` or `ERROR`, the
records it found, and what is wrong with them.

## Requirements

- Python 3.10 or newer
- [dnspython](https://www.dnspython.org/)

```bash
pip install -r requirements.txt
```

## Usage

```bash
# Check domains given on the command line
./spf_check.py example.com example.org

# Check every domain in a file
./spf_check.py -f domains.txt

# Treat warnings (such as ~all) as failures
./spf_check.py -f domains.txt --strict
```

| Option | Description |
| --- | --- |
| `domains` | One or more domains to check |
| `-f`, `--file FILE` | File with one domain per line |
| `--strict` | Count warnings as failures |
| `-h`, `--help` | Show help |

### Domain file

One domain per line. Blank lines and anything after `#` are ignored, and
duplicates are only checked once. Copy [domains.example.txt](domains.example.txt)
to `domains.txt` to start, for example:

```text
# Production domains
example.com
example.org   # marketing site
```

Real domain lists (`domains*.txt`) are ignored by git, so your targets are not
committed by accident. Only `domains.example.txt` is tracked.

## Example output

```text
[PASS] good.example
    SPF: v=spf1 ip4:192.0.2.0/24 include:_spf.mail.example -all
    DMARC: v=DMARC1; p=reject; rua=mailto:dmarc@good.example
[WARN] soft.example
    SPF: v=spf1 mx ~all
    DMARC: v=DMARC1; p=quarantine
    WARN: SPF policy is ~all: unauthorized mail is only marked as suspicious, use -all to reject it
    WARN: DMARC policy is quarantine: failing mail goes to spam, use p=reject to block it
[FAIL] open.example
    SPF: v=spf1 +all
    FAIL: SPF policy is +all: every server on the internet may send mail for this domain
    FAIL: _dmarc.open.example has no DMARC record
```

## What is checked

### SPF

| Check | Result |
| --- | --- |
| Exactly one `v=spf1` TXT record exists | FAIL if none or several |
| Record ends in `-all` (reject unauthorized senders) | `~all` = WARN, `?all` / `+all` / no `all` = FAIL |
| `redirect=` is followed when there is no `all` | Policy of the target is used |
| At most 10 DNS lookups (`include`, `a`, `mx`, `ptr`, `exists`, `redirect`), counted through all includes | FAIL if more |
| Every `include` / `redirect` target has exactly one SPF record | FAIL if not |
| No `include` ends in `+all` (which would let anyone send) | FAIL |
| No include or redirect loops | FAIL |
| No unknown mechanisms | FAIL |
| No deprecated `ptr` mechanism | WARN |

### DMARC

The record is read from the TXT record at `_dmarc.<domain>`.

| Check | Result |
| --- | --- |
| Exactly one `v=DMARC1` record exists | FAIL if none or several |
| Policy is `p=reject` | `p=quarantine` = WARN, `p=none` or missing = FAIL |
| Subdomain policy is not `sp=none` | WARN |
| `pct` is 100 (policy applies to all mail) | WARN if lower |

### Status and exit code

A domain gets the most serious level of its findings:

- `PASS`: no problems
- `WARN`: works, but could be stricter
- `FAIL`: insecure or invalid
- `ERROR`: DNS could not be queried (e.g. timeout or SERVFAIL)

The script exits with `0` when all domains pass and `1` otherwise (with
`--strict`, warnings also cause `1`). This makes it easy to use in CI or a
cron job.

## Limitations

- **Subdomains and DMARC:** only `_dmarc.<domain>` is checked. Mail servers
  fall back to the parent domain's DMARC record, so a subdomain without its own
  record may be reported as `FAIL` even though the parent protects it.
- **SPF macros** (e.g. `include:%{i}._spf.example.com`) are expanded per
  message and are skipped.
- The script checks the records only. It does not check DKIM, and it does not
  verify that your real mail servers are listed in SPF.

## License

[MIT](LICENSE)
