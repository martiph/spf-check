# spf-check

Checks a list of domains for secure **SPF** and **DMARC** records, the DNS
records that stop other people from sending email in your domain's name.

For each domain the script prints `PASS`, `WARN`, `FAIL` or `ERROR`, the
records it found, and what is wrong with them.

## Quick start with Docker Compose

The easiest way to run the script on any machine. Only Docker (with the
Compose plugin) is needed, and all security hardening is already set up in
[compose.yaml](compose.yaml).

```bash
# Put your domains in domains/domains.txt, then:
docker compose run --rm spf-check

# Check domains given on the command line instead
docker compose run --rm spf-check example.com example.org

# Any script option works, e.g. another file in domains/ and strict mode
docker compose run --rm spf-check -f domains/other.txt --strict

# Query a specific DNS server
docker compose run --rm spf-check -f domains/domains.txt --dns-server 1.1.1.1
```

The image is built automatically the first time. After changing the code, run
`docker compose build`. The script's exit code is passed through, so this also
works in CI.

The container has the same folder layout as the project, so all paths and
commands are the same with and without Docker. Only two folders are shared
with it:

- [domains/](domains/), read-only, so `-f domains/other.txt` works as usual.
- [logs/](logs/), the only folder the container can write to. Log files end up
  here without any extra option.

The container can't see the rest of the project.

The container runs as user ID 1000 so the log files belong to you. If your user
ID is different (check with `id -u`), set it once in your shell:

```bash
export HOST_UID=$(id -u) HOST_GID=$(id -g)
```

### Hardening in compose.yaml

| Setting | Purpose |
| --- | --- |
| `user: "${HOST_UID:-1000}:${HOST_GID:-1000}"` | Run as your own unprivileged user, never root |
| `read_only: true` | The container's file system can't be written to |
| `cap_drop: [ALL]` | Remove all Linux capabilities (none are needed) |
| `no-new-privileges:true` | The process can never gain more privileges |
| `ipc: private` | No shared memory with other containers |
| `mem_limit`, `cpus`, `pids_limit` | A runaway process can't exhaust the host |
| `./domains:/work/domains:ro` | Only the domain lists are shared, read-only |
| `./logs:/work/logs` | The only writable directory, for log files |

### Without Compose

The same hardening with plain Docker:

```bash
docker build -t spf-check .
mkdir -p logs
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
    --ipc private --memory 256m --cpus 1 --pids-limit 64 \
    --user "$(id -u):$(id -g)" \
    -v "$PWD/domains:/work/domains:ro" -v "$PWD/logs:/work/logs" \
    spf-check -f domains/domains.txt
```

### Image security

- **Minimal image:** the final image is
  [distroless](https://github.com/GoogleContainerTools/distroless). It has no
  shell, package manager or pip, only Python and the script.
- **Non-root:** the script runs as an unprivileged user (UID 65532 by default,
  your own user ID with Compose) and cannot change its own files.
- **Pinned everything:** base images are pinned by digest and dnspython by
  version and hash, so a changed or tampered upstream release is rejected. To
  update, change the digests in the [Dockerfile](Dockerfile) and the version and
  hashes in [requirements.txt](requirements.txt) (Dependabot or Renovate can do
  this automatically).
- **Nothing private in the image:** only `spf_check.py` and `requirements.txt`
  are sent to the build (see [.dockerignore](.dockerignore)), so domain lists
  and secrets never end up inside it.

Because there is no shell in the image, `docker run -it spf-check sh` does not
work. That is intended.

## Running without Docker

Requirements:

- Python 3.11 or newer
- [dnspython](https://www.dnspython.org/)

```bash
pip install --require-hashes -r requirements.txt
```

## Usage

```bash
# Check domains given on the command line
./spf_check.py example.com example.org

# Check every domain in a file
./spf_check.py -f domains/domains.txt

# Treat warnings (such as ~all) as failures
./spf_check.py -f domains/domains.txt --strict

# Query specific DNS servers instead of the system default
./spf_check.py -f domains/domains.txt --dns-server 1.1.1.1 --dns-server 9.9.9.9
```

| Option | Description |
| --- | --- |
| `domains` | One or more domains to check |
| `-f`, `--file FILE` | File with one domain per line |
| `--strict` | Count warnings as failures |
| `--log-dir DIR` | Directory for the log files (default: `./logs`). Only useful without Docker |
| `--no-log` | Only print the results, don't write a log file. Can't be combined with `--log-dir` |
| `--dns-server IP` | DNS server to query instead of the system default. Must be an IPv4 or IPv6 address. Repeat it to give fallback servers |
| `-h`, `--help` | Show help |

Using a public DNS server is useful when your local resolver is filtered or
returns internal (split-horizon) records that differ from what the rest of the
internet sees.

### Log files

Every run writes its output to a new file in the log directory, named after the
start time in UTC (marked with `Z`), e.g. `logs/spf-check_2026-12-09_10-26-48Z.log`.
The file has the same
content as the screen, without colors, and starts with the run time (including
the time zone) and the DNS servers that answered the queries:

```text
spf-check run at 2026-12-09 11:26:48 CET (UTC+0100)
DNS servers: 1.1.1.1, 9.9.9.9 (set with --dns-server)
```

Without `--dns-server`, the line shows the system's DNS servers and
`(system default)`. Inside
Docker the time zone is UTC; to use your own, pass it with
`docker compose run --rm -e TZ=Europe/Zurich spf-check`. The
directory is created if it doesn't exist. Log files are ignored by git, because
they list the domains you checked.

Without Docker, `--log-dir` lets you write logs somewhere else, e.g. a central
folder for cron jobs or a CI artifact folder:

```bash
./spf_check.py -f domains/domains.txt --log-dir /var/log/spf-check
```

In Docker, logs always go to `./logs`. To store them elsewhere, change the
`./logs` volume in [compose.yaml](compose.yaml) instead of using `--log-dir`.

For a quick check where you don't need a record, turn logging off with
`--no-log`. This works the same with and without Docker:

```bash
./spf_check.py example.com --no-log
docker compose run --rm spf-check example.com --no-log
```

### Domain file

One domain per line. Blank lines and anything after `#` are ignored, and
duplicates are only checked once. Domain lists live in the [domains/](domains/)
directory. Copy [domains/domains.example.txt](domains/domains.example.txt) to
`domains/domains.txt` to start, for example:

```text
# Production domains
example.com
example.org   # marketing site
```

Everything in `domains/` is ignored by git, so your targets are not committed
by accident. Only `domains/domains.example.txt` is tracked.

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

### Colors

In a terminal, the verdict and domain name of each result are shown in green
for `PASS`, yellow for `WARN` and red for `FAIL` / `ERROR`. The details below
them stay in the normal text color. When the output goes to a file or another program, it is plain text.
Set `NO_COLOR=1` to turn colors off. With plain `docker run`, add `-t` to get
colors (`docker compose run` does this automatically).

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
