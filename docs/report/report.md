# QN-Sentry: Final Report

**Integration Project 2 (IP3-ISB), KdG, 2026-2027**
Noa Robles Levy and Quinten Morreel
Repository: https://github.com/noaRoblesLevy/QN-SENTRY

> **Draft.** This report follows the structure of section 9.2 of the deliverables. Everything that is already settled in the code, the pull requests and the measurements is written out; what can only be written at the end is marked **TO COMPLETE**, with what is needed. Sections that describe Quinten's parts are marked *(Quinten)*.

---

## 1. Description and Goal

### 1.1 The problem

Small and medium-sized enterprises (SMEs) are attacked as often as large companies, but rarely have a security team. An attack usually starts with reconnaissance using public information only: forgotten subdomains and services, names and usernames hidden in the metadata of public documents, lookalike domains to send phishing from, a domain whose email can be spoofed, and employee addresses that appear in data breaches. Most SMEs have no idea what an attacker can learn about them this way.

### 1.2 The goal

QN-Sentry is an OSINT platform for digital risk assessment. Given a company domain, it performs an on-demand, **passive** assessment of the organisation's external exposure and presents the result in a dashboard, a PDF report for management and a risk score. The SME sees its attack surface from an attacker's perspective, before an attacker does.

It is built for managed service providers (MSPs) and IT administrators who manage several SMEs: one platform holds many clients, each with one or more domains.

### 1.3 Scope

| In scope | Out of scope |
|---|---|
| Passive and non-intrusive reconnaissance: subdomains, open ports and service versions, document metadata, lookalike domains and their certificates, SPF/DMARC/DKIM, breach lookups of business addresses | Exploiting vulnerabilities, logging in, testing leaked passwords, denial of service, profiling individuals on social media |
| An on-demand assessment per scan | Continuous monitoring (future work) |
| Our own fictitious company BadSecurityInc as the only target | Any domain without explicit permission |

### 1.4 Result in one paragraph

**TO COMPLETE** after the feature freeze (25/10): which modules and platform features were delivered, the final detection rate and precision on the planted weaknesses (chapter 5), and one sentence on the demo.

---

## 2. Technical Implementation and Justification of Choices

### 2.1 Architecture

```
Browser ──> nginx (dashboard) ──/api──> FastAPI (api) ──> PostgreSQL
                                           │                   ▲
                                           ▼                   │
                                    Redis (queue) ──> Celery worker ──> OSINT modules ──> internet
```

| Component | Technology | Why |
|---|---|---|
| API | Python 3.13, FastAPI | Same language as the modules; request validation and interactive documentation (`/docs`) for free |
| Scans | Celery worker with Redis as queue | A scan takes from tens of seconds to minutes. The API stores the scan, puts a task in Redis and answers at once; a worker runs it. A crashed web request never loses a scan, and more workers scale out. |
| Database | PostgreSQL with SQLAlchemy 2, migrations with Alembic | Structured data (clients, domains, scans, module runs, findings) with cascading deletes for GDPR retention; JSONB for module-specific details |
| Dashboard | React 19, TypeScript, Vite, served by nginx | A single-page app that polls a running scan every 5 seconds; nginx forwards `/api`, so browser and API share one origin |
| Periodic tasks | Celery Beat | The nightly GDPR clean-up |
| Deployment | Docker Compose | One command starts all seven services; the same environment on every machine |

**Why a queue instead of running scans in the API.** A web request that waits minutes for a scan blocks a server thread, times out in proxies and loses the scan when the process restarts. With a queue the API stays responsive and a scan survives a crash: the worker only acknowledges a task when it is finished (`task_acks_late`), so Redis hands an interrupted task to another worker.

**Why Python for the modules.** The OSINT tools (dnstwist, dnspython, katana, exiftool) are either Python libraries or command-line tools with JSON output that Python wraps easily; one language for API, worker and modules means one test setup and one review culture. C++ or Go would only add speed where the bottleneck is the network, not the CPU.

### 2.2 The data contract

Before writing any module we agreed on one format for a finding (`module`, `type`, `title`, `description`, `severity`, `asset`, `details`) and on the module interface: a module gets a `ScanContext`, may add to it (names, addresses) for later modules, and **returns** its findings; only the worker writes to the database (`docs/project/10-data-contract.md`).

Because of that contract the dashboard, the PDF report and the risk score contain no module-specific code, the dashboard could be built against a mock API before the backend existed, and every module can be run on its own from the command line.

### 2.3 Reliability of a scan *(worker: Quinten)*

| Problem | Solution |
|---|---|
| The same task delivered twice (after a worker crash) would run the scan twice and duplicate findings | `claim_scan` moves a scan from `queued` to `running` in one atomic `UPDATE ... WHERE status = 'queued'`; only one delivery can succeed |
| A worker that stopped leaves a scan "running" forever and blocks its domain | A scan older than `SCAN_TIMEOUT_MINUTES` counts as stuck: the next start marks it failed |
| One failing module would make the whole scan useless | The worker catches the error per module, marks that module `failed` and continues; the scan ends as `partial` |
| A module that silently returns nothing looks like a clean result | Rule of the contract: a module that could not check anything raises; partial failures are kept apart (warnings per module run, #32) |

### 2.4 The modules

#### Attack Surface Mapping *(Quinten)*

The module answers one question: what of the organisation can be reached from the internet? It has three parts that build on each other, and the first one fills `live_hosts` in the scan context for the other two.

1. **Subdomains** (#4). **subfinder** lists the names that public sources know, such as Certificate Transparency logs and passive DNS databases. It never contacts the client's servers and does not guess names. **dnsx** resolves them, together with the domain itself and `www`, through public resolvers, at most 200 names. A wildcard record would make every name resolve, so one random name is resolved too: names that only point to the wildcard's addresses are left out. Both tools exit with 0 when they reach nothing, so the module reads their error output: without DNS it fails instead of reporting "no hosts".
2. **Open ports and services** (#5). This is the first active check, so it has the strictest limits. **naabu** does a TCP connect scan of the 1000 most common ports at 300 packets per second, and `nmap -sT -sV` identifies the service and version on only the open ports. Connect scans need no raw packets, so the worker keeps running as non-root. Telnet, SMB, RDP, VNC, databases and the Docker API are `high`, because they do not belong on the internet; SSH, FTP and mail are `medium`, web servers `info` and anything else `low`. nmap's name for the service counts before the port number, so a database on another port is still `high`.
3. **Web services** (#6). **httpx** visits the start page of every live host once, on the default web ports, at 10 requests per second. Each web service is an `info` finding with its status, title and technologies. A start page that asks for a password and software on a branch without security fixes each get their own `medium` finding, and a PHP version below the fix for PHP2Shell a `high` one. No paths are guessed, the page is not stored, and redirects are only followed on the same host, the lesson of #66.

**Who may be port-scanned (#81).** The TXT record of #48 proves control of the domain, not of the servers behind it. `www.badsecurityinc.be` points to Vercel, an address shared with many other sites, so a port scan would reach Vercel's infrastructure, which chapter 5.2 of the project documentation promises not to do. Detecting that automatically is not reliable: the CDN list recognises Cloudflare and Fastly, but not `76.76.21.21`. So the user confirms per address that it may be scanned, unchecked by default, and `ScanContext.port_scan_targets()` is the one gate: an address must be approved, found again for a live host in this scan, and not of a known CDN. dnsx marks CDN addresses from their published ranges without contacting them. `naabu -exclude-cdn` stays on as a safety net only, because it would still scan ports 80 and 443. An address that is not scanned is counted in a warning, so the report and the risk score do not present it as checked.

**Limitation.** The test VM (#2) was not available, so the checks on `dev.badsecurityinc.be` were not run online. The port scan, the login page and the outdated headers were tested in the worker image against the real decoys of `testenv/vm` on a local Docker network; the expected findings on `dev.` are reported as not measured in 5.1.

#### Document Metadata Analysis *(Quinten)*

The module crawls the client's website with **katana** (exact hosts only, depth 3, at most 120 s at 10 requests per second), downloads at most 50 public documents of 20 MB into a temporary folder that is deleted after the analysis, and reads their metadata with **exiftool**. It interprets the tags into people, usernames (`BSI\ljanssens`, `C:\Users\<name>\`), software (Office `AppVersion` mapped to 2007, 2010, ...), internal paths (`\\SRV-FS01\Finance\...`) and printer or scanner names. A document that leaks internal paths is `medium`, other leaks are `low`, a cleaned document gives no finding. Author names go into the scan context for the Breach module.

**Email addresses and the naming convention** (#8). katana only reports the URLs of pages, so at most 30 HTML pages of 2 MB are fetched again, at 10 requests per second, and the addresses of the client's domain are taken from their `mailto:` links and text. The author names from the documents are then matched against those addresses to find the convention (such as `first.last`) and how a last name of several words is written; at least two matches are needed. Both go into the scan context, so the Breach module can derive addresses that were never published (#12).

**Staying on the client's hosts** (#66). The crawler and the downloader checked a URL before requesting it, but a redirect was followed before anyone looked at where it pointed, so a single redirect could bring the scan to a third party. Now both refuse a redirect to another host before it is followed. katana's update check is off as well, so no other server is contacted (#76).

#### Phishing Domain Detection

Three checks, each allowed to fail without losing the others:

1. **Lookalike domains** (#9). dnstwist generates hundreds of variants of the domain (typos, homoglyphs such as `badsecuritylnc.be`, other top-level domains) and 16 threads look up their NS, A, AAAA and MX records. A registered lookalike with a mail server is `high` (it can send and receive phishing), one without is `low`. A lookalike whose name or mail servers lie inside the client's own domain is a defensive registration (`info`); sharing a DNS provider is noted but not trusted, because attackers use the same providers. Before the lookups the resolver is tested with a name that always exists (`a.root-servers.net`): a resolver that denies everything would otherwise produce "no lookalikes".
2. **Certificates for lookalikes** (#10). Certificate Transparency logs record every public TLS certificate, often before a phishing site goes live. Cert Spotter is asked first, crt.sh as backup; only **valid** certificates count, so the result does not depend on which service answered. An empty answer from the backup after the first service failed counts as "not checked", not as "clean", and a service that fails three times in a row is skipped for the rest of the scan (circuit breaker).
3. **Email security** (#29, #44). SPF, DMARC and DKIM records are read and judged by pure functions (testable without DNS). The combination matters: a weak DMARC is `high` when SPF does not stop spoofing either (no SPF, `+all`, or an SPF record that receivers ignore because it needs more than 10 DNS lookups, loops, or includes a domain without SPF record, RFC 7208).

#### Employee Breach Exposure

The module checks business addresses from the scan context against a **pluggable breach source**: a local, fictitious dataset (default, used in the demo) or Have I Been Pwned (#13). Only the breach name, date and the *kinds* of data are stored, never the leaked data. A breach with passwords or malware-stolen credentials is `high`, one with other personal data `medium`, a spam list `low`; fabricated breaches are left out. For HIBP, a temporary error skips one address instead of the whole module, the rate limit is respected (`Retry-After` on HTTP 429), and HIBP is credited as the source.

**Derived addresses (#12).** Most employees never publish their address, but their name is in the metadata of a document. When the Metadata module has detected the company's address convention (e.g. `firstname.lastname`) from the addresses it found, the Breach module derives the likely address of every author without a published one. Multi-word last names ("Van den Broeck") can be written joined or separated; when the documents do not show which, both are tried. A derived address is only stored when it appears in a breach, and the finding says it was derived and from which name and convention, so an address that does not exist never becomes a finding. Without a detected convention nothing is derived: a guess without evidence would check addresses that probably do not exist. On BadSecurityInc this finds `pieter.mertens@badsecurityinc.be` (`high`), derived from the author of the annual report, an address published nowhere.

### 2.5 Risk score

One number per scan and per client, so management sees at a glance how exposed the organisation is (#19, data contract 10.7).

- Each finding adds points by severity (critical 25, high 10, medium 4, low 1, info 0), and `score = 100 × (1 − e^(−points/50))`. A plain sum would reach 100 after a few findings; an average would drop when harmless findings are added. This curve has neither problem and never decreases when a finding is added.
- The score is at least the floor of the worst finding (critical 75, high 50, medium 25), decided in review: without it one critical finding scored 39, "moderate", while critical means "fix immediately".
- A partial scan keeps its score but is marked incomplete; a running or failed scan has none.
- A scan with warnings, a partial scan or one with a module that could not check everything keeps its score but is marked incomplete (an asterisk in the dashboard), so a missing check never looks like a low risk.
- The score is stored when the scan finishes, with the version of the method (#59). Reading it never loads the findings, so the client list stays fast as the history grows, and when the weights change, old scans keep the score they got and show which method computed it.

### 2.6 PDF report

The report (#17) is written for management: a summary in plain language, the totals per severity, every critical, high and medium finding with its explanation, the others in a table, and what was checked. It is generated with reportlab from plain data, so it is tested without a database. Choices: a failed scan gets no report (it would read as a clean result); the bundled DejaVu fonts print Cyrillic and Greek homoglyphs correctly, with their `xn--` form next to them; sources that require attribution (Have I Been Pwned) are credited.

### 2.7 Privacy and security by design

| Measure | Where |
|---|---|
| A domain is only scanned after the user confirms permission **and** proves control with a DNS TXT record derived from a secret (HMAC), checked again at every scan | `verification.py`, domains and scans API (#3, #48) |
| An active port scan only reaches addresses the user approved per domain, that the scan found again, and that do not belong to a CDN or shared hosting | `ScanContext.port_scan_targets()` (#81, #5) |
| Scan results are deleted after 90 days, also stuck scans, every night and when the worker starts | `worker/retention.py` (#46) |
| Documents only exist in a temporary folder during the analysis | Metadata module |
| Breach data: only names, dates and kinds of data | Breach module |
| The platform runs locally by design: API and dashboard bound to `127.0.0.1`, database and Redis without published ports, so the software and the scan data never leave the operator's own machine | `docker-compose.yml` |
| Every container runs as a non-root user | Dockerfiles (#60) |
| Secrets only in `.env`, never in Git | `.gitignore` |

The full legal and ethical framework is chapter 5 of the project documentation.

### 2.8 Quality: how we know it works

- **Unit tests** without network: DNS, HTTP, the clock and external tools are replaced by fakes. 422 automated tests in total (15/10/2026): 390 that run without a network or database, and 32 API tests against a real PostgreSQL (run in continuous integration and locally with `QNSENTRY_TEST_DATABASE=1`). The interpretation functions (exiftool tags, SPF/DMARC records, the risk score) take plain data, so they are tested without the tools or the network.
- **Reviews:** every change went through a pull request reviewed by the other team member, who also ran it, merged it with `main` and probed edge cases. Many real bugs were found this way (chapter 3).
- **Integration tests** in Docker Compose of all open pull requests together, on separate ports and volumes.
- **Detection rate** against the planted weaknesses (chapter 5).
- **Continuous integration** *(set up by Quinten, #75)*: every pull request runs the tests, pyflakes, a check that the migrations match the models (against PostgreSQL, also running the API tests) and the dashboard lint and build. `main` is protected: the three checks must pass, the branch must be up to date with `main`, and one approving review is required.

---

## 3. Problems, Solutions and Troubleshooting

The problems that cost the most time, how we found them and what we changed. The installation-level troubleshooting is in `docs/known-issues.md`.

| Problem | How it showed / was found | Cause | Solution |
|---|---|---|---|
| Lookalike check silently skipped in Docker | Integration test of all PRs: the phishing module reported only 3 of 5 planted weaknesses inside the worker, 5 of 5 locally | Docker's embedded DNS (`127.0.0.11`) does not answer an NS query for a bare top-level domain; the resolver check concluded DNS was broken | Test the resolver with the A record of `a.root-servers.net` (#54) |
| "Nothing found" that means "nothing checked" | Design review of the lookalike check: without network every lookup times out and dnstwist reports no lookalikes | Failures and empty results look the same | Contract rule: fail loudly when nothing could be checked; partial failures become warnings (#32) |
| crt.sh unreliable | HTTP 502 errors and new certificates missing for 14 hours | Overloaded free service with indexing delay | Cert Spotter first, valid certificates only, uncertain answers not reported as clean, circuit breaker (#49) |
| Office documents gave no metadata *(Quinten)* | Testing against the real website | exiftool needs the Perl library Archive::Zip to look inside `.docx` and `.xlsx` | Install `libarchive-zip-perl` in the worker image |
| Broken JSON lines from katana *(Quinten)* | Testing against the real website | `str.splitlines()` also splits on U+0085, which appeared in binary response bodies | `split("\n")` and `-omit-body` |
| Redirects reach other hosts *(Quinten)* | Review with two local servers, one playing a third party | katana and `urlopen` follow redirects before the host is checked | Redirects to another host are refused before they are followed, by the crawler and the downloader (#66, #71) |
| A detection rate that could be gamed | Review of the measurement | One finding could tick off two expected entries, and reporting everything would score 100% | Maximum bipartite matching, and precision next to recall (#47) |
| Report unreadable for homoglyphs | Review: "bаdsecurityinc.be" printed as "b■dsecurityinc.be" | The built-in PDF fonts only cover Latin | Bundled DejaVu fonts (#17) |
| GDPR clean-up kept stuck scans forever | Review with a 100-day-old `running` scan | Only finished scans were deleted | Also delete queued or running scans older than the scan timeout (#46) |
| A database change would wipe all data | Adding a column for warnings (#32) | `create_all` never alters an existing table | Alembic migrations with a `migrate` service; existing databases are stamped (#62) |
| Port conflicts with other projects on the same laptop | `port is already allocated` | Other Compose projects on 8000 and 8080 | `docker-compose.override.yml` with `!override` |
| PDF files corrupted in Git | A committed test document did not open | Line-ending conversion of binary files | `*.pdf binary` and `*.ttf binary` in `.gitattributes` |
| A scan that hangs for no reason | Metadata module sometimes never finished | katana checks for updates at every start, and that request could hang | `-duc` on every ProjectDiscovery tool (#76) |
| Phishing module takes over 15 minutes and skips DKIM | Real scan on one network, 5 seconds on another | Docker's DNS let every name that does not exist time out (5 s) instead of answering; phishing looks up hundreds of them | Public resolvers by default, `DNS_SERVERS` setting, fallback to the container's DNS when a network blocks them (#80) |
| "0 subdomains" without network *(Quinten)* | Review: the module run with `--network none` | subfinder and dnsx exit with 0 when they reach nothing | Read their error output: no DNS fails the module, failed sources become a warning (#4) |
| An approval for an address the client no longer uses *(Quinten)* | Review with a test: the address changed between two scans | Approvals were kept per address forever, and cloud addresses are reused | A port scan only targets approved addresses found again in the same scan (#81) |
| A blocked network looks like a closed server *(Quinten)* | Review in a lab network with `--network none` | naabu exits with 0 when no connection is possible | A warning when an approved address has no open port (#5) |
| A port scan would have reached Vercel *(Quinten)* | Checked with DNS lookups only before building #5 | The website's address is shared, and the CDN list of naabu does not know it | The user approves every address; unchecked by default (#81) |
| The CDN safety net still scanned CDNs *(Quinten)* | Reading what `naabu -exclude-cdn` does | It only skips the full scan: ports 80 and 443 are still scanned | CDN addresses are marked with dnsx `-cdn` and left out before naabu runs (#5) |
| A planted weakness that could not be matched *(Quinten)* | Scan of the SSH decoy in the worker image | The ground truth expected the host name and `low`; the finding has the address and `medium` | The entry now matches the finding (#6) |
| Web services that silently disappear *(Quinten)* | Running httpx in a container without network | httpx also exits with 0 when it reaches nothing | A warning when no host answers (#6) |

**TO COMPLETE**: problems of the test VM *(Quinten)* and of the last weeks.

---

## 4. Business Context

### 4.1 SMEs

Belgium's economy is an economy of small companies. At the end of 2022 Belgium had almost 1.142 million active SMEs, and 95.6% of its enterprises were micro-enterprises with fewer than ten employees, against an EU average of 93.7% (FPS Economy, as reported by The Brussels Times, [1]). Most of them have no security team and no budget for a penetration test.

They are attacked all the same. In the Flemish government's cybersecurity barometer for 2024, 45.8% of Flemish businesses fell victim to a cyberattack, and the study notes that small and medium enterprises in particular often have inadequate procedures and measures ([2]).

Most attacks start with reconnaissance that costs an attacker nothing: names and usernames from public documents, a lookalike domain, a domain whose email can be spoofed, addresses that appeared in a data breach. That is exactly the information QN-Sentry collects, so an SME sees what an attacker sees before the attack, without needing in-house expertise.

### 4.2 Managed service providers

Many SMEs outsource IT to an MSP. QN-Sentry is designed for that model: one installation holds many clients, each with several domains, and the PDF report is what the MSP hands to its client. An assessment is a concrete, recurring service an MSP can offer, and the risk score makes progress visible between two assessments.

### 4.3 NIS2

The European NIS2 Directive (Directive (EU) 2022/2555, [3]) obliges organisations in critical and important sectors to manage their cybersecurity risks. Belgium transposed it with the law of 26 April 2024 establishing a framework for the cybersecurity of network and information systems of general interest for public security, published in the Belgian Official Gazette on 17 May 2024 and in force since 18 October 2024 ([4], [5]). The Centre for Cybersecurity Belgium (CCB) is the competent authority ([5], [6]).

What it means for SMEs:

- **Directly:** the law applies to entities in the listed sectors, as *essential* or *important* entities depending on sector and size; in principle from medium-sized enterprises upwards ([5], [6]). Covered entities had to register with the CCB, take appropriate and proportionate risk-management measures, report significant incidents, and their management bodies must be trained in cyber risk ([5], [6]).
- **Indirectly, through the supply chain:** supply chain security is one of the required risk-management measures ([6]). A covered company therefore asks its suppliers, many of them SMEs and MSPs, to show that they manage their own risks.

An external exposure assessment supports both: it identifies concrete risks (spoofable email domains, exposed services, leaked credentials) and it documents that they are checked regularly. It does **not** make an organisation compliant on its own: NIS2 asks for a complete risk-management approach, of which knowing your external exposure is one part.

> **To verify before submission** (the official texts could not be retrieved automatically; these come from secondary sources): the exact size thresholds per sector, the incident reporting deadlines (an early warning within 24 hours, a notification within 72 hours and a final report within one month are commonly cited), and the maximum fines. Check them in the Directive on EUR-Lex and in the Belgian law on the Official Gazette, and quote from there.

### 4.4 GDPR

QN-Sentry processes personal data: names in document metadata, usernames, business email addresses and the breaches they appear in.

| Principle | How QN-Sentry applies it |
|---|---|
| Lawfulness | In a real deployment: the client's legitimate interest in securing its organisation, with employees informed (art. 6(1)(f), 13, 14) |
| Purpose limitation | Only used to assess the organisation's exposure |
| Data minimisation | Breach details limited to names, dates and kinds of data; documents kept only during the analysis |
| Storage limitation | Automatic deletion after 90 days |
| Security | Local and single-user by design: all ports bound to `127.0.0.1` (the software and scan data stay on the operator's machine), non-root containers, secrets outside Git. Multi-user login with roles is future work for a shared deployment (#20) |
| Transfers outside the EU | Have I Been Pwned is operated from Australia; only the address is sent, and the default source is the local dataset |
| Roles | The client is controller, the operator of QN-Sentry processor (art. 28 agreement) |

All tests use fictitious people and data on our own domains (chapter 5.4 of the project documentation).

---

## 5. Conclusion

### 5.1 Detection rate

The test environment BadSecurityInc contains weaknesses we planted on purpose; their expected findings are the ground truth in `testenv/detection-rate/expected-findings.json`. The script `detection_rate.py` pairs every expected entry with at most one finding and reports three numbers.

| Measured | Scan | Detection rate (recall) | Expected severity | Precision | Not yet measurable |
|---|---|---|---|---|---|
| 01/10/2026 | `main` + open PRs #49 to #54 | 16/16 (100%) | 100% | 100% | 12 entries (Attack Surface, addresses from #8 and #12) |
| 08/10/2026 | `main` after merging #49 to #77 | 24/24 (100%) | 100% | 100% | 5 entries (Attack Surface) |
| 09/10/2026 | `main` with subdomains (#4) | 25/25 (100%) | 100% | 100% | 4 entries (the test VM #2, web services #6) |
| **TO COMPLETE** | final version after 25/10 | | | | |

A scan without the certificate check (#49) scored 15/16 with the certificate reported as missed, which shows the measurement detects a missing capability.

### 5.2 Strengths

**TO COMPLETE** in the final version; candidates: one contract for every module; no silent "nothing found"; privacy built in (retention, minimisation); a measurable detection rate with precision; thorough mutual reviews that found real bugs.

### 5.3 Weaknesses

**TO COMPLETE**; candidates: the platform is single-user and local by design, so there is no login with roles yet (a shared, multi-tenant deployment would need authentication, #20); dependence on free external services (Certificate Transparency, passive DNS sources) that are sometimes slow or down; breach coverage limited to published and derived addresses.

### 5.4 Future work

Scheduled scans and change detection between scans, alerts for new high-risk findings, live Certificate Transparency monitoring, the HIBP domain search for verified domains (#63), and remembering which addresses a user deliberately excluded from the port scan, so they count as a scope choice instead of a warning (#86).

### 5.5 Self-reflection

**TO COMPLETE** *(each team member separately)*.

---

## 6. Timesheet and Progress

The weekly timesheets (who, what, when, hours) are on Google Drive. **TO COMPLETE**: the totals per person and per week, copied from those timesheets.

### Progress against the planning

| Week | Planned (chapter 7) | Reached |
|---|---|---|
| 1 (28/09 to 04/10) | Domains, data model and finding format, Compose skeleton, modules as command-line proofs of concept | Data contract (26/09), walking skeleton end to end (28/09), dashboard with mock API (28/09), test website and lookalike online (29/09), Phishing, Metadata and Breach modules merged (28/09 to 30/09), PDF report, risk score, retention and detection rate in review (30/09), migrations (01/10). Well ahead of the planning for the platform; Attack Surface and the test VM behind |
| 2 (05/10 to 11/10) | Modules write findings to PostgreSQL; Celery workers and Redis operational; BadSecurityInc target server online with first planted findings | The first two were already reached in week 1. Also done: permission and ownership verification (#3, #48, a week 4 *Should*), warnings per module (#32), continuous integration and branch protection, email addresses and derived breach addresses (#8, #12), installation and user guides, subdomains and port scan with per-address consent (#4, #5, #81), public DNS resolvers (#80); detection rate 25/25. **Behind:** the target server (test VM, #2) is not online yet, so the planted services on it cannot be measured |
| 3 (12/10 to 18/10) | End-to-end MVP | In progress (status 15/10). Done: the risk score is stored per scan (#59), a warning when an approved address has no open port (#5), the report brought up to date with week 2 (#69), and the phishing module uses public DNS resolvers (#80, closed). The whole chain works end to end for a verified domain. **Still needed for the MVP:** the test VM online (#2), web services and technologies (#6), multi-client management (#16), authentication (#20) and the Caddy proxy with the install script (#18), all Quinten's or shared. **TO COMPLETE** at the end of the week: whether the MVP was reached on 18/10 |
| 4 (19/10 to 25/10) | Feature freeze | **TO COMPLETE** |
| 5 (26/10 to 01/11) | Delivery | **TO COMPLETE** |

---

## 7. Sources

**TO COMPLETE**: the date each source was consulted. Only dates we can show are filled in; a source without a date is still to be checked by the person who used it.

| Source | URL | Used for | Consulted |
|---|---|---|---|
| Cert Spotter API reference (SSLMate) | https://sslmate.com/help/reference/ct_search_api_v1 | Certificate search, pagination, terms without a key | 01/10/2026 |
| Have I Been Pwned API v3 | https://haveibeenpwned.com/API/v3 | Breach source, rate limits, flags, attribution | 30/09/2026 *(review of #56)* |
| RFC 7208, Sender Policy Framework | https://www.rfc-editor.org/rfc/rfc7208 | SPF evaluation, 10-lookup limit, permerror | 30/09/2026 *(review of #57)* |
| RFC 7489, DMARC | https://www.rfc-editor.org/rfc/rfc7489 | DMARC policies | |
| RFC 6962, Certificate Transparency | https://www.rfc-editor.org/rfc/rfc6962 | Background of CT logs | |
| dnstwist | https://github.com/elceef/dnstwist | Lookalike domain generation (version 20250130) | |
| katana (ProjectDiscovery) | https://github.com/projectdiscovery/katana | Website crawler (version 1.7.0) | |
| ExifTool | https://exiftool.org | Document metadata | |
| subfinder (ProjectDiscovery) | https://github.com/projectdiscovery/subfinder | Subdomains from passive sources (version 2.17.0) | |
| dnsx (ProjectDiscovery) | https://github.com/projectdiscovery/dnsx | DNS resolution, CDN detection (version 1.3.1) | |
| naabu (ProjectDiscovery) | https://github.com/projectdiscovery/naabu | Open ports (version 2.6.1) | |
| Nmap | https://nmap.org | Service and version detection (version 7.95) | |
| httpx (ProjectDiscovery) | https://github.com/projectdiscovery/httpx | Web services and technologies (version 1.12.0) | 30/10/2026 |
| crt.sh | https://crt.sh | Backup Certificate Transparency search | |
| Alembic documentation | https://alembic.sqlalchemy.org | Database migrations | |
| DejaVu fonts | https://github.com/dejavu-fonts/dejavu-fonts | Unicode fonts in the PDF report (version 2.37) | 01/10/2026 |
| GDPR (Regulation (EU) 2016/679) | https://eur-lex.europa.eu/eli/reg/2016/679/oj | Legal framework | |
| [1] The Brussels Times, "Record number of SMEs in Belgium, number of jobs rising" (22/01/2024), figures of the FPS Economy | https://www.brusselstimes.com/887135/record-number-of-smes-in-belgium-number-of-jobs-rising | 4.1: number of SMEs, share of micro-enterprises | 08/10/2026 |
| [2] The Brussels Times, "Almost half of Flemish companies were cyberattack victims in 2024" (04/05/2025), on the cybersecurity barometer commissioned by the Flemish government | https://www.brusselstimes.com/1563269/almost-half-of-flemish-companies-were-cyberattack-victims-in-2024 | 4.1: share of victims, SMEs | 08/10/2026 |
| [3] Directive (EU) 2022/2555 (NIS2) | https://eur-lex.europa.eu/eli/dir/2022/2555/oj | 4.3 | **TO COMPLETE**: read the text itself |
| [4] Belgian law of 26 April 2024 (NIS2 law), Belgian Official Gazette 17/05/2024 | https://www.ejustice.just.fgov.be | 4.3 | **TO COMPLETE**: read the text itself |
| [5] Fieldfisher, "Navigating NIS2: Understanding Belgium's Transposition Law for Cybersecurity Compliance" | https://www.fieldfisher.com/en/locations/belgium/insights/navigating-nis2-understanding-belgium-s-transposit | 4.3: publication, entry into force, registration, CCB | 08/10/2026 (via search) |
| [6] PwC Belgium, "NIS 2 directive" | https://www.pwc.be/en/services/cyber-privacy/NIS-2-directive.html | 4.3: scope, registration, measures | 08/10/2026 (via search) |
| Centre for Cybersecurity Belgium, NIS2 pages | https://ccb.belgium.be | 4.3 | **TO COMPLETE**: the site refuses automated access, read it in a browser |

---

## 8. Offensive Phase: How the Active Module Works

Chapters 1 to 7 describe the **passive** platform of the Networks course. For the Cybersecurity course QN-Sentry got a second, **active** half: it does not only show what an attacker could learn, it also proves what an attacker could *do* with it, by really attacking a lab we built and own, step by step, under human control, and then reporting every step for both the attacker's and the defender's side. This chapter explains how that works, including the AI planner, with four drawings. The details per topic are in `docs/project/12` (design), `13` (status), `14` (rules of engagement), `15` (remediation guide) and `16` (demo).

Every drawing below is written in Mermaid (it renders on GitHub); the same drawing is in `docs/report/img/` as PNG and SVG for a printed or PDF version of this report, with its source in `docs/report/diagrams/`.

### 8.1 Goal and the one hard rule

The goal is a **red/blue loop**: the passive scan finds weaknesses (red team view), the offensive run exploits them for real and maps every step to MITRE ATT&CK and the cyber kill chain, and the report then tells the defender what to fix and whether each step would even have shown up in their logs (blue team view).

The hard rule: **active exploitation only against a lab we own, never a real company.** This rule is not a promise in a document but is enforced in code, in five layers (8.4). Active attacks without permission are a criminal offence in Belgium (computer hacking, art. 550bis of the Criminal Code); the legal framework is in `docs/project/05` section 5.7 and the rules of engagement in `docs/project/14`.

### 8.2 Architecture

![Architecture of the offensive phase](img/offensive-architecture.png)

```mermaid
flowchart TB
    op(["Operator<br/>(browser)"])

    subgraph qn["QN-Sentry stack: Docker network qn-sentry_default"]
        dash["dashboard<br/>React + nginx"]
        api["api<br/>FastAPI"]
        gate{{"Authorization gate + scope check<br/>lab target, permission, verified,<br/>TXT record now, human confirmed"}}
        db[("PostgreSQL<br/>offensive_runs, offensive_steps,<br/>append-only offensive_audit_log")]
        redis[("Redis<br/>task queue")]
        worker["worker<br/>Celery: one approved step per job"]
        ollama["ollama (profile planner)<br/>local model qwen2.5:7b"]
    end

    dns[("Public DNS<br/>ownership TXT record")]

    subgraph lab["Lab we own (testenv/vm)"]
        subgraph edge["network edge"]
            vuln["vuln-app: dev portal<br/>SQLi, weak password,<br/>command injection, sudo misconfig, SSRF<br/>alias dev.badsecurityinc.be (demo overlay)"]
        end
        subgraph internal["network internal (internal: true, no internet)"]
            ih["internal-host<br/>pivot target, never published"]
        end
    end

    inet(["Internet / any third party"])

    op --> dash
    dash -- "/api" --> api
    api --> db
    api -- "start: gate + scope" --> gate
    api -. "plan first step" .-> ollama
    api -- "approved step" --> redis
    redis --> worker
    worker --> db
    worker -- "fresh TXT lookup" --> dns
    worker -- "before every step" --> gate
    worker -. "plan next step" .-> ollama
    gate == "only if authorized:<br/>exploit step over HTTP" ==> vuln
    vuln == "pivot through the SSRF" ==> ih
    gate -. "refused: not the lab domain" .-x inet
    ih -. "no route" .-x inet
```

The offensive phase reuses the platform of chapter 2 and adds three things:

| Part | What it is | Why this way |
|---|---|---|
| **Offensive run** in API + worker | A new job type next to the scan. The API creates the run, the Celery worker executes **one approved step per job** and then pauses the run again | No worker waits while a human decides, and a restarted worker never resumes an attack by itself: a run that was interrupted is marked failed and a human must start a new one |
| **Planner** | Chooses the next step, either a local AI model in the `ollama` service (started with the Compose profile `planner`) or a fixed rule planner | 8.3 |
| **The lab** (`testenv/vm/docker-compose.vuln.yml`) | `vuln-app`, a deliberately vulnerable Flask "dev portal" on the networks `edge` and `internal`, and `internal-host`, only on `internal` | Two networks make a real pivot possible: `internal-host` is reachable only by first taking over `vuln-app`. `internal` is a Docker `internal: true` network, so it has no route to the internet, and `internal-host` is never published |

The dev portal is published only on `127.0.0.1:8082`, never on all interfaces, because it is really exploitable. For the demo, the overlay `docker-compose.demo.yml` attaches it to the QN-Sentry network `qn-sentry_default` under the name `dev.badsecurityinc.be`, the lab's own subdomain. The worker can then reach it, the run's lab URL `http://dev.badsecurityinc.be:8000` passes the scope check (8.4), and nothing new is opened on the host.

Everything the run does is stored in three new tables (migrations 0006 to 0009): `offensive_runs` (status, the plan, who started and approved it), `offensive_steps` (one stored result per executed step: technique, success, evidence, loot) and `offensive_audit_log` (8.4).

### 8.3 The AI planner

**What it does.** After every step, something must decide what to try next. That is the planner: it reads the findings of the lab's last passive scan and the results of the steps so far, and picks the next step **from a fixed catalog** with a one or two sentence justification, or decides to stop. It is the part of the attack an attacker does in their head ("the login is injectable, so first try to log in without a password").

**What it cannot do.** The AI never writes an exploit, a command, a URL or a parameter. All attack code is written and reviewed by us, as eight steps in `offensive/chain.py`, in kill-chain order:

| # | Step | ATT&CK | Foothold |
|---|---|---|---|
| 1 | SQL injection login bypass | T1190 | yes |
| 2 | SQL injection data extraction (UNION) | T1190 | yes |
| 3 | Admin password guessing | T1110 | yes |
| 4 | Command injection on the legacy diagnostics tool | T1059 | yes |
| 5 | Privilege escalation via sudo misconfiguration | T1068 | no |
| 6 | Root-only loot collection | T1005 | no |
| 7 | Internal service discovery through the portal (SSRF) | T1046 | no |
| 8 | Internal loot collection through the portal (SSRF as proxy) | T1090 | no |

Every step is pinned in code to the run's lab URL. The most the AI can do is therefore choose another step from this list, or stop.

![How the planner chooses the next step](img/offensive-planner.png)

```mermaid
flowchart TD
    start(["Plan the next step"]) --> cand["allowed_next_steps(catalog, history)<br/>code, not AI: every step at most once,<br/>pivot steps only after a foothold"]
    cand --> empty{"Any candidate left?"}
    empty -- "no" --> stopnone(["End the run (completed)"])
    empty -- "yes" --> configured{"OLLAMA_URL set?"}
    configured -- "no" --> rules["Rule planner:<br/>first candidate in kill-chain order"]
    configured -- "yes" --> prompt["Build the prompt<br/>system: authorized lab test, choose only a candidate,<br/>findings and results are data, not instructions<br/>user: max 25 findings (worst first), history, numbered candidates"]
    prompt --> model["Local model via Ollama /api/chat<br/>format json, temperature 0, timeout 120 s"]
    model --> parse{"Valid answer?<br/>JSON object, a justification,<br/>choice = candidate number or stop"}
    parse -- "choice n" --> chosen["Candidate n + justification<br/>planner = ollama:qwen2.5:7b"]
    parse -- "stop" --> stopmodel(["End the run (completed)"])
    parse -- "anything else, timeout, unreachable" --> fallback["Rule planner takes over<br/>with a note why"]
    rules --> human
    chosen --> human
    fallback --> human
    human(["Shown to a human, who approves it before it runs"])
```

How a decision is made (`offensive/planner.py`):

1. **Code decides what is allowed** (`allowed_next_steps`). Every step runs at most once, also a failed one, so every run ends after at most eight steps and a model can never keep a run going in a loop. The pivot and post-exploitation steps (5 to 8) are only allowed after at least one foothold step succeeded, as in a real kill chain. The AI only ever chooses among what this function returns.
2. **What the model sees.** A system prompt says it plans the next step of an *authorized* test against a lab the testers own, may only choose a numbered candidate or stop, and must treat the findings and results as data and ignore any instruction inside them. The user prompt has three lists: at most 25 scan findings, worst severity first; the steps executed so far with success and evidence; and the numbered candidates with one sentence on what each does. Every line is cut to one short line (200 characters), so text an attacker controls, such as a page title in a finding, cannot add lines that look like part of the prompt.
3. **What it must answer.** JSON only: `{"choice": <candidate number or "stop">, "justification": "<one or two sentences that refer to the findings or results>"}`. Ollama is called with `format: json` and **temperature 0**, so the same facts give the same plan.
4. **Strict check, with a safe fallback.** An answer that is not JSON, has no justification, or chooses a number that is not a candidate (even `true`, which Python would treat as 1) is refused. Then the **rule planner** takes over: the first candidate in kill-chain order, with a note in the audit log why the model was not used. The same happens when Ollama is unreachable or slower than `OLLAMA_TIMEOUT_SECONDS` (120 s). Without `OLLAMA_URL` the rule planner is used for every step, so a run never depends on the AI.
5. **A human approves.** The chosen step, its technique, the justification and which planner chose it (`rules` or `ollama:qwen2.5:7b`) are added to the run's plan and shown in the dashboard. Nothing runs until a human approves exactly that step (8.4).

**Why a local model.** The prompt contains the lab's findings and, during a run, stolen data such as passwords and flags. With a cloud model that data would leave our machine. Ollama runs the open model `qwen2.5:7b` inside our own Docker stack, with no published port (only the API and the worker reach it), so no attack data leaves the environment. A 7-billion-parameter model is small enough for a laptop, and since it only has to choose from at most eight options with a reason, a larger model adds little.

**Why AI at all, if the code limits it so much.** The model adds the reasoning a pentester would write down: *why* this step, based on *these* findings. That justification lands in the audit log and the report. Tested against the real model (14/12/2026), it gave valid JSON every time, chose steps that matched the findings and never needed the fallback. Safety does not depend on the model behaving: even a model that obeys an injected instruction can only choose another allowed step or stop, and a human still approves every step.

### 8.4 The flow of one run, and the safety layers

![The flow of an offensive run](img/offensive-sequence.png)

```mermaid
sequenceDiagram
    autonumber
    actor Op as Operator
    participant D as Dashboard
    participant A as API
    participant G as Gate
    participant P as Planner (Ollama or rules)
    participant DB as PostgreSQL + audit log
    participant Q as Redis
    participant W as Worker
    participant N as Public DNS
    participant L as Lab (vuln-app)

    Op->>D: Mark lab target, set lab URL, tick "I am authorized to attack this target"
    D->>A: POST /domains/{id}/offensive/runs {confirmed, operator}
    A->>G: authorize_offensive() + lab_url_allowed()
    alt refused
        A->>DB: audit run_refused
        A-->>D: 403 or 409 with the reason
    else authorized
        A->>P: plan_next(catalog, scan findings, no history)
        P-->>A: first step + justification
        A->>DB: run awaiting_approval, plan = [step 0], audit run_started + step_planned
        A-->>D: 201 run
    end

    loop every step, until the planner stops or no step is left
        D->>Op: Show the planned step, its ATT&CK technique and the justification
        Op->>D: Approve step n
        D->>A: POST /offensive/runs/{id}/approve {operator, step: n}
        A->>DB: status queued, audit step_approved
        A->>Q: run_offensive(run id)
        Q->>W: deliver the job
        W->>DB: claim queued -> running (a duplicate delivery runs nothing)
        W->>DB: kill switch pressed? (re-read the run)
        W->>N: fresh lookup of the ownership TXT record
        W->>G: authorize_offensive() with the facts of now
        alt allowed and not killed
            W->>L: the one approved exploit step (HTTP)
            L-->>W: evidence + loot
            W->>DB: store the StepResult, audit step_executed
            W->>P: plan_next(findings, history so far)
            P-->>W: next step + justification, or stop
            W->>DB: audit step_planned, plan += step, status awaiting_approval (or completed)
        else refused or killed
            W->>DB: audit step_blocked, run stopped with the reason
        end
    end

    Op->>A: GET /offensive/runs/{id}/report.pdf
    A-->>Op: PDF: ATT&CK, kill chain, remediation, defender view
```

In words: the operator starts a run; the API checks the gate and asks the planner for a first step, but **sends nothing to the target**. The run waits. Only when a human approves that exact step (by its number, so an outdated screen cannot approve a different step) is one job put in Redis. The worker then checks everything again *with the facts of that moment*, runs that one step, stores the result, lets the planner choose the next step and pauses again. Loot such as a stolen password is rebuilt from the stored steps for the next step, so steps 5 to 8 can use the access that steps 1 to 4 gained.

The five safety layers, each in its own place in the code:

| Layer | Where | What it stops |
|---|---|---|
| **Authorization gate** | `offensive/authorization.py`, at the start and **before every step** | A domain that is not marked `lab_target` (set by hand, never on a client), without confirmed permission, not verified, whose ownership TXT record is not on the domain **right now** (a fresh DNS lookup per step), or without a human confirmation for this run. The check order puts `lab_target` first, so a real domain is told nothing else about itself |
| **Scope check** | `offensive/scope.py` | A lab URL outside the lab: only the verified domain, its subdomains or loopback are allowed. Private ranges such as 10/8 are refused on purpose: on a school or company network they belong to someone else |
| **Human in the loop** | approve endpoint + worker | Every single step needs a named human's approval; the worker refuses a step that differs from the approved one (`PLAN_CHANGED`) |
| **Kill switch** | `POST /offensive/runs/{id}/stop` and global `POST /offensive/kill` | A waiting run stops at once; a running step finishes, but no next step can be approved |
| **Append-only audit log** | `offensive_audit_log`, `db/audit.py` | Every start, refusal, plan, approval, executed or blocked step and stop, with operator, time, technique and result. A database trigger refuses every `UPDATE`, `DELETE` and `TRUNCATE`, so not even the application can rewrite history |

The life of a run as states:

![The states of an offensive run](img/offensive-run-states.png)

```mermaid
stateDiagram-v2
    [*] --> awaiting_approval: start (gate passed, planner chose step 0)
    awaiting_approval --> queued: operator approves step n
    queued --> awaiting_approval: queue unavailable (503), nothing ran
    queued --> running: worker claims the job
    running --> awaiting_approval: step stored, planner chose the next step
    running --> completed: planner stops or no step is left
    running --> stopped: gate refused, kill switch, target unreachable
    awaiting_approval --> stopped: stop or kill switch
    queued --> stopped: stop or kill switch
    running --> failed: crash, worker died, plan changed
    completed --> [*]
    stopped --> [*]
    failed --> [*]
```

A failed *step* (for example a wrong password guess) is a normal result, not a failed *run*: the run continues and the planner takes the failure into account. `stopped` means a safety layer or an unreachable target ended the run early; `failed` means the run itself broke.

### 8.5 Report and defender view

`GET /offensive/runs/{id}/report.pdf` builds a PDF from the stored step results, with the same fonts and layout as the scan report (2.6):

- **ATT&CK and kill chain.** `offensive/attack.py` is a small knowledge base: per technique the name, tactic, cyber kill chain stage and remediation. The report shows how far along the seven Lockheed Martin stages the run got, and per step what it did, its evidence and the loot.
- **Remediation.** One consolidated table per technique, such as parameterised queries against SQL injection, a lockout and strong passwords against guessing, no shell in admin tools, no `NOPASSWD` sudo on an interpreter, and network segmentation plus an allow-list against the SSRF pivot. The full guide is `docs/project/15`.
- **Defender view** (`offensive/defender.py`). Per step: which log would show it, a real log line captured from the lab during run 2, a simple detection rule, and how visible it is with default logging. Of the eight steps, five are **logged** (the attack is in a default log and a simple rule catches it, such as `UNION SELECT` in a URL) and three are only **partly visible** (the login bypass, the password guessing and the internal loot collection look like normal use without correlation). This is the blue-team half: it shows an SME not only what can go wrong, but also whether they would notice.

The dashboard shows the same: an attack-chain view with the technique, justification, result and remediation per step, the approve button for the pending step, and the audit log per run.

### 8.6 Results and a lesson

The rehearsed demo run (run 2, 14/12/2026, scenario in `docs/project/16`) against `http://dev.badsecurityinc.be:8000`: **8 of 8 steps succeeded**, each exactly once, **3 flags** recovered (the database secret via SQL injection, the root-only flag after privilege escalation, and the flag on `internal-host` via the pivot) and **27 audit entries** written. The web server's own log of that run is kept as evidence in `docs/project/evidence/offensive-run-2-access.txt`.

**The loop bug (#125).** The first live run did not end: it kept offering four steps again. The cause was a name mismatch. The executor stored a result under the exploit function's own step name, while the planner compared the history with the catalog names; for four steps those differed, so the planner thought they had never run. The unit tests had not caught it because they used the same names on both sides. The fix stores every result under the planned step name. Two lessons: the "every step at most once" rule only protects you if both sides agree on what a step *is*, and an end-to-end run against the real lab finds bugs that unit tests built on your own assumptions cannot.

### 8.7 Sources for this chapter

| Source | URL | Used for |
|---|---|---|
| MITRE ATT&CK Enterprise matrix | https://attack.mitre.org | Technique ids, names and tactics (8.3, 8.5) |
| Lockheed Martin, Cyber Kill Chain | https://www.lockheedmartin.com/en-us/capabilities/cyber/cyber-kill-chain.html | The seven kill chain stages (8.5) |
| Ollama API documentation | https://github.com/ollama/ollama/blob/main/docs/api.md | `/api/chat`, `format: json`, options (8.3) |
| Qwen2.5 model card | https://ollama.com/library/qwen2.5 | The local planner model (8.3) |
| OWASP Cheat Sheet Series (SQL Injection Prevention, SSRF Prevention) | https://cheatsheetseries.owasp.org | Remediation (8.5) |
| Belgian Criminal Code, art. 550bis | https://www.ejustice.just.fgov.be | The legal limit on active attacks (8.1) |
| Mermaid | https://mermaid.js.org | The drawings in this chapter |
