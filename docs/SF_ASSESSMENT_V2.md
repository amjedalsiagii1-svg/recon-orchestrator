# SF Assessment Engine V2 — Workflow and Evidence Contract

**Status:** architecture contract and implementation baseline  
**Branch:** sf-rebuild  
**Primary rule:** no result is reported as a finding unless the collected evidence supports that conclusion.

## Why the previous eight-step version is being replaced

The previous workflow was organized around local snapshots and cached neighbor entries. That is useful for diagnostics, but it is not a complete network assessment. The original Recon Orchestrator had a more useful assessment sequence—network classification, discovery, target selection, service identification, vulnerability review, and reporting—but it mixed good collection ideas with weak risk heuristics and intrusive legacy checks.

SF V2 keeps the assessment sequence while replacing the unsafe or weak parts:

- A port number alone never determines a vulnerability or severity.
- An IP-range guess never becomes a gateway, vendor, or device fact.
- A discovered banner or product string is evidence, not proof that a CVE applies.
- A successful command means the process completed, not that the target is secure.
- A missing response means “not observed by this method,” not “device absent.”
- Generic playbooks and CVE catalogues are not presented as findings for a session.
- No credential guessing, password spraying, brute force, exploit execution, denial-of-service tests, stealth profiles, or unrestricted script engines are part of the SF V2 workflow.

## The eight assessment stages

### 1. Analyse the network environment

Collect and reconcile local facts:

- Every interface, operational state, MAC address, IPv4/IPv6 address and actual prefix length.
- Main routing table, default route, next-hop gateway and selected interface.
- DNS resolver configuration and the source of each resolver value.
- Link type where the operating system exposes it (Ethernet, Wi-Fi, USB tether, mobile, VPN, loopback or unknown).
- Optional connectivity/captive-portal checks, clearly marked as external observations and not used to infer ownership.
- Classification reasons, conflicting signals and confidence methodology.

Rules: never derive a gateway by replacing the final octet with .1; never infer router make from a familiar subnet; never call a network safe merely because it is private. Facts, inferences and user-provided labels are separate fields.

### 2. Define scope and assessment policy

Before any network discovery or target check:

- Record the owner/authorisation assertion, operator, time and scope.
- Accept literal IP/CIDR values only; no DNS resolution or hostname expansion.
- Bound host counts, protocols, ports, concurrency, request rate, timeouts and scan duration.
- Select the impact profile and explain its limitations.
- Reject overlapping/conflicting or out-of-policy targets.
- Re-authorise each target immediately before execution.

The user assertion is an audit record, not independent proof of legal authority. IPv6 link-local targets require an explicit interface zone and are not included in active target checks unless the implementation can bind them unambiguously.

### 3. Discover assets

Combine observations from separately identified methods:

- Existing ARP/NDP cache (passive; may be stale or incomplete).
- Bounded host discovery inside the approved CIDR only.
- Optional service announcements (mDNS/SSDP) only on the selected authorized interface and with explicit opt-in.
- Preserve source, interface, timestamp, state, confidence and coverage for every observation.

Deduplicate carefully. A missing response is not a negative inventory fact. Do not broadcast or multicast on all interfaces and then filter results afterwards; the scope and interface must constrain packet transmission itself.

### 4. Select targets and profile assets

Create an asset record for every selected target:

- IP, MAC, hostname, OUI/vendor and gateway relationship, with independent provenance for each.
- Device-type classification with reasons and confidence, not a single unqualified guess.
- Selected assessment target(s), inclusion/exclusion reason, scope decision and selected policy.
- Recommended next checks derived from observed asset characteristics, not static unsafe suggestions.

### 5. Identify ports and services

Use named, bounded profiles. The initial supported active profile family is intentionally conservative:

- TCP connect checks, not stealth/SYN.
- A limited common-port set, with a documented cap.
- Light service identification only; no NSE script execution.
- Explicit timeout, retry and rate limits.
- One target at a time, or a small capped queue.
- XML/structured output preserved for parsing and report provenance.

UDP, exhaustive port sweeps, intrusive scripts and broad multi-host scans remain disabled until there is a separately reviewed need, safety policy and test plan.

### 6. Verify services and correlate vulnerabilities

Checks are selected from the actual service evidence. The currently implemented bounded checks are HTTP/HTTPS HEAD, SSH identification Banner only, FTP/SMTP initial greeting only, and one DNS A query over TCP. Each check is user-triggered, tied to an exact previously observed open TCP service from an authorized scan, and bound to the route-selected source IP. These are metadata observations only: no credentials, protocol commands, message submission, redirects, content downloads or exploit attempts are sent.

For vulnerability correlation:

- Preserve CPE 2.3 names returned in the authorized Nmap service record. Only a complete CPE with a concrete part, vendor, product and version is eligible for a direct NVD query.
- Query NVD's CVE API 2.0 by the exact `cpeName`; do not search by port or approximate product substring. The query sends the CPE value only, not target IPs, hostnames, session IDs or command output.
- Enrich candidate CVE IDs with the CISA Known Exploited Vulnerabilities (KEV) catalogue. KEV status is a separate threat-priority indicator, not proof that the observed service is affected.
- Keep the NVD timestamp, CISA catalogue version/date, CPE, CVSS vector/score, references, version bounds and configuration logic (AND/OR) with every candidate.
- The current implementation labels all API results **CPE candidates requiring configuration review**. It does not automatically flatten AND/OR logic, infer distro backports, or claim that a banner proves the installed package version.
- Distinguish candidate, supported, not applicable and unknown. In this version only candidate/unknown are generated automatically; a reviewer must validate package/build/configuration conditions before any item is upgraded to a finding.
- CVSS is a severity model; KEV is an exploited-in-the-wild catalogue indicator. Neither proves that a specific observed service is affected.
- A CVE becomes a finding only when observed product/version/configuration evidence supports applicability.

Official reference interfaces: [NVD CVE API 2.0](https://nvd.nist.gov/developers/vulnerabilities) and [CISA KEV catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

No exploit validation or credential attack is used to increase confidence.

### 7. Validate, prioritise and remediate

Every finding must include:

1. What was observed and on which asset/service.
2. Exact evidence and the collection method.
3. Why the evidence supports the finding, plus confidence and limitations.
4. Severity and its source (CVSS vector/version, environmental context, threat indicators).
5. False-positive checks and a safe confirmation procedure.
6. A remediation action with prerequisites, operational impact and rollback considerations.
7. A post-remediation verification check and its expected successful result.

A command's execution status is separate from the assessment status. “Nmap exited 0” is not “no vulnerabilities”; “HTTP returned 403” is not “secure”; “timeout” is an incomplete observation.

### 8. Report and quality assurance

Generate exactly one standalone HTML report for the session. The report contains:

- Executive summary with findings grouped by confirmation state.
- Network profile with observed facts, inferred properties, reasons and conflicts.
- Authorised scope and policy/impact limits.
- Asset inventory with provenance and discovery coverage.
- Selected target(s), services and product/version evidence.
- A chronological execution ledger for every executed/skipped/blocked check.
- Finding cards tied to their evidence and service records.
- Per-finding validation, remediation and post-remediation verification.
- Failed, timed-out, blocked and skipped checks with recovery/next-step guidance.
- Coverage limitations, source timestamps, report generation time and integrity hashes.
- A quality checklist that detects missing source, missing output, unresolved execution, stale data, unsupported CVE matches and findings with no linked evidence.

The report must not include a generic CVE list as if it were discovered in this session. Reference data, if shown, is in a clearly separate appendix and is never counted as a finding.

## Execution ledger contract

Every command/check is a record in the session database. Required fields:

- Session ID, phase ID, check ID and human-readable title.
- Target and scope decision when the check is network-related.
- Exact argument vector (not a shell string), executable identity and profile.
- Start/end timestamps, timeout, duration and return code.
- Status: running, success, failed, timeout, blocked or skipped.
- Redacted stdout/stderr, output hash, expected-result description.
- Explanation of the observed output and a concrete next step.
- Check metadata: method, rate/port caps, source, limitations and tool version where available.

The record is created before process execution and finalised after execution. A running record left by a crash is reported as interrupted—not success. Shell execution, arbitrary user command text and command concatenation are prohibited.

## Report interpretation model

| Layer | Examples | Meaning |
|---|---|---|
| Execution | success / failed / timeout | Did the command complete as requested? |
| Observation | open / closed / filtered / unknown | What did this collection method observe? |
| Applicability | supported / candidate / not applicable / unknown | Does advisory evidence match the observed product/version? |
| Finding | confirmed / likely / unverified / informational | How strongly does the evidence support the security claim? |
| Remediation | pending / applied / verified / failed verification | What happened after the proposed fix? |

Do not collapse these layers into one green/red result.

## Implementation status in this branch

Implemented and covered by the current workflow/tests:

- Scope-first eight-stage desktop UI with explicit target selection.
- SQLite command-run ledger with pre-execution and finalisation records.
- Fixed allowlist for local interface, route, neighbor and listener reads.
- Bounded Nmap host discovery and TCP connect/service-identification profiles gated by authorization and private/local scope.
- Kernel route resolution before active scans; Nmap is bound to the selected egress interface and curl to the chosen local source address.
- Output redaction, output size limits, timeouts, status classification, structured output interpretation and next-step guidance.
- HTTP/HTTPS HEAD, SSH Banner-only, FTP/SMTP greeting-only and single DNS-over-TCP metadata checks, all tied to the exact observed authorized service and route-selected source address.
- Evidence-driven service-specific playbooks for HTTP/HTTPS, SSH, FTP, SMTP and DNS. They include prerequisites, expected success output, failure signatures/recovery and success/failure next steps. Proposed commands remain separate from commands actually executed.
- Nmap CPE 2.3 capture and persistence in the service inventory, including migration of earlier SQLite databases.
- User-triggered exact-CPE lookup through NVD CVE API 2.0 and local caching of the NVD response.
- Local CISA KEV snapshot caching and enrichment of returned CVE candidates with catalog version/date and known-exploitation status.
- Report cards that preserve CVSS source values, KEV state, CPE version bounds and AND/OR configuration context, while keeping every correlation marked as a candidate requiring review.
- HTML rendering of the actual command, expected output, stdout/stderr, exit code, interpretation, remediation notes and next step.

Not yet complete:

- Broad interface-aware multi-method discovery (mDNS/SSDP/NetBIOS) with strict packet-transmission-time interface/scope enforcement.
- Additional protocol verification modules (e.g. SMB/RDP/SNMP/TLS detail) and broader checks for each service family. Current checks are deliberately limited to the metadata actions listed above.
- Full semantic matching of NVD applicability trees, distro package revisions/backports, vendor-specific build metadata and configuration prerequisites. NVD API results are candidates only.
- Incremental/delta advisory synchronization, scheduled cache refresh, EPSS enrichment and a vendor-advisory/VEX pipeline.
- Per-finding post-remediation checks that execute and record a fresh verification.
- Full report coverage scoring for all service and advisory sources.

This status is deliberate: a documented but unimplemented capability must never appear as a completed feature.
