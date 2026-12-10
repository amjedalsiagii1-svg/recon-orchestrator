# Changelog

## [SF Assessment V2] — 2026-12-10

### Changed
- Replaced the local-snapshot-first flow with a scope-first assessment sequence: environment, scope/policy, discovery, target selection, service identification, protocol verification, remediation review, and report/QA.
- Added explicit target checkboxes instead of relying on incidental table-row selection.
- Restricted target/service work to the authorized scope and recorded the kernel-selected egress interface before network operations.

### Added
- SQLite execution ledger that records actual argument vectors, start/end, return code, timeouts, redacted stdout/stderr, expected results, interpretation, next step, and output hash.
- Bounded Nmap host discovery and TCP connect/service identification profiles.
- Bounded, source-bound metadata checks for HTTP/HTTPS HEAD, SSH identification, FTP/SMTP initial greetings, and one DNS A query over TCP; these are gated by the exact previously observed open authorized service.
- Evidence-driven service playbooks with route context, prerequisites, expected success output, failure signatures/recovery, and next steps; proposed commands remain separate from the actual execution ledger.
- Nmap CPE 2.3 capture and persistence in the service inventory, including migration of existing SQLite databases.
- User-triggered exact-CPE queries to NVD CVE API 2.0; only the CPE identifier is sent, not target/session data.
- Local caching of NVD responses and CISA KEV catalogue snapshots with source, retrieval timestamp and SHA-256 integrity metadata.
- CPE candidate records in the UI and HTML report, preserving CVSS, KEV state, version bounds, AND/OR applicability paths, references and an explicit candidate-only caveat.
- Evidence-linked remediation review for protocol observations and CPE candidates, including a package/build review path and post-remediation verification guidance.
- HTML cards that distinguish actual commands/results from proposed checks and CVE candidates from confirmed findings.

### Validation
- Local foundation suite: 86 tests pass on Python 3.11, 3.12 and 3.14.
- Headless Qt suite: 19 tests pass on Python 3.12 and 3.14.
- The integrated UI test covers scope-first collection, target selection, service CPE capture, mocked NVD/KEV correlation, remediation review, report generation and session restoration.

### Safety and accuracy
- No severity or CVE is inferred from a port number alone.
- NVD CPE matches are candidate records only; the implementation does not claim complete semantic evaluation of all AND/OR configuration requirements, distribution backports or service configuration prerequisites.
- CISA KEV status is a threat-priority indicator, not proof that a particular target is affected.
- A successful process exit is not represented as a secure target.
- Missing responses are treated as inconclusive, not proof that a device is absent.
- No exploitation, credential guessing, DoS, stealth scans, unrestricted NSE, or UDP sweep is enabled.

## [SF Eight-Step Workflow] — 2026-12-10

### Changed
- Replaced the multi-page dashboard, sessions, evidence, inventory, command, reports, and diagnostics navigation with one guided eight-step assessment workflow.
- Moved session creation, evidence capture, remediation planning, HTML reporting, and quality checks into the step where each action is used.
- Removed standalone command and system-diagnostics pages from the primary interface.

### Added
- Passive reading of the existing local ARP/NDP neighbor cache, gated by an explicit authorization confirmation.
- A private/local-only scope entry step with strict bounds and authorization recording.
- Evidence-based local service bind review and a persisted remediation plan.
- A final quality step that verifies session artifacts and report integrity.

### Safety and accuracy
- No active host discovery, remote port scanning, exploit execution, or legacy runner activation.
- The neighbor cache may be incomplete; local listening services are never attributed to neighbor devices.
- Risk review describes observed configuration only and does not claim an unverified vulnerability.

## [SF Desktop 0.4.0] — 2026-11-20

### Changed
- Replaced the XML-first inventory page with a one-click local device analysis workflow.
- XML imports remain an optional advanced capability and are no longer needed for normal use.

### Added
- Read-only local interface, private address, default route, DNS, and listening-socket snapshot.
- Automatic session creation when starting the first local analysis.
- Local snapshot provenance in SQLite and in the HTML report.
- Clear warning that local listening sockets do not prove Internet reachability.

### Safety
- No active network discovery, packet transmission, remote target checks, or root privileges in quick analysis.


## [SF Desktop 0.3.0] — 2026-11-20

### Added
- Arabic desktop workspace for sessions, evidence, recommendations, and local command guidance.
- Offline import of existing Nmap XML files with strict local-scope filtering.
- Asset and service inventory stored in SQLite with source-file SHA-256 deduplication.
- Explicit authorization confirmation recorded with every inventory import.
- Asset, service, import provenance, and authorization details included in the standalone HTML session report.
- XML size, host-count, and service-count limits; DTD and ENTITY declarations rejected.

### Quality
- 26 foundation tests pass on Python 3.11 and 3.12.
- 7 headless Qt integration tests pass.
- Existing main branch remains unchanged.


## [0.6.0] — 2026-10-25

### Added
- LAN discovery via mDNS, SSDP, NetBIOS (no root required)
- Progress indicators for long phases
- Platform + capabilities detection
- Bilingual UI (Arabic + English)
- Plugin system (add CVE via YAML)
- 22 CVEs included
- CIDR support in Scope Guard
- Session resume (`--resume <ID>`)
- Sessions list (`l` command)

### Changed
- CVEs load from YAML plugins (22 KB → 2 KB code)
- Phase 3 fully translated to Arabic
- Duration labels bilingual

### Fixed
- Nuclei detection verifies execution
- Interface detection fallbacks
- Path brute-force false positives eliminated (34 → 7)
- Input markup leak fixed

### Tests
- 164 passing (was 89 in v0.5.0)

## [0.5.0] — 2026-10-23
- Bilingual CLI + plugin loader foundation

## [0.4.0] — 2026-10-21
- Interactive Rich CLI, dir brute, default creds

## [0.3.0] — 2026-10-18
- HTML Arabic report + Downloads

## [0.2.0] — 2026-10-15
- 7 phases + Scope Guard + SQLite + 89 tests

## [0.1.0] — 2026-10-10
- Initial scaffold
