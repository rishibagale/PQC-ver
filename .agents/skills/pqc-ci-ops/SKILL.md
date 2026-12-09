---
name: pqc-ci-ops
description: >-
  Diagnose and verify PQC_project GitHub Actions CI runs, Ubuntu tshark AppArmor
  PCAP checks, and README links without exhausting unauthenticated GitHub API quota.
  Use when pushing changes to main, debugging failed CI steps, or auditing README.md.
---

# PQC CI & Verification Operations

## 1. GitHub Actions Inspection Without Quota Exhaustion
- Check `https://github.com/<owner>/<repo>/actions` and run summary HTML first for job statuses (`failed`, `completed successfully`) and `#step:N:M` annotations.
- Reserve `https://api.github.com/repos/<owner>/<repo>/actions/runs` (`per_page=2`) for single post-wait verification after scheduling one timer matching expected runtime (`~95s`–`165s` on warm `liboqs` cache; `~5m` on cold cache).

## 2. CI Annotation & TShark Runbook
- GitHub caps annotations at **10 lines per step**. Emit one summary `::error::rc=...` line first, followed by `tail -n 9` of the failing log so real stderr isn't pushed past line 10.
- On Ubuntu 24.04+/26.04, `/usr/bin/tshark` enforces AppArmor restrictions against workspace paths (`exit code 3`: *You don't have permission to read the file*). Validate PCAP structure with `capinfos <file.pcap>` and stream frames to `tshark` via stdin:
  `tshark -r - -Y "tls.handshake.type == 1" < tests/fixtures/sample_pqc.pcap`

## 3. Repository Audit Checklist Before Pushing
1. Verify `git status --short` omits generated `.pcap`/`.db`/`.jsonl` fixtures.
2. Verify `README.md` contains zero `file://` URLs, every relative path and `src="..."` asset resolves, all `<details>`/`<summary>`/`<div>` tags balance, and all Mermaid blocks contain zero HTML tags.
3. Compile Python tools locally: `python -m py_compile tools/pcap_gen.py tools/gemini_advisor.py`.
