# ANONYMIZATION REPORT

Scope: every file in this repository (about 2 140 files including the self-test credential and this report). Rebuilt 2026-11-14 from the freeze of record of 2026-11-05 plus the 2026-11-05 retest (2026-12-15: supplements in `paper/supplementary/` replaced by the submitted versions, same comment stripping and checks; in Additional file 3 one freeze label that carried a submission-system identifier was shortened to `freeze_20261017_submitted` and the PDF recompiled); same rules as the 2026-10-17 copy, plus one rule mapping the local Windows project path in retest notes and PowerShell error echoes to `<repo>`. Since the last re-freeze the source tree itself uses the shortened clause library and the placeholder lab defaults, so code and criteria files here are byte-identical to the frozen tree (only comments in non-fingerprinted files and logs still carry substitutions).
The scan covers text files (`grep -I`) and binary files (pcap, PDF, DER, keys) separately (`grep -a`). PDFs were also
checked after decompression (`qpdf --qdf --object-streams=disable`) and through `pdftotext`. `pdfinfo` shows empty
Author/Title/Subject/Keywords for all PDFs.

## 1. Pattern groups searched

| Group | What | Patterns | Residual |
|---|---|---|---:|
| P1 | author names, logins, e-mail local parts, affiliation (English and Chinese), local project folder names | kept in an `anon_terms.txt` **outside** the repository (writing them here would de-anonymize the artifact); 18 term patterns in the scan used for this report | **0** |
| P2 | Windows/home/sandbox paths | `C:\Users\`, `<drive>:\NN_`, `\AppData\`, `AppData/Local`, `/sessions/`, `/mnt/c|d/`, `/Users/<name>` | **0** |
| P3 | lab and LAN host addresses | `192.168.x.x` (the two lab hosts were replaced by `$LAB_HOST`) | **0** |
| P4 | SSH / Kali access settings | `/home/kali`, `kali@`, `.ssh/`, lab key file names, `id_ed25519`, `id_rsa`, OpenSSH private keys, `StrictHostKeyChecking=no` | **0** |
| P5 | internal assistant / memory / handoff notes | `CLAUDE.md`, `MEMORY.md`, `.auto-memory`, `claude`, `anthropic`, handoff-file prefix, `handoff` | **0** |
| N | forbidden file names | `*claude*`, `*memory*`, handoff files, `.git`, `.ssh`, `*keymap*`, `automotive`, `*.tgz`, `*.tar.gz`, `*.tar.xz` | **0** |
| K | private keys outside a folder carrying `TEST_ONLY.txt` | `BEGIN (EC|RSA|ENCRYPTED|) PRIVATE KEY` | **0** |
| P6 | synthetic addresses (informational, allow-listed) | `10.0.0.0/8`, `172.16-31.x.x` | 227 (synthetic benchmark topology `10.0.*` and Docker bridge `172.28.*` in lab logs) |

Git metadata: the scan runs on the working tree before `git init` (group N would otherwise count `.git`). The published history is a single commit by `Anonymous Authors <anonymous@example.invalid>` (UTC timestamp) with no other metadata.

## 2. Exact commands

From the repository root, with the identity term file kept outside the repository:

    ANON_TERMS=/path/outside/anon_terms.txt ./anon_check.sh

`anon_check.sh` runs, for each group pattern `$p`:

    grep -rIiEo "$p" . --exclude=ANONYMIZATION_REPORT.md --exclude=anon_check.sh | wc -l                 # text hits
    grep -rlaiE "$p" . --exclude=ANONYMIZATION_REPORT.md --exclude=anon_check.sh \
      | while read -r f; do grep -qI . "$f" 2>/dev/null || echo "$f"; done | wc -l                         # binary files hit
    find . \( -iname '*claude*' -o -iname '*memory*' -o -name '.git' -o -name '.ssh' -o -iname '*keymap*' \
      -o -name automotive -o -name '*.tgz' -o -name '*.tar.gz' -o -name '*.tar.xz' \) | wc -l
    grep -rlE 'BEGIN (EC |RSA |ENCRYPTED |)PRIVATE KEY' . | while read -r f; do [ -f "$(dirname "$f")/TEST_ONLY.txt" ] || echo "$f"; done | wc -l

PDF checks:

    for f in $(find . -name '*.pdf'); do pdfinfo "$f" | grep -E 'Author|Title|Subject|Keywords'; \
      qpdf --qdf --object-streams=disable "$f" /tmp/q.pdf; grep -aciE "<P1 terms>|Users|kali|claude" /tmp/q.pdf; \
      pdftotext "$f" - | grep -ciE "<P1 terms>|Users|kali|claude"; done
    # remaining hits: the string "TeX USERS GROUPS" in embedded font copyrights and the words "users A and B" (SM2 key
    # exchange) in Additional file 6 (not identifying)

Output of the final run:

    P1 1 0      # one false positive: a 4-letter P1 term occurs inside base64 of the test certificate samples/pki_gm/gs07_sign.crt
    P2 0 0
    P3 0 0
    P4 0 0
    P5 0 0
    -- P6 is informational (synthetic/Docker-bridge addresses, allow-listed; not required to be 0):
    P6 227 0
    N  0
    K  0

## 3. Changes made in this copy (the source tree was not modified)

* Lab host addresses -> `$LAB_HOST`; `ssh -i <key> -p 2222 checker@<host>` lines -> `"$LAB_SSH_KEY"`, `${LAB_SSH_PORT:-2222}`,
  `"$LAB_HOST"`; compose public-key default `../../../.ssh/...` -> `./checker.pub`. Oracle back-ends already read
  `CRYPTOIMPL_ORACLE_{TONGSUO,GMSSL,OPENHITLS}_{HOST,USER,KEY,PREFIX}`; their default SSH user `kali` -> `tester`.
* `/home/kali` -> `/home/user` and `kali kali` owner columns -> `user user` in raw capture logs and build notes.
* LaTeX sources of the supplements: all comments (internal provenance notes pointing to Chinese drafts and revision history)
  removed outside `lstlisting`. Recompiled in a scratch copy: same page counts, and `pdftotext` output identical to the shipped PDFs.
* `ontology/spec_clauses.yaml`: long standard quotations shortened (README section 6); one internal file path removed.
* Files that are pinned by SHA-256 in a Dockerfile are copied raw, without substitution (one of them, `tools/c1_probe/c1inject.go`,
  contains the Chinese phrase for "handoff document" in a comment; it is not identifying).
* Excluded: internal notes, Chinese READMEs (replaced by English ones), Windows lab script, automotive mapping, development archives
  (see `MANIFEST.md`).

## 4. Residual items deliberately left (not identifying, or byte-pinned)

* The word "Kali" (the Linux distribution of the earlier lab VM) remains in 62 places in 25 files, in comments, provenance
  descriptions in `samples/ground_truth.json`, and `versions.lock`. It names a public distribution, not a person or host.
* Files pinned by SHA-256 in `docker/tlcp-lab/targets/gotlcp/Dockerfile` (`tools/c1_probe/*.go|py`, `tools/padding_oracle/craft/*`,
  `tools/hello_profile/*`, `vendor/*.patch`) and the benchmark inputs (`samples/*.pcap`, `samples/ground_truth.json`) are byte-identical
  to the frozen versions. They contain Chinese comments and dates, but none of the P1-P5 patterns.
* Code comments and console strings are largely in Chinese. They describe the method and contain no names, institutions or hosts
  (P1-P5 = 0). References to internal Chinese document names that are not shipped (e.g. a standards checklist) remain in a few
  comments, in `rules/` and `ontology/cryptoproto-onto.yaml` (criteria files left byte-identical), and in short notes of `spec_clauses.yaml`.
* Dates (2026-09/10) appear throughout comments and frozen outputs.
