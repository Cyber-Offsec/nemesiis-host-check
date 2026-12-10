# NemesIIS Host Check (CVE-2026-142748)

A single-file, **non-intrusive** checker that tells you whether a Windows / IIS host is
protected against **NemesIIS** — the critical (CVSS 9.8), unauthenticated remote code
execution flaw in classic ASP.NET on the .NET Framework, patched by Microsoft on
8 December 2026.

It runs **locally on the host** and decides from the installed `System.Web.dll` build —
it sends no web traffic and never attempts exploitation. A 400/404 from a crafted
request does not prove a server is patched, so build-level verification is the reliable
signal.

> **Authorised use only.** Run this on systems you own or are authorised to assess. It is
> read-only (registry, file versions, service state, a webroot file listing) and makes no
> changes, but it is still your responsibility to have permission to run it.

## Requirements

- Windows (the check exits on any other OS)
- Python 3.6+ (standard library only — no dependencies)
- Run **as Administrator** for complete results (service state, WinSxS/IOC paths)

## Usage

```powershell
python nemesiis_check.py
python nemesiis_check.py --json
python nemesiis_check.py --webroot C:\inetpub\wwwroot --days 14
```

- `--json` — machine-readable output for fleet collection (the banner prints to stderr, so stdout stays clean to pipe).
- `--webroot PATH ...` — also list `.aspx`/`.ashx`/`.asmx`/`.config` files that are new or carry back-dated timestamps (a webshell indicator).
- `--days N` — "recent" window for that sweep (default 14).

## What it checks

1. **Framework & patch level** — which .NET Framework line is installed, and whether every
   copy of `System.Web.dll` meets the fixed build:

   | Framework line | Fixed `System.Web.dll` |
   |---|---|
   | 4.6.2 / 4.7 / 4.7.1 / 4.7.2 | 4.7.4152.0 |
   | 4.8 | 4.8.4813.0 |
   | 4.8.1 | 4.8.9366.0 (4.8.10011.0 on Windows 11 26H2) |
   | 3.5 | 2.0.50727.8990 / .9077 / .9192 (per OS) |

   Windows Server 2012 / 2012 R2 have **no** Microsoft fix and are always flagged.
2. **IIS state** — whether `W3SVC` is installed and running.
3. **Pending reboot** — a patch can be staged on disk while the old code is still loaded; a
   pending reboot downgrades the verdict to review.
4. **Indicators of compromise** — published post-exploitation file paths and a Defender
   exclusion, plus (with `--webroot`) suspicious server-side files.

## Verdicts & exit codes

| Verdict | Exit | Meaning |
|---|---|---|
| `PATCHED` / `NOT_AFFECTED` | 0 | Safe (or no affected framework present) |
| `VULNERABLE` | 1 | Needs the December 2026 .NET update + reboot |
| `COMPROMISE_SUSPECTED` | 1 | IOCs found — begin incident response |
| `REVIEW` | 2 | Manual confirmation required (e.g. reboot pending) |

## Example

```
[CVE-2026-142748] HOST01  Windows Server 2022 Standard (build 20348)
  IIS W3SVC     : installed=True running=True
  .NET 4.x      : line=4.8 VULNERABLE - System.Web.dll 4.8.4515.0 < 4.8.4813.0
  .NET 3.5      : not installed
  Reboot pending: False []

  VERDICT: VULNERABLE - Install the Dec 8 2026 .NET Framework update (separate from the CU) and reboot
```

## Caveats

- **The fixed-build numbers are compiled from third-party advisories, not Microsoft's
  bulletin directly.** Confirm against the Microsoft Security Update Guide for each OS
  before reporting results.
- **The .NET update installs separately from the monthly cumulative update** on most
  Windows versions, so a server with only the CU can still be vulnerable.
- For .NET 3.5 the fixed build differs per OS (8990 / 9077 / 9192); in-between versions are
  marked for manual review.
- If a host was ever exposed, **rotate its ASP.NET machine keys** after patching — the
  update does not do this for you.

## References

- Microsoft Security Update Guide — CVE-2026-142748
- NemesIIS tracking site: https://nemesiis.org/
- Searchlight Cyber discovery writeup: https://www.slcyber.io/research/nemesiis-writeup

## License

MIT — see [LICENSE](LICENSE).
