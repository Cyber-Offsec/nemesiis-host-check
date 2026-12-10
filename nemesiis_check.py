#!/usr/bin/env python3
"""
NemesIIS (CVE-2026-142748) host validation check -- NON-INTRUSIVE.

Runs locally on a Windows / IIS host (ideally as Administrator) and answers:
  1. Is classic ASP.NET on .NET Framework present and is IIS (W3SVC) serving?
  2. Is System.Web.dll at or above the fixed build for the installed framework line?
  3. Is a reboot still pending (patch on disk but old code still loaded)?
  4. Are any published post-exploitation IOCs present on disk?

It sends NO traffic to any web application and does NOT attempt exploitation.
A 400/404 from a crafted request does not prove a host is patched (Huntress),
so build-level verification is the reliable signal.

Fixed builds (Microsoft Dec 8 2026 .NET update, per Tenable FAQ):
  3.5                     2.0.50727.8990 / .9077 / .9192 (varies by Windows version)
  4.6.2 / 4.7 / 4.7.1 / 4.7.2   4.7.4152.0
  4.8                     4.8.4813.0
  4.8.1                   4.8.9366.0  (4.8.10011.0 on Windows 11 26H2)
Windows Server 2012 / 2012 R2: reported affected, NO Microsoft fix -> always flagged.
NOTE: the .NET update installs separately from the Windows cumulative update.
Always confirm against Microsoft's Security Update Guide for the host's OS.

Exit codes: 0 = not vulnerable, 1 = vulnerable / IOC found, 2 = needs manual review.
Usage:  python nemesiis_check.py [--json] [--webroot C:\\inetpub\\wwwroot ...] [--days 14]
"""
import argparse
import ctypes
import glob
import json
import os
import platform
import subprocess
import sys
import time

banner = r"""
                            +++++                                                   
                       +++++++++++++                                               
                  ++++++++  + +  ++++++++                                          
              +++++++   +++ + +++++   +++++++                                      
           ++++++   +++++++ + +++++ +++   ++++++                                   
          +++ +++++++++++++ + +++++ +++++++++ +++                                  
          +++ +++++++++++++ + +++++ +++++++++ +++                                  
          +++ +++++++++++++++++++++ +++++++++ +++                                  
          ++  ++++++++++++   +   ++++++++++++  ++                                  
          ++  ++++++++++   ++++++  ++++++++++  ++                                  
          +++ ++++++++++  ++   ++  ++++++++++ +++                                  
          +++ ++++++++++  +++ +++  ++++++++++ +++                                  
          +++ +++++++++++  +++++  +++++++++++ +++                                  
           +++  +++++++++++ +++ +++++++++++  +++                                   
           +++ ++++++++++++     ++++++++++++ +++                                   
            ++    ++++++++++++++++++++++++   ++                                    
            +++  ++++++++++++ ++++++++++++  +++                                    
             +++   ++++++++++ ++++++++++   +++                                     
              +++  ++++++++++ ++++++++++  +++                                      
               +++   ++++++++ ++++++++   +++                                       
                ++++  +++++++ +++++++  ++++                                        
                  +++    ++++ ++++    +++                                          
                   +++++  +++ +++   ++++                                           
                      ++++  +++  ++++                                              
                        +++++++++++                                                
                            ++++                                 

  ___ __   __ ___  ___  ___     ___   ___  ___  ___  ___   ___
 / __|\ \ / /| _ )| __|| _ \   / _ \ | __|| __|/ __|| __| / __|
| (__  \ V / | _ \| _| |   /  | (_) || _| | _| \__ \| _| | (__
 \___|  |_|  |___/|___||_|_\   \___/ |_|  |_|  |___/|___| \___|
        --==  O F F E N S I V E   S E C U R I T Y  ==--                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              
"""

if os.name != "nt":
    sys.exit("This check must run on the Windows host being validated.")

import winreg  # noqa: E402

WINDIR = os.environ.get("WINDIR", r"C:\Windows")
HKLM = winreg.HKEY_LOCAL_MACHINE

# Release DWORD minimums -> framework line (highest first)
RELEASE_MAP = [
    (533320, "4.8.1"),
    (528040, "4.8"),
    (461808, "4.7.2"),
    (461308, "4.7.1"),
    (460798, "4.7"),
    (394802, "4.6.2"),
]
FIXED_V4 = {
    "4.6.2": (4, 7, 4152, 0),
    "4.7": (4, 7, 4152, 0),
    "4.7.1": (4, 7, 4152, 0),
    "4.7.2": (4, 7, 4152, 0),
    "4.8": (4, 8, 4813, 0),
    "4.8.1": (4, 8, 9366, 0),
}
FIXED_481_26H2 = (4, 8, 10011, 0)
FIXED_35_CANDIDATES = [(2, 0, 50727, 8990), (2, 0, 50727, 9077), (2, 0, 50727, 9192)]

IOC_FILES = [
    r"C:\Windows\Temp\svchost.exe",     # Stratum relay (Huntress)
    r"C:\ProgramData\netsvc",           # miner dir (Huntress)
    r"C:\ProgramData\netsvc.exe",
    r"C:\Windows\Temp\gp.exe",          # GodPotato (Huntress)
]
IOC_GLOBS = [r"C:\Windows\Temp\o_*.txt"]  # cmd output read-back files (Huntress)


# ---------------------------------------------------------------- helpers
def reg_value(path, name):
    for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
        try:
            with winreg.OpenKey(HKLM, path, 0, winreg.KEY_READ | view) as k:
                return winreg.QueryValueEx(k, name)[0]
        except OSError:
            continue
    return None


def reg_key_exists(path):
    try:
        winreg.OpenKey(HKLM, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY).Close()
        return True
    except OSError:
        return False


def file_version(path):
    """Return the fixed FileVersion tuple of a PE file via version.dll."""
    if not os.path.isfile(path):
        return None
    ver = ctypes.windll.version
    size = ver.GetFileVersionInfoSizeW(path, None)
    if not size:
        return None
    buf = ctypes.create_string_buffer(size)
    if not ver.GetFileVersionInfoW(path, 0, size, buf):
        return None
    ptr = ctypes.c_void_p()
    ln = ctypes.c_uint()
    if not ver.VerQueryValueW(buf, "\\", ctypes.byref(ptr), ctypes.byref(ln)):
        return None

    class VSFixed(ctypes.Structure):
        _fields_ = [(n, ctypes.c_uint32) for n in (
            "sig", "struc", "fvMS", "fvLS", "pvMS", "pvLS", "mask", "flags",
            "os", "type", "subtype", "dateMS", "dateLS")]

    f = ctypes.cast(ptr, ctypes.POINTER(VSFixed)).contents
    return (f.fvMS >> 16, f.fvMS & 0xFFFF, f.fvLS >> 16, f.fvLS & 0xFFFF)


def vstr(v):
    return ".".join(map(str, v)) if v else "n/a"


def min_version(paths):
    found = [(p, file_version(p)) for p in paths]
    found = [(p, v) for p, v in found if v]
    if not found:
        return None, []
    return min(v for _, v in found), found


# ---------------------------------------------------------------- checks
def check_os():
    build = int(platform.version().split(".")[-1]) if platform.version() else 0
    name = reg_value(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductName") or platform.platform()
    disp = reg_value(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "DisplayVersion") or ""
    eol_2012 = build in (9200, 9600) and "Server" in str(name)
    return {"product": name, "display_version": disp, "build": build, "server_2012_no_fix": eol_2012}


def check_iis():
    try:
        out = subprocess.run(["sc", "query", "W3SVC"], capture_output=True, text=True, timeout=15).stdout
    except Exception as e:  # pragma: no cover
        return {"installed": None, "running": None, "error": str(e)}
    installed = "SERVICE_NAME" in out
    return {"installed": installed, "running": installed and "RUNNING" in out}


def check_v4(os_info):
    release = reg_value(r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full", "Release")
    if release is None:
        return {"installed": False}
    line = next((n for m, n in RELEASE_MAP if release >= m), f"<4.6.2 (release {release})")
    paths = [os.path.join(WINDIR, "Microsoft.NET", fw, "v4.0.30319", "System.Web.dll")
             for fw in ("Framework", "Framework64")]
    paths += glob.glob(os.path.join(WINDIR, r"Microsoft.NET\assembly\GAC_*\System.Web\v4.0_*\System.Web.dll"))
    lowest, found = min_version(paths)
    res = {"installed": True, "release": release, "line": line,
           "system_web": {p: vstr(v) for p, v in found}, "lowest": vstr(lowest)}

    fixed = FIXED_V4.get(line)
    if fixed is None:
        res.update(status="REVIEW", reason="Framework older than 4.6.2: out of support, treat as unpatched")
        return res
    if line == "4.8.1" and lowest and lowest[2] >= 10000:
        fixed = FIXED_481_26H2
    res["fixed_build"] = vstr(fixed)
    if lowest is None:
        res.update(status="REVIEW", reason="Could not read System.Web.dll version")
    elif lowest >= fixed:
        res.update(status="PATCHED", reason=f"System.Web.dll {vstr(lowest)} >= {vstr(fixed)}")
    else:
        res.update(status="VULNERABLE", reason=f"System.Web.dll {vstr(lowest)} < {vstr(fixed)}")
    return res


def check_v35():
    if reg_value(r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5", "Install") != 1:
        return {"installed": False}
    paths = [os.path.join(WINDIR, "Microsoft.NET", fw, "v2.0.50727", "System.Web.dll")
             for fw in ("Framework", "Framework64")]
    paths += glob.glob(os.path.join(WINDIR, r"assembly\GAC_*\System.Web\2.0.0.0__*\System.Web.dll"))
    lowest, found = min_version(paths)
    res = {"installed": True, "system_web": {p: vstr(v) for p, v in found}, "lowest": vstr(lowest)}
    if lowest is None:
        res.update(status="REVIEW", reason="Could not read v2.0 System.Web.dll version")
    elif lowest < FIXED_35_CANDIDATES[0]:
        res.update(status="VULNERABLE", reason=f"{vstr(lowest)} below lowest fixed build 2.0.50727.8990")
    elif lowest in FIXED_35_CANDIDATES or lowest > FIXED_35_CANDIDATES[-1]:
        res.update(status="PATCHED", reason=f"{vstr(lowest)} matches/exceeds a published fixed build")
    else:
        res.update(status="REVIEW", reason=f"{vstr(lowest)}: fixed 3.5 build differs per OS "
                   "(8990/9077/9192) - confirm against MSRC for this OS")
    return res


def check_reboot():
    reasons = []
    if reg_key_exists(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending"):
        reasons.append("CBS RebootPending")
    if reg_key_exists(r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"):
        reasons.append("WindowsUpdate RebootRequired")
    if reg_value(r"SYSTEM\CurrentControlSet\Control\Session Manager", "PendingFileRenameOperations"):
        reasons.append("PendingFileRenameOperations")
    return {"pending": bool(reasons), "reasons": reasons}


def check_iocs(webroots, days):
    hits = []
    for p in IOC_FILES:
        if os.path.exists(p):
            hits.append({"type": "file", "path": p})
    for g in IOC_GLOBS:
        for p in glob.glob(g):
            hits.append({"type": "file", "path": p})
    excl = reg_value(r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths", r"C:\ProgramData\netsvc")
    if excl is not None:
        hits.append({"type": "defender_exclusion", "path": r"C:\ProgramData\netsvc"})

    recent = []
    cutoff = time.time() - days * 86400
    for root in webroots:
        for dirpath, _, files in os.walk(root):
            for f in files:
                if f.lower().endswith((".aspx", ".ashx", ".asmx", ".config")):
                    fp = os.path.join(dirpath, f)
                    try:
                        st = os.stat(fp)
                    except OSError:
                        continue
                    # Huntress saw webshells with ~18-year-old forged timestamps:
                    # flag either very recent or ctime/mtime mismatch.
                    if st.st_ctime >= cutoff or (st.st_ctime - st.st_mtime) > 365 * 86400:
                        recent.append(fp)
    return {"hits": hits, "webroot_files_to_review": recent}


# ---------------------------------------------------------------- main
def main():
    # Banner to stderr so --json stdout stays clean and pipeable.
    print(banner, file=sys.stderr)
    ap = argparse.ArgumentParser(description="Non-intrusive NemesIIS (CVE-2026-142748) host check")
    ap.add_argument("--json", action="store_true", help="emit JSON (for fleet collection)")
    ap.add_argument("--webroot", nargs="*", default=[], help="webroots to sweep for suspect .aspx/.ashx/.config")
    ap.add_argument("--days", type=int, default=14, help="'recent' window for webroot sweep (default 14)")
    a = ap.parse_args()

    os_info = check_os()
    r = {
        "host": platform.node(),
        "cve": "CVE-2026-142748",
        "os": os_info,
        "iis": check_iis(),
        "netfx4": check_v4(os_info),
        "netfx35": check_v35(),
        "reboot": check_reboot(),
        "iocs": check_iocs(a.webroot, a.days),
    }

    statuses = [x.get("status") for x in (r["netfx4"], r["netfx35"]) if x.get("installed")]
    if os_info["server_2012_no_fix"] and (r["netfx4"].get("installed") or r["netfx35"].get("installed")):
        verdict = "VULNERABLE"
        note = "Windows Server 2012/2012 R2 has no Microsoft fix - isolate, restrict, or migrate"
    elif "VULNERABLE" in statuses:
        verdict, note = "VULNERABLE", "Install the Dec 8 2026 .NET Framework update (separate from the CU) and reboot"
    elif r["reboot"]["pending"] and statuses:
        verdict, note = "REVIEW", "Patch may be staged but a reboot is pending - old code may still be loaded"
    elif "REVIEW" in statuses:
        verdict, note = "REVIEW", "Manual confirmation required (see details)"
    elif not statuses:
        verdict, note = "NOT_AFFECTED", "No affected .NET Framework line detected"
    else:
        verdict, note = "PATCHED", "Fixed build present. Consider rotating machineKeys if previously exposed"

    if r["iocs"]["hits"]:
        verdict, note = "COMPROMISE_SUSPECTED", "Published NemesIIS IOCs found - begin incident response"
    if r["iis"].get("installed") is False and verdict == "VULNERABLE":
        note += " (W3SVC not installed: exposure via IIS unlikely, but still patch)"

    r["verdict"], r["note"] = verdict, note

    if a.json:
        print(json.dumps(r, indent=2))
    else:
        print(f"[{r['cve']}] {r['host']}  {os_info['product']} {os_info['display_version']} (build {os_info['build']})")
        print(f"  IIS W3SVC     : installed={r['iis'].get('installed')} running={r['iis'].get('running')}")
        for key, label in (("netfx4", ".NET 4.x"), ("netfx35", ".NET 3.5")):
            x = r[key]
            if not x.get("installed"):
                print(f"  {label:<13} : not installed")
            else:
                extra = f" line={x['line']}" if "line" in x else ""
                print(f"  {label:<13} :{extra} {x['status']} - {x['reason']}")
        print(f"  Reboot pending: {r['reboot']['pending']} {r['reboot']['reasons'] or ''}")
        for h in r["iocs"]["hits"]:
            print(f"  !! IOC        : {h['type']} {h['path']}")
        for f in r["iocs"]["webroot_files_to_review"][:50]:
            print(f"  ?  review     : {f}")
        print(f"\n  VERDICT: {verdict} - {note}")

    sys.exit({"PATCHED": 0, "NOT_AFFECTED": 0, "VULNERABLE": 1,
              "COMPROMISE_SUSPECTED": 1}.get(verdict, 2))


if __name__ == "__main__":
    main()
