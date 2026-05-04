

```python
#!/usr/bin/env python3
"""
Title: recon-strings.py — Bucketed string extraction for vulnerability recon.
Author: Brian Anderson @EntryL3v3l_xpl0it
Date Revised: 2026-05-01

Purpose:
    Extract ASCII and UTF-16LE strings from a target binary, preserve file
    offsets, bucket strings into vulnerability-recon categories, and generate
    text/JSON reports for authorized security research and secure code review.

Usage:
    python3 recon-strings.py <target_binary> [-o OUTPUT_DIR] [-n MIN_LEN]
    python3 recon-strings.py <target_binary> [-o OUTPUT_DIR] [-n MIN_LEN] --no-rabin2

Outputs:
    strings_ascii.txt           ASCII strings, one per line, with hex offset
    strings_utf16le.txt         UTF-16LE strings, same format
    strings_all.txt             merged + deduped
    bucket_<name>.txt           one file per category
    00_summary.txt              human-readable summary
    01_high_value_overlap.txt   strings appearing in 2+ buckets
    02_dangerous_imports.txt    rabin2 cross-check (if rabin2 present)
    report.json                 full structured report

Requirements:
    Python 3.8+. No external Python libraries are required.
    Optional: rabin2 (radare2) on PATH for import/section enrichment.

Required Notes:
    - Intended for authorized lab, assessment, and vulnerability-research use.
    - Console status output is colorized when stdout/stderr is an interactive
      terminal. File outputs remain plain text to preserve downstream parsing.
    - Set NO_COLOR=1 or use a non-interactive output stream to suppress ANSI
      color sequences.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, TextIO, Tuple

# --------------------------------------------------------------------------
# Script metadata
# --------------------------------------------------------------------------

SCRIPT_TITLE = "recon-strings.py"
SCRIPT_AUTHOR = "Brian Anderson @EntryL3v3l_xpl0it"
SCRIPT_REVISED = "2026-05-01"


# --------------------------------------------------------------------------
# Terminal color helpers — no external dependency.
#
# Color is intentionally limited to console status output. Generated report
# files stay plain text so grep, diff, jq, and CI parsers do not receive ANSI
# escape sequences.
# --------------------------------------------------------------------------

class Ansi:
    """ANSI SGR color/style codes used for terminal-only status output."""

    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"


_COLOR_MAP = {
    "bold": Ansi.BOLD,
    "dim": Ansi.DIM,
    "red": Ansi.RED,
    "green": Ansi.GREEN,
    "yellow": Ansi.YELLOW,
    "blue": Ansi.BLUE,
    "magenta": Ansi.MAGENTA,
    "cyan": Ansi.CYAN,
}

_WINDOWS_ANSI_INITIALIZED = False


def enable_windows_ansi() -> None:
    """Enable ANSI escape handling in Windows consoles when possible."""
    global _WINDOWS_ANSI_INITIALIZED

    if _WINDOWS_ANSI_INITIALIZED or os.name != "nt":
        return

    _WINDOWS_ANSI_INITIALIZED = True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        enable_virtual_terminal_processing = 0x0004
        for handle_id in (-11, -12):  # STD_OUTPUT_HANDLE, STD_ERROR_HANDLE
            handle = kernel32.GetStdHandle(handle_id)
            mode = ctypes.c_ulong()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(
                    handle,
                    mode.value | enable_virtual_terminal_processing,
                )
    except Exception:
        # Color is cosmetic. If the platform cannot enable ANSI, the rest of
        # the recon workflow must continue unchanged.
        return


def supports_color(stream: TextIO) -> bool:
    """Return True when ANSI color should be emitted for this stream."""
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("TERM", "").lower() == "dumb":
        return False
    if not (hasattr(stream, "isatty") and stream.isatty()):
        return False
    enable_windows_ansi()
    return True


def colorize(text: str, color_name: str, stream: Optional[TextIO] = None) -> str:
    """Wrap text in an ANSI color code when the target stream supports color."""
    target_stream = stream if stream is not None else sys.stdout
    code = _COLOR_MAP.get(color_name, "")
    if not code or not supports_color(target_stream):
        return text
    return f"{code}{text}{Ansi.RESET}"


def print_info(message: str) -> None:
    """Print informational status text."""
    print(colorize(message, "cyan"))


def print_success(message: str) -> None:
    """Print successful/progress-complete status text."""
    print(colorize(message, "green"))


def print_warning(message: str) -> None:
    """Print warning status text."""
    print(colorize(message, "yellow"))


def print_error(message: str) -> None:
    """Print error status text to stderr."""
    print(colorize(message, "red", sys.stderr), file=sys.stderr)


def color_bucket_line(bucket_name: str, hits: int, filename: str) -> str:
    """Return a bucket summary line, colorized by whether the bucket has hits."""
    line = f"{bucket_name:<20}  {hits:>7}  {filename}"
    return colorize(line, "green" if hits else "dim")


# --------------------------------------------------------------------------
# Bucket definitions — one regex per category. Compiled once.
#
# Notes:
#   - Patterns mirror the bash version, adapted to Python re syntax.
#   - The `$` anchors in some patterns (e.g. `\.db$`) match end-of-line
#     when re.MULTILINE is set; we apply per-line so that's fine.
# --------------------------------------------------------------------------

BUCKETS: Dict[str, str] = {
    "http_routes":
        r'(GET |POST |PUT |DELETE |PATCH |HEAD |OPTIONS )'
        r'|(^/[a-z]|"/[a-z])'
        r'|(HTTP/1\.[01])'
        r'|(Content-Type|Content-Length|Authorization|Cookie|User-Agent|Host:|X-[A-Z])',

    "api_surface":
        r'(/api/|/v[0-9]+/|/rest/|/rpc/|/graphql|swagger|openapi|endpoint|handler|controller)',

    "json_schema":
        r'("[a-z_][a-z0-9_]*":|\{".*":|^\{|application/json|jsonrpc)',

    "zmq_ipc":
        r'(zmq|tcp://|ipc://|inproc://|PUB |SUB |REQ |REP |PUSH |PULL |DEALER |ROUTER )',

    "database":
        r'(sqlite|SELECT |INSERT |UPDATE |DELETE FROM|CREATE TABLE|PRAGMA|\.db$|\.sqlite|sqlite3_)',

    "crypto":
        r'(AES|RSA|SHA(1|256|512)|HMAC|MD5|crypt|bcrypt|argon2|PBKDF|nonce|salt|cipher)',

    "auth":
        r'(token|bearer|jwt|session|password|passwd|credential|login|logout|admin|root|privilege)',

    "paths":
        r'([A-Z]:\\|\\\\|/etc/|/var/|/tmp/|/home/|%APPDATA%|%PROGRAMDATA%'
        r'|\.dll$|\.so$|\.cfg$|\.ini$|\.conf$)',

    "errors":
        r'([Ee]rror|[Ff]ail(ed|ure)?|[Ee]xception|[Ii]nvalid|[Mm]alformed'
        r'|[Oo]verflow|[Uu]nderflow|assert|abort|panic|fatal)',

    "debug_logging":
        r'(DEBUG|TRACE|INFO|WARN|VERBOSE|printf|fprintf|fmt::|spdlog|log4|syslog)',

    "format_strings":
        r'(%[0-9.\-]*[sdiouxXfFeEgGpcn]|%hn|%n)',

    "network":
        r'(socket|bind|listen|accept|connect|recv|send|inet_|getaddrinfo'
        r'|::1|0\.0\.0\.0|127\.0\.0\.1|:[0-9]{2,5}\b)',

    "version_build":
        r'([Vv]ersion|[Bb]uild|[Cc]opyright|[Cc]ompiled|gcc |clang |MSVC'
        r'|__DATE__|[0-9]+\.[0-9]+\.[0-9]+)',

    "dangerous_funcs":
        r'(strcpy|strcat|sprintf|gets|memcpy|system|exec[lv]?[pe]?|popen|wcscpy|lstrcpy)',

    "hardcoded_secrets":
        r'(api[_-]?key|secret|private[_-]?key|BEGIN (RSA|EC|PRIVATE)'
        r'|AKIA[0-9A-Z]{16}|ghp_|xoxb-)',
}

# Imports we treat as dangerous when found in rabin2's import list. This is
# stronger than a string match because it confirms the binary actually links
# against and presumably calls these functions.
DANGEROUS_IMPORTS = re.compile(
    r'\b(strcpy|strcat|sprintf|gets|memcpy|system|exec[lv]?[pe]?|popen'
    r'|wcscpy|lstrcpy|WinExec|CreateProcess[AW]?|LoadLibrary[AW]?'
    r'|GetProcAddress|VirtualAlloc(Ex)?|WriteProcessMemory|ShellExecute[AW]?)\b',
    re.IGNORECASE,
)


# --------------------------------------------------------------------------
# String extraction — we re-implement the strings(1) algorithm so we don't
# depend on a system tool that varies between platforms (BSD strings on
# macOS lacks -e l, for example).
# --------------------------------------------------------------------------

# 7-bit printable ASCII range used by the classic strings algorithm:
# tab, LF, CR are excluded from the "printable" set since they break lines.
PRINTABLE_BYTES = frozenset(
    b for b in range(0x20, 0x7F)  # space through ~
)


def extract_ascii(data: bytes, min_len: int) -> List[Tuple[int, str]]:
    """Find runs of >= min_len printable 7-bit ASCII bytes.

    Returns a list of (file_offset, string) tuples. Mirrors `strings -e s`.
    """
    out: List[Tuple[int, str]] = []
    n = len(data)
    i = 0
    while i < n:
        if data[i] in PRINTABLE_BYTES:
            start = i
            while i < n and data[i] in PRINTABLE_BYTES:
                i += 1
            if i - start >= min_len:
                out.append((start, data[start:i].decode("ascii", errors="replace")))
        else:
            i += 1
    return out


def extract_utf16le(data: bytes, min_len: int) -> List[Tuple[int, str]]:
    """Find runs of >= min_len printable UTF-16LE characters.

    A UTF-16LE printable character is a low byte in the printable ASCII
    range followed by a zero high byte. Mirrors `strings -e l`.
    """
    out: List[Tuple[int, str]] = []
    n = len(data)
    i = 0
    while i + 1 < n:
        if data[i] in PRINTABLE_BYTES and data[i + 1] == 0:
            start = i
            chars = []
            while i + 1 < n and data[i] in PRINTABLE_BYTES and data[i + 1] == 0:
                chars.append(chr(data[i]))
                i += 2
            if len(chars) >= min_len:
                out.append((start, "".join(chars)))
        else:
            i += 1
    return out


# --------------------------------------------------------------------------
# Bucketization
# --------------------------------------------------------------------------

def bucketize(
    strings: List[Tuple[int, str]],
    patterns: Dict[str, re.Pattern],
) -> Dict[str, List[Tuple[int, str]]]:
    """Apply every bucket pattern to every string.

    A string can land in multiple buckets. Cross-bucket hits are intentional
    because overlap is useful signal during vulnerability reconnaissance.
    """
    buckets: Dict[str, List[Tuple[int, str]]] = {name: [] for name in patterns}
    for offset, s in strings:
        for name, pat in patterns.items():
            if pat.search(s):
                buckets[name].append((offset, s))
    return buckets


def find_overlaps(
    buckets: Dict[str, List[Tuple[int, str]]],
) -> List[Tuple[str, int, List[str]]]:
    """Return strings that hit two or more buckets.

    Returns (string, n_buckets, [bucket_names]) sorted by descending bucket
    count, then string value.
    """
    membership: Dict[str, List[str]] = defaultdict(list)
    for name, hits in buckets.items():
        for _off, s in hits:
            membership[s].append(name)
    overlaps = [
        (s, len(names), sorted(names))
        for s, names in membership.items()
        if len(names) >= 2
    ]
    overlaps.sort(key=lambda t: (-t[1], t[0]))
    return overlaps


# --------------------------------------------------------------------------
# Optional rabin2 enrichment
# --------------------------------------------------------------------------

def run_rabin2(target: Path, out_dir: Path) -> Dict[str, str]:
    """Run rabin2 with useful flags, capturing each output to a file.

    Returns a dict of {flag_label: output_path_or_error}.
    """
    if shutil.which("rabin2") is None:
        return {}

    invocations = {
        "strings": ["-zz"],
        "imports": ["-i"],
        "exports": ["-E"],
        "sections": ["-S"],
        "info": ["-I"],
    }

    results: Dict[str, str] = {}
    for label, args in invocations.items():
        out_path = out_dir / f"rabin2_{label}.txt"
        try:
            proc = subprocess.run(
                ["rabin2", *args, str(target)],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            out_path.write_text(proc.stdout, encoding="utf-8")
            results[label] = str(out_path)
        except (subprocess.TimeoutExpired, OSError) as e:
            results[label] = f"error: {e}"
    return results


def cross_check_imports(out_dir: Path) -> List[str]:
    """Return rabin2 import lines that match dangerous-import patterns.

    This is a stronger signal than plain string matching because it confirms
    that the binary links against the function name reported by rabin2.
    """
    imports_file = out_dir / "rabin2_imports.txt"
    if not imports_file.exists():
        return []
    matched: List[str] = []
    with imports_file.open(encoding="utf-8", errors="replace") as f:
        for line in f:
            if DANGEROUS_IMPORTS.search(line):
                matched.append(line.rstrip("\n"))
    return matched


# --------------------------------------------------------------------------
# I/O helpers
# --------------------------------------------------------------------------

def write_strings_file(path: Path, items: List[Tuple[int, str]]) -> None:
    """Write offset-prefixed strings to a UTF-8 text file."""
    with path.open("w", encoding="utf-8") as f:
        for off, s in items:
            f.write(f"{off:8x} {s}\n")


def dedupe_preserving_first_offset(
    *lists: List[Tuple[int, str]],
) -> List[Tuple[int, str]]:
    """Merge offset/string lists while preserving the first offset seen.

    Later occurrences of the same string content are dropped. Order is based
    on the input list order, then each list's original order.
    """
    seen = set()
    out: List[Tuple[int, str]] = []
    for lst in lists:
        for off, s in lst:
            if s not in seen:
                seen.add(s)
                out.append((off, s))
    return out


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def main() -> int:
    """Run the recon-strings command-line workflow."""
    ap = argparse.ArgumentParser(
        description="Bucketed string extraction for vulnerability recon.",
    )
    ap.add_argument("target", type=Path, help="path to target binary")
    ap.add_argument(
        "-o", "--output", type=Path, default=None,
        help="output directory (default: ./recon_<basename>_<timestamp>)",
    )
    ap.add_argument(
        "-n", "--min-len", type=int, default=6,
        help="minimum string length (default: 6)",
    )
    ap.add_argument(
        "--no-rabin2", action="store_true",
        help="skip rabin2 enrichment even if rabin2 is available",
    )
    args = ap.parse_args()

    target: Path = args.target.resolve()
    if not target.is_file():
        print_error(f"error: not a file: {target}")
        return 1
    if not os.access(target, os.R_OK):
        print_error(f"error: not readable: {target}")
        return 1
    if args.min_len < 3:
        print_error("error: --min-len must be >= 3")
        return 2

    if args.output is None:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        out_dir = Path.cwd() / f"recon_{target.name}_{ts}"
    else:
        out_dir = args.output.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    print_success(f"[+] target:   {target}")
    print_success(f"[+] output:   {out_dir}")
    print_success(f"[+] min len:  {args.min_len}")
    print_success(f"[+] size:     {target.stat().st_size:,} bytes")
    print()

    # 1. Read the whole file once. For multi-GB binaries, mmap would be more
    # memory efficient; for typical vuln-research samples, this is simpler.
    print_info("[*] reading target...")
    data = target.read_bytes()

    # 2. Extract strings.
    print_info("[*] extracting ASCII strings...")
    ascii_strings = extract_ascii(data, args.min_len)
    print_success(f"    -> {len(ascii_strings):,}")

    print_info("[*] extracting UTF-16LE strings...")
    utf16_strings = extract_utf16le(data, args.min_len)
    print_success(f"    -> {len(utf16_strings):,}")

    write_strings_file(out_dir / "strings_ascii.txt", ascii_strings)
    write_strings_file(out_dir / "strings_utf16le.txt", utf16_strings)

    # 3. Merge + dedupe.
    print_info("[*] merging and deduplicating...")
    all_strings = dedupe_preserving_first_offset(ascii_strings, utf16_strings)
    write_strings_file(out_dir / "strings_all.txt", all_strings)
    print_success(f"    -> {len(all_strings):,} unique")

    # 4. Compile patterns and bucketize.
    print_info(f"\n[*] applying {len(BUCKETS)} bucket patterns...\n")
    compiled = {name: re.compile(pat) for name, pat in BUCKETS.items()}
    buckets = bucketize(all_strings, compiled)

    # 5. Write per-bucket files + summary.
    summary_lines = []
    summary_lines.append(f"{'BUCKET':<20}  {'HITS':>7}  FILE")
    summary_lines.append(f"{'------':<20}  {'----':>7}  ----")

    for name in sorted(buckets):
        hits = buckets[name]
        bucket_path = out_dir / f"bucket_{name}.txt"
        write_strings_file(bucket_path, hits)
        line = f"{name:<20}  {len(hits):>7}  bucket_{name}.txt"
        summary_lines.append(line)
        print(color_bucket_line(name, len(hits), f"bucket_{name}.txt"))

    # 6. Cross-bucket overlap.
    print_info("\n[*] computing cross-bucket overlap...")
    overlaps = find_overlaps(buckets)
    overlap_path = out_dir / "01_high_value_overlap.txt"
    with overlap_path.open("w", encoding="utf-8") as f:
        f.write("# strings hitting >=2 buckets (top 200), sorted by bucket count\n")
        f.write("# format: <n_buckets> <bucket_names>  ::  <string>\n\n")
        for s, n, names in overlaps[:200]:
            f.write(f"{n}  [{','.join(names)}]  ::  {s}\n")
    print_success(f"    -> {len(overlaps):,} strings hit multiple buckets")

    # 7. Optional rabin2 enrichment.
    rabin2_results: Dict[str, str] = {}
    dangerous_imports: List[str] = []
    if not args.no_rabin2:
        print_info("\n[*] rabin2 enrichment...")
        rabin2_results = run_rabin2(target, out_dir)
        if rabin2_results:
            print_success(f"    -> wrote {len(rabin2_results)} rabin2_* files")
            print_info("[*] cross-checking imports against dangerous-function set...")
            dangerous_imports = cross_check_imports(out_dir)
            (out_dir / "02_dangerous_imports.txt").write_text(
                "\n".join(dangerous_imports), encoding="utf-8"
            )
            print_warning(f"    -> {len(dangerous_imports)} dangerous imports")
        else:
            print_warning("    -> rabin2 not available, skipping")

    # 8. Write final summary + JSON report.
    summary_lines.extend([
        "",
        "-" * 60,
        f"target:        {target}",
        f"size (bytes):  {target.stat().st_size:,}",
        f"ascii strings: {len(ascii_strings):,}",
        f"utf16 strings: {len(utf16_strings):,}",
        f"unique total:  {len(all_strings):,}",
        f"overlap hits:  {len(overlaps):,}",
        f"output:        {out_dir}",
        "-" * 60,
        "",
        "next steps:",
        f"  - cat {out_dir}/00_summary.txt",
        f"  - less {out_dir}/01_high_value_overlap.txt",
        f"  - less {out_dir}/bucket_dangerous_funcs.txt",
        f"  - less {out_dir}/bucket_format_strings.txt",
        f"  - less {out_dir}/bucket_hardcoded_secrets.txt",
    ])
    if rabin2_results:
        summary_lines.append(f"  - less {out_dir}/02_dangerous_imports.txt")

    (out_dir / "00_summary.txt").write_text(
        "\n".join(summary_lines) + "\n", encoding="utf-8"
    )

    # JSON report — for downstream tooling / pipelines.
    report = {
        "target": str(target),
        "target_size": target.stat().st_size,
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "min_len": args.min_len,
        "counts": {
            "ascii": len(ascii_strings),
            "utf16le": len(utf16_strings),
            "unique_total": len(all_strings),
            "overlap": len(overlaps),
        },
        "buckets": {name: len(hits) for name, hits in buckets.items()},
        "rabin2": rabin2_results,
        "dangerous_imports": dangerous_imports,
        "top_overlaps": [
            {"string": s, "n_buckets": n, "buckets": names}
            for s, n, names in overlaps[:50]
        ],
    }
    (out_dir / "report.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )

    print_success(f"\n[+] done — full summary in {out_dir}/00_summary.txt")
    print_success(f"[+] JSON report in {out_dir}/report.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```


---

###### Step 1. Make the script Executable: 
```bash
chmod +x ~/Tools/recon-strings.py
```

###### Step 2. Create a system-wide command symlink: 
```bash
sudo ln -sf ~/Tools/recon-strings.py /usr/local/bin/recon-strings
```

###### Step 3. Verify the command resolves  
```bash
which recon-strings  
```
  
###### Step 4. Test the CLI help  
```bash
recon-strings -h
```


```bash
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc  
```
```bash
source ~/.zshrc
```



---


###### Run:
```bash
recon-strings ./target_binary -o ./recon_out -n 6
```
***Example:***
```bash
recon-strings ../bin/CrusaderTrackerApplication.exe -o ./recon_out -n 6
```
![[Pasted image 20260501085704.png]]

###### Disable color when needed:
```
NO_COLOR=1 recon-strings ./target_binary
```


```bash
cat /home/briananderson/Assessments/Crusader_MCSF/A_Artifacts/recon_out/00_summary.txt
```
![[Pasted image 20260501091410.png]]

