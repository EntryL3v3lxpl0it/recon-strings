# recon-strings

Bucketed binary string extraction for vulnerability recon, reverse engineering, and secure code review.

`recon-strings` extracts ASCII and UTF-16LE strings from binaries, preserves file offsets, groups findings into attack-surface categories, and generates text plus JSON reports for authorized security research.

## Purpose

This tool is built for early-stage binary reconnaissance. It helps identify high-value strings related to:

- HTTP routes
- API surfaces
- JSON schemas
- ZMQ / IPC references
- Database usage
- Crypto indicators
- Auth strings
- Filesystem paths
- Error handling
- Debug logging
- Format strings
- Network indicators
- Version and build metadata
- Dangerous functions
- Potential hardcoded secrets

It is intended for controlled lab work, vulnerability research, reverse engineering, and secure code review.

## Features

- Extracts ASCII strings
- Extracts UTF-16LE strings
- Preserves file offsets
- Deduplicates extracted strings
- Buckets strings into vulnerability-recon categories
- Detects strings appearing across multiple buckets
- Generates human-readable reports
- Generates structured JSON output
- Optionally enriches results with `rabin2` output when radare2 is installed

## Requirements

- Python 3.8+

No external Python libraries are required.

#### Optional:

rabin2

Install radare2 if you want import, export, section, and binary metadata enrichment.

## Installation

Clone the repo:
```bash
git clone https://github.com/EntryL3v3lxpl0it/recon-strings.git
```
```bash
cd recon-strings
```

Make the script executable:
```bash
chmod +x recon-strings.py
```



## Usage

Basic usage:
```bash
python3 recon-strings.py <target_binary>
```

With output directory:
```bash
python3 recon-strings.py <target_binary> -o ./recon_out
```

With minimum string length:
```bash
python3 recon-strings.py <target_binary> -o ./recon_out -n 6
```


Using the installed command:
```bash
recon-strings ./target_binary -o ./recon_out -n 6
```


Disable rabin2 enrichment:
```bash
recon-strings ./target_binary -o ./recon_out -n 6 --no-rabin2
```


Disable colorized console output:
```bash
NO_COLOR=1 recon-strings ./target_binary
```

Example
```bash
python3 recon-strings.py ../bin/target_binary.exe -o ./recon_out -n 6
```
Review the summary:
```bash
cat ./recon_out/00_summary.txt
```

Review high-value overlaps:
```bash
less ./recon_out/01_high_value_overlap.txt
```


Review dangerous function indicators:
```bash
less ./recon_out/bucket_dangerous_funcs.txt
```

Review potential hardcoded secrets:
```bash
less ./recon_out/bucket_hardcoded_secrets.txt
```

### Review structured output:

The script currently groups strings into the following categories:

- http_routes
- api_surface
- json_schema
- zmq_ipc
- database
- crypto
- auth
- paths
- errors
- debug_logging
- format_strings
- network
- version_build
- dangerous_funcs
- hardcoded_secrets


### Interpreting Results

This tool does not prove a vulnerability by itself. It identifies indicators worth reviewing.

Examples:

- A route string can identify attack surface.
- A dangerous function string can identify code worth tracing.
- A hardcoded secret match can indicate a potential credential exposure.
- A format string match can identify input-handling code worth reviewing.
- A database string can identify storage logic, query construction, or local persistence.
- Cross-bucket overlap is higher signal because one string matched multiple categories.

Use results as triage input for static analysis, dynamic testing, fuzzing, debugger validation, and source-to-binary correlation.

## Security Notice

This project is intended for authorized security research, lab analysis, secure code review, and software assurance work only.

Do not use this tool against systems, software, or binaries you do not have permission to assess.

Author
@EntryL3v3l_xpl0it

License

MIT License
