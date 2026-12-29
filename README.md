# Backup Integrity Check

A small offline command-line utility to create a SHA-256 inventory of files, detect missing, changed, and new files, verify manifest integrity, and safely preview restore candidates. It never uploads data.

## Requirements

Python 3.10 or newer; standard library only.

## Install

```sh
python -m pip install .
```

## Safety

This utility works locally and has no network or upload functionality. Review output before taking action. See [SECURITY.md](SECURITY.md).
