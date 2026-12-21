# MachO Inspector

A dependency-free Python CLI for read-only inspection of thin Mach-O binaries. An early-stage project for developers studying executable formats.

## Usage

Requires Python 3.9+. From this directory:

```sh
python -m macho_inspector path/to/binary
python -m macho_inspector path/to/binary --strings
python -m macho_inspector path/to/binary --csv sections.csv
python -m macho_inspector old_binary --compare new_binary
```

JSON is printed to stdout. Optional CSV contains section metadata. Compare reports changed metadata fields, not semantic function equivalence.

## Features and limitations

- 32/64-bit thin Mach-O, both byte orders; ARM64/ARM64e architecture labels.
- Headers, UUID, linked libraries, segments, sections, symbol names and printable ASCII strings.
- No fat/universal binary parsing, disassembly, decryption or runtime instrumentation. Reads entire files into memory. Initial tests use synthetic fixtures; real-world compatibility is not yet established.
- Inspect files you are authorized to analyze.

## Development

```sh
python -m unittest discover -s tests -v
```

Contributions with reproducible tests and format documentation are welcome. Do not upload proprietary binaries as fixtures.

MIT licensed.
