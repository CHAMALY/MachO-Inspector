import argparse
import csv
import json
import re
import sys
from pathlib import Path
from . import inspect


def main():
    p = argparse.ArgumentParser(description='Read-only Mach-O inspector')
    p.add_argument('file', type=Path)
    p.add_argument('--compare', type=Path)
    p.add_argument('--strings', action='store_true')
    p.add_argument('--csv', type=Path, help='Export section metadata')
    args = p.parse_args()
    try:
        result = inspect(args.file)
        if args.strings:
            result['strings'] = [m.group().decode('ascii') for m in re.finditer(rb'[ -~]{6,}',args.file.read_bytes())]
        if args.compare:
            other = inspect(args.compare)
            result = {k: {'before':v,'after':other[k]} for k,v in result.items() if k in other and v != other[k]}
        if args.csv:
            if args.compare: p.error('--csv cannot be combined with --compare')
            with args.csv.open('w',newline='',encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow(['segment','section','address','size'])
                for seg in result['segments']:
                    for sec in seg['sections']:
                        writer.writerow([seg['name'],sec['name'],sec['address'],sec['size']])
        print(json.dumps(result,indent=2))
    except (OSError,ValueError) as exc:
        print(str(exc),file=sys.stderr)
        return 1
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
