"""Read-only Mach-O metadata inspection."""
import struct
import uuid
from pathlib import Path


def inspect(path):
    data = Path(path).read_bytes()
    return parse(data)


def parse(data):
    formats = {b'\xcf\xfa\xed\xfe': ('<', True), b'\xfe\xed\xfa\xcf': ('>', True), b'\xce\xfa\xed\xfe': ('<', False), b'\xfe\xed\xfa\xce': ('>', False)}
    if data[:4] not in formats:
        raise ValueError('Unsupported magic: expected a thin Mach-O file')
    e, wide = formats[data[:4]]
    header = 32 if wide else 28
    if len(data) < header:
        raise ValueError('Truncated header')
    cpu, subtype, kind, count, size, flags = struct.unpack_from(e+'6I', data, 4)
    end = header + size
    if end > len(data) or count > size // 8:
        raise ValueError('Invalid load command table')
    arch = {0x100000c: 'ARM64e' if subtype & 0xffffff == 2 else 'ARM64', 0x1000007:'x86_64', 12:'ARM', 7:'x86'}.get(cpu, hex(cpu))
    result = dict(architecture=arch, bits=64 if wide else 32, file_type=kind, flags=flags, uuid=None, dependencies=[], segments=[], symbols=[])
    pos = header
    def name(raw):
        return raw.split(b'\0',1)[0].decode('utf-8','replace')
    for _ in range(count):
        if pos+8 > end: raise ValueError('Truncated command')
        cmd, n = struct.unpack_from(e+'II',data,pos)
        if n < 8 or pos+n > end: raise ValueError('Invalid command size')
        if cmd == 0x1b and n >= 24:
            result['uuid'] = str(uuid.UUID(bytes=data[pos+8:pos+24]))
        elif cmd & 0x7fffffff in (12, 24, 31, 32, 35) and n >= 24:
            off = struct.unpack_from(e+'I',data,pos+8)[0]
            if 24 <= off < n: result['dependencies'].append(name(data[pos+off:pos+n]))
        elif cmd in (1, 25):
            w = cmd == 25
            base, stride = (72,80) if w else (56,68)
            if n < base: raise ValueError('Truncated segment')
            addr, length = struct.unpack_from(e+('QQ' if w else 'II'),data,pos+24)
            ns = struct.unpack_from(e+'I',data,pos+(64 if w else 48))[0]
            if base+ns*stride > n: raise ValueError('Truncated sections')
            sections = []
            for i in range(ns):
                p = pos+base+i*stride
                a,s = struct.unpack_from(e+('QQ' if w else 'II'),data,p+32)
                sections.append(dict(name=name(data[p:p+16]), address=a, size=s))
            result['segments'].append(dict(name=name(data[pos+8:pos+24]), address=addr,size=length,sections=sections))
        elif cmd == 2 and n >= 24:
            symoff, ns, stroff, strs = struct.unpack_from(e+'4I',data,pos+8)
            stride = 16 if wide else 12
            if symoff+ns*stride > len(data) or stroff+strs > len(data): raise ValueError('Invalid symbol table')
            for i in range(ns):
                idx = struct.unpack_from(e+'I',data,symoff+i*stride)[0]
                if 0 < idx < strs:
                    stop = data.find(b'\0',stroff+idx,stroff+strs)
                    if stop != -1: result['symbols'].append(name(data[stroff+idx:stop]))
        pos += n
    return result
