"""Build-time PE32 composition; no runtime loader, extracted DLL or process.

Packaging primitive. Inputs are operator-built artifacts, never
untrusted downloads. The caller must pin both inputs and select an exported
stdcall install function. V2 is checked by embedded_image/tls_image_guard;
this tool does not publish a player patch. Its seal detects corruption, not
publisher identity; delivery must still pin the complete target hash.
"""
from __future__ import annotations
import hashlib
import struct
import pefile

LIMIT = 64 * 1024 * 1024
MAGIC = b'AVEXE-GRAFT-V2\0\0'
FOOTER = struct.Struct('<16s8I32s')


def align(n, a):
    return (n + a - 1) & -a


def u32(data, off):
    return struct.unpack_from('<I', data, off)[0]


def put32(data, off, value):
    struct.pack_into('<I', data, off, value & 0xffffffff)


def parse(data, expected):
    if not 0 < len(data) <= LIMIT or hashlib.sha256(data).hexdigest() != expected:
        raise ValueError('Input hash or size mismatch')
    p = pefile.PE(data=data)
    o = p.OPTIONAL_HEADER
    if (p.FILE_HEADER.Machine != 0x14c or o.Magic != 0x10b or
            o.SectionAlignment != 4096 or o.FileAlignment != 512 or
            p.FILE_HEADER.PointerToSymbolTable or o.DATA_DIRECTORY[4].Size or
            o.DATA_DIRECTORY[11].Size or o.DATA_DIRECTORY[13].Size):
        raise ValueError('Unsupported PE32 layout')
    if o.SizeOfImage > LIMIT or not hasattr(p, 'DIRECTORY_ENTRY_BASERELOC'):
        raise ValueError('Relocatable bounded image required')
    return p


def relocations(p):
    result = []
    for b in p.DIRECTORY_ENTRY_BASERELOC:
        for e in b.entries:
            if e.type == 0:
                continue
            if e.type != 3:
                raise ValueError('Only PE32 HIGHLOW relocations are supported')
            result.append(e.rva)
    if len(result) != len(set(result)):
        raise ValueError('Duplicate relocation')
    return result


def relocation_table(rvas):
    pages = {}
    for rva in sorted(rvas):
        pages.setdefault(rva & ~4095, []).append(0x3000 | (rva & 4095))
    out = bytearray()
    for page, entries in pages.items():
        if len(entries) % 2:
            entries.append(0)
        out += struct.pack('<II', page, 8 + len(entries)*2)
        out += struct.pack('<'+'H'*len(entries), *entries)
    return out


def compose(host_bytes, payload_bytes, host_sha, payload_sha, install_export):
    host, payload = parse(host_bytes, host_sha), parse(payload_bytes, payload_sha)
    h, p = host.OPTIONAL_HEADER, payload.OPTIONAL_HEADER
    if host.get_overlay_data_start_offset() is not None:
        raise ValueError('Host overlay is not supported')
    if any(p.DATA_DIRECTORY[i].Size for i in (2, 3, 6, 9, 10, 14)):
        raise ValueError('Payload must not require resources, exceptions, TLS, load config or CLR startup')
    exports = {x.name.decode('ascii'): x.address for x in payload.DIRECTORY_ENTRY_EXPORT.symbols if x.name and not x.forwarder}
    if install_export not in exports:
        raise ValueError('Missing installer export')
    # Debug/relocation-only payload sections are not executable dependencies.
    sections = [s for s in payload.sections if not s.Characteristics & 0x02000000]
    if any(s.Characteristics & 0xa0000000 == 0xa0000000 for s in host.sections + sections):
        raise ValueError('Writable executable sections are forbidden')
    count = len(host.sections) + len(sections) + 2  # immutable metadata + RX entry
    table = host.sections[0].get_file_offset()
    old_headers = h.SizeOfHeaders
    new_headers = align(table + 40*count, 512)
    if count > 96 or new_headers > host.sections[0].VirtualAddress or new_headers < old_headers:
        raise ValueError('Insufficient header address space')
    shift = new_headers-old_headers
    out = bytearray(host_bytes[:old_headers]) + bytearray(shift) + bytearray(host_bytes[old_headers:])
    out[table:table+40*count] = bytes(40*count)
    headers = []
    for s in host.sections:
        raw = bytearray(s.__pack__())
        if s.SizeOfRawData:
            put32(raw, 20, s.PointerToRawData+shift)
        headers.append(raw)
    # PE debug entries contain file offsets, unlike RVA-based directories.
    for d in getattr(host, 'DIRECTORY_ENTRY_DEBUG', []):
        if d.struct.PointerToRawData:
            put32(out, d.struct.get_field_absolute_offset('PointerToRawData')+shift,
                  d.struct.PointerToRawData+shift)
    rva_shift = align(h.SizeOfImage, 4096)-sections[0].VirtualAddress
    address_shift = h.ImageBase+rva_shift-p.ImageBase
    payload_map = {}
    for i, s in enumerate(sections):
        raw_start = align(len(out), 512)
        out.extend(bytes(raw_start-len(out)))
        raw = bytearray(s.get_data())
        out.extend(raw)
        hdr = bytearray(s.__pack__())
        hdr[:8] = ('.av%02d' % i).encode().ljust(8, b'\0')
        put32(hdr, 12, s.VirtualAddress+rva_shift)
        put32(hdr, 20, raw_start if s.SizeOfRawData else 0)
        headers.append(hdr)
        payload_map[s.VirtualAddress] = (s, raw_start)
    def target(rva, size=4):
        for s, start in payload_map.values():
            relative = rva-s.VirtualAddress
            if 0 <= relative and relative+size <= s.SizeOfRawData:
                return start+relative
        raise ValueError('Payload dependency points outside retained file-backed sections')
    payload_relocs = relocations(payload)
    for rva in payload_relocs:
        off = target(rva)
        value = u32(out, off)
        # HIGHLOW applies the delta to the entire relocation word. A linker
        # addend (e.g. function - game-RVA - 5) can lie below ImageBase.
        put32(out, off, value+address_shift)
    descriptors = bytearray()
    for d in host.DIRECTORY_ENTRY_IMPORT:
        descriptors += d.struct.__pack__()
    for d in payload.DIRECTORY_ENTRY_IMPORT:
        descriptor = bytearray(d.struct.__pack__())
        if not d.struct.OriginalFirstThunk or d.struct.TimeDateStamp:
            raise ValueError('Unbound explicit import lookup table required')
        for field in (0, 12, 16):
            put32(descriptor, field, u32(descriptor, field)+rva_shift)
        # PE import thunks contain RVAs; they are not base relocations.
        for table_rva in (d.struct.OriginalFirstThunk, d.struct.FirstThunk):
            for i in range(len(d.imports)):
                off = target(table_rva+4*i)
                value = u32(out, off)
                if not value & 0x80000000:
                    target(value, 3)
                    put32(out, off, value+rva_shift)
            if u32(out, target(table_rva+4*len(d.imports))) != 0:
                raise ValueError('Missing import terminator')
        descriptors += descriptor
    descriptors += bytes(20)
    cursor = align(max(s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData) for s in sections)+rva_shift, 4096)
    def append_section(name, data, flags):
        nonlocal cursor
        rva, raw = cursor, align(len(out), 512)
        out.extend(bytes(raw-len(out)))
        size = align(len(data), 512)
        out.extend(data); out.extend(bytes(size-len(data)))
        headers.append(struct.pack('<8sIIIIIIHHI',name.ljust(8,b'\0'),len(data),rva,size,raw,0,0,0,0,flags))
        cursor += align(len(data),4096)
        return rva, raw
    exit_iat = next((i.address-h.ImageBase for d in host.DIRECTORY_ENTRY_IMPORT
                     for i in d.imports if i.name == b'ExitProcess' and d.dll.lower() == b'kernel32.dll'), None)
    if exit_iat is None:
        raise ValueError('Host ExitProcess import required')
    # Preserve initial flags/registers before the original entry point. The
    # stdcall install(NULL) runs outside loader lock; failure exits immediately.
    entry_rva = cursor
    code = bytearray(b'\x9c\x60\x6a\x00\xe8')
    code += struct.pack('<i',exports[install_export]+rva_shift-(entry_rva+9))
    code += b'\x85\xc0\x75\x07\x61\x9d\xe9'
    code += struct.pack('<i',h.AddressOfEntryPoint-(entry_rva+20))
    code += b'\x50\xff\x15'+struct.pack('<I',h.ImageBase+exit_iat)+b'\xcc'
    append_section(b'.aventry', code, 0x60000020)
    relocs = relocation_table(relocations(host)+[r+rva_shift for r in payload_relocs]+[entry_rva+23])
    import_rva, _ = append_section(b'.avmeta',descriptors+relocs,0x40000040)
    for i, hdr in enumerate(headers):
        out[table+40*i:table+40*(i+1)] = hdr
    struct.pack_into('<H',out,host.FILE_HEADER.get_field_absolute_offset('NumberOfSections'),count)
    for field,value in [('SizeOfHeaders',new_headers),('SizeOfImage',cursor),('AddressOfEntryPoint',entry_rva),('CheckSum',0)]:
        put32(out,h.get_field_absolute_offset(field),value)
    # Keep the host IAT directory: its import slots can live in a read-only
    # section and Windows needs that range while binding them. Added payload
    # IAT slots remain in their own writable .idata section.
    for index,rva,size in [(1,import_rva,len(descriptors)),(5,import_rva+len(descriptors),len(relocs))]:
        off = h.DATA_DIRECTORY[index].get_file_offset()
        struct.pack_into('<II',out,off,rva,size)
    header_offset = len(out)
    out += host_bytes[:old_headers]
    seal=hashlib.sha256(out).digest()
    out += FOOTER.pack(MAGIC,2,len(host_bytes),old_headers,new_headers,header_offset,old_headers,header_offset,0,seal)
    if len(out)>LIMIT:
        raise ValueError('Combined image exceeds bound')
    receipt={'schema':2,'hostSha256':host_sha,'payloadSha256':payload_sha,'targetSha256':hashlib.sha256(out).hexdigest(),
             'entryRva':entry_rva,'payloadRvaShift':rva_shift,'originalEntryRva':h.AddressOfEntryPoint,
             'headerShift':shift,'sections':count,'exports':{n:r+rva_shift for n,r in exports.items()}}
    if recover(out) != host_bytes:
        raise ValueError('Original reconstruction failed')
    return bytes(out),receipt


def recover(data):
    if not FOOTER.size < len(data) <= LIMIT:
        raise ValueError('Invalid envelope size')
    magic,version,length,old,new,offset,saved,body,reserved,seal = FOOTER.unpack_from(data,len(data)-FOOTER.size)
    if (magic!=MAGIC or version!=2 or reserved or old!=saved or offset!=body or
            not 512<=old<=new<=4096 or new%512 or old%512 or
            length<old or length+new-old>offset or offset+saved+FOOTER.size!=len(data)):
        raise ValueError('Invalid envelope')
    if hashlib.sha256(data[:-FOOTER.size]).digest()!=seal:
        raise ValueError('Envelope corruption detected')
    original_header = data[offset:offset+saved]
    p = pefile.PE(data=original_header,fast_load=True)
    if p.OPTIONAL_HEADER.SizeOfHeaders != old:
        raise ValueError('Invalid saved header')
    shift=new-old
    out=bytearray(original_header)+bytearray(data[new:length+shift])
    p=pefile.PE(data=out,fast_load=True)
    debug=p.OPTIONAL_HEADER.DATA_DIRECTORY[6]
    if debug.Size:
        start=p.get_offset_from_rva(debug.VirtualAddress)
        if debug.Size%28 or start+debug.Size>len(out):
            raise ValueError('Invalid debug directory')
        for off in range(start,start+debug.Size,28):
            value=u32(out,off+24)
            if value:
                if value<new or value>=length+shift:
                    raise ValueError('Invalid debug file pointer')
                put32(out,off+24,value-shift)
    return bytes(out)


def main():
    import argparse
    import json
    from pathlib import Path
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host',type=Path,required=True)
    parser.add_argument('--payload',type=Path,required=True)
    parser.add_argument('--host-sha256',required=True)
    parser.add_argument('--payload-sha256',required=True)
    parser.add_argument('--installer',required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    receipt_path=args.output.with_suffix(args.output.suffix+'.json')
    if args.output.exists() or receipt_path.exists():
        parser.error('Output and receipt must be new files; inputs are never modified.')
    def bounded(path):
        with path.open('rb') as stream:return stream.read(LIMIT+1)
    try:
        result,receipt=compose(bounded(args.host),bounded(args.payload),
                               args.host_sha256,args.payload_sha256,args.installer)
    except (ValueError,pefile.PEFormatError) as error:
        parser.error(str(error))
    with args.output.open('xb') as stream:stream.write(result)
    with receipt_path.open('x') as stream:json.dump(receipt,stream,indent=2);stream.write('\n')
    print(json.dumps({'targetSha256':receipt['targetSha256'],'bytes':len(result)}))


if __name__=='__main__':main()
