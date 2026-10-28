"""Bounded BPS generation for a larger, composed game executable.

Reuse only caller-provided source spans whose bytes actually match. This avoids
shipping the original game when its PE headers grow and its sections move on
disk. SourceRead, TargetRead and SourceCopy are standard BPS operations. No
TargetCopy, compression extension or custom patcher is required.
"""
import struct
import zlib

LIMIT = 64 * 1024 * 1024


def number(value):
    if not isinstance(value, int) or not 0 <= value < 1 << 56:
        raise ValueError('Invalid BPS number')
    out = bytearray()
    while True:
        low = value & 127
        value >>= 7
        if not value:
            out.append(low | 128)
            return bytes(out)
        out.append(low)
        value -= 1


def _equal_runs(source, target, source_start, target_start, length):
    """Compare whole blocks first; inspect individual bytes only in changed blocks."""
    run = None
    end = target_start + length
    for start in range(target_start, end, 4096):
        stop = min(start + 4096, end)
        offset = source_start + start - target_start
        if source[offset:offset + stop - start] == target[start:stop]:
            if run is None:
                run = start
            continue
        for pos in range(start, stop):
            if source[source_start + pos - target_start] == target[pos]:
                if run is None:
                    run = pos
            elif run is not None:
                if pos - run >= 16:
                    yield run, source_start + run - target_start, pos - run
                run = None
    if run is not None and end - run >= 16:
        yield run, source_start + run - target_start, end - run


def build(source, target, spans):
    """spans: ordered (target offset, source offset, length), never overlapping."""
    if not 0 < len(source) <= LIMIT or not 0 < len(target) <= LIMIT:
        raise ValueError('Invalid BPS input size')
    out = bytearray(b'BPS1' + number(len(source)) + number(len(target)) + number(0))
    position = relative = previous_end = 0

    def literal(stop):
        nonlocal position
        if stop > position:
            out.extend(number(((stop - position - 1) << 2) | 1))
            out.extend(target[position:stop])
            position = stop

    for start, offset, length in spans:
        if (any(type(n) is not int for n in (start, offset, length)) or length <= 0 or
                start < previous_end or offset < 0 or start + length > len(target) or
                offset + length > len(source)):
            raise ValueError('Invalid BPS source span')
        previous_end = start + length
        for target_pos, source_pos, count in _equal_runs(source, target, offset, start, length):
            literal(target_pos)
            if target_pos == source_pos:
                out.extend(number((count - 1) << 2))
            else:
                out.extend(number(((count - 1) << 2) | 2))
                delta = source_pos - relative
                out.extend(number((abs(delta) << 1) | (delta < 0)))
                relative = source_pos + count
            position += count
    literal(len(target))
    out.extend(struct.pack('<II', zlib.crc32(source), zlib.crc32(target)))
    out.extend(struct.pack('<I', zlib.crc32(out)))
    if len(out) > LIMIT:
        raise ValueError('Patch exceeds size limit')
    return bytes(out)


def apply(source, patch):
    """Offline build preflight. Publication must pin SHA-256 in addition to CRC."""
    if len(source) > LIMIT or not 19 <= len(patch) <= LIMIT or patch[:4] != b'BPS1':
        raise ValueError('Invalid BPS header/size')
    source_crc, target_crc, patch_crc = struct.unpack_from('<III', patch, len(patch) - 12)
    if zlib.crc32(source) != source_crc or zlib.crc32(patch[:-4]) != patch_crc:
        raise ValueError('BPS checksum mismatch')
    cursor, end = 4, len(patch) - 12

    def read():
        nonlocal cursor
        value, shift = 0, 1
        for _ in range(8):
            if cursor >= end:
                raise ValueError('Truncated BPS number')
            byte = patch[cursor]
            cursor += 1
            value += (byte & 127) * shift
            if byte & 128:
                return value
            shift <<= 7
            value += shift
        raise ValueError('Oversized BPS number')

    source_size, target_size, metadata = read(), read(), read()
    if source_size != len(source) or target_size > LIMIT or metadata > end - cursor:
        raise ValueError('Invalid BPS sizes')
    cursor += metadata
    out = bytearray()
    relative = 0
    while cursor < end:
        command = read()
        action, length = command & 3, (command >> 2) + 1
        if length > target_size - len(out):
            raise ValueError('BPS target overflow')
        if action == 0:
            if length > len(source) - len(out):
                raise ValueError('BPS source overflow')
            out.extend(source[len(out):len(out) + length])
        elif action == 1:
            if length > end - cursor:
                raise ValueError('Truncated BPS literal')
            out.extend(patch[cursor:cursor + length])
            cursor += length
        elif action == 2:
            delta = read()
            relative += -(delta >> 1) if delta & 1 else delta >> 1
            if relative < 0 or relative + length > len(source):
                raise ValueError('BPS source copy overflow')
            out.extend(source[relative:relative + length])
            relative += length
        else:
            raise ValueError('Unsupported BPS action')
    if len(out) != target_size or zlib.crc32(out) != target_crc:
        raise ValueError('BPS target mismatch')
    return bytes(out)
