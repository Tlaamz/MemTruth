"""resolve symbol names and decode instruction previews from memory."""
import bisect
import struct
from typing import Callable, List, Optional, Tuple

try:
    import capstone as _capstone
    _CS64 = _capstone.Cs(_capstone.CS_ARCH_X86, _capstone.CS_MODE_64)
    _CS32 = _capstone.Cs(_capstone.CS_ARCH_X86, _capstone.CS_MODE_32)
except Exception:
    _capstone = None
    _CS64 = None
    _CS32 = None


def disassemble_snippet(
    raw_bytes: bytes, base_va: int, is_64bit: bool = True, max_insns: int = 4
) -> str:
    """keep the bytes visible in hex if decoding fails."""
    if not raw_bytes:
        return ""
    cs = _CS64 if is_64bit else _CS32
    if cs is None:
        return raw_bytes[:16].hex()
    insns = []
    for insn in cs.disasm(raw_bytes[:48], base_va):
        op = f" {insn.op_str}" if insn.op_str else ""
        insns.append(f"{insn.mnemonic}{op}")
        if len(insns) >= max_insns:
            break
    return "; ".join(insns) if insns else raw_bytes[:16].hex()


def split_diff_hunks(diff_offsets: List[int], max_gap: int = 8) -> List[Tuple[int, int]]:
    """group nearby changed bytes and count the changes in each group."""
    if not diff_offsets:
        return []
    hunks: List[Tuple[int, int]] = []
    start = prev = diff_offsets[0]
    cnt = 1
    for off in diff_offsets[1:]:
        if off - prev <= max_gap:
            cnt += 1
        else:
            hunks.append((start, cnt))
            start = off
            cnt = 1
        prev = off
    hunks.append((start, cnt))
    return hunks


def classify_patch_target(
    patched_bytes: bytes,
    patch_va: int,
    is_64bit: bool = True,
    resolve_va: Optional[Callable[[int], str]] = None,
    bytes_changed: int = 0,
) -> str:
    """classify an observed change and resolve its destination where possible."""
    if not patched_bytes:
        return "UNKNOWN"
    if bytes_changed >= 256:
        pct = min(100.0, (bytes_changed / 4096.0) * 100.0)
        return f"LARGE_BYTE_DIFFERENCE ({bytes_changed}B / {pct:.1f}% of page)"
    cs = _CS64 if is_64bit else _CS32
    if cs is None:
        return "PATCH_NO_CAPSTONE"
    insns = list(cs.disasm(patched_bytes[:32], patch_va))
    if not insns:
        return "RAW_DATA_PATCH"

    # a register can carry the destination across two instructions
    if len(insns) >= 2 and insns[0].mnemonic in ("movabs", "mov") and insns[1].mnemonic in ("jmp", "call"):
        parts = [p.strip() for p in insns[0].op_str.split(",")]
        if len(parts) == 2 and parts[1].startswith(("0x", "-0x")) or (len(parts) == 2 and parts[1].isdigit()):
            try:
                tgt = int(parts[1], 0)
                desc = resolve_va(tgt) if resolve_va else hex(tgt)
                return f"TRAMPOLINE -> {desc}"
            except Exception:
                pass

    # the destination follows the indirect branch in memory
    if is_64bit and len(patched_bytes) >= 14 and patched_bytes[:6] == b"\xff\x25\x00\x00\x00\x00":
        tgt = struct.unpack_from("<Q", patched_bytes, 6)[0]
        desc = resolve_va(tgt) if resolve_va else hex(tgt)
        return f"TRAMPOLINE -> {desc}"

    # the two immediate operands form one address
    if (
        is_64bit
        and len(patched_bytes) >= 14
        and patched_bytes[0] == 0x68
        and patched_bytes[5:9] == b"\xc7\x44\x24\x04"
        and patched_bytes[13] == 0xC3
    ):
        lo32 = struct.unpack_from("<I", patched_bytes, 1)[0]
        hi32 = struct.unpack_from("<I", patched_bytes, 9)[0]
        tgt = (hi32 << 32) | lo32
        desc = resolve_va(tgt) if resolve_va else hex(tgt)
        return f"PUSH_RET_TRAMPOLINE -> {desc}"

    if insns[0].mnemonic in ("jmp", "call"):
        op = insns[0].op_str.strip()
        try:
            tgt = int(op, 0)
            desc = resolve_va(tgt) if resolve_va else hex(tgt)
            return f"DETOUR -> {desc}"
        except Exception:
            return f"INDIRECT_BRANCH ({insns[0].mnemonic} {op})"

    # the return can use an address supplied by the preceding push
    mnems = [i.mnemonic for i in insns[:3]]
    if len(mnems) >= 2 and mnems[0] == "push" and mnems[1] == "ret":
        op = insns[0].op_str.strip()
        try:
            tgt = int(op, 0)
            desc = resolve_va(tgt) if resolve_va else hex(tgt)
            return f"PUSH_RET_TRAMPOLINE -> {desc}"
        except Exception:
            return f"PUSH_RET_TRAMPOLINE ({op})"

    if mnems[0] == "ret" or (len(mnems) >= 2 and mnems[1] == "ret" and mnems[0] in ("xor", "mov", "sub")):
        return f"RETURN_SEQUENCE ({'; '.join(i.mnemonic + (' ' + i.op_str if i.op_str else '') for i in insns[:2])})"

    return "INLINE_CODE_PATCH"


def align_hunk_instruction_start(
    b_shar: bytes,
    b_priv: bytes,
    h_off: int,
    h_cnt: int,
    page_rva_base: int,
    sym_idx: Optional["SymbolTableIndex"] = None,
    is_64bit: bool = True,
) -> int:
    """a shared prefix can leave the first changed byte inside an instruction."""
    if not is_64bit or h_off < 1 or h_cnt >= 256 or h_off >= len(b_priv) or h_off >= len(b_shar):
        return h_off
    prev_p = b_priv[h_off - 1]
    if prev_p != b_shar[h_off - 1] or not (0x40 <= prev_p <= 0x4F):
        return h_off
    # a symbol boundary anchors the start of the instruction
    if sym_idx is not None and sym_idx.has_exact_rva(page_rva_base + h_off - 1):
        return h_off - 1
    # without symbols, require a matching instruction pattern
    cur_op = b_priv[h_off]
    if 0xB8 <= cur_op <= 0xBF and h_off + 9 < len(b_priv):
        nxt = b_priv[h_off + 9]
        if nxt == 0xFF or (0x50 <= nxt <= 0x57):
            return h_off - 1
    return h_off


class SymbolTableIndex:
    """look up the nearest preceding symbol by image offset or file offset."""

    def __init__(
        self,
        entries: List[Tuple[int, str]],
        module_name: str = "",
        is_64bit: Optional[bool] = None,
    ):
        entries.sort(key=lambda x: x[0])
        self.module_name = module_name
        self.is_64bit = is_64bit
        self.rvas = [e[0] for e in entries]
        self.names = [e[1] for e in entries]

    def __len__(self) -> int:
        return len(self.rvas)

    def has_exact_rva(self, rva: int) -> bool:
        if not self.rvas:
            return False
        idx = bisect.bisect_left(self.rvas, rva)
        return idx < len(self.rvas) and self.rvas[idx] == rva

    def resolve(self, rva: int, max_delta: int = 0x20000) -> str:
        if not self.rvas:
            return f"{self.module_name}+0x{rva:x}" if self.module_name else f"+0x{rva:x}"
        idx = bisect.bisect_right(self.rvas, rva) - 1
        if idx >= 0:
            delta = rva - self.rvas[idx]
            if delta <= max_delta:
                prefix = f"{self.module_name}!" if self.module_name else ""
                return f"{prefix}{self.names[idx]}+0x{delta:x}" if delta else f"{prefix}{self.names[idx]}"
        return f"{self.module_name}+0x{rva:x}" if self.module_name else f"+0x{rva:x}"


def _is_clean_ascii_ident(s: str, allow_space: bool = False) -> bool:
    """exclude control characters from identifiers used in reports."""
    if not s or len(s) > 128:
        return False
    lo = 0x20 if allow_space else 0x21
    return all(lo <= ord(ch) <= 0x7E for ch in s)


def sanitize_module_name(raw_name: Optional[str], fallback: str = "") -> str:
    """strip directory components and reject invalid text in module names."""
    if not isinstance(raw_name, str) or not raw_name:
        return fallback
    if "\n" in raw_name or "\r" in raw_name or "\t" in raw_name or "\x00" in raw_name:
        return fallback
    base = raw_name.replace("\\", "/").rsplit("/", 1)[-1].strip()
    if not base or len(base) > 96:
        return fallback
    ascii_ok = sum(1 for ch in base if 0x20 <= ord(ch) <= 0x7E)
    if ascii_ok < len(base):
        return fallback
    return base


def _read_cstr(read_rva: Callable[[int, int], Optional[bytes]], rva: int, max_len: int = 128) -> str:
    if not rva:
        return ""
    data = read_rva(rva, max_len)
    if not data:
        return ""
    nul = data.find(b"\x00")
    raw = data[:nul] if nul >= 0 else data
    try:
        s = raw.decode("ascii")
    except UnicodeDecodeError:
        return ""
    return s if _is_clean_ascii_ident(s, allow_space=True) else ""


def parse_pe_exports_from_reader(
    read_rva: Callable[[int, int], Optional[bytes]], module_name: str = ""
) -> SymbolTableIndex:
    """read mapped exports by relative virtual address."""
    hdr = read_rva(0, 0x400)
    if not hdr or len(hdr) < 0x40 or hdr[:2] != b"MZ":
        return SymbolTableIndex([], module_name)
    e_lfanew = struct.unpack_from("<I", hdr, 0x3C)[0]
    if e_lfanew > 0x1000:
        return SymbolTableIndex([], module_name)
    nt_hdr = read_rva(e_lfanew, 0x120)
    if not nt_hdr or len(nt_hdr) < 0x80 or nt_hdr[:4] != b"PE\x00\x00":
        return SymbolTableIndex([], module_name)
    magic = struct.unpack_from("<H", nt_hdr, 0x18)[0]
    if magic == 0x20B:  # PE32+
        dd_off = 0x18 + 112
        pe_is_64 = True
    elif magic == 0x10B:  # PE32
        dd_off = 0x18 + 96
        pe_is_64 = False
    else:
        return SymbolTableIndex([], module_name)
    if dd_off + 8 > len(nt_hdr):
        return SymbolTableIndex([], module_name, is_64bit=pe_is_64)
    exp_rva, exp_sz = struct.unpack_from("<II", nt_hdr, dd_off)
    if not exp_rva or not exp_sz:
        return SymbolTableIndex([], module_name, is_64bit=pe_is_64)

    exp_dir = read_rva(exp_rva, 40)
    if not exp_dir or len(exp_dir) < 40:
        return SymbolTableIndex([], module_name, is_64bit=pe_is_64)
    _, _, _, name_rva_dll, ord_base, num_funcs, num_names, addr_funcs, addr_names, addr_ords = struct.unpack_from(
        "<IIIIIIIIII", exp_dir, 0
    )
    if not module_name and name_rva_dll:
        module_name = _read_cstr(read_rva, name_rva_dll, 96)
    if num_funcs == 0 or num_funcs > 65536 or num_names > 65536:
        return SymbolTableIndex([], module_name, is_64bit=pe_is_64)

    funcs_raw = read_rva(addr_funcs, num_funcs * 4)
    names_raw = read_rva(addr_names, num_names * 4) if num_names else b""
    ords_raw = read_rva(addr_ords, num_names * 2) if num_names else b""
    if not funcs_raw:
        return SymbolTableIndex([], module_name, is_64bit=pe_is_64)

    entries: List[Tuple[int, str]] = []
    named_ordinals = set()
    if names_raw and ords_raw:
        n_count = min(num_names, len(names_raw) // 4, len(ords_raw) // 2)
        for i in range(n_count):
            name_rva = struct.unpack_from("<I", names_raw, i * 4)[0]
            if not name_rva:
                continue  # a missing name must not resolve to the image header
            ord_idx = struct.unpack_from("<H", ords_raw, i * 2)[0]
            if ord_idx * 4 + 4 > len(funcs_raw):
                continue
            fn_rva = struct.unpack_from("<I", funcs_raw, ord_idx * 4)[0]
            if not fn_rva or (exp_rva <= fn_rva < exp_rva + exp_sz):
                continue  # forwarders point to text instead of code
            nm = _read_cstr(read_rva, name_rva, 96)
            if nm and _is_clean_ascii_ident(nm):
                entries.append((fn_rva, nm))
                named_ordinals.add(ord_idx)
    return SymbolTableIndex(entries, module_name, is_64bit=pe_is_64)


def parse_elf64_dynsym_from_reader(
    read_file_off: Callable[[int, int], Optional[bytes]], module_name: str = ""
) -> SymbolTableIndex:
    """index dynamic symbols by file offset to match the page cache."""
    ehdr = read_file_off(0, 64)
    if not ehdr or len(ehdr) < 16 or ehdr[:4] != b"\x7fELF":
        return SymbolTableIndex([], module_name)
    if ehdr[4] == 1:  # a 32-bit image needs a different symbol layout
        return SymbolTableIndex([], module_name, is_64bit=False)
    if len(ehdr) < 64 or ehdr[4] != 2:
        return SymbolTableIndex([], module_name)
    e_phoff = struct.unpack_from("<Q", ehdr, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", ehdr, 54)
    if e_phnum == 0 or e_phnum > 128 or e_phentsize < 56:
        return SymbolTableIndex([], module_name, is_64bit=True)

    ph_raw = read_file_off(e_phoff, e_phnum * e_phentsize)
    if not ph_raw:
        return SymbolTableIndex([], module_name, is_64bit=True)

    loads: List[Tuple[int, int, int]] = []  # virtual range and corresponding file offset
    dyn_off = dyn_sz = 0
    for i in range(e_phnum):
        if (i + 1) * e_phentsize > len(ph_raw):
            break
        p_type, _, p_offset, p_vaddr, _, p_filesz, _ = struct.unpack_from("<IIQQQQQ", ph_raw, i * e_phentsize)
        if p_type == 1 and p_filesz > 0:
            loads.append((p_vaddr, p_vaddr + p_filesz, p_offset))
        elif p_type == 2 and p_filesz > 0:
            dyn_off, dyn_sz = p_offset, min(p_filesz, 65536)

    if not loads or not dyn_sz:
        return SymbolTableIndex([], module_name, is_64bit=True)

    def VirtualAddressToFileOffset(va: int) -> Optional[int]:
        for vs, ve, fo in loads:
            if vs <= va < ve:
                return fo + (va - vs)
        return None

    dyn_raw = read_file_off(dyn_off, dyn_sz)
    if not dyn_raw:
        return SymbolTableIndex([], module_name, is_64bit=True)

    dt_symtab = dt_strtab = dt_strsz = dt_hash = dt_gnu_hash = 0
    for off in range(0, len(dyn_raw) - 15, 16):
        d_tag, d_val = struct.unpack_from("<qQ", dyn_raw, off)
        if d_tag == 0:
            break
        elif d_tag == 5:
            dt_strtab = d_val
        elif d_tag == 6:
            dt_symtab = d_val
        elif d_tag == 10:
            dt_strsz = d_val
        elif d_tag == 4:
            dt_hash = d_val
        elif d_tag == 0x6FFFFEF5:
            dt_gnu_hash = d_val

    if not dt_symtab or not dt_strtab:
        return SymbolTableIndex([], module_name, is_64bit=True)

    sym_fo = VirtualAddressToFileOffset(dt_symtab)
    str_fo = VirtualAddressToFileOffset(dt_strtab)
    if sym_fo is None or str_fo is None:
        return SymbolTableIndex([], module_name, is_64bit=True)

    # use table spacing only when the hash count is unavailable
    nsyms = 0
    if dt_hash:
        hfo = VirtualAddressToFileOffset(dt_hash)
        if hfo is not None:
            hb = read_file_off(hfo, 8)
            if hb and len(hb) == 8:
                _, nsyms = struct.unpack("<II", hb)
    if (nsyms == 0 or nsyms > 100000) and dt_strtab > dt_symtab:
        nsyms = min((dt_strtab - dt_symtab) // 24, 32768)
    if nsyms == 0:
        nsyms = 4096

    str_sz = min(dt_strsz or 512 * 1024, 2 * 1024 * 1024)
    sym_raw = read_file_off(sym_fo, nsyms * 24)
    str_raw = read_file_off(str_fo, str_sz)
    if not sym_raw or not str_raw:
        return SymbolTableIndex([], module_name, is_64bit=True)

    entries: List[Tuple[int, str]] = []
    actual_syms = len(sym_raw) // 24
    for i in range(actual_syms):
        st_name, st_info, _, st_shndx, st_value, _ = struct.unpack_from("<IBBHQQ", sym_raw, i * 24)
        st_type = st_info & 0xF
        if st_value == 0 or st_shndx == 0 or st_type not in (2, 10):  # STT_FUNC, STT_GNU_IFUNC
            continue
        if st_name < len(str_raw):
            end = str_raw.find(b"\x00", st_name)
            try:
                nm = str_raw[st_name : end if end >= 0 else st_name + 96].decode("ascii")
            except UnicodeDecodeError:
                nm = ""
            if nm and _is_clean_ascii_ident(nm):
                # load segments can map a symbol at a different file offset
                fo = VirtualAddressToFileOffset(st_value)
                entries.append((fo if fo is not None else st_value, nm))
    return SymbolTableIndex(entries, module_name, is_64bit=True)

def include_target(kind: str, unbacked_only: bool) -> bool:
    """the strict filter requires positive evidence about the target mapping."""
    return not unbacked_only or kind in ("private", "anonymous")
