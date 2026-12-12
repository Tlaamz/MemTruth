"""kernel layout lookups from symbol tables."""
import struct
from typing import Optional
from volatility3.framework import constants


def has_type(symbol_table, type_name: str) -> bool:
    """a missing type or failed lookup returns false."""
    try:
        symbol_table.get_type(type_name)
        return True
    except Exception:
        return False


def find_member_offset(
    symbol_table, type_name: str, target_member: str, max_depth: int = 3
) -> Optional[int]:
    """follow embedded members only, since a pointer starts a separate object."""
    if not has_type(symbol_table, type_name):
        return None
    root_type = symbol_table.get_type(type_name)

    def _walk(utype, base: int = 0, depth: int = 0, seen: tuple = ()) -> Optional[int]:
        if depth > max_depth:
            return None
        members = getattr(utype, "members", None)
        if members is None:
            cls_name = type(utype).__name__
            if "Pointer" in cls_name or "Array" in cls_name:
                return None
            vol = getattr(utype, "vol", None)
            tn = getattr(vol, "type_name", None) if vol else None
            if not tn or "pointer" in str(tn).lower() or "array" in str(tn).lower():
                return None
            if constants.BANG in tn:
                tn = tn.split(constants.BANG, 1)[1]
            if tn in seen or not has_type(symbol_table, tn):
                return None
            members = getattr(symbol_table.get_type(tn), "members", None)
            seen = seen + (tn,)
        if not members:
            return None
        if target_member in members:
            return base + members[target_member][0]
        for _, (moff, mtype) in members.items():
            res = _walk(mtype, base + moff, depth + 1, seen)
            if res is not None:
                return res
        return None

    return _walk(root_type)


def resolve_windows_pfn_mask(symbol_table) -> int:
    """derive the frame mask from the symbol table because frame widths vary by build."""
    try:
        hw = symbol_table.get_type("_MMPTE_HARDWARE")
        pfn_member = hw.members.get("PageFrameNumber")
        if pfn_member is not None:
            vol = getattr(pfn_member[1], "vol", None)
            if vol is not None and hasattr(vol, "start_bit") and hasattr(vol, "end_bit"):
                bit_len = int(vol.end_bit) - int(vol.start_bit)
                if 32 <= bit_len <= 40:
                    return (1 << bit_len) - 1
    except Exception:
        pass
    return 0xFFFFFFFFFF


def is_phantom_transition_large_page_from_reader(
    read_qword, dtb_pa: int, va_m: int, phys_addr_mask: int = 0x000FFFFFFFFFF000
) -> bool:
    """an absent or unreadable directory entry prevents confirming a large page."""
    cur = dtb_pa
    try:
        for lv, sh in ((4, 39), (3, 30), (2, 21)):
            e = read_qword(cur + ((va_m >> sh) & 0x1FF) * 8)
            if (e & 1) == 0:
                return True
            if lv in (3, 2) and (e & 0x80):
                return False  # a present large page ends the walk here
            cur = e & phys_addr_mask
    except Exception:
        return True
    return False


def is_linux_la57(kernel, kernel_layer) -> bool:
    """fall back to the layer structure when the paging flag is unavailable."""
    try:
        va = kernel.offset + kernel.get_symbol("pgtable_l5_enabled").address
        return bool(kernel_layer.read(va, 1)[0])
    except Exception:
        pass
    try:
        return len(getattr(kernel_layer, "_structure", [])) >= 5
    except Exception:
        return False


def resolve_linux_vmemmap_base(kernel, kernel_layer) -> int:
    """use the default for the paging depth only when the runtime base is unavailable."""
    try:
        va = kernel.offset + kernel.get_symbol("vmemmap_base").address
        val = struct.unpack("<Q", kernel_layer.read(va, 8))[0]
        if val >= 0xFFFF800000000000:
            return val
    except Exception:
        pass
    if is_linux_la57(kernel, kernel_layer):
        return 0xFFD4000000000000
    return 0xFFFFEA0000000000
