"""linux page tables, cached file pages and frame metadata."""
import struct
from typing import Dict, Optional, Tuple
from ..core.isf_utils import (
    find_member_offset,
    has_type,
    is_linux_la57,
    resolve_linux_vmemmap_base,
)
from ..core.symbols import SymbolTableIndex, parse_elf64_dynsym_from_reader
from ..core.types import TriangleVerdict

# only bits 12 through 51 encode the physical frame
LINUX_PHYS_ADDR_MASK = 0x000FFFFFFFFFF000


class LinuxMMUEngine:
    """choose page table and cache layouts from kernel symbols."""

    is_la57: bool = False
    internal_node_tag: int = 2
    o_rt_height: Optional[int] = None
    is_legacy_radix_height: bool = False

    def _is_phys_pfn_valid(self, pfn: int) -> bool:
        if pfn <= 0:
            return False
        phys = getattr(self, "phys", None)
        if phys is not None and hasattr(phys, "is_valid"):
            try:
                return bool(phys.is_valid(pfn << 12, 4096))
            except Exception:
                return False
        return True

    def __init__(self, context, kernel_module_name: str):
        self.context = context
        self.kernel_module_name = kernel_module_name
        self.kernel = context.modules[kernel_module_name]
        self.kl = context.layers[self.kernel.layer_name]
        self.phys_name = self.kl.config["memory_layer"]
        self.phys = context.layers[self.phys_name]
        self.sym_t = self.kernel.symbol_table_name
        self.st = context.symbol_space[self.sym_t]

        self.is_la57 = is_linux_la57(self.kernel, self.kl)
        self.vmemmap_base = resolve_linux_vmemmap_base(self.kernel, self.kl)
        self.page_struct_size = self.st.get_type("page").size

        # older kernels use a radix tree for the page cache
        self.o_f_mapping = find_member_offset(self.st, "file", "f_mapping")
        o_xa_head = find_member_offset(self.st, "xarray", "xa_head")
        o_xn_shift = find_member_offset(self.st, "xa_node", "shift")
        o_xn_slots = find_member_offset(self.st, "xa_node", "slots")
        o_as_ipages = find_member_offset(self.st, "address_space", "i_pages")
        if (
            o_xa_head is not None
            and o_xn_shift is not None
            and o_xn_slots is not None
            and o_as_ipages is not None
        ):
            self.o_xa_head = o_xa_head
            self.o_xn_shift = o_xn_shift
            self.o_xn_slots = o_xn_slots
            self.o_as_ipages = o_as_ipages
            self.internal_node_tag = 2  # the low two bits distinguish internal nodes
            self.o_rt_height = None
            self.is_legacy_radix_height = False
        else:
            # radix trees can store either shift or height
            self.o_xa_head = find_member_offset(self.st, "radix_tree_root", "rnode")
            self.o_xn_shift = find_member_offset(self.st, "radix_tree_node", "shift")
            self.o_xn_slots = find_member_offset(self.st, "radix_tree_node", "slots")
            self.o_as_ipages = find_member_offset(self.st, "address_space", "page_tree")
            self.internal_node_tag = 1  # only bit zero tags an indirect pointer
            self.o_rt_height = find_member_offset(self.st, "radix_tree_root", "height")
            self.is_legacy_radix_height = (
                self.o_xn_shift is None
                and self.o_rt_height is not None
                and self.o_xn_slots is not None
            )

        use_folio = has_type(self.st, "folio")
        self.o_frame_mapping = (
            (find_member_offset(self.st, "folio", "mapping") if use_folio else None)
            or find_member_offset(self.st, "page", "mapping")
        )
        self.o_frame_index = (
            (find_member_offset(self.st, "folio", "index") if use_folio else None)
            or (find_member_offset(self.st, "folio", "__folio_index") if use_folio else None)
            or find_member_offset(self.st, "page", "index")
        )

        self._phys_page_cache: Dict[int, bytes] = {}
        self._dynsym_cache: Dict[int, SymbolTableIndex] = {}
        self._xarray_cache: Dict[Tuple[int, int], Optional[int]] = {}
        self._fmap_cache: Dict[int, int] = {}
        self._kl_u64_cache: Dict[int, Optional[int]] = {}

    def _read_phys_u64(self, pa: int) -> Optional[int]:
        page_pa = pa & ~0xFFF
        pg = self._phys_page_cache.get(page_pa)
        if pg is None:
            try:
                pg = self.phys.read(page_pa, 4096)
            except Exception:
                return None
            if len(self._phys_page_cache) > 8192:
                self._phys_page_cache.clear()
            self._phys_page_cache[page_pa] = pg
        return struct.unpack_from("<Q", pg, pa & 0xFFF)[0]

    def walk_hw_pte(self, pgd_pa: int, va: int) -> Tuple[Optional[int], bool, int]:
        """return the entry, large-page flag and terminal bit shift.
        a missing table stops the walk at the first unavailable level."""
        cur = pgd_pa & ~0xFFF
        shifts = (48, 39, 30, 21, 12) if self.is_la57 else (39, 30, 21, 12)
        for sh in shifts:
            entry = self._read_phys_u64(cur + ((va >> sh) & 0x1FF) * 8)
            if entry is None:
                return None, False, sh
            if sh == 12:
                return entry, False, 12
            if not (entry & 1):
                return entry, False, sh
            if sh in (30, 21) and (entry & 0x80):
                return entry, True, sh
            cur = entry & LINUX_PHYS_ADDR_MASK
        return None, False, 12

    def get_file_mapping(self, vm_file_va: int) -> int:
        if not vm_file_va or self.o_f_mapping is None:
            return 0
        cached = self._fmap_cache.get(vm_file_va)
        if cached is not None:
            return cached
        try:
            fmap = struct.unpack("<Q", self.kl.read(vm_file_va + self.o_f_mapping, 8))[0]
            res = fmap if fmap > 0xFFFF800000000000 else 0
        except Exception:
            res = 0
        self._fmap_cache[vm_file_va] = res
        return res

    def xarray_lookup(self, xa_va: int, pgoff: int) -> Optional[int]:
        """reuse cached frame lookups for processes mapping the same file page."""
        key = (xa_va, pgoff)
        if key in self._xarray_cache:
            return self._xarray_cache[key]
        res = self._xarray_lookup_uncached(xa_va, pgoff)
        if len(self._xarray_cache) > 131072:
            self._xarray_cache.clear()
        self._xarray_cache[key] = res
        return res

    def _xarray_lookup_uncached(self, xa_va: int, pgoff: int) -> Optional[int]:
        if self.o_xa_head is None or self.o_xn_slots is None:
            return None
        if self.is_legacy_radix_height:
            # height-based trees tag the root pointer but leave inner slots untagged
            try:
                height = struct.unpack("<I", self.kl.read(xa_va + self.o_rt_height, 4))[0]
                node = struct.unpack("<Q", self.kl.read(xa_va + self.o_xa_head, 8))[0]
            except Exception:
                return None
            if not node or height > 11:
                return None
            if height == 0:
                if pgoff == 0 and (node & 3) == 0 and node >= self.vmemmap_base:
                    pfn = (node - self.vmemmap_base) // self.page_struct_size
                    if self._is_phys_pfn_valid(pfn):
                        return pfn
                return None
            if pgoff >= (1 << (height * 6)):
                return None
            node &= ~1
            shift = (height - 1) * 6
            while height > 0:
                if node < 0xFFFF800000000000:
                    return None
                try:
                    node = struct.unpack(
                        "<Q", self.kl.read(node + self.o_xn_slots + ((pgoff >> shift) & 0x3F) * 8, 8)
                    )[0]
                except Exception:
                    return None
                if not node:
                    return None
                shift -= 6
                height -= 1
            if (node & 3) == 0 and node >= self.vmemmap_base:
                pfn = (node - self.vmemmap_base) // self.page_struct_size
                if self._is_phys_pfn_valid(pfn):
                    return pfn
            return None
        if self.o_xn_shift is None:
            return None
        tag = self.internal_node_tag
        try:
            node = struct.unpack("<Q", self.kl.read(xa_va + self.o_xa_head, 8))[0]
        except Exception:
            return None
        if not node:
            return None
        if (node & 3) != tag:
            if pgoff == 0 and (node & 3) == 0 and node >= self.vmemmap_base:
                pfn = (node - self.vmemmap_base) // self.page_struct_size
                if self._is_phys_pfn_valid(pfn):
                    return pfn
            return None

        for _ in range(10):
            if (node & 3) != tag:
                break
            nva = node - tag
            try:
                sh = self.kl.read(nva + self.o_xn_shift, 1)[0]
                if sh > 60:
                    return None
                entry = struct.unpack(
                    "<Q", self.kl.read(nva + self.o_xn_slots + ((pgoff >> sh) & 0x3F) * 8, 8)
                )[0]
            except Exception:
                return None
            if not entry:
                return None
            # a multi-page entry can refer to a sibling slot in this node
            if (entry & 3) == tag and (entry >> 2) < 64:
                try:
                    entry = struct.unpack(
                        "<Q", self.kl.read(nva + self.o_xn_slots + (entry >> 2) * 8, 8)
                    )[0]
                except Exception:
                    return None
                if not entry:
                    return None
            if (entry & 3) == tag and entry > 0xFFFF800000000000:
                node = entry
            else:
                if (entry & 3) == 0 and entry >= self.vmemmap_base:
                    base_pfn = (entry - self.vmemmap_base) // self.page_struct_size
                    if self.o_frame_index is not None:
                        try:
                            f_idx = struct.unpack("<Q", self.kl.read(entry + self.o_frame_index, 8))[0]
                            if f_idx <= pgoff and (pgoff - f_idx) < 512:
                                cand = base_pfn + (pgoff - f_idx)
                                if self._is_phys_pfn_valid(cand):
                                    return cand
                        except Exception:
                            pass
                    if self._is_phys_pfn_valid(base_pfn):
                        return base_pfn
                return None
        return None

    def verify_divergent_exec_page(
        self, hw_pfn: int, expected_fmap: int, expected_index: Optional[int] = None
    ) -> Tuple[TriangleVerdict, str]:
        """check the process frame backlink and the index of a file-backed page."""
        if self.o_frame_mapping is None or not expected_fmap:
            return TriangleVerdict.UNVERIFIABLE, "File mapping or mapping offset unavailable"
        pg_va = self.vmemmap_base + hw_pfn * self.page_struct_size
        try:
            fmap_hw = struct.unpack("<Q", self.kl.read(pg_va + self.o_frame_mapping, 8))[0]
        except Exception:
            return TriangleVerdict.UNVERIFIABLE, f"vmemmap[0x{hw_pfn:x}] unreadable"
        if not fmap_hw:
            return TriangleVerdict.UNVERIFIABLE, "Null frame mapping"
        if fmap_hw & 1:  # the low bit marks an anonymous mapping
            return (
                TriangleVerdict.TRUE_COW_MODIFICATION,
                f"vmemmap[0x{hw_pfn:x}].mapping=0x{fmap_hw:x} (FOLIO_MAPPING_ANON=1)",
            )
        if fmap_hw != expected_fmap:
            return (
                TriangleVerdict.MMU_MAPPING_CONFLICT,
                f"vmemmap[0x{hw_pfn:x}].mapping=0x{fmap_hw:x} != f_mapping=0x{expected_fmap:x}",
            )
        if expected_index is None or self.o_frame_index is None:
            return TriangleVerdict.UNVERIFIABLE, "File mapping matches but page index unavailable"
        try:
            index = struct.unpack("<Q", self.kl.read(pg_va + self.o_frame_index, 8))[0]
        except Exception:
            return TriangleVerdict.UNVERIFIABLE, "Unreadable page index"
        if index != expected_index:
            return TriangleVerdict.MMU_MAPPING_CONFLICT, f"Page index {index} differs from expected {expected_index}"
        return TriangleVerdict.CLEAN_SHARED, f"File mapping and page index {index} match"

    def get_elf_dynsym_index(self, fmap: int, module_name: str = "") -> SymbolTableIndex:
        """index dynamic symbols from cached file pages."""
        if fmap in self._dynsym_cache:
            return self._dynsym_cache[fmap]
        if not fmap or self.o_as_ipages is None:
            return SymbolTableIndex([], module_name)
        xa_va = fmap + self.o_as_ipages

        def ReadFileOffset(foff: int, length: int) -> Optional[bytes]:
            out = bytearray()
            cur = foff
            rem = length
            while rem > 0:
                pg = cur >> 12
                off = cur & 0xFFF
                take = min(rem, 4096 - off)
                pfn = self.xarray_lookup(xa_va, pg)
                if pfn is None:
                    return None
                try:
                    chunk = self.phys.read((pfn << 12) + off, take)
                except Exception:
                    return None
                out.extend(chunk)
                cur += take
                rem -= take
            return bytes(out)

        idx = parse_elf64_dynsym_from_reader(ReadFileOffset, module_name)
        self._dynsym_cache[fmap] = idx
        return idx
