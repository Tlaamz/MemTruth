"""windows page tables, subsection references and frame ownership."""
import struct
from typing import Dict, List, Optional, Tuple
from volatility3.framework import constants
from ..core.isf_utils import resolve_windows_pfn_mask
from ..core.symbols import SymbolTableIndex, parse_pe_exports_from_reader
from ..core.types import PageState, TriangleVerdict

M48 = (1 << 48) - 1
PFN_LOC_NAMES = {
    0: "Zeroed",
    1: "Free",
    2: "Standby",
    3: "Modified",
    4: "ModifiedNoWrite",
    5: "Bad",
    6: "ActiveAndValid",
    7: "Transition",
}


class WindowsMMUEngine:
    """reuse cached page tables and subsection data across processes."""

    def __init__(self, context, kernel_module_name: str):
        self.context = context
        self.kernel_module_name = kernel_module_name
        self.kernel = context.modules[kernel_module_name]
        self.kl = context.layers[self.kernel.layer_name]
        self.phys_name = self.kl.config["memory_layer"]
        self.phys = context.layers[self.phys_name]
        self.nt = self.kernel.symbol_table_name
        self.kst = context.symbol_space[self.nt]
        self.pfn_mask = resolve_windows_pfn_mask(self.kst)
        self.phys_addr_mask = self.pfn_mask << 12

        # older kernels may omit the inversion mask
        self.inv_mask = 0
        try:
            ms = context.object(
                self.nt + constants.BANG + "_MI_SYSTEM_INFORMATION",
                self.kernel.layer_name,
                self.kernel.offset + self.kernel.get_symbol("MiState").address,
            )
            self.inv_mask = int(ms.Hardware.InvalidPteMask)
        except Exception:
            self.inv_mask = 0

        self.pfn_db_va = 0
        self.pfn_size = 0
        try:
            pfn_sym_va = self.kernel.offset + self.kernel.get_symbol("MmPfnDatabase").address
            self.pfn_db_va = struct.unpack("<Q", self.kl.read(pfn_sym_va, 8))[0] & M48
            self.pfn_size = self.kst.get_type("_MMPFN").size
        except Exception:
            pass

        # the same kernel object can back several processes
        self._subsection_cache: Dict[int, List[Tuple[int, int, bytes]]] = {}
        self._export_cache: Dict[int, SymbolTableIndex] = {}
        self._phys_page_cache: Dict[int, bytes] = {}
        self._max_phys_pfn = (getattr(self.phys, "maximum_address", 0) >> 12) or (1 << 36)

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

    def walk_hw_pte(self, dtb: int, va: int) -> Tuple[Optional[int], int, bool, int]:
        """return the entry, table frame, large-page flag and terminal bit shift.
        a missing table stops the walk at the first unavailable level."""
        cur = dtb & ~0xFFF
        for sh in (39, 30, 21, 12):
            idx = (va >> sh) & 0x1FF
            entry = self._read_phys_u64(cur + idx * 8)
            if entry is None:
                return None, 0, False, sh
            if sh == 12:
                return entry, cur >> 12, False, 12
            if not (entry & 1):
                return entry, 0, False, sh
            if sh in (30, 21) and (entry & 0x80):
                return entry, cur >> 12, True, sh
            cur = entry & self.phys_addr_mask
        return None, 0, False, 12

    def unswizzle(self, pte: int) -> int:
        """use the kernel inversion mask only when the entry lacks the swizzle bit."""
        return pte ^ (self.inv_mask if (self.inv_mask and not ((pte >> 4) & 1)) else 0)

    def resolve_prototype_pfn(self, hw_pte: int) -> Optional[int]:
        """resolve a prototype entry only if its frame is resident."""
        if not hw_pte or (hw_pte & 1) or not ((hw_pte >> 10) & 1):
            return None
        cand = self.unswizzle(hw_pte)
        proto_va = (struct.unpack("<q", struct.pack("<Q", cand))[0] >> 16) & M48
        if not (0x800000000000 < proto_va < 0xFFFFFFFF0000):
            return None
        try:
            ppte = struct.unpack("<Q", self.kl.read(proto_va, 8))[0]
        except Exception:
            return None
        return self._decode_sub_ppte(ppte)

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

    def _decode_sub_ppte(self, ppte: int) -> Optional[int]:
        pfn = None
        if ppte & 1:
            pfn = (ppte >> 12) & self.pfn_mask
        elif ((ppte >> 11) & 1) and not ((ppte >> 10) & 1):
            pp_u = self.unswizzle(ppte)
            pfn = (pp_u >> 12) & self.pfn_mask
        if pfn and self._is_phys_pfn_valid(pfn):
            return pfn
        return None

    def get_subsection_chain(self, vad) -> List[Tuple[int, int, bytes]]:
        """cache each subsection as an entry count, base address and raw bytes."""
        try:
            sp0 = int(vad.Subsection) & M48
        except Exception:
            return []
        if sp0 < 0x800000000000:
            return []
        cached = self._subsection_cache.get(sp0)
        if cached is not None:
            return cached
        chain: List[Tuple[int, int, bytes]] = []
        sp = sp0
        for _ in range(64):
            if sp < 0x800000000000:
                break
            try:
                sub = self.context.object(
                    self.nt + constants.BANG + "_SUBSECTION", self.kernel.layer_name, sp
                )
                cnt = int(sub.PtesInSubsection)
                bp = int(sub.SubsectionBase) & M48
                nxt = int(sub.NextSubsection) & M48
            except Exception:
                break
            raw = b""
            # bound each subsection read to 131072 entries
            # padding keeps resident entries available across gaps
            read_cnt = min(cnt, 131072)
            if bp > 0x800000000000 and read_cnt > 0:
                try:
                    raw = self.kl.read(bp, read_cnt * 8, pad=True)
                except TypeError:
                    try:
                        raw = self.kl.read(bp, read_cnt * 8)
                    except Exception:
                        raw = b""
                except Exception:
                    raw = b""
            chain.append((cnt, bp, raw))
            sp = nxt
        self._subsection_cache[sp0] = chain
        return chain

    def lookup_subsection_entry(
        self, chain: List[Tuple[int, int, bytes]], page_index: int
    ) -> Tuple[Optional[int], int]:
        """pair the reference frame with its prototype slot for backlink checks."""
        rel = page_index
        for cnt, bp, raw in chain:
            if rel < cnt:
                off = rel * 8
                ppte_va = (bp + off) & M48 if bp else 0
                if off + 8 <= len(raw):
                    ppte = struct.unpack_from("<Q", raw, off)[0]
                    return self._decode_sub_ppte(ppte), ppte_va
                return None, ppte_va
            rel -= cnt
        return None, 0

    def lookup_subsection_pfn(
        self, chain: List[Tuple[int, int, bytes]], page_index: int
    ) -> Optional[int]:
        pfn, _ = self.lookup_subsection_entry(chain, page_index)
        return pfn

    def inspect_mmpfn(
        self, pfn: int, expected_pt_pfn: int
    ) -> Tuple[Optional[bool], int, int, int, int]:
        """report ownership, table frame, prototype status, location and entry address."""
        if not self.pfn_db_va or not self.pfn_size:
            return None, 0, 0, -1, 0
        try:
            pfn_obj = self.context.object(
                self.nt + constants.BANG + "_MMPFN",
                self.kernel.layer_name,
                self.pfn_db_va + pfn * self.pfn_size,
            )
            pte_frame = int(pfn_obj.u4.PteFrame)
            is_proto = int(pfn_obj.u4.PrototypePte)
            page_loc = int(pfn_obj.u3.e1.PageLocation)
            pte_addr = int(pfn_obj.PteAddress) & M48
            return (pte_frame == expected_pt_pfn), pte_frame, is_proto, page_loc, pte_addr
        except Exception:
            return None, 0, 0, -1, 0

    def classify_nonpresent_pte(
        self, hw_pte: Optional[int], invalid_bits: int, chain: List[Tuple[int, int, bytes]], page_index: int
    ) -> Tuple[PageState, Optional[int]]:
        """keep private and transition entries distinct from cache references.
        missing metadata can leave the frame unresolved."""
        if hw_pte is None:
            return PageState.UNREADABLE, None
        if invalid_bits == 12 and hw_pte:
            # a transition entry may still point to a private page
            if ((hw_pte >> 11) & 1) and not ((hw_pte >> 10) & 1):
                u = self.unswizzle(hw_pte)
                tpfn = (u >> 12) & self.pfn_mask
                if tpfn and self._is_phys_pfn_valid(tpfn):
                    return PageState.TRANSITION_RESIDENT, tpfn
                return PageState.UNREADABLE, None
            if (hw_pte >> 10) & 1:
                pfn = self.resolve_prototype_pfn(hw_pte)
                if pfn is not None:
                    return PageState.UNBLINDED_PROTOTYPE, pfn
                cand = self.unswizzle(hw_pte)
                proto_va = (struct.unpack("<q", struct.pack("<Q", cand))[0] >> 16) & M48
                # use the subsection only for a sentinel or an unreadable prototype
                if 0x800000000000 < proto_va < 0xFFFFFFFF0000:
                    try:
                        ppte = struct.unpack("<Q", self.kl.read(proto_va, 8))[0]
                        pf_hi = (ppte >> 32) & 0xFFFFFFFF
                        pf_low = (ppte >> 12) & 0xF
                        if pf_hi and not (ppte & 1) and not ((ppte >> 10) & 1) and not ((ppte >> 11) & 1):
                            return (
                                (PageState.COMPRESSED_STORE, None)
                                if pf_low == 2
                                else (PageState.SWAPPED_PAGEFILE, None)
                            )
                        return PageState.DEMAND_ZERO, None
                    except Exception:
                        pass
            else:
                # a private software entry must never be replaced with cache bytes
                pf_hi = (hw_pte >> 32) & 0xFFFFFFFF
                pf_low = (hw_pte >> 12) & 0xF
                if pf_hi != 0:
                    if pf_low == 2:
                        return PageState.COMPRESSED_STORE, None
                    return PageState.SWAPPED_PAGEFILE, None
                return PageState.DEMAND_ZERO, None
        if chain:
            sh_pfn = self.lookup_subsection_pfn(chain, page_index)
            if sh_pfn is not None:
                return PageState.UNBLINDED_CACHE, sh_pfn
        return PageState.DEMAND_ZERO, None

    def verify_divergent_exec_page(
        self, hw_pfn: int, shared_pfn: int, pt_pfn: int, expected_sub_ppte_va: int = 0
    ) -> Tuple[TriangleVerdict, str]:
        """check the process frame backlink when the cache reference differs."""
        if shared_pfn is None or shared_pfn <= 0 or shared_pfn > self._max_phys_pfn:
            return TriangleVerdict.UNVERIFIABLE, "Cache reference PFN unavailable"
        if hw_pfn > self._max_phys_pfn:
            return (
                TriangleVerdict.MMU_PFN_OUT_OF_RANGE,
                f"HW_PFN=0x{hw_pfn:x} exceeds physical RAM layer limit (max PFN=0x{self._max_phys_pfn:x})",
            )
        if hw_pfn == shared_pfn:
            return TriangleVerdict.CLEAN_SHARED, "Process and cache PFNs match"
        if not pt_pfn:
            return TriangleVerdict.UNVERIFIABLE, "Page table frame unavailable"
        owned, pte_frame, is_proto, loc, pte_addr = self.inspect_mmpfn(hw_pfn, pt_pfn)
        loc_name = PFN_LOC_NAMES.get(loc, str(loc))
        if owned is None or loc not in PFN_LOC_NAMES:
            return TriangleVerdict.UNVERIFIABLE, f"Missing frame metadata for PFN 0x{hw_pfn:x}"
        if owned and is_proto == 0 and loc in (2, 3, 4, 6, 7):
            return (
                TriangleVerdict.TRUE_COW_MODIFICATION,
                f"_MMPFN[0x{hw_pfn:x}].u4.PteFrame=0x{pte_frame:x}==PT_PFN (Proto=0, Loc={loc_name})",
            )
        if is_proto == 1 and expected_sub_ppte_va and pte_addr == expected_sub_ppte_va and loc in (6, 7):
            return (
                TriangleVerdict.MMU_BACKING_CONFLICT,
                f"Prototype backlink matches slot 0x{pte_addr:x}, process PFN 0x{hw_pfn:x} differs from cache PFN 0x{shared_pfn:x}",
            )
        return (
            TriangleVerdict.MMU_FRAME_CONFLICT,
            f"PT_PFN=0x{pt_pfn:x}, _MMPFN[0x{hw_pfn:x}].u4.PteFrame=0x{pte_frame:x} (Proto={is_proto}, Loc={loc_name})",
        )

    def get_pe_export_index(self, vad, module_name: str = "") -> SymbolTableIndex:
        """cache export lookups by subsection root."""
        try:
            sp0 = int(vad.Subsection) & M48
        except Exception:
            return SymbolTableIndex([], module_name)
        if sp0 in self._export_cache:
            return self._export_cache[sp0]
        chain = self.get_subsection_chain(vad)
        if not chain:
            return SymbolTableIndex([], module_name)

        def ReadRva(rva: int, length: int) -> Optional[bytes]:
            out = bytearray()
            cur = rva
            rem = length
            while rem > 0:
                pg_idx = cur >> 12
                pg_off = cur & 0xFFF
                take = min(rem, 4096 - pg_off)
                pfn = self.lookup_subsection_pfn(chain, pg_idx)
                if pfn is None:
                    return None
                try:
                    chunk = self.phys.read((pfn << 12) + pg_off, take)
                except Exception:
                    return None
                out.extend(chunk)
                cur += take
                rem -= take
            return bytes(out)

        idx = parse_pe_exports_from_reader(ReadRva, module_name)
        self._export_cache[sp0] = idx
        return idx
