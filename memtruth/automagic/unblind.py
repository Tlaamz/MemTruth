"""read mapped pages from cache on a process-layer miss."""
import logging
import os
import weakref
import atexit
import bisect
import json
import struct
from typing import List
from volatility3.framework import constants, exceptions, interfaces
from volatility3.framework.configuration import requirements
from volatility3.framework.symbols.linux.extensions import task_struct
from volatility3.framework.symbols.windows.extensions import EPROCESS
from ..core.isf_utils import (
    find_member_offset,
    has_type,
    resolve_linux_vmemmap_base,
    resolve_windows_pfn_mask,
)

M48 = (1 << 48) - 1
_WIN_HOOKED = False
_LIN_HOOKED = False
_WIN_OPTIONS = {"enabled": True, "heal_smear": False}
_LIN_OPTIONS = {"enabled": True}
_LOG = logging.getLogger(__name__)
_SETTINGS = weakref.WeakKeyDictionary()
_PROV_LOG_STATE = {"path": "", "fh": None}


def _state(context):
    config = _SETTINGS.get(context)
    if config is not None:
        return config
    # explicit adapters may run without an automagic context
    if not isinstance(context, interfaces.context.ContextInterface):
        return {"windows": _WIN_OPTIONS, "linux": _LIN_OPTIONS, "log": _PROV_LOG_STATE,
                "windows_cache": {}, "linux_cache": {}}
    return None


def _close_prov_log(state=None):
    state = _PROV_LOG_STATE if state is None else state
    fh = state.get("fh")
    if fh is None:
        return
    state["fh"] = None
    try:
        fh.close()
        _LOG.info("MemTruth wrote %d records to %s", state["count"], state["path"])
    except OSError as exc:
        _LOG.error("MemTruth provenance close failed for %s: %s", state["path"], exc)


atexit.register(_close_prov_log)


def _configure_prov_log(path, state=None):
    state = _PROV_LOG_STATE if state is None else state
    if path and path == state.get("path") and state.get("fh") is not None:
        return
    _close_prov_log(state)
    state.update(path=path or "", count=0)
    if path:
        if os.path.exists(path) and os.path.getsize(path):
            raise FileExistsError("Choose a fresh path for MemTruth provenance: " + path)
        state["fh"] = open(path, "a", encoding="utf-8", newline="\n", buffering=1)


def _emit_prov_jsonl(os_name, pid, layer_name, va_page, raw_pte, resolved_pfn,
                     provenance, module="", *, state=None, **details):
    state = _PROV_LOG_STATE if state is None else state
    fh = state.get("fh")
    if fh is None:
        return
    record = {
        "os": os_name, "pid": pid, "layer": layer_name, "va_page": hex(va_page),
        "raw_pte": hex(raw_pte) if raw_pte is not None else None,
        "resolved_pfn": hex(resolved_pfn) if resolved_pfn is not None else None,
        "provenance": provenance, "module": module, **details,
    }
    try:
        fh.write(json.dumps(record, separators=(",", ":")) + "\n")
        state["count"] += 1
    except (OSError, ValueError) as exc:
        _LOG.error("MemTruth provenance incomplete after %d records: %s", state["count"], exc)
        raise


def _context_settings(context, enabled, heal, path, linux_exec_only=False):
    if context not in _SETTINGS:
        log = {"path": "", "fh": None}
        weakref.finalize(context, _close_prov_log, log)
        _SETTINGS[context] = {"log": log, "windows": {}, "linux": {},
                              "windows_cache": {}, "linux_cache": {}}
    settings = _SETTINGS[context]
    _configure_prov_log(path, settings["log"])
    settings["windows"].update(enabled=enabled, heal_smear=heal)
    settings["linux"].update(enabled=enabled, exec_only=linux_exec_only)
    return settings


def _entry_evidence(read, dtb, va, mask):
    """record the last entry and level even if a read fails."""
    cur = dtb
    for level, shift in ((4, 39), (3, 30), (2, 21), (1, 12)):
        try:
            entry = read(cur + ((va >> shift) & 511) * 8)
        except Exception:
            return level, None, "unreadable_entry"
        if not entry & 1:
            return level, entry, "nonpresent_entry"
        if level == 1 or (level in (2, 3) and entry & 128):
            return level, entry, "present_entry"
        cur = entry & mask


def _linux_exec_status(vma):
    """Keep unavailable flags distinct from a non-executable VMA."""
    try:
        return bool(int(vma.vm_flags) & 4)  # VM_EXEC
    except Exception:
        return None


def _linux_refusal(exec_only, executable):
    if not exec_only or executable is True:
        return None
    return "linux_nonexec_refused" if executable is False else "linux_flags_unknown_refused"


def _install_windows_unblind_hook():
    global _WIN_HOOKED
    if _WIN_HOOKED:
        return
    _WIN_HOOKED = True
    orig_add = (
        EPROCESS.add_process_layer.__wrapped__
        if hasattr(EPROCESS.add_process_layer, "__wrapped__")
        else EPROCESS.add_process_layer
    )

    def AddWindowsProcessLayer(self, config_prefix=None, preferred_name=None):
        pl_name = orig_add(self, config_prefix, preferred_name)
        cfg = _state(self._context)
        if cfg is None or not cfg["windows"]["enabled"] or not pl_name:
            return pl_name
        inv_cache = cfg["windows_cache"]
        options, log = cfg["windows"], cfg["log"]
        pl = self._context.layers[pl_name]
        if getattr(pl, "_memtruth_unblind_wrapped", False):
            return pl_name
        try:
            kl = self._context.layers[self.vol.layer_name]
            nt = self.get_symbol_table_name()
            k_mod = next(
                (m for m in self._context.modules.values() if m.symbol_table_name == nt),
                None,
            )
            if k_mod is None:
                return pl_name
            if nt not in inv_cache:
                try:
                    ms = self._context.object(
                        nt + constants.BANG + "_MI_SYSTEM_INFORMATION",
                        k_mod.layer_name,
                        k_mod.offset + k_mod.get_symbol("MiState").address,
                    )
                    inv_cache[nt] = int(ms.Hardware.InvalidPteMask)
                except Exception:
                    inv_cache[nt] = 0
            inv_mask = inv_cache[nt]
            pfn_mask = resolve_windows_pfn_mask(self._context.symbol_space[nt])
            phys_addr_mask = pfn_mask << 12

            vstate = [None, None]  # defer the VAD index until a fallback needs it
            sub_cache = {}
            module_names = {}

            def _log_module(start, vad):
                # Only JSONL uses the filename. Resolve it once per VAD.
                if log["fh"] is None:
                    return ""
                if start not in module_names:
                    try:
                        module_names[start] = str(vad.get_file_name() or "")
                    except Exception:
                        return ""
                return module_names[start]

            orig_t = pl._translate
            ctx = self._context
            phys_name = pl.config["memory_layer"]
            phys_layer = ctx.layers[phys_name]
            dtb_pa = int(self.Pcb.DirectoryTableBase) & ~0xFFF

            prov_counts = {
                "hardware_present": 0,
                "transition_unswizzled": 0,
                "prototype_l1tf": 0,
                "subsection_cache": 0,
                "smear_healed": 0,
                "swapped_refused": 0,
                "compressed_refused": 0,
                "private_pte_refused": 0,
            }
            prov_pages = {}
            logged_pages = set()
            try:
                proc_pid = int(self.UniqueProcessId)
            except Exception:
                proc_pid = -1

            def _record_prov(va_addr: int, tag: str, raw_pte=None, pfn=None, mod: str = "", **details) -> None:
                prov_counts[tag] = prov_counts.get(tag, 0) + 1
                pg = va_addr & ~0xFFF
                if len(prov_pages) < 65536:
                    prov_pages[pg] = tag
                if tag != "hardware_present" and log["fh"] is not None and pg not in logged_pages:
                    logged_pages.add(pg)
                    _emit_prov_jsonl("Windows", proc_pid, pl_name, pg, raw_pte, pfn, tag, mod, state=log, **details)

            pl._memtruth_provenance = prov_counts
            pl.get_memtruth_provenance = lambda va: prov_pages.get(va & ~0xFFF, "UNKNOWN")

            def _ensure_vads():
                if vstate[0] is None:
                    vl = []
                    for v in self.get_vad_root().traverse():
                        try:
                            if not v.get_private_memory():
                                vl.append((v.get_start(), v.get_end(), v))
                        except Exception:
                            pass
                    vl.sort(key=lambda x: x[0])
                    vstate[0] = vl
                    vstate[1] = [x[0] for x in vl]
                return vstate[0], vstate[1]

            def _read_phys_qword(pa_q: int) -> int:
                return struct.unpack("<Q", phys_layer.read(pa_q, 8))[0]

            def _decode_ppte(ppte):
                pfn = None
                if ppte & 1:
                    pfn = (ppte >> 12) & pfn_mask
                elif ((ppte >> 11) & 1) and not ((ppte >> 10) & 1):
                    pp_u = ppte ^ (inv_mask if (inv_mask and not ((ppte >> 4) & 1)) else 0)
                    pfn = (pp_u >> 12) & pfn_mask
                if pfn and phys_layer.is_valid(pfn << 12, 4096):
                    return pfn
                return None

            def _lookup_vad_sub(va_m, vs, vobj):
                if vs not in sub_cache:
                    chain = []
                    try:
                        sp = int(vobj.Subsection) & M48
                        for _ in range(64):
                            if sp < 0x800000000000:
                                break
                            sub = ctx.object(
                                nt + constants.BANG + "_SUBSECTION", k_mod.layer_name, sp
                            )
                            cnt = int(sub.PtesInSubsection)
                            bp = int(sub.SubsectionBase) & M48
                            raw = b""
                            rc = min(cnt, 131072)
                            if bp > 0x800000000000 and rc > 0:
                                try:
                                    raw = kl.read(bp, rc * 8, pad=True)
                                except TypeError:
                                    try:
                                        raw = kl.read(bp, rc * 8)
                                    except Exception:
                                        raw = b""
                                except Exception:
                                    raw = b""
                            chain.append((cnt, raw))
                            sp = int(sub.NextSubsection) & M48
                    except Exception:
                        pass
                    sub_cache[vs] = chain
                rel_pg = (va_m - vs) >> 12
                for cnt, raw in sub_cache[vs]:
                    if rel_pg < cnt:
                        off = rel_pg * 8
                        if off + 8 <= len(raw):
                            return _decode_ppte(struct.unpack_from("<Q", raw, off)[0])
                        return None
                    rel_pg -= cnt
                return None

            def TranslateWindows(offset):
                if not options["enabled"]:
                    return orig_t(offset)
                try:
                    pa, psz, lname = orig_t(offset)
                except exceptions.PagedInvalidAddressException as excp:
                    pte = excp.entry
                    if excp.invalid_bits == 12 and pte and not (pte & 1):
                        # a transition entry may still own a private frame
                        if ((pte >> 11) & 1) and not ((pte >> 10) & 1):
                            u = pte ^ (inv_mask if (inv_mask and not ((pte >> 4) & 1)) else 0)
                            tpfn = (u >> 12) & pfn_mask
                            if tpfn and phys_layer.is_valid(tpfn << 12, 4096):
                                _record_prov(offset, "transition_unswizzled", pte, tpfn, "")
                                return (tpfn << 12) | (offset & 0xFFF), 4096, phys_name
                            # a file page could hide the private contents
                            _record_prov(offset, "private_pte_refused", pte, None, "")
                            raise
                        # decode the prototype address
                        if (pte >> 10) & 1:
                            cand = pte ^ (inv_mask if (inv_mask and not ((pte >> 4) & 1)) else 0)
                            pva = (struct.unpack("<q", struct.pack("<Q", cand))[0] >> 16) & M48
                            if 0x800000000000 < pva < 0xFFFFFFFF0000:
                                try:
                                    ppte = struct.unpack("<Q", kl.read(pva, 8))[0]
                                except Exception:
                                    ppte = None
                                if ppte is not None:
                                    pfn = _decode_ppte(ppte)
                                    if pfn is not None:
                                        _record_prov(offset, "prototype_l1tf", pte, pfn, "")
                                        return (pfn << 12) | (offset & 0xFFF), 4096, phys_name
                                    # a nonresident prototype gives us no bytes to return
                                    pf_hi = (ppte >> 32) & 0xFFFFFFFF
                                    pf_low = (ppte >> 12) & 0xF
                                    if pf_hi and not ((ppte >> 10) & 1) and not ((ppte >> 11) & 1):
                                        _record_prov(offset, "compressed_refused" if pf_low == 2 else "swapped_refused", pte, None, "")
                                    else:
                                        _record_prov(offset, "private_pte_refused", pte, None, "")
                                    raise
                            # sentinel or missing prototype table, try the subsection
                        else:
                            # leave swap, compression and private protection states alone
                            pf_hi = (pte >> 32) & 0xFFFFFFFF
                            pf_low = (pte >> 12) & 0xF
                            if pf_hi:
                                _record_prov(offset, "compressed_refused" if pf_low == 2 else "swapped_refused", pte, None, "")
                            else:
                                _record_prov(offset, "private_pte_refused", pte, None, "")
                            raise
                    # only file mappings with an eligible missing translation reach this point
                    va_m = offset & M48
                    vlist, vstarts = _ensure_vads()
                    idx = bisect.bisect_right(vstarts, va_m) - 1
                    if idx >= 0:
                        vs, ve, vobj = vlist[idx]
                        if vs <= va_m <= ve:
                            pfn = _lookup_vad_sub(va_m, vs, vobj)
                            if pfn is not None:
                                vfn = _log_module(vs, vobj)
                                _record_prov(offset, "subsection_cache", pte, pfn, vfn, invalid_bits=excp.invalid_bits)
                                return (pfn << 12) | (offset & 0xFFF), 4096, phys_name
                            # a later 4 KiB page in the same 2 MiB range may be resident
                            if excp.invalid_bits > 12:
                                raise exceptions.PagedInvalidAddressException(
                                    excp.layer_name,
                                    excp.invalid_address,
                                    12,
                                    excp.entry,
                                    "MemTruth clamped 2MB PDE miss inside file-backed VAD",
                                )
                    raise

                # keep an explicit refusal separate from a cache miss
                if options["heal_smear"] and lname == phys_name:
                    va_m = offset & M48
                    invalid_phys = not phys_layer.is_valid(pa & ~4095, 4096)
                    if invalid_phys or psz >= 0x200000:
                        level, entry, status = _entry_evidence(
                            _read_phys_qword, dtb_pa, va_m, phys_addr_mask
                        )
                        if invalid_phys or status != "present_entry":
                            evidence = dict(
                                original_pfn=hex(pa >> 12), original_mapping_bytes=psz,
                                entry_level=level, entry_status=status,
                                reason="physical_range_unavailable" if invalid_phys else "large_page_" + status,
                            )
                            if status != "unreadable_entry":
                                vlist, vstarts = _ensure_vads()
                                idx = bisect.bisect_right(vstarts, va_m) - 1
                                if idx >= 0:
                                    vs, ve, vobj = vlist[idx]
                                    if vs <= va_m <= ve:
                                        hpfn = _lookup_vad_sub(va_m, vs, vobj)
                                        if hpfn is not None:
                                            vfn = _log_module(vs, vobj)
                                            _record_prov(offset, "smear_healed", entry, hpfn, vfn, **evidence)
                                            return (hpfn << 12) | (offset & 0xFFF), 4096, phys_name
                            _record_prov(offset, "invalid_mapping_refused", entry, **evidence)
                            raise exceptions.PagedInvalidAddressException(
                                pl_name, offset, 12, entry or 0, "MemTruth declined an inconsistent mapping"
                            )
                _record_prov(offset, "hardware_present")
                return pa, psz, lname

            pl._translate = TranslateWindows
            pl._memtruth_unblind_wrapped = True
        except Exception as exc:
            _LOG.debug("Could not attach MemTruth to %s: %s", pl_name, exc)
        return pl_name

    EPROCESS.add_process_layer = AddWindowsProcessLayer


def _install_linux_unblind_hook():
    global _LIN_HOOKED
    if _LIN_HOOKED:
        return
    _LIN_HOOKED = True
    orig_add = (
        task_struct.add_process_layer.__wrapped__
        if hasattr(task_struct.add_process_layer, "__wrapped__")
        else task_struct.add_process_layer
    )

    def AddLinuxProcessLayer(self, config_prefix=None, preferred_name=None):
        pl_name = orig_add(self, config_prefix, preferred_name)
        cfg = _state(self._context)
        if cfg is None or not cfg["linux"]["enabled"] or not pl_name:
            return pl_name
        meta_cache = cfg["linux_cache"]
        options, log = cfg["linux"], cfg["log"]
        pl = self._context.layers[pl_name]
        if getattr(pl, "_memtruth_linux_unblind_wrapped", False):
            return pl_name
        try:
            kl = self._context.layers[self.vol.layer_name]
            sym_t = self.get_symbol_table_name()
            k_mod = next(
                (m for m in self._context.modules.values() if m.symbol_table_name == sym_t),
                None,
            )
            if k_mod is None:
                return pl_name
            if sym_t not in meta_cache:
                st = self._context.symbol_space[sym_t]
                vmemmap_base = resolve_linux_vmemmap_base(k_mod, kl)
                page_sz = st.get_type("page").size
                use_folio = has_type(st, "folio")
                o_f_idx = (
                    (find_member_offset(st, "folio", "index") if use_folio else None)
                    or (find_member_offset(st, "folio", "__folio_index") if use_folio else None)
                    or find_member_offset(st, "page", "index")
                )
                o_xa_head = find_member_offset(st, "xarray", "xa_head")
                o_xn_shift = find_member_offset(st, "xa_node", "shift")
                o_xn_slots = find_member_offset(st, "xa_node", "slots")
                o_as_ipages = find_member_offset(st, "address_space", "i_pages")
                if (
                    o_xa_head is not None
                    and o_xn_shift is not None
                    and o_xn_slots is not None
                    and o_as_ipages is not None
                ):
                    node_tag = 2
                    o_rt_height = None
                else:
                    o_xa_head = find_member_offset(st, "radix_tree_root", "rnode")
                    o_xn_shift = find_member_offset(st, "radix_tree_node", "shift")
                    o_xn_slots = find_member_offset(st, "radix_tree_node", "slots")
                    o_as_ipages = find_member_offset(st, "address_space", "page_tree")
                    node_tag = 1
                    o_rt_height = find_member_offset(st, "radix_tree_root", "height") if o_xn_shift is None else None
                meta_cache[sym_t] = (
                    vmemmap_base,
                    page_sz,
                    o_xa_head,
                    o_xn_shift,
                    o_xn_slots,
                    o_as_ipages,
                    find_member_offset(st, "file", "f_mapping"),
                    o_f_idx,
                    node_tag,
                    o_rt_height,
                )
            (
                vmemmap_base,
                page_sz,
                o_xa_head,
                o_xn_shift,
                o_xn_slots,
                o_as_ipages,
                o_f_mapping,
                o_f_idx,
                node_tag,
                o_rt_height,
            ) = meta_cache[sym_t]
            if (
                o_xa_head is None
                or (o_xn_shift is None and o_rt_height is None)
                or o_xn_slots is None
                or o_as_ipages is None
                or o_f_mapping is None
            ):
                return pl_name

            vstate = [None, None]  # defer the VMA index until the first miss
            orig_t = pl._translate
            phys_name = pl.config["memory_layer"]
            phys_layer = self._context.layers[phys_name]

            lin_prov_counts = {
                "hardware_present": 0,
                "xarray_cache": 0,
                "swapped_or_nonpresent_pte_refused": 0,
            }
            lin_prov_pages = {}
            lin_logged_pages = set()
            try:
                task_pid = int(self.pid)
            except Exception:
                task_pid = -1

            def _record_lin_prov(va_addr: int, tag: str, raw_pte: int = 0, pfn=None) -> None:
                lin_prov_counts[tag] = lin_prov_counts.get(tag, 0) + 1
                pg = va_addr & ~0xFFF
                if len(lin_prov_pages) < 65536:
                    lin_prov_pages[pg] = tag
                if tag != "hardware_present" and log["fh"] is not None and pg not in lin_logged_pages:
                    lin_logged_pages.add(pg)
                    _emit_prov_jsonl("Linux", task_pid, pl_name, pg, raw_pte, pfn, tag, "", state=log)

            pl._memtruth_provenance = lin_prov_counts
            pl.get_memtruth_provenance = lambda va: lin_prov_pages.get(va & ~0xFFF, "UNKNOWN")

            def _ensure_vmas():
                if vstate[0] is None:
                    vl = []
                    for vma in self.mm.get_vma_iter():
                        try:
                            vf = int(vma.vm_file)
                            if not vf:
                                continue
                            fmap = struct.unpack("<Q", kl.read(vf + o_f_mapping, 8))[0]
                            if fmap > 0xFFFF800000000000:
                                vl.append(
                                    (int(vma.vm_start), int(vma.vm_end), int(vma.vm_pgoff),
                                     fmap + o_as_ipages, _linux_exec_status(vma))
                                )
                        except Exception:
                            pass
                    vl.sort(key=lambda x: x[0])
                    vstate[0] = vl
                    vstate[1] = [x[0] for x in vl]
                return vstate[0], vstate[1]

            def LookupCachePage(xa_va, index):
                if o_rt_height is not None:
                    # older radix trees store their height in the root
                    try:
                        height = struct.unpack("<I", kl.read(xa_va + o_rt_height, 4))[0]
                        node = struct.unpack("<Q", kl.read(xa_va + o_xa_head, 8))[0]
                    except Exception:
                        return None
                    if not node or height > 11:
                        return None
                    if height == 0:
                        if index == 0 and (node & 3) == 0 and node >= vmemmap_base:
                            pfn = (node - vmemmap_base) // page_sz
                            if pfn > 0 and phys_layer.is_valid(pfn << 12, 4096):
                                return pfn
                        return None
                    if index >= (1 << (height * 6)):
                        return None
                    node &= ~1
                    shift = (height - 1) * 6
                    while height > 0:
                        if node < 0xFFFF800000000000:
                            return None
                        try:
                            node = struct.unpack(
                                "<Q", kl.read(node + o_xn_slots + ((index >> shift) & 0x3F) * 8, 8)
                            )[0]
                        except Exception:
                            return None
                        if not node:
                            return None
                        shift -= 6
                        height -= 1
                    if (node & 3) == 0 and node >= vmemmap_base:
                        pfn = (node - vmemmap_base) // page_sz
                        if pfn > 0 and phys_layer.is_valid(pfn << 12, 4096):
                            return pfn
                    return None
                try:
                    node = struct.unpack("<Q", kl.read(xa_va + o_xa_head, 8))[0]
                except Exception:
                    return None
                if not node:
                    return None
                if (node & 3) != node_tag:
                    if index == 0 and (node & 3) == 0 and node >= vmemmap_base:
                        pfn = (node - vmemmap_base) // page_sz
                        if pfn > 0 and phys_layer.is_valid(pfn << 12, 4096):
                            return pfn
                    return None
                for _ in range(10):
                    if (node & 3) != node_tag:
                        break
                    nva = node - node_tag
                    try:
                        sh = kl.read(nva + o_xn_shift, 1)[0]
                        if sh > 60:
                            return None
                        entry = struct.unpack(
                            "<Q", kl.read(nva + o_xn_slots + ((index >> sh) & 0x3F) * 8, 8)
                        )[0]
                    except Exception:
                        return None
                    if not entry:
                        return None
                    if (entry & 3) == node_tag and (entry >> 2) < 64:
                        try:
                            entry = struct.unpack(
                                "<Q", kl.read(nva + o_xn_slots + (entry >> 2) * 8, 8)
                            )[0]
                        except Exception:
                            return None
                        if not entry:
                            return None
                    if (entry & 3) == node_tag and entry > 0xFFFF800000000000:
                        node = entry
                    else:
                        if (entry & 3) == 0 and entry >= vmemmap_base:
                            base_pfn = (entry - vmemmap_base) // page_sz
                            if o_f_idx is not None:
                                try:
                                    f_idx = struct.unpack("<Q", kl.read(entry + o_f_idx, 8))[0]
                                    if f_idx <= index and (index - f_idx) < 512:
                                        cand = base_pfn + (index - f_idx)
                                        if cand > 0 and phys_layer.is_valid(cand << 12, 4096):
                                            return cand
                                except Exception:
                                    pass
                            if base_pfn > 0 and phys_layer.is_valid(base_pfn << 12, 4096):
                                return base_pfn
                        return None
                return None

            def TranslateLinux(offset):
                if not options["enabled"]:
                    return orig_t(offset)
                try:
                    res = orig_t(offset)
                    _record_lin_prov(offset, "hardware_present")
                    return res
                except exceptions.PagedInvalidAddressException as excp:
                    # a nonzero leaf can represent swap, PROT_NONE or migration
                    if excp.invalid_bits == 12 and excp.entry != 0:
                        _record_lin_prov(offset, "swapped_or_nonpresent_pte_refused", excp.entry, None)
                        raise
                    vlist, vstarts = _ensure_vmas()
                    idx = bisect.bisect_right(vstarts, offset) - 1
                    if idx >= 0:
                        vs, ve, vpgoff, xa_va, executable = vlist[idx]
                        if vs <= offset < ve:
                            refusal = _linux_refusal(options.get("exec_only"), executable)
                            if refusal:
                                _record_lin_prov(offset, refusal, excp.entry)
                                # A larger skip could conceal the next executable VMA.
                                if excp.invalid_bits > 12:
                                    raise exceptions.PagedInvalidAddressException(
                                        excp.layer_name, excp.invalid_address, 12, excp.entry,
                                        "MemTruth restricted Linux fallback to executable VMAs",
                                    )
                                raise
                            cpfn = LookupCachePage(xa_va, vpgoff + ((offset - vs) >> 12))
                            if cpfn is not None:
                                _record_lin_prov(offset, "xarray_cache", excp.entry, cpfn)
                                return (cpfn << 12) | (offset & 0xFFF), 4096, phys_name
                            # retry at the next page inside this file mapping
                            if excp.invalid_bits > 12:
                                raise exceptions.PagedInvalidAddressException(
                                    excp.layer_name,
                                    excp.invalid_address,
                                    12,
                                    excp.entry,
                                    "MemTruth clamped 2MB PMD miss inside file-backed VMA",
                                )
                    raise

            pl._translate = TranslateLinux
            pl._memtruth_linux_unblind_wrapped = True
        except Exception as exc:
            _LOG.debug("Could not attach MemTruth to %s: %s", pl_name, exc)
        return pl_name

    task_struct.add_process_layer = AddLinuxProcessLayer


class MemTruthUnblindAutomagic(interfaces.automagic.AutomagicInterface):
    """enable cache reads for eligible process layers."""

    priority = 55

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.BooleanRequirement(
                name="memtruth_no_unblind",
                description="Disable MemTruth transparent Cross-OS memory unblinding",
                optional=True,
                default=False,
            ),
            requirements.BooleanRequirement(
                name="memtruth_heal_smear",
                description="Windows only. Substitute or refuse inconsistent mappings in the read view",
                optional=True,
                default=False,
            ),
            requirements.BooleanRequirement(
                name="memtruth_linux_exec_only",
                description="Linux only. Limit cache fallback to mappings with a confirmed VM_EXEC flag",
                optional=True,
                default=False,
            ),
            requirements.StringRequirement(
                name="memtruth_provenance_log",
                description="Optional path to write deduplicated per-page JSONL provenance & refusal audit log (joinable by PID and VA page)",
                optional=True,
                default="",
            ),
        ]

    def __call__(self, context, config_path, requirement, progress_callback=None):
        enabled = not bool(self.config.get("memtruth_no_unblind", False))
        _context_settings(
            context, enabled, bool(self.config.get("memtruth_heal_smear", False)),
            str(self.config.get("memtruth_provenance_log", "") or "") if enabled else "",
            linux_exec_only=bool(self.config.get("memtruth_linux_exec_only", False)),
        )
        if enabled:
            _install_windows_unblind_hook()
            _install_linux_unblind_hook()
        return None
