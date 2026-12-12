"""compare process pages with subsection data in memory."""
import bisect
from collections import Counter
import json
import os
import re
from typing import List
from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import pslist, vadinfo
from ..core.symbols import (
    align_hunk_instruction_start,
    classify_patch_target,
    include_target,
    disassemble_snippet,
    sanitize_module_name,
    split_diff_hunks,
)
from ..core.types import TriangleVerdict
from .mmu_engine import WindowsMMUEngine


class CoWDiff(interfaces.plugins.PluginInterface):
    """compare executable pages with their in-memory subsection references."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 2, 1)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel",
                description="Windows kernel",
                architectures=["Intel64"],
            ),
            requirements.VersionRequirement(
                name="pslist", component=pslist.PsList, version=(3, 0, 0)
            ),
            requirements.VersionRequirement(
                name="vadinfo", component=vadinfo.VadInfo, version=(2, 0, 0)
            ),
            requirements.ListRequirement(
                name="pid",
                element_type=int,
                description="Filter on specific process IDs",
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="include_smear",
                description="Include unresolved ownership and inconsistent mappings alongside CoW candidates",
                optional=True,
                default=False,
            ),
            requirements.BooleanRequirement(
                name="unbacked_only",
                description="Only include resolved targets in private or anonymous mappings",
                optional=True,
                default=False,
            ),
            requirements.BooleanRequirement(
                name="dump",
                description="Dump REFERENCE vs PROCESS 4KB pages and JSON diff metadata to output directory",
                optional=True,
                default=False,
            ),
        ]

    def _generator(self, counts=None):
        if counts is None:
            counts = Counter()
        kname = self.config["kernel"]
        eng = WindowsMMUEngine(self.context, kname)
        prot_vals = vadinfo.VadInfo.protect_values(self.context, eng.kernel.layer_name, eng.nt)
        filter_func = pslist.PsList.create_pid_filter(self.config.get("pid", None))
        include_smear = bool(self.config.get("include_smear", False))
        unbacked_only = bool(self.config.get("unbacked_only", False))
        do_dump = bool(self.config.get("dump", False))
        counts["unbacked_only"] = unbacked_only
        counts["include_smear"] = include_smear
        counts["pid_filter"] = bool(self.config.get("pid"))

        procs = list(pslist.PsList.list_processes(self.context, kname, filter_func=filter_func))
        counts["selected_tasks"] = len(procs)
        total_procs = max(len(procs), 1)
        for idx, proc in enumerate(procs):
            if self._progress_callback:
                self._progress_callback((idx * 100.0) / total_procs, "Scanning Windows CoW executable diffs")
            pid = int(proc.UniqueProcessId)
            if pid <= 4:
                continue
            pname = proc.ImageFileName.cast("string", max_length=32, errors="replace")
            try:
                dtb = int(proc.Pcb.DirectoryTableBase) & ~0xFFF
            except Exception:
                counts["unreadable_roots"] += 1
                continue
            is_wow64 = False
            try:
                is_wow64 = bool(proc.has_member("WoW64Process") and int(proc.WoW64Process))
            except Exception:
                pass

            # defer file name lookups until a destination falls in the mapping
            all_vads = []
            exec_file_vads = []
            for vad in proc.get_vad_root().traverse():
                try:
                    vs, ve = vad.get_start(), vad.get_end()
                    priv = bool(vad.get_private_memory())
                    all_vads.append((vs, ve, priv, vad))
                    if not priv and (ve - vs) <= 512 * 1024 * 1024:
                        prot = vad.get_protection(prot_vals, vadinfo.winnt_protections)
                        if "EXECUTE" in prot:
                            exec_file_vads.append((vs, ve, vad))
                except Exception:
                    counts["mapping_read_errors"] += 1
                    continue

            all_vads.sort(key=lambda x: x[0])
            vad_starts = [x[0] for x in all_vads]

            target_kind = "unknown"

            def ResolveTargetAddress(tgt_va: int) -> str:
                nonlocal target_kind
                idx = bisect.bisect_right(vad_starts, tgt_va) - 1
                if idx >= 0:
                    s, e, priv, vobj = all_vads[idx]
                    if s <= tgt_va <= e:
                        target_kind = "private" if priv else "file_mapping"
                        if priv:
                            try:
                                prot = vobj.get_protection(prot_vals, vadinfo.winnt_protections)
                            except Exception:
                                prot = "unknown protection"
                            return f"UNBACKED_PRIVATE @ {hex(tgt_va)} ({prot})"
                        fn_raw = None
                        try:
                            fn_raw = vobj.get_file_name()
                        except Exception:
                            pass
                        mod = sanitize_module_name(fn_raw, fallback="")
                        if not mod:
                            mod = sanitize_module_name(eng.get_pe_export_index(vobj, "").module_name, fallback="BACKED_IMAGE")
                        return f"{mod}+{hex(tgt_va - s)} [BACKED_MODULE]"
                target_kind = "unmapped"
                return f"UNMAPPED @ {hex(tgt_va)}"

            for vs, ve, vad in exec_file_vads:
                chain = eng.get_subsection_chain(vad)
                if not chain:
                    counts["missing_mapping_references"] += 1
                    continue
                fname = None
                mod_short = None
                total_pages = min(((ve - vs) >> 12) + 1, sum(c for c, _, _ in chain))
                pg_i = 0
                while pg_i < total_pages:
                    va = vs + (pg_i << 12)
                    raw_pte, pt_pfn, is_large, ib = eng.walk_hw_pte(dtb, va)
                    if raw_pte is None:
                        counts["unreadable_walks"] += 1
                    if ib > 12:
                        next_va = ((va >> ib) + 1) << ib
                        pg_i = max(pg_i + 1, (next_va - vs) >> 12)
                        continue
                    pg_i_cur = pg_i
                    pg_i += 1
                    if raw_pte is None or is_large or not (raw_pte & 1) or ((raw_pte >> 63) & 1):
                        continue
                    hw_pfn = (raw_pte >> 12) & eng.pfn_mask
                    sh_pfn, sub_va = eng.lookup_subsection_entry(chain, pg_i_cur)
                    if sh_pfn is None or hw_pfn == sh_pfn:
                        counts["missing_reference_pages" if sh_pfn is None else "same_frame_pages"] += 1
                        continue

                    verdict, proof = eng.verify_divergent_exec_page(hw_pfn, sh_pfn, pt_pfn, sub_va)
                    if verdict != TriangleVerdict.TRUE_COW_MODIFICATION and not include_smear:
                        counts["withheld_pages"] += 1
                        continue

                    try:
                        b_priv = eng.phys.read(hw_pfn << 12, 4096)
                        b_shar = eng.phys.read(sh_pfn << 12, 4096)
                    except Exception:
                        counts["unreadable_pairs"] += 1
                        continue
                    counts["compared_pairs"] += 1
                    diffs = [j for j in range(4096) if b_priv[j] != b_shar[j]]
                    if not diffs:
                        continue

                    if mod_short is None:
                        try:
                            fn_raw = vad.get_file_name()
                            fname = fn_raw if isinstance(fn_raw, str) else "?"
                        except Exception:
                            fname = "?"
                        mod_short = sanitize_module_name(fname, fallback="")
                        sym_idx = eng.get_pe_export_index(vad, mod_short)
                        if not mod_short:
                            mod_short = sanitize_module_name(sym_idx.module_name, fallback="BACKED_IMAGE")
                            sym_idx.module_name = mod_short
                    else:
                        sym_idx = eng.get_pe_export_index(vad, mod_short)
                    hunks = split_diff_hunks(diffs, max_gap=8)
                    dumped_page = False

                    # prefer the image header because one process can map both bitnesses
                    mod_is_64bit = (
                        sym_idx.is_64bit
                        if sym_idx.is_64bit is not None
                        else ((not is_wow64) or (vs >= 0x100000000))
                    )

                    for h_off, h_cnt in hunks:
                        a_off = align_hunk_instruction_start(
                            b_shar, b_priv, h_off, h_cnt, va - vs, sym_idx, is_64bit=mod_is_64bit
                        )
                        rva = (va - vs) + a_off
                        sym_name = sym_idx.resolve(rva)
                        orig_asm = disassemble_snippet(b_shar[a_off : a_off + 32], va + a_off, is_64bit=mod_is_64bit)
                        pat_asm = disassemble_snippet(b_priv[a_off : a_off + 32], va + a_off, is_64bit=mod_is_64bit)
                        target_kind = "unknown"
                        intent = classify_patch_target(
                            b_priv[a_off : a_off + 32],
                            va + a_off,
                            is_64bit=mod_is_64bit,
                            resolve_va=ResolveTargetAddress,
                            bytes_changed=h_cnt,
                        )
                        if not include_target(target_kind, unbacked_only):
                            counts["target_filtered_hunks"] += 1
                            continue

                        if do_dump and verdict == TriangleVerdict.TRUE_COW_MODIFICATION and not dumped_page:
                            dumped_page = True
                            safe_mod = re.sub(r"[^A-Za-z0-9._-]", "_", mod_short or "unknown")
                            stem = f"memtruth_win_pid{pid}_{safe_mod}_{va:x}"
                            with self.open(stem + "_REFERENCE.bin") as fh:
                                fh.write(b_shar)
                            with self.open(stem + "_PROCESS.bin") as fh:
                                fh.write(b_priv)
                            with self.open(stem + "_diff.json") as fh:
                                fh.write(
                                    json.dumps(
                                        {
                                            "pid": pid,
                                            "process": pname,
                                            "module": fname,
                                            "page_va": hex(va),
                                            "total_bytes_changed": len(diffs),
                                            "hunk_count": len(hunks),
                                            "first_symbol": sym_name,
                                            "hook_target": intent,
                                            "orig_disasm": orig_asm,
                                            "patched_disasm": pat_asm,
                                            "owner_proof": proof,
                                        },
                                        indent=2,
                                    ).encode("utf-8")
                                )

                        counts["emitted_rows"] += 1
                        yield (
                            0,
                            (
                                pid,
                                pname,
                                verdict.value,
                                mod_short,
                                format_hints.Hex(va + a_off),
                                sym_name,
                                h_cnt,
                                target_kind,
                                intent,
                                orig_asm,
                                pat_asm,
                                proof,
                            ),
                        )

    def run(self):
        # keep diagnostics on this grid, outside the stock row schema
        counts = Counter()
        grid = renderers.TreeGrid(
            [
                ("PID", int),
                ("Process", str),
                ("Verdict", str),
                ("Module", str),
                ("PatchVA", format_hints.Hex),
                ("Symbol", str),
                ("BytesChanged", int),
                ("TargetKind", str),
                ("HookTarget", str),
                ("ReferenceDisasm", str),
                ("ProcessDisasm", str),
                ("OwnershipEvidence", str),
            ],
            self._generator(counts),
        )
        grid._memtruth_cowdiff = counts
        return grid
