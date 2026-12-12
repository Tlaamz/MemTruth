"""compare process pages with file data in the page cache."""
import bisect
from collections import Counter
import json
import os
import re
from typing import List
from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.plugins.linux import pslist
from ..core.symbols import (
    align_hunk_instruction_start,
    classify_patch_target,
    include_target,
    disassemble_snippet,
    split_diff_hunks,
)
from ..core.types import TriangleVerdict
from .mmu_engine import LINUX_PHYS_ADDR_MASK, LinuxMMUEngine


class CoWDiff(interfaces.plugins.PluginInterface):
    """compare executable pages with their in-memory file references."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 2, 1)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel",
                description="Linux kernel",
                architectures=["Intel64"],
            ),
            requirements.VersionRequirement(
                name="pslist", component=pslist.PsList, version=(4, 0, 0)
            ),
            requirements.ListRequirement(
                name="pid",
                element_type=int,
                description="Filter on specific PIDs",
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
        eng = LinuxMMUEngine(self.context, kname)
        filter_func = pslist.PsList.create_pid_filter(self.config.get("pid", None))
        include_smear = bool(self.config.get("include_smear", False))
        unbacked_only = bool(self.config.get("unbacked_only", False))
        do_dump = bool(self.config.get("dump", False))
        counts["unbacked_only"] = unbacked_only
        counts["include_smear"] = include_smear
        counts["pid_filter"] = bool(self.config.get("pid"))

        tasks = list(pslist.PsList.list_tasks(self.context, kname, filter_func=filter_func))
        counts["selected_tasks"] = len(tasks)
        total_tasks = max(len(tasks), 1)
        for idx, task in enumerate(tasks):
            if self._progress_callback:
                self._progress_callback((idx * 100.0) / total_tasks, "Scanning Linux CoW executable diffs")
            if not task.mm or int(task.mm) == 0:
                continue
            pid = int(task.pid)
            comm = task.comm.cast("string", max_length=32, errors="replace")
            try:
                pgd_pa, _, _ = eng.kl._translate(int(task.mm.pgd))
            except Exception:
                counts["unreadable_roots"] += 1
                continue

            # defer path resolution until a destination falls in the mapping
            all_vmas = []
            exec_file_vmas = []
            for vma in task.mm.get_vma_iter():
                try:
                    vs, ve = int(vma.vm_start), int(vma.vm_end)
                    vflags = int(vma.vm_flags)
                    vf = int(vma.vm_file)
                    vpgoff = int(vma.vm_pgoff)
                    all_vmas.append((vs, ve, vf, vma))
                    if (vflags & 0x4) and vf:
                        fmap = eng.get_file_mapping(vf)
                        if fmap:
                            exec_file_vmas.append((vs, ve, vpgoff, fmap, vma))
                        else:
                            counts["missing_mapping_references"] += 1
                except Exception:
                    counts["mapping_read_errors"] += 1
                    continue

            all_vmas.sort(key=lambda x: x[0])
            vma_starts = [x[0] for x in all_vmas]

            target_kind = "unknown"

            def ResolveTargetAddress(tgt_va: int) -> str:
                nonlocal target_kind
                idx = bisect.bisect_right(vma_starts, tgt_va) - 1
                if idx >= 0:
                    s, e, vf, vobj = all_vmas[idx]
                    if s <= tgt_va < e:
                        target_kind = "anonymous" if not vf else "file_mapping"
                        if not vf:
                            return f"UNBACKED_ANON @ {hex(tgt_va)}"
                        try:
                            mp = vobj.get_name(self.context, task) or "file"
                        except Exception:
                            mp = "file"
                        return f"{os.path.basename(mp)}+{hex(tgt_va - s)} [BACKED_ELF]"
                target_kind = "unmapped"
                return f"UNMAPPED @ {hex(tgt_va)}"

            for vs, ve, vpgoff, fmap, vobj_exec in exec_file_vmas:
                xa_va = fmap + eng.o_as_ipages
                mod_path = None
                mod_short = None
                va = vs
                while va < ve:
                    raw_pte, is_large, ib = eng.walk_hw_pte(pgd_pa, va)
                    if raw_pte is None:
                        counts["unreadable_walks"] += 1
                    if ib > 12:
                        va = ((va >> ib) + 1) << ib
                        continue
                    if raw_pte is None or is_large or not (raw_pte & 1) or ((raw_pte >> 63) & 1):
                        va += 0x1000
                        continue
                    hw_pfn = (raw_pte & LINUX_PHYS_ADDR_MASK) >> 12
                    pgoff = vpgoff + ((va - vs) >> 12)
                    cpfn = eng.xarray_lookup(xa_va, pgoff)
                    if cpfn is None or hw_pfn == cpfn:
                        counts["missing_reference_pages" if cpfn is None else "same_frame_pages"] += 1
                        va += 0x1000
                        continue

                    verdict, proof = eng.verify_divergent_exec_page(hw_pfn, fmap, expected_index=pgoff)
                    if verdict == TriangleVerdict.CLEAN_SHARED:
                        counts["shared_mapping_pages"] += 1
                        va += 0x1000
                        continue
                    if verdict != TriangleVerdict.TRUE_COW_MODIFICATION and not include_smear:
                        counts["withheld_pages"] += 1
                        va += 0x1000
                        continue

                    try:
                        b_priv = eng.phys.read(hw_pfn << 12, 4096)
                        b_shar = eng.phys.read(cpfn << 12, 4096)
                    except Exception:
                        counts["unreadable_pairs"] += 1
                        va += 0x1000
                        continue
                    counts["compared_pairs"] += 1
                    diffs = [j for j in range(4096) if b_priv[j] != b_shar[j]]
                    if not diffs:
                        va += 0x1000
                        continue

                    if mod_short is None:
                        try:
                            mod_path = vobj_exec.get_name(self.context, task) or "?"
                        except Exception:
                            mod_path = "?"
                        mod_short = os.path.basename(mod_path) or "?"
                    sym_idx = eng.get_elf_dynsym_index(fmap, mod_short)
                    hunks = split_diff_hunks(diffs, max_gap=8)
                    dumped_page = False

                    mod_is_64bit = sym_idx.is_64bit if sym_idx.is_64bit is not None else True
                    for h_off, h_cnt in hunks:
                        a_off = align_hunk_instruction_start(
                            b_shar, b_priv, h_off, h_cnt, pgoff << 12, sym_idx, is_64bit=mod_is_64bit
                        )
                        file_off = (pgoff << 12) + a_off
                        sym_name = sym_idx.resolve(file_off)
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
                            stem = f"memtruth_lin_pid{pid}_{safe_mod}_{va:x}"
                            with self.open(stem + "_REFERENCE.bin") as fh:
                                fh.write(b_shar)
                            with self.open(stem + "_PROCESS.bin") as fh:
                                fh.write(b_priv)
                            with self.open(stem + "_diff.json") as fh:
                                fh.write(
                                    json.dumps(
                                        {
                                            "pid": pid,
                                            "process": comm,
                                            "module": mod_path,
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
                                comm,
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
                    va += 0x1000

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
