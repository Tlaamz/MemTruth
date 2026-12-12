"""sample executable mappings and check frame consistency on linux."""
import struct
from typing import List
from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.plugins.linux import pslist
from ..core.grading import compute_trust_scorecard, coverage, display_pct, score_rows
from ..core.types import TriangleVerdict
from .mmu_engine import LINUX_PHYS_ADDR_MASK, LinuxMMUEngine

M48 = (1 << 48) - 1


class Observability(interfaces.plugins.PluginInterface):
    """Estimate visibility and consistency using an uncalibrated sample heuristic."""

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
        ]

    def _generator(self):
        kname = self.config["kernel"]
        eng = LinuxMMUEngine(self.context, kname)
        filter_func = pslist.PsList.create_pid_filter(self.config.get("pid", None))
        tasks = list(pslist.PsList.list_tasks(self.context, kname, filter_func=filter_func))

        list_breaks = checked_links = unreadable_links = skipped_roots = 0
        candidates = compared = unavailable = no_reference = 0
        unique_pfns = set()
        fd_conflicts = fd_inflight = fd_tables = fd_slots = 0
        meta_total = meta_ok = 0
        total_exec = stock_exec = unblind_exec = checked_frames = smear_frames = cow_frames = 0

        total_tasks = max(len(tasks), 1)
        for idx, task in enumerate(tasks):
            if self._progress_callback:
                self._progress_callback((idx * 100.0) / total_tasks, "Auditing Linux MMU observability")
            # compare the low 48 bits shared by layer offsets and raw pointers
            try:
                nx = int(task.tasks.next) & M48
                cur = int(task.tasks.vol.offset) & M48
                if nx > 0x800000000000:
                    nx_prev = struct.unpack("<Q", eng.kl.read(nx + 8, 8))[0] & M48
                    checked_links += 1
                    if nx_prev != cur:
                        list_breaks += 1
            except Exception:
                unreadable_links += 1

            try:
                if task.files and (int(task.files) & M48) > 0x800000000000:
                    fdt = task.files.fdt
                    max_fds = min(int(fdt.max_fds), 1024)
                    ob = int(fdt.open_fds) & M48
                    fa = int(fdt.fd) & M48
                    if max_fds > 0 and ob > 0x800000000000 and fa > 0x800000000000:
                        nw = (max_fds + 63) // 64
                        bmap = struct.unpack(f"<{nw}Q", eng.kl.read(ob, nw * 8))
                        ptrs = struct.unpack(f"<{max_fds}Q", eng.kl.read(fa, max_fds * 8))
                        fd_tables += 1
                        fd_slots += max_fds
                        for i in range(max_fds):
                            bit = (bmap[i >> 6] >> (i & 63)) & 1
                            has_ptr = (ptrs[i] & M48) > 0x800000000000
                            if bit == 0 and has_ptr:
                                fd_conflicts += 1
                            elif bit == 1 and not has_ptr:
                                # a descriptor can be reserved before the pointer is installed
                                fd_inflight += 1
            except Exception:
                pass

            if not task.mm or int(task.mm) == 0:
                continue
            meta_total += 1
            try:
                pgd_va = int(task.mm.pgd)
                pgd_pa, _, _ = eng.kl._translate(pgd_va)
            except Exception:
                skipped_roots += 1
                continue

            try:
                arg_s, arg_e = int(task.mm.arg_start), int(task.mm.arg_end)
                if arg_e > arg_s:
                    e0, _, ib0 = eng.walk_hw_pte(pgd_pa, arg_s)
                    if ib0 == 12 and e0 and (e0 & 1):
                        meta_ok += 1
            except Exception:
                pass

            for vma in task.mm.get_vma_iter():
                try:
                    if not (int(vma.vm_flags) & 0x4):  # VM_EXEC
                        continue
                    vf = int(vma.vm_file)
                    if not vf:
                        continue
                    fmap = eng.get_file_mapping(vf)
                    if not fmap:
                        continue
                    vs, ve, vpgoff = int(vma.vm_start), int(vma.vm_end), int(vma.vm_pgoff)
                    xa_va = fmap + eng.o_as_ipages
                except Exception:
                    continue

                va = vs
                pg_i = 0
                while va < ve:
                    total_exec += 1
                    pgoff = vpgoff + ((va - vs) >> 12)
                    raw_pte, is_large, ib = eng.walk_hw_pte(pgd_pa, va)
                    if raw_pte is not None and (raw_pte & 1):
                        stock_exec += 1
                        unblind_exec += 1
                        if not is_large and ib == 12 and not (raw_pte >> 63):
                            hw_pfn = (raw_pte & LINUX_PHYS_ADDR_MASK) >> 12
                            candidates += 1
                            cpfn = eng.xarray_lookup(xa_va, pgoff)
                            if cpfn is None:
                                no_reference += 1
                            else:
                                compared += 1
                                if hw_pfn == cpfn:
                                    verdict = TriangleVerdict.CLEAN_SHARED
                                else:
                                    verdict, _ = eng.verify_divergent_exec_page(hw_pfn, fmap, pgoff)
                                if verdict == TriangleVerdict.UNVERIFIABLE:
                                    unavailable += 1
                                else:
                                    checked_frames += 1
                                    unique_pfns.add(hw_pfn)
                                    if verdict == TriangleVerdict.MMU_MAPPING_CONFLICT:
                                        smear_frames += 1
                                    elif verdict == TriangleVerdict.TRUE_COW_MODIFICATION:
                                        cow_frames += 1
                    elif raw_pte is not None:
                        # a nonzero leaf may describe a private or swapped page
                        if not (ib == 12 and raw_pte) and eng.xarray_lookup(xa_va, pgoff) is not None:
                            unblind_exec += 1
                    pg_i += 1
                    va += 0x1000 if pg_i < 16 else 0x4000

        sc = compute_trust_scorecard(
            os_name="Linux",
            smear_frames=smear_frames,
            checked_frames=checked_frames,
            list_breaks=list_breaks,
            fd_conflicts=fd_conflicts,
            meta_observed=meta_ok,
            meta_total=meta_total,
            stock_exec_ok=stock_exec,
            unblind_exec_ok=unblind_exec,
            total_exec_pages=total_exec,
            smear_clock_sec=None,
        )

        rows = [
            *score_rows(sc, total_exec, stock_exec, unblind_exec, candidates=candidates),
            ("CmdLine (mm->arg_start) Observed", f"{sc.meta_observed} / {sc.meta_total} ({display_pct(sc.meta_obs_pct)})",
             f"User-space tasks {sc.meta_total}, skipped PGDs {skipped_roots}"),
            ("MMU conflicts / assessed", f"{sc.smear_frames} / {sc.checked_frames} ({display_pct(sc.smear_rate_pct)})",
             f"List breaks {sc.list_breaks} | FD conflicts {fd_conflicts}, reserved {fd_inflight}"),
            ("Task link checks", coverage(checked_links, len(tasks)),
             f"One next/prev check per selected task. Read errors {unreadable_links}"),
            ("FD table checks", coverage(fd_tables, len(tasks)),
             f"Tasks with a readable table / selected tasks. Checked {fd_slots} slots, up to 1024 per task"),
            ("Executable 4 KiB PTE candidates", str(candidates), f"Compared {compared}, missing cache {no_reference}, inconclusive {unavailable}"),
            ("Distinct assessed PFN values", str(len(unique_pfns)), "Shared PFNs can recur across processes"),
            ("Possible private CoW pages", str(cow_frames), "Anonymous frame mapping on a divergent page"),
            ("Dynamic ISF Offsets", f"mapping={hex(eng.o_frame_mapping) if eng.o_frame_mapping is not None else 'N/A'}, index={hex(eng.o_frame_index) if eng.o_frame_index is not None else 'N/A'} ({'XArray' if eng.internal_node_tag == 2 else ('RadixTree-Height' if eng.is_legacy_radix_height else 'RadixTree-Shift')})", "Offsets read from the selected kernel symbols"),
        ]
        for metric, val, detail in rows:
            yield (0, (metric, val, detail))

    def run(self):
        return renderers.TreeGrid(
            [("Metric", str), ("Value", str), ("Evidence / Detail", str)],
            self._generator(),
        )
