"""sample executable mappings and check frame consistency on windows."""
import struct
from typing import List
from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.plugins.windows import pslist, vadinfo
from ..core.grading import compute_trust_scorecard, coverage, display_pct, score_rows
from ..core.types import PageState, TriangleVerdict
from .mmu_engine import M48, WindowsMMUEngine


class Observability(interfaces.plugins.PluginInterface):
    """Estimate visibility and consistency using an uncalibrated sample heuristic."""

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
                description="Filter on specific PIDs (omit to sample eligible mappings across processes)",
                optional=True,
            ),
        ]

    def _generator(self):
        kname = self.config["kernel"]
        eng = WindowsMMUEngine(self.context, kname)
        prot_vals = vadinfo.VadInfo.protect_values(self.context, eng.kernel.layer_name, eng.nt)
        filter_func = pslist.PsList.create_pid_filter(self.config.get("pid", None))
        procs = list(pslist.PsList.list_processes(self.context, kname, filter_func=filter_func))

        # the two high words must agree before using the clock
        kuser_ft = 0
        try:
            lo, hi1, hi2 = struct.unpack("<III", eng.kl.read(0xFFFFF78000000014, 12))
            value = (hi1 << 32) | lo
            if hi1 == hi2 and 116444736000000000 <= value < 200000000000000000:
                kuser_ft = value
        except Exception:
            pass

        list_breaks = checked_links = unreadable_links = skipped_roots = 0
        candidates = compared = unavailable = no_reference = 0
        unique_pfns = set()
        meta_total = meta_ok = 0
        memcomp_mb = None
        max_create_ft = 0
        counts = {s.value: 0 for s in PageState}
        total_exec = stock_exec = unblind_exec = checked_frames = smear_frames = 0

        total_procs = max(len(procs), 1)
        for idx, p in enumerate(procs):
            if self._progress_callback:
                self._progress_callback((idx * 100.0) / total_procs, "Auditing Windows MMU observability")
            pid = int(p.UniqueProcessId)
            name = p.ImageFileName.cast("string", max_length=32, errors="replace")
            try:
                ct = int(p.CreateTime.QuadPart)
                if max(max_create_ft, 116444736000000000) < ct < 200000000000000000:
                    max_create_ft = ct
            except Exception:
                pass

            try:
                fl = int(p.ActiveProcessLinks.Flink) & M48
                bl = int(p.ActiveProcessLinks.Blink) & M48
                cur = p.ActiveProcessLinks.vol.offset & M48
                for link, offset in ((fl, 8), (bl, 0)):
                    if link > 0x800000000000:
                        back = struct.unpack("<Q", eng.kl.read(link + offset, 8))[0] & M48
                        checked_links += 1
                        if back != cur:
                            list_breaks += 1
            except Exception:
                unreadable_links += 1

            if pid <= 4:
                continue
            meta_total += 1
            if name.lower().startswith("memcompression"):
                try:
                    if p.has_member("NumberOfPrivatePages"):
                        memcomp_mb = int(p.NumberOfPrivatePages) * 4096 / (1024 * 1024)
                except Exception:
                    pass

            try:
                dtb = int(p.Pcb.DirectoryTableBase) & ~0xFFF
            except Exception:
                dtb = 0
            if not dtb:
                skipped_roots += 1
                continue
            try:
                peb_va = int(p.Peb)
                if peb_va:
                    pte, _, _, ib = eng.walk_hw_pte(dtb, peb_va)
                    pfn = None
                    if ib == 12 and pte:
                        if pte & 1:
                            pfn = (pte >> 12) & eng.pfn_mask
                        elif ((pte >> 11) & 1) and not ((pte >> 10) & 1):
                            pfn = (eng.unswizzle(pte) >> 12) & eng.pfn_mask
                    if pfn is not None and pfn <= eng._max_phys_pfn:
                        pp_va = struct.unpack("<Q", eng.phys.read((pfn << 12) + (peb_va & 0xFFF) + 0x20, 8))[0]
                        if pp_va:
                            pte2, _, _, ib2 = eng.walk_hw_pte(dtb, pp_va + 0x70)
                            if ib2 == 12 and pte2 and ((pte2 & 1) or (((pte2 >> 11) & 1) and not ((pte2 >> 10) & 1))):
                                meta_ok += 1
            except Exception:
                pass

            for v in p.get_vad_root().traverse():
                try:
                    if v.get_private_memory():
                        continue
                    prot = v.get_protection(prot_vals, vadinfo.winnt_protections)
                    if "EXECUTE" not in prot:
                        continue
                    vs, ve = v.get_start(), v.get_end()
                    if ve - vs > 512 * 1024 * 1024:
                        continue
                    chain = eng.get_subsection_chain(v)
                    if not chain:
                        continue
                except Exception:
                    continue

                va = vs
                pg_idx = 0
                while va <= ve:
                    total_exec += 1
                    rel = (va - vs) >> 12
                    raw_pte, pt_pfn, is_large, ib = eng.walk_hw_pte(dtb, va)
                    if raw_pte is not None and not is_large and ib == 12 and (raw_pte & 1):
                        stock_exec += 1
                        unblind_exec += 1
                        if not ((raw_pte >> 63) & 1):  # exclude non-executable pages from the frame check
                            candidates += 1
                            hw_pfn = (raw_pte >> 12) & eng.pfn_mask
                            sh_pfn, sub_va = eng.lookup_subsection_entry(chain, rel)
                            state = PageState.PRESENT_UNCHECKED
                            if sh_pfn is None:
                                no_reference += 1
                            else:
                                compared += 1
                                if hw_pfn == sh_pfn:
                                    verdict = TriangleVerdict.CLEAN_SHARED
                                else:
                                    verdict, _ = eng.verify_divergent_exec_page(hw_pfn, sh_pfn, pt_pfn, sub_va)
                                if verdict == TriangleVerdict.UNVERIFIABLE:
                                    unavailable += 1
                                else:
                                    checked_frames += 1
                                    unique_pfns.add(hw_pfn)
                                    if verdict == TriangleVerdict.CLEAN_SHARED:
                                        state = PageState.PRESENT_SHARED
                                    elif verdict == TriangleVerdict.TRUE_COW_MODIFICATION:
                                        state = PageState.PRESENT_COW_PRIVATE
                                    else:
                                        smear_frames += 1
                                        state = PageState.SMEAR_FRAME_MISMATCH
                            counts[state.value] += 1
                        else:
                            counts[PageState.PRESENT_UNCHECKED.value] += 1
                    elif is_large and raw_pte is not None and (raw_pte & 1):
                        stock_exec += 1
                        unblind_exec += 1
                        counts[PageState.PRESENT_UNCHECKED.value] += 1
                    else:
                        st_enum, upfn = eng.classify_nonpresent_pte(raw_pte, ib, chain, rel)
                        counts[st_enum.value] += 1
                        if st_enum == PageState.TRANSITION_RESIDENT:
                            stock_exec += 1
                            unblind_exec += 1
                        elif upfn is not None:
                            unblind_exec += 1

                    pg_idx += 1
                    va += 0x1000 if pg_idx < 16 else 0x4000

        drift_sec = max(0.0, (max_create_ft - kuser_ft) / 1e7) if kuser_ft and max_create_ft else None
        sc = compute_trust_scorecard(
            os_name="Windows",
            smear_frames=smear_frames,
            checked_frames=checked_frames,
            list_breaks=list_breaks,
            fd_conflicts=0,
            meta_observed=meta_ok,
            meta_total=meta_total,
            stock_exec_ok=stock_exec,
            unblind_exec_ok=unblind_exec,
            total_exec_pages=total_exec,
            smear_clock_sec=drift_sec,
            memcomp_mb=memcomp_mb or 0.0,
        )

        memcomp = f"{memcomp_mb:.2f} MiB" if memcomp_mb is not None else "N/A"
        rows = [
            *score_rows(sc, total_exec, stock_exec, unblind_exec, candidates=candidates),
            ("PEB/ProcessParameters Observed", f"{sc.meta_observed} / {sc.meta_total} ({display_pct(sc.meta_obs_pct)})",
             f"MemCompression private page estimate {memcomp} | skipped DTBs {skipped_roots}"),
            ("MMU conflicts / assessed", f"{sc.smear_frames} / {sc.checked_frames} ({display_pct(sc.smear_rate_pct)})",
             f"ActiveProcessLinks breaks {sc.list_breaks} | L1TF mask {hex(eng.inv_mask)}"),
            ("Process link checks", coverage(checked_links, 2 * len(procs)),
             f"Two links per selected process. Processes with read errors {unreadable_links}"),
            ("Executable 4 KiB PTE candidates", str(candidates), f"Compared {compared}, missing cache {no_reference}, inconclusive {unavailable}"),
            ("Distinct assessed PFN values", str(len(unique_pfns)), "Shared PFNs can recur across processes"),
            ("PTE Anatomy: PRESENT_UNCHECKED", str(counts[PageState.PRESENT_UNCHECKED.value]), "NX, large mapping, missing cache or metadata"),
            ("PTE Anatomy: PRESENT_COW_PRIVATE", str(counts[PageState.PRESENT_COW_PRIVATE.value]), "Private frame backlink consistent with CoW"),
            ("PTE Anatomy: SMEAR_FRAME_MISMATCH", str(counts[PageState.SMEAR_FRAME_MISMATCH.value]), "Frame conflict of undetermined cause"),
            ("PTE Anatomy: UNREADABLE", str(counts[PageState.UNREADABLE.value]), "Unreadable page table entry or transition frame"),
            ("PTE Anatomy: PRESENT_SHARED", str(counts[PageState.PRESENT_SHARED.value]), "Hardware PTE Valid=1 matching backing cache"),
            ("PTE Anatomy: TRANSITION_RESIDENT", str(counts[PageState.TRANSITION_RESIDENT.value]), "Standby/Modified Transition PTE (Valid=0, T=1, P=0)"),
            ("PTE Anatomy: UNBLINDED_PROTOTYPE", str(counts[PageState.UNBLINDED_PROTOTYPE.value]), "Rescued via L1TF-unswizzled Prototype PTE (bit 10=1)"),
            ("PTE Anatomy: UNBLINDED_CACHE", str(counts[PageState.UNBLINDED_CACHE.value]), "Rescued via _MMVAD.Subsection resident PTE array"),
            ("PTE Anatomy: COMPRESSED_STORE", str(counts[PageState.COMPRESSED_STORE.value]), "Possible MemCompression entry (PageFileLow==2)"),
            ("PTE Anatomy: SWAPPED_PAGEFILE", str(counts[PageState.SWAPPED_PAGEFILE.value]), "Possible pagefile entry (PageFileLow!=2)"),
            ("PTE Anatomy: DEMAND_ZERO", str(counts[PageState.DEMAND_ZERO.value]), "Demand-zero, guard or unresolved non-resident page"),
        ]
        for metric, val, detail in rows:
            yield (0, (metric, val, detail))

    def run(self):
        return renderers.TreeGrid(
            [("Metric", str), ("Value", str), ("Evidence / Detail", str)],
            self._generator(),
        )
