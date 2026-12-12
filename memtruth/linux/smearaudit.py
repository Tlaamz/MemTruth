"""compare process frames, task links and file descriptors on linux."""
import datetime
import os
import struct
from typing import Generator, List, Tuple
from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.plugins import timeliner
from volatility3.plugins.linux import pslist
from ..core.symbols import disassemble_snippet
from ..core.types import TriangleVerdict
from .mmu_engine import LINUX_PHYS_ADDR_MASK, LinuxMMUEngine

M48 = (1 << 48) - 1


class SmearAudit(interfaces.plugins.PluginInterface, timeliner.TimeLinerInterface):
    """show frame conflicts, asymmetric task links and descriptor inconsistencies."""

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
            requirements.IntRequirement(
                name="max_mmu_findings",
                description="Maximum MMU conflict rows to display (default 50)",
                optional=True,
                default=50,
            ),
        ]

    def _generator(self):
        kname = self.config["kernel"]
        eng = LinuxMMUEngine(self.context, kname)
        filter_func = pslist.PsList.create_pid_filter(self.config.get("pid", None))
        tasks = list(pslist.PsList.list_tasks(self.context, kname, filter_func=filter_func))
        max_mmu = int(self.config.get("max_mmu_findings", 50))
        emitted_mmu = 0

        total_tasks = max(len(tasks), 1)
        na = renderers.NotApplicableValue()
        for idx, task in enumerate(tasks):
            if self._progress_callback:
                self._progress_callback((idx * 100.0) / total_tasks, "Auditing Linux MMU frame conflicts")
            pid = int(task.pid)
            comm = task.comm.cast("string", max_length=32, errors="replace")

            # compare the low 48 bits shared by layer offsets and raw pointers
            try:
                nx = int(task.tasks.next) & M48
                cur = int(task.tasks.vol.offset) & M48
                if nx > 0x800000000000:
                    nx_prev = struct.unpack("<Q", eng.kl.read(nx + 8, 8))[0] & M48
                    if nx_prev != cur:
                        yield (0, (
                            "TASK_LIST_SYMMETRY_BREAK", pid, comm, format_hints.Hex(cur), "task_struct.tasks",
                            na, na,
                            f"next(0x{nx:x})->prev=0x{nx_prev:x} != self(0x{cur:x})", na, na
                        ))
            except Exception:
                pass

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
                        for i in range(max_fds):
                            bit = (bmap[i >> 6] >> (i & 63)) & 1
                            ptr = ptrs[i]
                            has_ptr = (ptr & M48) > 0x800000000000
                            if bit == 0 and has_ptr:
                                yield (0, (
                                    "FDTABLE_BITMAP_PTR_CONFLICT", pid, comm, format_hints.Hex(fa + i * 8), f"fd[{i}]",
                                    na, na,
                                    f"open_fds_bit=0 contradicts live fd[{i}]=0x{ptr:x} (possible race or inconsistency)", na, na
                                ))
                            elif bit == 1 and not has_ptr:
                                yield (0, (
                                    "FDTABLE_INFLIGHT_FD_SLOT", pid, comm, format_hints.Hex(fa + i * 8), f"fd[{i}]",
                                    na, na,
                                    f"open_fds_bit=1 with fd[{i}]=0x0 (reserved get_unused_fd_flags/accept4 slot; informational, non-smear)", na, na
                                ))
            except Exception:
                pass

            if emitted_mmu >= max_mmu or not task.mm or int(task.mm) == 0:
                continue
            try:
                pgd_pa, _, _ = eng.kl._translate(int(task.mm.pgd))
            except Exception:
                continue

            for vma in task.mm.get_vma_iter():
                if emitted_mmu >= max_mmu:
                    break
                try:
                    if not (int(vma.vm_flags) & 0x4):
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

                mod_short = None
                va = vs
                while va < ve and emitted_mmu < max_mmu:
                    raw_pte, is_large, ib = eng.walk_hw_pte(pgd_pa, va)
                    if ib > 12:
                        va = ((va >> ib) + 1) << ib
                        continue
                    if raw_pte is None or is_large or not (raw_pte & 1) or ((raw_pte >> 63) & 1):
                        va += 0x1000
                        continue
                    hw_pfn = (raw_pte & LINUX_PHYS_ADDR_MASK) >> 12
                    pgoff = vpgoff + ((va - vs) >> 12)
                    cpfn = eng.xarray_lookup(xa_va, pgoff)
                    if cpfn is not None and hw_pfn != cpfn:
                        verdict, proof = eng.verify_divergent_exec_page(hw_pfn, fmap, pgoff)
                        if verdict == TriangleVerdict.MMU_MAPPING_CONFLICT:
                            if mod_short is None:
                                try:
                                    mod_short = os.path.basename(vma.get_name(self.context, task) or "?")
                                except Exception:
                                    mod_short = "?"
                            try:
                                bc = eng.phys.read(hw_pfn << 12, 32)
                                bg = eng.phys.read(cpfn << 12, 32)
                            except Exception:
                                bc, bg = b"", b""
                            sym_idx = eng.get_elf_dynsym_index(fmap, mod_short)
                            sym_name = sym_idx.resolve(pgoff << 12)
                            emitted_mmu += 1
                            yield (0, (
                                verdict.value, pid, comm, format_hints.Hex(va), sym_name,
                                format_hints.Hex(hw_pfn), format_hints.Hex(cpfn), proof,
                                bc[:8].hex() if bc else na, disassemble_snippet(bg, va, is_64bit=True, max_insns=3) if bg else na
                            ))
                    va += 0x1000

    def generate_timeline(
        self,
    ) -> Generator[Tuple[str, timeliner.TimeLinerType, datetime.datetime], None, None]:
        kname = self.config["kernel"]
        eng = LinuxMMUEngine(self.context, kname)
        emitted_anchor = False
        try:
            if eng.kernel.has_symbol("tk_core"):
                tk = eng.kernel.object_from_symbol("tk_core")
                sec = int(tk.timekeeper.xtime_sec)
                if 1500000000 < sec < 2200000000:
                    dt = datetime.datetime.fromtimestamp(sec, tz=datetime.timezone.utc)
                    emitted_anchor = True
                    yield (
                        f"[MemTruth:LINUX_TIMEKEEPER_ANCHOR] tk_core.timekeeper.xtime_sec={sec}",
                        timeliner.TimeLinerType.MODIFIED,
                        dt,
                    )
        except Exception:
            pass
        # some symbol tables omit the timekeeper
        # the clock accessor can still reference its seconds field
        if not emitted_anchor:
            try:
                if eng.kernel.has_symbol("ktime_get_real_seconds"):
                    fn_va = eng.kernel.get_absolute_symbol_address("ktime_get_real_seconds")
                    code = eng.kl.read(fn_va, 32)
                    pos = code.find(b"\x48\x8b\x05")
                    if pos != -1 and pos + 7 <= len(code):
                        disp = struct.unpack_from("<i", code, pos + 3)[0]
                        xtime_va = fn_va + pos + 7 + disp
                        sec = struct.unpack("<q", eng.kl.read(xtime_va, 8))[0]
                        if 1500000000 < sec < 2200000000:
                            dt = datetime.datetime.fromtimestamp(sec, tz=datetime.timezone.utc)
                            emitted_anchor = True
                            yield (
                                f"[MemTruth:LINUX_TIMEKEEPER_ANCHOR] ktime_get_real_seconds->xtime_sec={sec} (@ {hex(xtime_va)})",
                                timeliner.TimeLinerType.MODIFIED,
                                dt,
                            )
            except Exception:
                pass
        try:
            for task in pslist.PsList.list_tasks(self.context, kname):
                bt = task.get_boottime(root_time_namespace=False)
                if isinstance(bt, datetime.datetime):
                    yield (
                        "[MemTruth:LINUX_BOOTTIME_ANCHOR] System boot time (time namespace root)",
                        timeliner.TimeLinerType.CREATED,
                        bt,
                    )
                    break
        except Exception:
            pass

    def run(self):
        return renderers.TreeGrid(
            [
                ("Category", str),
                ("PID", int),
                ("Process", str),
                ("TargetVA", format_hints.Hex),
                ("ObjectOrSymbol", str),
                ("ProcessPFN", format_hints.Hex),
                ("ReferencePFN", format_hints.Hex),
                ("Proof", str),
                ("ProcessBytes", str),
                ("ReferencePreview", str),
            ],
            self._generator(),
        )
