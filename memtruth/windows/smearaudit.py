"""compare process frames, list links and timestamps on windows."""
import datetime
import os
import struct
from typing import Generator, List, Tuple
from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.plugins import timeliner
from volatility3.plugins.windows import filescan, pslist, vadinfo
from ..core.symbols import disassemble_snippet, sanitize_module_name
from ..core.types import TriangleVerdict
from .mmu_engine import M48, WindowsMMUEngine


_USN_DUMP_KEYWORDS = (
    ".mem",
    ".raw",
    ".dmp",
    ".vmem",
    ".lime",
    ".aff4",
    "memdump",
    "physmem",
    "winpmem",
    "dumpit",
    "belkasoft",
    "ftk",
)


def _scan_usn_smear_window(context, kname: str, eng: WindowsMMUEngine, kuser_ft: int):
    """collect cached journal records near the kernel clock and possible dump events."""
    ca_sz = eng.kst.get_type("_CONTROL_AREA").size
    dump_events = []  # file time, filename, reason
    all_after_kuser = []
    for fobj in filescan.FileScan.scan_files(context, kname):
        try:
            fn = fobj.FileName.String
            if not fn or "$usnjrnl" not in fn.lower():
                continue
            dso = int(fobj.SectionObjectPointer.DataSectionObject) & M48
            if dso < 0x800000000000:
                continue
            sub_p = dso + ca_sz
            for _ in range(256):
                if sub_p < 0x800000000000:
                    break
                sub = context.object(eng.nt + "!_SUBSECTION", eng.kernel.layer_name, sub_p)
                cnt = min(int(sub.PtesInSubsection), 4096)
                bp = int(sub.SubsectionBase) & M48
                if bp > 0x800000000000 and cnt > 0:
                    try:
                        raw_ptes = eng.kl.read(bp, cnt * 8, pad=True)
                    except TypeError:
                        try:
                            raw_ptes = eng.kl.read(bp, cnt * 8)
                        except Exception:
                            raw_ptes = b""
                    except Exception:
                        raw_ptes = b""
                    for i in range(len(raw_ptes) // 8):
                        pfn = eng._decode_sub_ppte(struct.unpack_from("<Q", raw_ptes, i * 8)[0])
                        if pfn is None:
                            continue
                        try:
                            pg = eng.phys.read(pfn << 12, 4096)
                        except Exception:
                            continue
                        pos = 0
                        while pos + 64 <= 4096:
                            rlen, maj, minv = struct.unpack_from("<IHH", pg, pos)
                            if maj == 2 and minv == 0 and 64 <= rlen <= 600 and (rlen & 7) == 0 and pos + rlen <= 4096:
                                _, _, _, ts, reason, _, _, _, fnlen, fnoff = struct.unpack_from("<QQQqIIIIHH", pg, pos + 8)
                                if fnoff == 60 and 2 <= fnlen <= 512 and 60 + fnlen <= rlen and _ft_to_dt(ts):
                                    name = pg[pos + 60 : pos + 60 + fnlen].decode("utf-16le", "replace")
                                    if kuser_ft and ts >= kuser_ft - 20_000_000:
                                        all_after_kuser.append((ts, name, reason))
                                    if any(k in name.lower() for k in _USN_DUMP_KEYWORDS):
                                        dump_events.append((ts, name, reason))
                                    pos += rlen
                                    continue
                            pos += 8
                sub_p = int(sub.NextSubsection) & M48
        except Exception:
            pass
    return dump_events, all_after_kuser


def _ft_to_dt(ft: int):
    if not ft or ft < 116444736000000000 or ft > 200000000000000000:
        return None
    try:
        return datetime.datetime.fromtimestamp(
            (ft - 116444736000000000) / 1e7, tz=datetime.timezone.utc
        )
    except Exception:
        return None


class SmearAudit(interfaces.plugins.PluginInterface, timeliner.TimeLinerInterface):
    """show frame conflicts, asymmetric process links and observed clock differences."""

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
            requirements.VersionRequirement(
                name="filescan", component=filescan.FileScan, version=(2, 0, 0)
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
            requirements.BooleanRequirement(
                name="scan_usn_clock",
                description="Estimate the observed interval between cached USN events and the kernel clock",
                optional=True,
                default=False,
            ),
        ]

    def _collect_clock_events(self, eng: WindowsMMUEngine, procs):
        events = []
        kuser_ft = 0
        try:
            lo, hi1, hi2 = struct.unpack("<III", eng.kl.read(0xFFFFF78000000014, 12))
            if hi1 == hi2:
                kuser_ft = (hi1 << 32) | lo
        except Exception:
            pass
        kuser_dt = _ft_to_dt(kuser_ft)
        if not kuser_dt:
            kuser_ft = 0
        else:
            events.append((
                "TIMEWARP_ANCHOR", 0, "KUSER_SHARED_DATA", 0xFFFFF78000000014,
                "SystemTime", 0, 0, f"Kernel clock reference {kuser_dt.isoformat()}",
                "", "", kuser_dt
            ))
        for p in procs:
            pid = int(p.UniqueProcessId)
            nm = p.ImageFileName.cast("string", max_length=32, errors="replace")
            ct = 0
            try:
                ct = int(p.CreateTime.QuadPart)
            except Exception:
                pass
            cdt = _ft_to_dt(ct)
            if any(k in nm.lower() for k in ("ftk", "winpmem", "dumpit", "magnet", "ramcapt", "belkasoft")):
                events.append((
                    "ACQUISITION_TOOL_NAME_MATCH", pid, nm, p.vol.offset, "EPROCESS",
                    0, 0, f"Process name resembles an acquisition tool (Created {cdt.isoformat() if cdt else 'N/A'})",
                    "", "", cdt
                ))
            if kuser_ft and cdt and ct > kuser_ft + 5000000:  # allow half a second of clock skew
                skew = (ct - kuser_ft) / 1e7
                events.append((
                    "TIMEWARP_FUTURE_PROCESS", pid, nm, p.vol.offset, "EPROCESS.CreateTime",
                    0, 0, f"Created +{skew:.2f}s AFTER KUSER_SHARED_DATA.SystemTime (observed timestamp difference)",
                    "", "", cdt
                ))
        if bool(self.config.get("scan_usn_clock", False)):
            dump_ev, after_ev = _scan_usn_smear_window(self.context, self.config["kernel"], eng, kuser_ft)
            anchor_ft = kuser_ft
            if dump_ev:
                dump_ev.sort(key=lambda x: x[0])
                t0_ft, fn0, _ = dump_ev[0]
                dt0 = _ft_to_dt(t0_ft)
                anchor_ft = min(anchor_ft, t0_ft) if anchor_ft else t0_ft
                events.append((
                    "USN_FILENAME_MATCH", 4, "System/$UsnJrnl:$J", 0, fn0,
                    0, 0, f"Earliest cached USN filename match ({dt0.isoformat() if dt0 else 'N/A'}) [{len(dump_ev)} filename matches]",
                    "", "", dt0
                ))
            if after_ev:
                after_ev.sort(key=lambda x: x[0])
                t1_ft, fn1, _ = after_ev[-1]
                dt1 = _ft_to_dt(t1_ft)
                span = (t1_ft - anchor_ft) / 1e7 if anchor_ft else 0.0
                events.append((
                    "USN_TIMEWARP_MAX", 4, "System/$UsnJrnl:$J", 0, fn1,
                    0, 0, f"Latest cached USN timestamp {dt1.isoformat() if dt1 else 'N/A'} | Event delta {span:+.2f}s against earlier of kernel clock and filename match ({len(after_ev)} nearby records). Capture duration unknown.",
                    "", "", dt1
                ))
        return events

    def _generator(self):
        kname = self.config["kernel"]
        eng = WindowsMMUEngine(self.context, kname)
        prot_vals = vadinfo.VadInfo.protect_values(self.context, eng.kernel.layer_name, eng.nt)
        filter_func = pslist.PsList.create_pid_filter(self.config.get("pid", None))
        procs = list(pslist.PsList.list_processes(self.context, kname, filter_func=filter_func))
        max_mmu = int(self.config.get("max_mmu_findings", 50))

        na = renderers.NotApplicableValue()
        for ev in self._collect_clock_events(eng, procs):
            cat, pid, pname, va, obj, hpfn, spfn, proof, raw_p, heal_p, _ = ev
            yield (
                0,
                (
                    cat,
                    pid,
                    pname,
                    format_hints.Hex(va) if va else na,
                    obj,
                    format_hints.Hex(hpfn) if hpfn else na,
                    format_hints.Hex(spfn) if spfn else na,
                    proof,
                    raw_p if raw_p else na,
                    heal_p if heal_p else na,
                ),
            )

        for p in procs:
            pid = int(p.UniqueProcessId)
            nm = p.ImageFileName.cast("string", max_length=32, errors="replace")
            try:
                fl = int(p.ActiveProcessLinks.Flink) & M48
                cur = p.ActiveProcessLinks.vol.offset & M48
                if fl > 0x800000000000:
                    fl_bl = struct.unpack("<Q", eng.kl.read(fl + 8, 8))[0] & M48
                    if fl_bl != cur:
                        yield (0, (
                            "LIST_SYMMETRY_BREAK", pid, nm, format_hints.Hex(cur), "ActiveProcessLinks",
                            na, na,
                            f"Flink(0x{fl:x})->Blink=0x{fl_bl:x} != self(0x{cur:x}) [asymmetric list links]",
                            na, na
                        ))
            except Exception:
                pass

        emitted = 0
        total_procs = max(len(procs), 1)
        for idx, proc in enumerate(procs):
            if self._progress_callback:
                self._progress_callback((idx * 100.0) / total_procs, "Auditing Windows MMU frame conflicts")
            if emitted >= max_mmu:
                break
            pid = int(proc.UniqueProcessId)
            if pid <= 4:
                continue
            pname = proc.ImageFileName.cast("string", max_length=32, errors="replace")
            try:
                dtb = int(proc.Pcb.DirectoryTableBase) & ~0xFFF
                if not dtb:
                    continue
            except Exception:
                continue
            for vad in proc.get_vad_root().traverse():
                if emitted >= max_mmu:
                    break
                try:
                    if vad.get_private_memory():
                        continue
                    prot = vad.get_protection(prot_vals, vadinfo.winnt_protections)
                    if "EXECUTE" not in prot:
                        continue
                    vs, ve = vad.get_start(), vad.get_end()
                    if ve - vs > 512 * 1024 * 1024:
                        continue
                    chain = eng.get_subsection_chain(vad)
                    if not chain:
                        continue
                    fn_raw = None
                    try:
                        fn_raw = vad.get_file_name()
                    except Exception:
                        pass
                    fname = fn_raw if isinstance(fn_raw, str) and fn_raw else "?"
                    mod_short = sanitize_module_name(fname, fallback="BACKED_IMAGE")
                except Exception:
                    continue

                total_pages = min(((ve - vs) >> 12) + 1, sum(c for c, _, _ in chain))
                pg_i = 0
                while pg_i < total_pages:
                    if emitted >= max_mmu:
                        break
                    va = vs + (pg_i << 12)
                    raw_pte, pt_pfn, is_large, ib = eng.walk_hw_pte(dtb, va)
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
                        continue
                    verdict, proof = eng.verify_divergent_exec_page(hw_pfn, sh_pfn, pt_pfn, sub_va)
                    if verdict not in (
                        TriangleVerdict.MMU_FRAME_CONFLICT,
                        TriangleVerdict.MMU_PFN_OUT_OF_RANGE,
                        TriangleVerdict.MMU_BACKING_CONFLICT,
                    ):
                        continue
                    try:
                        b_hw = eng.phys.read(hw_pfn << 12, 32)
                    except Exception:
                        b_hw = b""
                    try:
                        b_reference = eng.phys.read(sh_pfn << 12, 32)
                    except Exception:
                        b_reference = b""
                    sym_idx = eng.get_pe_export_index(vad, mod_short)
                    sym_name = sym_idx.resolve(va - vs)
                    mod_is_64 = sym_idx.is_64bit if sym_idx.is_64bit is not None else True
                    raw_prev = b_hw[:8].hex() if b_hw else na
                    reference_preview = disassemble_snippet(b_reference, va, is_64bit=mod_is_64, max_insns=3) if b_reference else na
                    emitted += 1
                    yield (0, (
                        verdict.value, pid, pname, format_hints.Hex(va), sym_name,
                        format_hints.Hex(hw_pfn), format_hints.Hex(sh_pfn), proof, raw_prev, reference_preview
                    ))

    def generate_timeline(
        self,
    ) -> Generator[Tuple[str, timeliner.TimeLinerType, datetime.datetime], None, None]:
        kname = self.config["kernel"]
        eng = WindowsMMUEngine(self.context, kname)
        procs = list(pslist.PsList.list_processes(self.context, kname))
        for ev in self._collect_clock_events(eng, procs):
            cat, pid, pname, _, _, _, _, proof, _, _, dt = ev
            if dt is not None:
                yield (f"[MemTruth:{cat}] PID={pid} {pname} | {proof}", timeliner.TimeLinerType.CREATED, dt)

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
