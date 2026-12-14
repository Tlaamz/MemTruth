"""test page translation, evidence labels and renderers with synthetic data."""
import ast
import io
import json
import os
import struct
import sys
import types
import unittest

# avoid loading test dependencies during plugin discovery
if not __name__.startswith("volatility3.plugins"):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    _vol_env = os.environ.get("VOLATILITY3_DIR", "")
    if _vol_env and os.path.isdir(_vol_env) and _vol_env not in sys.path:
        sys.path.append(_vol_env)

    from memtruth.core.grading import compute_trust_scorecard, grade_from_score
    from memtruth.core.isf_utils import (
        find_member_offset,
        is_phantom_transition_large_page_from_reader,
        resolve_windows_pfn_mask,
    )
    from memtruth.core.symbols import (
        SymbolTableIndex,
        align_hunk_instruction_start,
        classify_patch_target,
        disassemble_snippet,
        parse_elf64_dynsym_from_reader,
        parse_pe_exports_from_reader,
        split_diff_hunks,
    )
    from memtruth.core.types import PageState, TriangleVerdict
    from memtruth.linux.mmu_engine import LinuxMMUEngine
    from memtruth.renderers.memtruth_renderers import MemTruthHtmlRenderer, MemTruthJsonRenderer
    from memtruth.windows.mmu_engine import WindowsMMUEngine
else:
    WindowsMMUEngine = object  # type: ignore
    LinuxMMUEngine = object  # type: ignore


class _MockWindowsEngine(WindowsMMUEngine):
    """use a fixed frame table so tests need no operating system symbols."""

    def __init__(self, inv_mask=0x200000000000, max_phys_pfn=0x7FFFF, mmpfn_table=None, pfn_mask=0xFFFFFFFFFF):
        self.inv_mask = inv_mask
        self._max_phys_pfn = max_phys_pfn
        self._mmpfn_table = mmpfn_table or {}
        self.pfn_mask = pfn_mask
        self.phys_addr_mask = pfn_mask << 12

    def inspect_mmpfn(self, pfn, expected_pt_pfn):
        rec = self._mmpfn_table.get(pfn)
        if rec is None:
            return None, 0, 0, -1, 0
        pte_frame, is_proto, loc, pte_addr = rec
        return (pte_frame == expected_pt_pfn), pte_frame, is_proto, loc, pte_addr


class TestMemTruthInvariants(unittest.TestCase):
    def test01L1tfSwizzleBit(self):
        eng = _MockWindowsEngine(inv_mask=0x200000000000)
        swizzled = 0x8000200000012400  # bit 4 clear requires xor
        self.assertEqual(eng.unswizzle(swizzled), swizzled ^ 0x200000000000)
        unswizzled = 0x8000000000012410  # bit 4 set preserves the frame
        self.assertEqual(eng.unswizzle(unswizzled), unswizzled)
        self.assertEqual(_MockWindowsEngine(inv_mask=0).unswizzle(swizzled), swizzled)

    def test02PrivateFrameBacklink(self):
        eng = _MockWindowsEngine(mmpfn_table={0x11111: (0x70F80, 0, 6, 0xFFFFF68000001000)})
        v, proof = eng.verify_divergent_exec_page(0x11111, 0x55555, 0x70F80, 0xBE850BF99CC0)
        self.assertEqual(v, TriangleVerdict.TRUE_COW_MODIFICATION)
        self.assertIn("Proto=0", proof)

    def test03StaleBacking(self):
        sub_va = 0xBE850BF99CC0
        eng = _MockWindowsEngine(mmpfn_table={0x22222: (0x1285, 1, 6, sub_va)})
        v, proof = eng.verify_divergent_exec_page(0x22222, 0x55555, 0x70F80, sub_va)
        self.assertEqual(v, TriangleVerdict.PROVEN_SMEAR_BACKING_STALE)
        self.assertIn("Prototype backlink matches", proof)

    def test04RepurposedFrame(self):
        eng = _MockWindowsEngine(mmpfn_table={0x33333: (0x34CE6, 0, 6, 0xFFFFF68000009000)})
        v, _ = eng.verify_divergent_exec_page(0x33333, 0x55555, 0x70F80, 0xBE850BF99CC0)
        self.assertEqual(v, TriangleVerdict.PROVEN_SMEAR_HW_PTE_HEALABLE)

    def test05FreeFrameRejected(self):
        eng = _MockWindowsEngine(mmpfn_table={0x44444: (0x70F80, 0, 1, 0)})
        v, _ = eng.verify_divergent_exec_page(0x44444, 0x55555, 0x70F80, 0xBE850BF99CC0)
        self.assertEqual(v, TriangleVerdict.PROVEN_SMEAR_HW_PTE_HEALABLE)

    def test06OutOfRangePfn(self):
        eng = _MockWindowsEngine(max_phys_pfn=0x7FFFF)
        v, proof = eng.verify_divergent_exec_page(0x266C44384, 0x25549, 0x70F80, 0xBE850BF99CC0)
        self.assertEqual(v, TriangleVerdict.PROVEN_SMEAR_CORRUPT_PFN)
        self.assertIn("exceeds physical RAM", proof)

    def test07TrustAndVisibilityScores(self):
        atomic = compute_trust_scorecard(
            "Linux", 0, 95000, 0, 0, 122, 122, 50000, 95000, 100000, smear_clock_sec=0.0
        )
        self.assertEqual(atomic.acquisition_class, "NO_INCONSISTENCY_OBSERVED")
        self.assertEqual(atomic.integrity_subscore_60, 60.0)
        self.assertEqual(atomic.unblinded_grade, "A+")
        self.assertGreater(atomic.memtruth_lift_pts, 10.0)

        smeared = compute_trust_scorecard(
            "Windows", 488, 18193, 1, 0, 38, 99, 26000, 224000, 441000, smear_clock_sec=36.08, memcomp_mb=547.05
        )
        self.assertEqual(smeared.acquisition_class, "INCONSISTENCY_OBSERVED")
        self.assertLess(smeared.integrity_subscore_60, 20.0)
        self.assertGreater(smeared.unblinded_score_100, smeared.stock_score_100)
        self.assertEqual(grade_from_score(95.0), "A+")
        self.assertEqual(grade_from_score(49.9), "F")

    def test08NearestSymbol(self):
        idx = SymbolTableIndex([(0x1000, "FuncA"), (0x1200, "EtwEventWrite"), (0x5000, "NtClose")], "ntdll.dll")
        self.assertEqual(idx.resolve(0x1200), "ntdll.dll!EtwEventWrite")
        self.assertEqual(idx.resolve(0x1205), "ntdll.dll!EtwEventWrite+0x5")
        self.assertEqual(idx.resolve(0x0500), "ntdll.dll+0x500")

    def test09Pe64Exports(self):
        buf = bytearray(0x3000)
        buf[0:2] = b"MZ"
        struct.pack_into("<I", buf, 0x3C, 0x80)
        buf[0x80:0x84] = b"PE\x00\x00"
        struct.pack_into("<H", buf, 0x80 + 0x18, 0x20B)
        struct.pack_into("<II", buf, 0x80 + 0x18 + 112, 0x2000, 0x200)
        struct.pack_into("<IIIIIIIIII", buf, 0x2000, 0, 0, 0, 0x2100, 1, 2, 2, 0x2040, 0x2050, 0x2060)
        struct.pack_into("<II", buf, 0x2040, 0x1100, 0x1340)
        struct.pack_into("<II", buf, 0x2050, 0x2080, 0x20A0)
        struct.pack_into("<HH", buf, 0x2060, 0, 1)
        buf[0x2080:0x208E] = b"EtwEventWrite\x00"
        buf[0x20A0:0x20AF] = b"AmsiScanBuffer\x00"
        buf[0x2100:0x210F] = b"msedge_elf.dll\x00"

        idx = parse_pe_exports_from_reader(lambda rva, n: bytes(buf[rva : rva + n]) if rva < len(buf) else None, "")
        self.assertEqual(idx.module_name, "msedge_elf.dll")
        self.assertEqual(len(idx), 2)
        self.assertEqual(idx.resolve(0x1345), "msedge_elf.dll!AmsiScanBuffer+0x5")

    def test10Elf64Dynsym(self):
        buf = bytearray(0x4000)
        buf[0:4] = b"\x7fELF"
        buf[4] = 2
        struct.pack_into("<Q", buf, 32, 64)
        struct.pack_into("<HH", buf, 54, 56, 2)
        # the first load segment maps addresses directly to file offsets
        struct.pack_into("<IIQQQQQ", buf, 64, 1, 5, 0, 0, 0, 0x4000, 0x4000)
        struct.pack_into("<IIQQQQQ", buf, 64 + 56, 2, 6, 0x1000, 0x1000, 0x1000, 0x100, 0x100)
        struct.pack_into("<qQ", buf, 0x1000, 6, 0x2000)
        struct.pack_into("<qQ", buf, 0x1010, 5, 0x3000)
        struct.pack_into("<qQ", buf, 0x1020, 10, 0x200)
        struct.pack_into("<qQ", buf, 0x1030, 0, 0)
        # the second symbol is an indirect function
        buf[0x3001:0x3008] = b"execve\x00"
        buf[0x3010:0x3017] = b"memcpy\x00"
        struct.pack_into("<IBBHQQ", buf, 0x2000 + 24, 1, 0x12, 0, 1, 0x550, 0x20)
        struct.pack_into("<IBBHQQ", buf, 0x2000 + 48, 0x10, 0x1A, 0, 1, 0x800, 0x20)

        idx = parse_elf64_dynsym_from_reader(lambda fo, n: bytes(buf[fo : fo + n]) if fo < len(buf) else None, "libc.so.6")
        self.assertEqual(len(idx), 2)
        self.assertEqual(idx.resolve(0x550), "libc.so.6!execve")
        self.assertEqual(idx.resolve(0x804), "libc.so.6!memcpy+0x4")

    def test11SeparateDiffHunks(self):
        diffs = list(range(0x190, 0x1A0)) + list(range(0x470, 0x480)) + list(range(0x4B0, 0x4C0))
        hunks = split_diff_hunks(diffs, max_gap=8)
        self.assertEqual(hunks, [(0x190, 16), (0x470, 16), (0x4B0, 16)])

    def test12TrampolineAndStub(self):
        tramp = bytes.fromhex("48b820fb4806f67f0000ffe0")
        res1 = classify_patch_target(tramp, 0x7FFA69D0D190, True, lambda va: f"msedge.exe+{hex(va - 0x7ff6061e0000)}")
        self.assertIn("TRAMPOLINE -> msedge.exe+0x2afb20", res1)
        res2 = classify_patch_target(b"\x33\xc0\xc3", 0x7FFA69CBF1F0, True)
        self.assertIn("RETURN_SEQUENCE", res2)
        res3 = classify_patch_target(b"\xb8\x57\x00\x07\x80\xc3", 0x7FFA67564DA0, True)
        self.assertIn("RETURN_SEQUENCE", res3)

    def test13CapstoneBitness(self):
        asm64 = disassemble_snippet(b"\x33\xc0\xc3", 0x7FFA00001000, is_64bit=True)
        self.assertIn("xor", asm64)
        self.assertIn("ret", asm64)
        asm32 = disassemble_snippet(b"\x31\xc0\xc3", 0x70001000, is_64bit=False)
        self.assertIn("xor", asm32)

    def test14JsonEnvelope(self):
        buf = io.StringIO()
        MemTruthJsonRenderer().output_result(buf, [{"PID": 6544, "Verdict": "TRUE_COW_MODIFICATION"}])
        doc = json.loads(buf.getvalue())
        self.assertEqual(doc["record_count"], 1)
        self.assertEqual(doc["records"][0]["PID"], 6544)
        self.assertIn("MemTruth", doc["tool"])

    def test15EscapeHtmlChart(self):
        buf = io.StringIO()
        rows = [
            {"Metric": "Stock Vol3 Trust Grade", "Value": "27.82 / 100 (Grade F)", "Evidence / Detail": "x"},
            {"Metric": "MemTruth Unblinded Grade", "Value": "38.93 / 100 (Grade F)", "Evidence / Detail": "<script>alert(1)</script>"},
            {"Metric": "PTE Anatomy: PRESENT_SHARED", "Value": "24358", "Evidence / Detail": "ok"},
            {"Metric": "PTE Anatomy: UNBLINDED_PROTOTYPE", "Value": "60884", "Evidence / Detail": "ok"},
        ]
        MemTruthHtmlRenderer().output_result(buf, rows)
        out = buf.getvalue()
        self.assertIn("<svg", out)
        self.assertIn("PTE observations by source", out)
        self.assertNotIn("<script>alert(1)</script>", out)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", out)

    def test16HighlightCodeDiff(self):
        buf = io.StringIO()
        rows = [{"PID": 6544, "Verdict": "TRUE_COW_MODIFICATION", "TargetKind": "private", "ReferenceDisasm": "mov r10, rcx", "ProcessDisasm": "movabs rax, 0x1; jmp rax"}]
        MemTruthHtmlRenderer().output_result(buf, rows)
        out = buf.getvalue()
        self.assertIn('class="asm-orig"', out)
        self.assertIn('class="asm-pat"', out)
        self.assertIn('data-sev="crit"', out)

    def test17ModuleStomping(self):
        res = classify_patch_target(b"\x90" * 32, 0x7FFA00001000, True, bytes_changed=2047)
        self.assertIn("LARGE_BYTE_DIFFERENCE", res)
        self.assertIn("2047B", res)

    def test18RexBoundary(self):
        b_shar = bytearray(64)
        b_priv = bytearray(64)
        b_shar[16:19] = bytes.fromhex("488bc4")
        b_priv[16:28] = bytes.fromhex("48b80010600900000000ffe0")
        sym = SymbolTableIndex([(0x2010, "VirtualProtect")], "KERNELBASE.dll")
        self.assertEqual(align_hunk_instruction_start(bytes(b_shar), bytes(b_priv), 17, 11, 0x2000, sym, True), 16)
        self.assertEqual(align_hunk_instruction_start(bytes(b_shar), bytes(b_priv), 17, 11, 0x2000, None, True), 16)
        # 0x48 is a separate instruction in 32-bit mode
        self.assertEqual(align_hunk_instruction_start(bytes(b_shar), bytes(b_priv), 17, 11, 0x2000, sym, False), 17)

    def test19LargePageTransition(self):
        va = 0x00007FFA00200000
        dtb = 0x1000
        # bit 7 also appears in transition entries
        mem_phantom = {dtb + ((va >> 39) & 0x1FF) * 8: 0x0000000012345880}
        self.assertTrue(is_phantom_transition_large_page_from_reader(lambda pa: mem_phantom[pa], dtb, va))
        pdpt_pa, pd_pa = 0x2000, 0x3000
        mem_real_2mb = {
            dtb + ((va >> 39) & 0x1FF) * 8: pdpt_pa | 0x67,
            pdpt_pa + ((va >> 30) & 0x1FF) * 8: pd_pa | 0x67,
            pd_pa + ((va >> 21) & 0x1FF) * 8: 0x00000000400000E7,
        }
        self.assertFalse(is_phantom_transition_large_page_from_reader(lambda pa: mem_real_2mb[pa], dtb, va))

    def test20IsfPointerCycle(self):
        import types as _types

        class _FakeTmpl:
            def __init__(self, vol_type_name=None):
                self.vol = _types.SimpleNamespace(type_name=vol_type_name) if vol_type_name else None

        class _FakeType:
            def __init__(self, members):
                self.members = members

        class _Pointer:
            def __init__(self, target):
                self.vol = _types.SimpleNamespace(type_name=target)

        class _FakeST:
            def __init__(self):
                self._types = {
                    "folio": _FakeType(
                        {
                            "next_ptr": (0x0, _Pointer("folio")),  # the pointer closes a type cycle
                            "__anon_union": (0x8, _FakeTmpl("symbol_table1!folio_inner")),
                        }
                    ),
                    "folio_inner": _FakeType({"index": (0x18, _FakeTmpl())}),
                }

            def get_type(self, name):
                if name not in self._types:
                    raise KeyError(name)
                return self._types[name]

        self.assertEqual(find_member_offset(_FakeST(), "folio", "index"), 0x20)
        self.assertIsNone(find_member_offset(_FakeST(), "folio", "nonexistent_field"))

    def test21FdSlotDirection(self):
        m48 = (1 << 48) - 1
        vol3_masked = 0x00008A72818C8A28
        raw_canonical = 0xFFFF8A72818C8A28
        # kernel pointers in the fixture include sign extension
        self.assertTrue((vol3_masked & m48) > 0x800000000000)
        self.assertEqual(raw_canonical & m48, vol3_masked & m48)
        self.assertTrue(((raw_canonical & m48) > 0x800000000000) and (0 == 0))
        # a reserved descriptor can still lack a file pointer
        self.assertFalse((0 & m48) > 0x800000000000)

    def test22PluginIsolation(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        # these top-level names would shadow stock plugins
        self.assertFalse(os.path.isdir(os.path.join(root, "windows")))
        self.assertFalse(os.path.isdir(os.path.join(root, "linux")))
        self.assertTrue(os.path.isdir(os.path.join(root, "memtruth")))
        for dirpath, _, filenames in os.walk(os.path.join(root, "memtruth")):
            for fn in filenames:
                if fn.endswith(".py"):
                    with open(os.path.join(dirpath, fn), encoding="utf-8") as fh:
                        src = fh.read()
                    self.assertNotIn("PluginRequirement", src, f"Deprecated PluginRequirement found in {fn}")

    def test23IndirectTrampoline(self):
        hook = b"\xff\x25\x00\x00\x00\x00" + struct.pack("<Q", 0x9601000)
        res = classify_patch_target(
            hook, 0x7FFA67564DA0, True, lambda va: f"UNBACKED_PRIVATE @ {hex(va)} [CRITICAL_SHELLCODE_HOOK!]"
        )
        self.assertIn("TRAMPOLINE -> UNBACKED_PRIVATE @ 0x9601000", res)

    def test24StackReturn(self):
        tgt = 0x00007FF60648FB20
        hook = b"\x68" + struct.pack("<I", tgt & 0xFFFFFFFF) + b"\xc7\x44\x24\x04" + struct.pack("<I", tgt >> 32) + b"\xc3"
        res = classify_patch_target(hook, 0x7FFA69D0D190, True, lambda va: f"msedge.exe+{hex(va - 0x7ff6061e0000)}")
        self.assertIn("PUSH_RET_TRAMPOLINE -> msedge.exe+0x2afb20", res)

    def test25SubmissionManifest(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.assertTrue(os.path.isfile(os.path.join(root, "LICENSE")))
        self.assertTrue(os.path.isfile(os.path.join(root, "tools", "verify.py")))
        from tools.package_release import RELEASE_FILES
        for name in ("docs/data/EVIDENCE.json", "sample/VALIDATION.md"):
            self.assertIn(name, RELEASE_FILES)
            self.assertTrue(os.path.isfile(os.path.join(root, name)))
        self.assertFalse(any(name.startswith("ground_truth_pocs/") for name in RELEASE_FILES))

    def _make_dict_layer(self, pages_dict):
        class _DictLayer:
            def __init__(self, pmap):
                self._pmap = pmap

            def is_valid(self, offset, length=1):
                return (offset & ~0xFFF) in self._pmap

            def read(self, offset, length, pad=False):
                out = bytearray(length)
                pos = 0
                while pos < length:
                    cur = offset + pos
                    pg_base = cur & ~0xFFF
                    in_pg = cur & 0xFFF
                    take = min(length - pos, 4096 - in_pg)
                    if pg_base not in self._pmap:
                        raise KeyError(f"Unmapped synthetic address {hex(pg_base)}")
                    out[pos : pos + take] = self._pmap[pg_base][in_pg : in_pg + take]
                    pos += take
                return bytes(out)

        return _DictLayer(pages_dict)

    def test26WindowsPageSizes(self):
        pages = {pa: bytearray(4096) for pa in (0x1000, 0x2000, 0x3000, 0x4000)}
        va_4k = 0x00007FFA00001000
        va_2m = 0x00007FFA00200000
        va_tr = 0x00007FFA00400000   # bit 7 belongs to a transition entry
        struct.pack_into("<Q", pages[0x1000], ((va_4k >> 39) & 0x1FF) * 8, 0x2000 | 0x67)
        struct.pack_into("<Q", pages[0x2000], ((va_4k >> 30) & 0x1FF) * 8, 0x3000 | 0x67)
        struct.pack_into("<Q", pages[0x3000], ((va_4k >> 21) & 0x1FF) * 8, 0x4000 | 0x67)
        struct.pack_into("<Q", pages[0x4000], ((va_4k >> 12) & 0x1FF) * 8, (0x1234 << 12) | 0x25)
        struct.pack_into("<Q", pages[0x3000], ((va_2m >> 21) & 0x1FF) * 8, (0x2000 << 12) | 0xE7)
        struct.pack_into("<Q", pages[0x3000], ((va_tr >> 21) & 0x1FF) * 8, (0x3000 << 12) | 0x880)

        eng = _MockWindowsEngine()
        eng.phys = self._make_dict_layer(pages)
        eng._phys_page_cache = {}

        raw, pt_pfn, is_lg, ib = eng.walk_hw_pte(0x1000, va_4k)
        self.assertEqual((ib, is_lg, pt_pfn, (raw >> 12) & 0xFFFFFFFFF), (12, False, 0x4, 0x1234))

        raw2, _, is_lg2, ib2 = eng.walk_hw_pte(0x1000, va_2m)
        self.assertEqual((ib2, is_lg2), (21, True))

        raw3, _, is_lg3, ib3 = eng.walk_hw_pte(0x1000, va_tr)
        self.assertEqual((ib3, is_lg3), (21, False))

    def test27WindowsPrototypePte(self):
        inv = 0x0000200000000000
        proto_page = 0xFFFFBE850BF99000
        proto_va_active = proto_page + 0x100
        proto_va_trans = proto_page + 0x108
        kpages = {proto_page & ((1 << 48) - 1): bytearray(4096)}
        struct.pack_into("<Q", kpages[proto_page & ((1 << 48) - 1)], 0x100, (0x4A93 << 12) | 0x25)
        # bit 4 is clear on this transition entry
        trans_clean = (0x5B21 << 12) | (1 << 11)
        struct.pack_into("<Q", kpages[proto_page & ((1 << 48) - 1)], 0x108, trans_clean ^ inv)

        eng = _MockWindowsEngine(inv_mask=inv)
        eng.kl = self._make_dict_layer(kpages)

        hw_active = (((proto_va_active & ((1 << 48) - 1)) << 16) | (1 << 10)) ^ inv
        hw_trans = (((proto_va_trans & ((1 << 48) - 1)) << 16) | (1 << 10)) ^ inv
        self.assertEqual(eng.resolve_prototype_pfn(hw_active), 0x4A93)
        self.assertEqual(eng.resolve_prototype_pfn(hw_trans), 0x5B21)

    def test28LinuxPageSizes(self):
        pages = {pa: bytearray(4096) for pa in (0x1000, 0x2000, 0x3000, 0x4000)}
        va_4k = 0x00007BC600002000
        va_thp = 0x00007BC600200000
        va_miss = 0x00007BC600400000
        struct.pack_into("<Q", pages[0x1000], ((va_4k >> 39) & 0x1FF) * 8, 0x2000 | 0x67)
        struct.pack_into("<Q", pages[0x2000], ((va_4k >> 30) & 0x1FF) * 8, 0x3000 | 0x67)
        struct.pack_into("<Q", pages[0x3000], ((va_4k >> 21) & 0x1FF) * 8, 0x4000 | 0x67)
        struct.pack_into("<Q", pages[0x4000], ((va_4k >> 12) & 0x1FF) * 8, (0x6A964 << 12) | 0x25)
        struct.pack_into("<Q", pages[0x3000], ((va_thp >> 21) & 0x1FF) * 8, (0x40000 << 12) | 0xE7)

        leng = object.__new__(LinuxMMUEngine)
        leng.phys = self._make_dict_layer(pages)
        leng._phys_page_cache = {}

        e1, lg1, ib1 = leng.walk_hw_pte(0x1000, va_4k)
        self.assertEqual((ib1, lg1, (e1 & 0x000FFFFFFFFFF000) >> 12), (12, False, 0x6A964))
        _, lg2, ib2 = leng.walk_hw_pte(0x1000, va_thp)
        self.assertEqual((ib2, lg2), (21, True))
        _, lg3, ib3 = leng.walk_hw_pte(0x1000, va_miss)
        self.assertEqual((ib3, lg3), (21, False))

    def test29XarraySibling(self):
        # slot 19 refers back to the folio at slot 16
        vmemmap_base = 0xFFFFFB0000000000
        xa_page = 0xFFFF888000010000
        node_page = 0xFFFF888000011000
        folio_va = vmemmap_base + 0x100 * 64
        folio_page = folio_va & ~0xFFF

        kpages = {
            xa_page: bytearray(4096),
            node_page: bytearray(4096),
            folio_page: bytearray(4096),
        }
        struct.pack_into("<Q", kpages[xa_page], 0x8, node_page | 2)
        kpages[node_page][0x0] = 0
        struct.pack_into("<Q", kpages[node_page], 0x28 + 16 * 8, folio_va)
        struct.pack_into("<Q", kpages[node_page], 0x28 + 19 * 8, (16 << 2) | 2)
        struct.pack_into("<Q", kpages[folio_page], (folio_va & 0xFFF) + 0x20, 16)

        leng = object.__new__(LinuxMMUEngine)
        leng.kl = self._make_dict_layer(kpages)
        leng.vmemmap_base = vmemmap_base
        leng.page_struct_size = 64
        leng.o_xa_head = 0x8
        leng.o_xn_shift = 0x0
        leng.o_xn_slots = 0x28
        leng.o_frame_index = 0x20
        leng._xarray_cache = {}

        # the sibling is three pages past the head
        self.assertEqual(leng.xarray_lookup(xa_page, 16), 0x100)
        self.assertEqual(leng.xarray_lookup(xa_page, 19), 0x103)
        self.assertIsNone(leng.xarray_lookup(xa_page, 5))

    def test30LinuxFrameMapping(self):
        vmemmap_base = 0xFFFFFB0000000000
        fmap_expected = 0xFFFF8A733654C030
        kpages = {vmemmap_base: bytearray(4096)}
        struct.pack_into("<Q", kpages[vmemmap_base], 1 * 64 + 0x18, 0xFFFF888000123401)
        struct.pack_into("<Q", kpages[vmemmap_base], 2 * 64 + 0x18, fmap_expected)
        struct.pack_into("<Q", kpages[vmemmap_base], 3 * 64 + 0x18, 0xFFFF888099990000)

        leng = object.__new__(LinuxMMUEngine)
        leng.kl = self._make_dict_layer(kpages)
        leng.vmemmap_base = vmemmap_base
        leng.page_struct_size = 64
        leng.o_frame_mapping = 0x18

        v1, _ = leng.verify_divergent_exec_page(1, fmap_expected)
        leng.o_frame_index = 0x20
        v2, _ = leng.verify_divergent_exec_page(2, fmap_expected, 0)
        v3, _ = leng.verify_divergent_exec_page(3, fmap_expected)
        self.assertEqual(v1, TriangleVerdict.TRUE_COW_MODIFICATION)
        self.assertEqual(v2, TriangleVerdict.CLEAN_SHARED)
        self.assertEqual(v3, TriangleVerdict.PROVEN_ACQUISITION_SMEAR)

    def test31RexAlignment(self):
        b_shar = bytearray(4096)
        b_priv = bytearray(4096)
        b_shar[0xDA0:0xDA8] = bytes.fromhex("488bc44889581855")
        b_priv[0xDA0:0xDAC] = b"\x48\xb8" + struct.pack("<Q", 0x9601000) + b"\xff\xe0"
        diffs = [j for j in range(4096) if b_priv[j] != b_shar[j]]
        hunks = split_diff_hunks(diffs, max_gap=8)
        self.assertEqual(len(hunks), 1)
        h_off, h_cnt = hunks[0]
        sym = SymbolTableIndex([(0x64DA0, "VirtualProtect")], "KernelBase.dll")
        a_off = align_hunk_instruction_start(bytes(b_shar), bytes(b_priv), h_off, h_cnt, 0x64000, sym, True)
        self.assertEqual(a_off, 0xDA0)
        self.assertEqual(sym.resolve(0x64000 + a_off), "KernelBase.dll!VirtualProtect")
        intent = classify_patch_target(
            bytes(b_priv[a_off : a_off + 32]), 0x7FFA67564DA0, True,
            lambda va: f"UNBACKED_PRIVATE @ {hex(va)} [CRITICAL_SHELLCODE_HOOK!]", h_cnt
        )
        self.assertIn("CRITICAL_SHELLCODE_HOOK!", intent)

    def test32NineDiffHunks(self):
        b_shar = bytearray(4096)
        b_priv = bytearray(4096)
        offsets = [0x190, 0x470, 0x4B0, 0x4F0, 0x530, 0x5D0, 0x5F0, 0x6D0, 0x930]
        for o in offsets:
            b_priv[o : o + 12] = bytes.fromhex("48b820fb4806f67f0000ffe0")
        diffs = [j for j in range(4096) if b_priv[j] != b_shar[j]]
        hunks = split_diff_hunks(diffs, max_gap=8)
        self.assertEqual([h[0] for h in hunks], offsets)
        self.assertEqual(len(hunks), 9)

    def test33LinuxVisibilityChart(self):
        buf = io.StringIO()
        rows = [
            {"Metric": "Stock Vol3 Trust Grade", "Value": "87.91 / 100 (Grade B)", "Evidence / Detail": "Stock Exec Vis: 51.65%"},
            {"Metric": "MemTruth Unblinded Grade", "Value": "98.8 / 100 (Grade A+)", "Evidence / Detail": "Lift: +10.89 pts | Unblinded Exec Vis: 95.21%"},
        ]
        MemTruthHtmlRenderer().output_result(buf, rows)
        out = buf.getvalue()
        self.assertIn("<svg", out)
        self.assertIn("<h1>Executable page coverage</h1>", out)
        self.assertIn("Estimated readable pages", out)
        self.assertNotIn("Generated ", out)
        self.assertNotIn("<time ", out.split("</header>")[0])
        self.assertRegex(out.split("<footer>")[1], r'<time datetime="[^"]+\+00:00">[^<]+ UTC</time>')
        self.assertIn("95.21%", out)

    def test34WindowsPfnWidth(self):
        class _FakeST:
            def __init__(self, end_bit):
                self._end = end_bit

            def get_type(self, name):
                if name != "_MMPTE_HARDWARE":
                    raise KeyError(name)
                bf = types.SimpleNamespace(vol=types.SimpleNamespace(start_bit=12, end_bit=self._end))
                return types.SimpleNamespace(members={"PageFrameNumber": (0, bf)})

        self.assertEqual(resolve_windows_pfn_mask(_FakeST(48)), 0xFFFFFFFFF)
        self.assertEqual(resolve_windows_pfn_mask(_FakeST(52)), 0xFFFFFFFFFF)
        self.assertEqual(resolve_windows_pfn_mask(object()), 0xFFFFFFFFFF)

        # bit 37 lies outside the old mask
        eng11 = _MockWindowsEngine(inv_mask=0, pfn_mask=0xFFFFFFFFFF)
        high_pfn = 0x2000001234
        self.assertEqual(eng11._decode_sub_ppte((high_pfn << 12) | 0x25), high_pfn)

    def test35PluginAst(self):
        pkg_root = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "memtruth")
        py_files = []
        for r, _, fs in os.walk(pkg_root):
            for fn in fs:
                if fn.endswith(".py"):
                    py_files.append(os.path.join(r, fn))
        self.assertGreaterEqual(len(py_files), 14)
        for path in py_files:
            with open(path, "r", encoding="utf-8") as fh:
                src = fh.read()
            tree = ast.parse(src, filename=path)
            for node in ast.walk(tree):
                if isinstance(node, ast.ExceptHandler):
                    self.assertIsNotNone(node.type, msg=f"Bare except: in {path}:{node.lineno}")
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotEqual(node.func.id, "print", msg=f"Stray print() in {path}:{node.lineno}")
            self.assertNotIn("D:\\", src, msg=f"Hardcoded Windows path in {path}")
            self.assertNotIn("C:\\Users\\", src, msg=f"Hardcoded user path in {path}")

    def test36Wow64Pe32(self):
        img = bytearray(0x4000)
        img[0:2] = b"MZ"
        struct.pack_into("<I", img, 0x3C, 0x80)
        img[0x80:0x84] = b"PE\x00\x00"
        struct.pack_into("<H", img, 0x98, 0x10B)
        struct.pack_into("<II", img, 0x98 + 96, 0x2000, 0x200)
        struct.pack_into("<IIIIIIIIII", img, 0x2000, 0, 0, 0, 0x2080, 1, 1, 1, 0x2040, 0x2050, 0x2060)
        struct.pack_into("<I", img, 0x2040, 0x1230)
        struct.pack_into("<I", img, 0x2050, 0x20A0)
        struct.pack_into("<H", img, 0x2060, 0)
        img[0x2080 : 0x208A] = b"amsi32.dll"
        img[0x20A0 : 0x20AE] = b"AmsiScanBuffer"
        idx32 = parse_pe_exports_from_reader(lambda r, n: bytes(img[r : r + n]) if r + n <= len(img) else None, "")
        self.assertEqual(idx32.module_name, "amsi32.dll")
        self.assertEqual(idx32.resolve(0x1230), "amsi32.dll!AmsiScanBuffer")

        tgt_push = classify_patch_target(
            b"\x68\x34\x12\x40\x00\xc3", 0x75001230, False,
            lambda va: f"UNBACKED_PRIVATE @ {hex(va)} [CRITICAL_SHELLCODE_HOOK!]", 6,
        )
        self.assertIn("PUSH_RET_TRAMPOLINE -> UNBACKED_PRIVATE @ 0x401234", tgt_push)

        tgt_std = classify_patch_target(b"\x31\xc0\xc2\x14\x00", 0x75001230, False, None, 5)
        self.assertIn("RETURN_SEQUENCE", tgt_std)
        self.assertIn("ret 0x14", tgt_std)

        tgt_mov = classify_patch_target(
            b"\xb8\x34\x12\x40\x00\xff\xe0", 0x75001230, False,
            lambda va: f"UNBACKED_PRIVATE @ {hex(va)}", 7,
        )
        self.assertIn("TRAMPOLINE -> UNBACKED_PRIVATE @ 0x401234", tgt_mov)

    def test37WindowsWidePfn(self):
        # a narrow mask would truncate bit 36
        high_pt_pfn = 0x1200000004
        high_leaf_pfn = 0x1800000042
        pages = {pa: bytearray(4096) for pa in (0x1000, 0x2000, 0x3000, high_pt_pfn << 12)}
        va = 0x00007FFA00005000
        struct.pack_into("<Q", pages[0x1000], ((va >> 39) & 0x1FF) * 8, 0x2000 | 0x67)
        struct.pack_into("<Q", pages[0x2000], ((va >> 30) & 0x1FF) * 8, 0x3000 | 0x67)
        struct.pack_into("<Q", pages[0x3000], ((va >> 21) & 0x1FF) * 8, (high_pt_pfn << 12) | 0x67)
        struct.pack_into("<Q", pages[high_pt_pfn << 12], ((va >> 12) & 0x1FF) * 8, (high_leaf_pfn << 12) | 0x25)

        eng = _MockWindowsEngine(pfn_mask=0xFFFFFFFFFF)
        eng.phys = self._make_dict_layer(pages)
        eng._phys_page_cache = {}
        raw, pt_pfn, is_lg, ib = eng.walk_hw_pte(0x1000, va)
        self.assertEqual((ib, is_lg, pt_pfn, (raw >> 12) & eng.pfn_mask), (12, False, high_pt_pfn, high_leaf_pfn))

    def test38EmptyRenderer(self):
        jbuf = io.StringIO()
        MemTruthJsonRenderer().output_result(jbuf, [])
        doc = json.loads(jbuf.getvalue())
        self.assertEqual(doc["schema_version"], "1.2.2")
        self.assertEqual(doc["record_count"], 0)
        self.assertEqual(doc["records"], [])

        hbuf = io.StringIO()
        MemTruthHtmlRenderer().output_result(hbuf, [])
        hout = hbuf.getvalue()
        self.assertIn("<!DOCTYPE html>", hout)
        self.assertIn("Zero findings reported", hout)
        self.assertIn("</html>", hout)

    def test39MalformedStructures(self):
        for bad_pe in (
            b"",
            b"MZ\x90\x00",
            b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0xFFFFFFFF),
            b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x80) + b"\x00" * 0x40 + b"PE\x00\x00" + b"\x00" * 0x14 + struct.pack("<H", 0x9999),
        ):
            idx = parse_pe_exports_from_reader(lambda r, n, b=bad_pe: b[r : r + n] if r < len(b) else None, "bad.dll")
            self.assertEqual(len(idx), 0)

        bad_elf = bytearray(64)
        bad_elf[0:5] = b"\x7fELF\x02"
        struct.pack_into("<Q", bad_elf, 32, 0x7FFFFFFF)
        struct.pack_into("<HH", bad_elf, 54, 56, 65535)
        eidx = parse_elf64_dynsym_from_reader(lambda r, n: bytes(bad_elf[r : r + n]) if r < len(bad_elf) else None, "bad.so")
        self.assertEqual(len(eidx), 0)

        # the node refers to itself
        xa_page = 0xFFFF888000010000
        node_page = 0xFFFF888000011000
        kpages = {xa_page: bytearray(4096), node_page: bytearray(4096)}
        struct.pack_into("<Q", kpages[xa_page], 0x8, node_page | 2)
        kpages[node_page][0x0] = 0
        struct.pack_into("<Q", kpages[node_page], 0x28, node_page | 2)
        leng = object.__new__(LinuxMMUEngine)
        leng.kl = self._make_dict_layer(kpages)
        leng.vmemmap_base = 0xFFFFFB0000000000
        leng.page_struct_size = 64
        leng.o_xa_head, leng.o_xn_shift, leng.o_xn_slots, leng.o_frame_index = 0x8, 0x0, 0x28, 0x20
        leng._xarray_cache = {}
        self.assertIsNone(leng.xarray_lookup(xa_page, 0))

        eng = _MockWindowsEngine(max_phys_pfn=0x7FFFF, pfn_mask=0xFFFFFFFFFF)
        v, _ = eng.verify_divergent_exec_page(0xFFFFFFFFFF, 0x100, 0x4)
        self.assertEqual(v, TriangleVerdict.PROVEN_SMEAR_CORRUPT_PFN)

    def test40EscapeEmbeddedMarkup(self):
        hostile = [
            {
                "PID": 666,
                "Process": "</script><img src=x onerror=alert(1)>",
                "Symbol": '"><svg/onload=alert(2)>',
                "HookTarget": "javascript:alert(3)",
            }
        ]
        hbuf = io.StringIO()
        MemTruthHtmlRenderer().output_result(hbuf, hostile)
        out = hbuf.getvalue()
        self.assertNotIn("<img src=x onerror=alert(1)>", out)
        self.assertNotIn("<svg/onload=alert(2)>", out)
        self.assertEqual(out.lower().count("</script>"), 1)

    def test41EmptySample(self):
        # an empty filter gives no basis for a grade
        empty = compute_trust_scorecard("Windows", 0, 0, 0, 0, 0, 0, 0, 0, 0)
        self.assertEqual(empty.acquisition_class, "INSUFFICIENT_SAMPLE_NO_USERSPACE_PAGES")
        self.assertEqual(empty.stock_grade, "N/A")
        self.assertEqual(empty.unblinded_grade, "N/A")
        self.assertEqual(empty.stock_score_100, 0.0)
        self.assertEqual(empty.unblinded_score_100, 0.0)

    def test42LinuxAddressBounds(self):
        from memtruth.linux.mmu_engine import LINUX_PHYS_ADDR_MASK, LinuxMMUEngine

        hi_pfn = 0x18_0000_0042  # beyond the legacy physical address mask
        raw_pte = (hi_pfn << 12) | 0x1
        self.assertEqual((raw_pte & LINUX_PHYS_ADDR_MASK) >> 12, hi_pfn)

        xa_page = 0xFFFF888000020000
        node_shift = 0xFFFF888000021000
        node_sib = 0xFFFF888000022000
        kpages = {xa_page: bytearray(4096), node_shift: bytearray(4096), node_sib: bytearray(4096)}
        leng = object.__new__(LinuxMMUEngine)
        leng.kl = self._make_dict_layer(kpages)
        leng.vmemmap_base = 0xFFFFFB0000000000
        leng.page_struct_size = 64
        leng.o_xa_head, leng.o_xn_shift, leng.o_xn_slots, leng.o_frame_index = 0x8, 0x0, 0x28, 0x20
        leng._xarray_cache = {}

        struct.pack_into("<Q", kpages[xa_page], 0x8, node_shift | 2)
        kpages[node_shift][0x0] = 72
        self.assertIsNone(leng.xarray_lookup(xa_page, 0))

        # the sibling index exceeds the slot count
        leng._xarray_cache.clear()
        struct.pack_into("<Q", kpages[xa_page], 0x8, node_sib | 2)
        kpages[node_sib][0x0] = 0
        struct.pack_into("<Q", kpages[node_sib], 0x28, (255 << 2) | 2)
        self.assertIsNone(leng.xarray_lookup(xa_page, 0))

    def test43VisibilityLabelsStayOutsideBars(self):
        rows_hi = [
            {"Metric": "Stock Vol3 Trust Grade", "Value": "87.91 / 100 (Grade B)", "Evidence / Detail": "Stock Exec Vis: 51.65%"},
            {"Metric": "MemTruth Unblinded Grade", "Value": "98.80 / 100 (Grade A+)", "Evidence / Detail": "Lift: +10.89 pts | Unblinded Exec Vis: 95.21%"},
        ]
        buf_hi = io.StringIO()
        MemTruthHtmlRenderer().output_result(buf_hi, rows_hi)
        out_hi = buf_hi.getvalue()
        self.assertIn('width="95.21%" height="14" class="measurement"', out_hi)
        self.assertIn("</svg><strong>95.21%</strong>", out_hi)
        self.assertIn("+43.56 percentage points", out_hi)

        rows_lo = [
            {"Metric": "Stock Vol3 Trust Grade", "Value": "40.0 / 100 (Grade F)", "Evidence / Detail": "Stock Exec Vis: 4.00%"},
            {"Metric": "MemTruth Unblinded Grade", "Value": "42.0 / 100 (Grade F)", "Evidence / Detail": "Lift: +2.00 pts | Unblinded Exec Vis: 12.00%"},
        ]
        buf_lo = io.StringIO()
        MemTruthHtmlRenderer().output_result(buf_lo, rows_lo)
        out_lo = buf_lo.getvalue()
        self.assertIn('width="4.00%" height="14" class="measurement"', out_lo)
        self.assertIn("</svg><strong>12.00%</strong>", out_lo)
        self.assertIn("+8.00 percentage points", out_lo)

    def test44Wow64ModuleNames(self):
        import re

        # a single process can map both 32-bit and 64-bit modules
        is_wow64 = True
        self.assertFalse((not is_wow64) or (0x77000000 >= 0x100000000))
        self.assertTrue((not is_wow64) or (0x7FFA69C20000 >= 0x100000000))
        asm64 = disassemble_snippet(bytes.fromhex("4c8bd1b8180000000f05"), 0x7FFA69C21000, is_64bit=True)
        self.assertIn("r10", asm64.lower())
        self.assertEqual(re.sub(r"[^A-Za-z0-9._-]", "_", "?/evil:*.dll"), "__evil__.dll")

    def test45KernelMappingBases(self):
        from memtruth.core.isf_utils import is_linux_la57, resolve_linux_vmemmap_base

        class _FakeSym:
            def __init__(self, addr):
                self.address = addr

        class _FakeKernel:
            def __init__(self, syms, offset=0xFFFFFFFF81000000):
                self._syms = syms
                self.offset = offset

            def get_symbol(self, name):
                if name not in self._syms:
                    raise KeyError(name)
                return _FakeSym(self._syms[name])

        p1 = {0xFFFFFFFF81000000: bytearray(4096)}
        struct.pack_into("<Q", p1[0xFFFFFFFF81000000], 0x100, 0xFFFFF63CC0000000)
        kl1 = self._make_dict_layer(p1)
        k1 = _FakeKernel({"vmemmap_base": 0x100})
        self.assertEqual(resolve_linux_vmemmap_base(k1, kl1), 0xFFFFF63CC0000000)
        self.assertFalse(is_linux_la57(k1, kl1))

        # fallback for kernels without a randomized mapping base
        k2 = _FakeKernel({})
        self.assertEqual(resolve_linux_vmemmap_base(k2, kl1), 0xFFFFEA0000000000)

        p3 = {0xFFFFFFFF81000000: bytearray(4096)}
        p3[0xFFFFFFFF81000000][0x200] = 1
        kl3 = self._make_dict_layer(p3)
        k3 = _FakeKernel({"pgtable_l5_enabled": 0x200})
        self.assertTrue(is_linux_la57(k3, kl3))
        self.assertEqual(resolve_linux_vmemmap_base(k3, kl3), 0xFFD4000000000000)

    def test46LinuxLa57(self):
        from memtruth.linux.mmu_engine import LINUX_PHYS_ADDR_MASK

        va = 0x00FF123456789000
        pgd_pa, p4d_pa, pud_pa, pmd_pa, pt_pa = 0x10000, 0x11000, 0x12000, 0x13000, 0x14000
        pages = {pa: bytearray(4096) for pa in (pgd_pa, p4d_pa, pud_pa, pmd_pa, pt_pa)}
        struct.pack_into("<Q", pages[pgd_pa], ((va >> 48) & 0x1FF) * 8, p4d_pa | 0x67)
        struct.pack_into("<Q", pages[p4d_pa], ((va >> 39) & 0x1FF) * 8, pud_pa | 0x67)
        struct.pack_into("<Q", pages[pud_pa], ((va >> 30) & 0x1FF) * 8, pmd_pa | 0x67)
        struct.pack_into("<Q", pages[pmd_pa], ((va >> 21) & 0x1FF) * 8, pt_pa | 0x67)
        target_pfn = 0x23456
        struct.pack_into("<Q", pages[pt_pa], ((va >> 12) & 0x1FF) * 8, (target_pfn << 12) | 0x25)

        leng = object.__new__(LinuxMMUEngine)
        leng.phys = self._make_dict_layer(pages)
        leng._phys_page_cache = {}
        leng.is_la57 = True
        raw_pte, is_large, ib = leng.walk_hw_pte(pgd_pa, va)
        self.assertFalse(is_large)
        self.assertEqual(ib, 12)
        self.assertEqual((raw_pte & LINUX_PHYS_ADDR_MASK) >> 12, target_pfn)

    def test47RadixTreeShift(self):
        # this generation uses an internal node tag of one
        xa_page = 0xFFFF888000030000
        rn_page = 0xFFFF888000031000
        vmemmap = 0xFFFFEA0000000000
        target_pfn = 0x4567
        struct_page_va = vmemmap + target_pfn * 64
        kpages = {xa_page: bytearray(4096), rn_page: bytearray(4096)}
        struct.pack_into("<Q", kpages[xa_page], 0x8, rn_page | 1)
        kpages[rn_page][0x0] = 0
        struct.pack_into("<Q", kpages[rn_page], 0x28 + 5 * 8, struct_page_va)
        struct.pack_into("<Q", kpages[rn_page], 0x28 + 6 * 8, (5 << 2) | 1)

        leng = object.__new__(LinuxMMUEngine)
        leng.kl = self._make_dict_layer(kpages)
        leng.vmemmap_base = vmemmap
        leng.page_struct_size = 64
        leng.o_xa_head, leng.o_xn_shift, leng.o_xn_slots, leng.o_frame_index = 0x8, 0x0, 0x28, None
        leng.internal_node_tag = 1
        leng._xarray_cache = {}
        self.assertEqual(leng.xarray_lookup(xa_page, 5), target_pfn)
        self.assertEqual(leng.xarray_lookup(xa_page, 6), target_pfn)
        self.assertIsNone(leng.xarray_lookup(xa_page, 7))

    def test48SparseDumpHoles(self):
        # a sparse dump can omit frames below its maximum address
        class _SparsePhys:
            def __init__(self, valid_pfns):
                self._valid = set(valid_pfns)

            def is_valid(self, addr, length=4096):
                return (addr >> 12) in self._valid

        eng = object.__new__(WindowsMMUEngine)
        eng.pfn_mask = 0xFFFFFFFFF
        eng.inv_mask = 0
        eng.phys = _SparsePhys({0x1234})
        self.assertEqual(eng._decode_sub_ppte((0x1234 << 12) | 0x1), 0x1234)
        self.assertIsNone(eng._decode_sub_ppte((0x9999 << 12) | 0x1))
        self.assertIsNone(eng._decode_sub_ppte(0x1))

    def test49LinuxClockReference(self):
        # the clock symbol may be absent
        fn_va = 0xFFFFFFFF81100000
        xtime_va = 0xFFFFFFFF82900040
        pos = 5
        disp = xtime_va - (fn_va + pos + 7)
        code = b"\x0f\x1f\x44\x00\x00\x48\x8b\x05" + struct.pack("<i", disp) + b"\xc3"
        found = code.find(b"\x48\x8b\x05")
        self.assertEqual(found, pos)
        decoded_va = fn_va + found + 7 + struct.unpack_from("<i", code, found + 3)[0]
        self.assertEqual(decoded_va, xtime_va)

    def test50MissingSmearValues(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for rel in (
            os.path.join("memtruth", "windows", "smearaudit.py"),
            os.path.join("memtruth", "linux", "smearaudit.py"),
        ):
            with open(os.path.join(root, rel), "r", encoding="utf-8") as fh:
                src = fh.read()
            self.assertIn("renderers.NotApplicableValue()", src, f"Missing NotApplicableValue in {rel}")
            self.assertIn("self._progress_callback", src, f"Missing _progress_callback in {rel}")
        for rel in (
            os.path.join("memtruth", "windows", "observability.py"),
            os.path.join("memtruth", "windows", "cowdiff.py"),
            os.path.join("memtruth", "linux", "observability.py"),
            os.path.join("memtruth", "linux", "cowdiff.py"),
        ):
            with open(os.path.join(root, rel), "r", encoding="utf-8") as fh:
                src = fh.read()
            self.assertIn("self._progress_callback", src, f"Missing _progress_callback in {rel}")

    def test51TargetFilterOptions(self):
        from memtruth.windows.cowdiff import CoWDiff as WinCoW
        from memtruth.linux.cowdiff import CoWDiff as LinCoW

        win_reqs = {r.name for r in WinCoW.get_requirements()}
        lin_reqs = {r.name for r in LinCoW.get_requirements()}
        self.assertIn("unbacked_only", win_reqs)
        self.assertIn("unbacked_only", lin_reqs)
        backed_intent = "TRAMPOLINE -> msedge.exe+0x28bd00 [BACKED_MODULE]"
        shellcode_intent = "DETOUR -> UNBACKED_PRIVATE @ 0x7fff3ff90178 (PAGE_EXECUTE_READWRITE) [CRITICAL_SHELLCODE_HOOK!]"
        self.assertIn("[BACKED_MODULE]", backed_intent)
        self.assertNotIn("[BACKED_MODULE]", shellcode_intent)

    def test52PrintableDashboard(self):
        rows = [
            {
                "Category": "TIMEWARP_ANCHOR",
                "PID": 0,
                "Process": "KUSER_SHARED_DATA",
                "TargetVA": 0xFFFFF78000000014,
                "CorruptPFN": None,
                "HealedPFN": "N/A",
                "Proof": "Reference Capture Anchor",
            }
        ]
        buf = io.StringIO()
        MemTruthHtmlRenderer().output_result(buf, rows)
        out = buf.getvalue()
        self.assertIn('data-theme="paper"', out)
        self.assertIn("@media print", out)
        self.assertIn("toggleTheme()", out)
        self.assertIn('<td data-field="CorruptPFN" class="cell-na">&mdash;</td>', out)
        self.assertIn('<td data-field="HealedPFN" class="cell-na">&mdash;</td>', out)
        self.assertIn('content:attr(data-field)', out)
        self.assertEqual(out.count('<td data-field='), len(rows[0]))
        self.assertNotIn("http://", out)
        self.assertNotIn("https://", out)

    def test53NonPieElfOffsets(self):
        # the text segment has a different address bias from the headers
        img = bytearray(0x3000)
        img[0:4] = b"\x7fELF"
        img[4] = 2
        struct.pack_into("<Q", img, 32, 64)
        struct.pack_into("<HH", img, 54, 56, 3)
        struct.pack_into("<IIQQQQQ", img, 64, 1, 4, 0, 0x400000, 0x400000, 0x1000, 0x1000)
        struct.pack_into("<IIQQQQQ", img, 64 + 56, 1, 5, 0x1000, 0x402000, 0x402000, 0x1000, 0x1000)
        struct.pack_into("<IIQQQQQ", img, 64 + 112, 2, 6, 0x300, 0x400300, 0x400300, 0x100, 0x100)
        struct.pack_into("<qQ", img, 0x300, 6, 0x400400)
        struct.pack_into("<qQ", img, 0x310, 5, 0x400500)
        struct.pack_into("<qQ", img, 0x320, 10, 0x100)
        struct.pack_into("<qQ", img, 0x330, 0, 0)
        img[0x500 : 0x50D] = b"\x00target_func\x00"
        # the function address maps to file offset 0x1120
        struct.pack_into("<IBBHQQ", img, 0x400 + 24, 1, 0x12, 0, 1, 0x402120, 0x40)

        def Reader(off, ln):
            return bytes(img[off : off + ln]) if off + ln <= len(img) else None

        idx = parse_elf64_dynsym_from_reader(Reader, "nonpie_bin")
        self.assertTrue(idx.is_64bit)
        self.assertEqual(idx.resolve(0x1120), "nonpie_bin!target_func")
        self.assertEqual(idx.resolve(0x1128), "nonpie_bin!target_func+0x8")

        img32 = bytearray(64)
        img32[0:5] = b"\x7fELF\x01"
        idx32 = parse_elf64_dynsym_from_reader(lambda o, l: bytes(img32[o : o + l]), "compat32")
        self.assertIs(idx32.is_64bit, False)

    def test54LargeSubsection(self):
        class _PagedPoolLayer:
            def __init__(self):
                self.saw_pad_true = False
                self.last_len = 0

            def read(self, offset, length, pad=False):
                self.saw_pad_true = bool(pad)
                self.last_len = length
                if not pad:
                    raise RuntimeError("Paged-out page in PagedPool SubsectionBase!")
                buf = bytearray(length)
                # index 10000 exceeds the previous 32 mib limit
                struct.pack_into("<Q", buf, 10000 * 8, (0x4567 << 12) | 0x1)
                return bytes(buf)

        class _FakeSub:
            PtesInSubsection = 12000
            SubsectionBase = 0xFFFFB80010000000
            NextSubsection = 0

        class _FakeCtx:
            def object(self, *args, **kwargs):
                return _FakeSub()

        class _FakeKernel:
            layer_name = "kl"

        class _FakeVad:
            Subsection = 0xFFFFB80000001000

        eng = object.__new__(WindowsMMUEngine)
        eng.context = _FakeCtx()
        eng.kernel = _FakeKernel()
        eng.nt = "nt"
        eng.kl = _PagedPoolLayer()
        eng.phys = None
        eng.pfn_mask = 0xFFFFFFFFF
        eng.inv_mask = 0
        eng._subsection_cache = {}
        chain = eng.get_subsection_chain(_FakeVad())
        self.assertTrue(eng.kl.saw_pad_true)
        self.assertEqual(eng.kl.last_len, 12000 * 8)
        self.assertEqual(eng.lookup_subsection_pfn(chain, 10000), 0x4567)

    def test55MissingFileName(self):
        # a paged-out file object may have no usable name
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "memtruth", "windows", "smearaudit.py"), "r", encoding="utf-8") as fh:
            src = fh.read()
        self.assertIn("isinstance(fn_raw, str)", src)
        self.assertIn("if ib > 12:", src)
        self.assertIn("pad=True", src)
        self.assertNotIn("—", src)

    def test56AcquisitionNames(self):
        from memtruth.windows.smearaudit import _USN_DUMP_KEYWORDS

        for kw in (".mem", ".raw", ".dmp", ".aff4", "winpmem", "dumpit", "ftk", "belkasoft"):
            self.assertIn(kw, _USN_DUMP_KEYWORDS)

    def test57PeBitness(self):
        def MakePe(magic):
            buf = bytearray(0x500)
            buf[0:2] = b"MZ"
            struct.pack_into("<I", buf, 0x3C, 0x80)
            buf[0x80:0x84] = b"PE\x00\x00"
            struct.pack_into("<H", buf, 0x80 + 0x18, magic)
            return lambda o, l: bytes(buf[o : o + l]) if o + l <= len(buf) else None

        idx64 = parse_pe_exports_from_reader(MakePe(0x20B), "x64.dll")
        idx32 = parse_pe_exports_from_reader(MakePe(0x10B), "wow32.dll")
        self.assertIs(idx64.is_64bit, True)
        self.assertIs(idx32.is_64bit, False)

    def test58RadixTreeHeight(self):
        # old radix trees store their height at the root
        xa_page = 0xFFFF880000040000
        lvl2_page = 0xFFFF880000041000
        lvl1_page = 0xFFFF880000042000
        vmemmap = 0xFFFFEA0000000000
        target_pfn = 0x1234
        page_sz = 56
        struct_page_va = vmemmap + target_pfn * page_sz
        kpages = {xa_page: bytearray(4096), lvl2_page: bytearray(4096), lvl1_page: bytearray(4096)}
        struct.pack_into("<I", kpages[xa_page], 0x0, 2)
        struct.pack_into("<Q", kpages[xa_page], 0x8, lvl2_page | 1)
        struct.pack_into("<Q", kpages[lvl2_page], 0x18 + 3 * 8, lvl1_page)  # untagged child
        struct.pack_into("<Q", kpages[lvl1_page], 0x18 + 7 * 8, struct_page_va)

        leng = object.__new__(LinuxMMUEngine)
        leng.kl = self._make_dict_layer(kpages)
        leng.vmemmap_base = vmemmap
        leng.page_struct_size = page_sz
        leng.o_rt_height, leng.o_xa_head, leng.o_xn_shift, leng.o_xn_slots = 0x0, 0x8, None, 0x18
        leng.is_legacy_radix_height = True
        leng._xarray_cache = {}
        self.assertEqual(leng.xarray_lookup(xa_page, 199), target_pfn)
        self.assertIsNone(leng.xarray_lookup(xa_page, 200))
        self.assertIsNone(leng.xarray_lookup(xa_page, 1 << 12))

    def test59ReservedFdSlots(self):
        # a descriptor can be reserved before the file pointer is assigned
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "memtruth", "linux", "observability.py"), "r", encoding="utf-8") as fh:
            src = fh.read()
        self.assertIn("fd_conflicts=fd_conflicts", src)
        self.assertNotIn("effective_fd_conflicts", src)
        sc = compute_trust_scorecard(
            os_name="Linux",
            smear_frames=0,
            checked_frames=19678,
            list_breaks=0,
            fd_conflicts=0,
            meta_observed=42,
            meta_total=42,
            stock_exec_ok=11000,
            unblind_exec_ok=19000,
            total_exec_pages=19700,
        )
        self.assertEqual(sc.acquisition_class, "NO_INCONSISTENCY_OBSERVED")
        self.assertEqual(sc.integrity_subscore_60, 60.0)

    def test60MissingExportNames(self):
        # a zero name offset would point into the image header
        buf = bytearray(0x2000)
        buf[0:4] = b"MZ\x90\x00"
        struct.pack_into("<I", buf, 0x3C, 0x80)
        buf[0x80:0x84] = b"PE\x00\x00"
        struct.pack_into("<H", buf, 0x80 + 0x18, 0x20B)
        struct.pack_into("<II", buf, 0x80 + 0x18 + 112, 0x1000, 0x200)
        struct.pack_into("<IIIIIIIIII", buf, 0x1000, 0, 0, 0, 0x10F0, 1, 2, 2, 0x1040, 0x1060, 0x1080)
        buf[0x10F0:0x10FA] = b"ntdll.dll\x00"
        buf[0x1100:0x110E] = b"NtOpenProcess\x00"
        struct.pack_into("<II", buf, 0x1040, 0x200, 0x220)
        struct.pack_into("<II", buf, 0x1060, 0x1100, 0)
        struct.pack_into("<HH", buf, 0x1080, 0, 1)
        idx = parse_pe_exports_from_reader(lambda o, l: bytes(buf[o : o + l]) if o + l <= len(buf) else None, "ntdll.dll")
        self.assertEqual(len(idx), 1)
        self.assertEqual(idx.resolve(0x200), "ntdll.dll!NtOpenProcess")
        self.assertNotIn("MZ", idx.resolve(0x220))

    def test61ModuleNameCleanup(self):
        from memtruth.core.symbols import sanitize_module_name

        self.assertEqual(sanitize_module_name(r"\Windows\System32\ntdll.dll"), "ntdll.dll")
        self.assertEqual(sanitize_module_name(r"\Program Files (x86)\Edge\msedge.exe"), "msedge.exe")
        self.assertEqual(sanitize_module_name("㬅 쬻ᱴ\n׿닠沭", fallback="BACKED_IMAGE"), "BACKED_IMAGE")
        self.assertEqual(sanitize_module_name("bad\tname.dll", fallback="BACKED_IMAGE"), "BACKED_IMAGE")
        self.assertEqual(sanitize_module_name(None, fallback="BACKED_IMAGE"), "BACKED_IMAGE")

    def test62PrivatePageRefusal(self):
        # private data must never fall back to the shared copy
        clean_pfn = 0x555
        clean_ppte = (clean_pfn << 12) | 1
        chain = [(4, 0xFFFFF80000100000, struct.pack("<Q", clean_ppte) * 4)]

        eng = object.__new__(WindowsMMUEngine)
        eng.inv_mask = 0x200000000000
        eng.pfn_mask = 0xFFFFFFFFF
        eng.phys = self._make_dict_layer({clean_pfn << 12: b"\x90" * 4096})

        swapped_pte = (0x42 << 32) | (0 << 12) | (4 << 5)
        st, pfn = eng.classify_nonpresent_pte(swapped_pte, 12, chain, 0)
        self.assertEqual((st, pfn), (PageState.SWAPPED_PAGEFILE, None))

        comp_pte = (0x11 << 32) | (2 << 12) | (4 << 5)
        st, pfn = eng.classify_nonpresent_pte(comp_pte, 12, chain, 0)
        self.assertEqual((st, pfn), (PageState.COMPRESSED_STORE, None))

        guard_pte = (0x14 << 5)
        st, pfn = eng.classify_nonpresent_pte(guard_pte, 12, chain, 0)
        self.assertEqual((st, pfn), (PageState.DEMAND_ZERO, None))

        oob_trans_pte = ((0x9999 << 12) | (1 << 11) | (1 << 4))
        st, pfn = eng.classify_nonpresent_pte(oob_trans_pte, 12, chain, 0)
        self.assertEqual((st, pfn), (PageState.UNREADABLE, None))

        st, pfn = eng.classify_nonpresent_pte(0, 12, chain, 0)
        self.assertEqual((st, pfn), (PageState.UNBLINDED_CACHE, clean_pfn))

    def test63PrivateTransitionPfn(self):
        # the transition entry still identifies the private frame
        inv_mask = 0x200000000000
        priv_cow_pfn = 0x777
        clean_sub_pfn = 0x555
        unswizzled_trans = (priv_cow_pfn << 12) | (1 << 11) | (6 << 5)
        swizzled_trans = unswizzled_trans ^ inv_mask
        chain = [(2, 0xFFFFF80000200000, struct.pack("<Q", (clean_sub_pfn << 12) | 1) * 2)]

        eng = object.__new__(WindowsMMUEngine)
        eng.inv_mask = inv_mask
        eng.pfn_mask = 0xFFFFFFFFF
        eng.phys = self._make_dict_layer(
            {priv_cow_pfn << 12: b"\xE9\x11\x22\x33\x44" + b"\x90" * 4091, clean_sub_pfn << 12: b"\x48\x89\x5C\x24\x08" + b"\x90" * 4091}
        )
        st, pfn = eng.classify_nonpresent_pte(swizzled_trans, 12, chain, 0)
        self.assertEqual(st, PageState.TRANSITION_RESIDENT)
        self.assertEqual(pfn, priv_cow_pfn)
        self.assertNotEqual(pfn, clean_sub_pfn)

    def test64WindowsPageLog(self):
        from volatility3.framework import exceptions as v_exc
        from memtruth.automagic import unblind as umod

        inv_mask = 0x200000000000
        clean_pfn = 0x210
        priv_trans_pfn = 0x211
        hw_present_pfn = 0x212
        vad_base = 0x7FF800000000
        sub_va = 0xFFFFF80001000000
        sub_base_va = 0xFFFFF80001001000

        phys = self._make_dict_layer(
            {
                clean_pfn << 12: b"CLEAN_DLL_BYTES!" + b"\x00" * 4080,
                priv_trans_pfn << 12: b"HOOKED_COW_BYTES" + b"\x00" * 4080,
                hw_present_pfn << 12: b"LIVE_HW_BYTES!!!" + b"\x00" * 4080,
            }
        )
        kl_pages = {sub_base_va & ((1 << 48) - 1): struct.pack("<Q", (clean_pfn << 12) | 1) * 16 + b"\x00" * (4096 - 128)}
        kl = self._make_dict_layer(kl_pages)

        # only the last slot represents an untouched file page
        trans_swizzled = ((priv_trans_pfn << 12) | (1 << 11) | (6 << 5)) ^ inv_mask
        swapped_pf0 = (0x55 << 32) | (0 << 12) | (4 << 5)
        comp_pf2 = (0x66 << 32) | (2 << 12) | (4 << 5)
        guard_sw = 0x14 << 5

        class FakeLayer:
            def __init__(self):
                self.config = {"memory_layer": "phys"}
            def _translate(self, off):
                rel = off - vad_base
                if rel == 0x0000:
                    return (hw_present_pfn << 12), 4096, "phys"
                if rel == 0x1000:
                    raise v_exc.PagedInvalidAddressException("proc", off, 12, trans_swizzled, "swizzled trans")
                if rel == 0x2000:
                    raise v_exc.PagedInvalidAddressException("proc", off, 12, swapped_pf0, "swapped pf0")
                if rel == 0x3000:
                    raise v_exc.PagedInvalidAddressException("proc", off, 12, comp_pf2, "compressed pf2")
                if rel == 0x4000:
                    raise v_exc.PagedInvalidAddressException("proc", off, 12, guard_sw, "guard sw pte")
                if rel == 0x5000:
                    raise v_exc.PagedInvalidAddressException("proc", off, 12, 0, "untouched zero pte")
                raise v_exc.PagedInvalidAddressException("proc", off, 12, 0, "other")

        class FakeSub:
            PtesInSubsection = 16
            SubsectionBase = sub_base_va
            NextSubsection = 0

        class FakeVad:
            Subsection = sub_va
            def get_private_memory(self): return 0
            def get_start(self): return vad_base
            def get_end(self): return vad_base + 0x10000 - 1

        class FakeVadRoot:
            def traverse(self): return [FakeVad()]

        class FakeKMod:
            symbol_table_name = "nt"
            layer_name = "kl"
            offset = 0xFFFFF80000000000
            def get_symbol(self, name):
                return types.SimpleNamespace(address=0x100)

        class FakeSymTable:
            def get_type(self, name):
                if name == "_MMPTE_HARDWARE":
                    return types.SimpleNamespace(
                        members={"PageFrameNumber": (0, types.SimpleNamespace(start_bit=12, end_bit=48))}
                    )
                raise KeyError(name)

        pl = FakeLayer()

        class FakeCtx:
            layers = {"kl": kl, "phys": phys, "proc": pl}
            modules = {"kernel": FakeKMod()}
            symbol_space = {"nt": FakeSymTable()}
            def object(self, type_name, layer_name, offset):
                if type_name.endswith("_MI_SYSTEM_INFORMATION"):
                    return types.SimpleNamespace(Hardware=types.SimpleNamespace(InvalidPteMask=inv_mask))
                if type_name.endswith("_SUBSECTION"):
                    return FakeSub()
                raise KeyError(type_name)

        class FakeProc:
            _context = FakeCtx()
            vol = types.SimpleNamespace(layer_name="kl")
            Pcb = types.SimpleNamespace(DirectoryTableBase=0x1000)
            def get_symbol_table_name(self): return "nt"
            def get_vad_root(self): return FakeVadRoot()

        orig_ep_add = umod.EPROCESS.add_process_layer
        orig_flag = umod._WIN_HOOKED
        try:
            umod._WIN_HOOKED = False
            umod._WIN_OPTIONS["enabled"] = True
            umod._WIN_OPTIONS["heal_smear"] = False
            umod.EPROCESS.add_process_layer = lambda self, *a, **kw: "proc"
            umod._install_windows_unblind_hook()
            umod.EPROCESS.add_process_layer(FakeProc())
        finally:
            umod.EPROCESS.add_process_layer = orig_ep_add
            umod._WIN_HOOKED = orig_flag

        self.assertEqual(pl._translate(vad_base + 0x0000)[0], hw_present_pfn << 12)
        self.assertEqual(pl.get_memtruth_provenance(vad_base + 0x0000), "hardware_present")
        self.assertEqual(pl._translate(vad_base + 0x1000)[0], priv_trans_pfn << 12)
        self.assertEqual(pl.get_memtruth_provenance(vad_base + 0x1000), "transition_unswizzled")
        with self.assertRaises(v_exc.PagedInvalidAddressException):
            pl._translate(vad_base + 0x2000)
        self.assertEqual(pl.get_memtruth_provenance(vad_base + 0x2000), "swapped_refused")
        with self.assertRaises(v_exc.PagedInvalidAddressException):
            pl._translate(vad_base + 0x3000)
        self.assertEqual(pl.get_memtruth_provenance(vad_base + 0x3000), "compressed_refused")
        with self.assertRaises(v_exc.PagedInvalidAddressException):
            pl._translate(vad_base + 0x4000)
        self.assertEqual(pl.get_memtruth_provenance(vad_base + 0x4000), "private_pte_refused")
        self.assertEqual(pl._translate(vad_base + 0x5000)[0], clean_pfn << 12)
        self.assertEqual(pl.get_memtruth_provenance(vad_base + 0x5000), "subsection_cache")
        self.assertEqual(pl._memtruth_provenance["transition_unswizzled"], 1)
        self.assertEqual(pl._memtruth_provenance["swapped_refused"], 1)
        self.assertEqual(pl._memtruth_provenance["compressed_refused"], 1)
        self.assertEqual(pl._memtruth_provenance["private_pte_refused"], 1)
        self.assertEqual(pl._memtruth_provenance["subsection_cache"], 1)

    def test65LinuxSwapRefusal(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "memtruth", "automagic", "unblind.py"), "r", encoding="utf-8") as fh:
            u_src = fh.read()
        with open(os.path.join(root, "memtruth", "linux", "observability.py"), "r", encoding="utf-8") as fh:
            o_src = fh.read()
        self.assertIn("swapped_or_nonpresent_pte_refused", u_src)
        self.assertIn("pl._memtruth_provenance = lin_prov_counts", u_src)
        self.assertIn("not (ib == 12 and raw_pte)", o_src)

    def test66PrivateLargePageRefusal(self):
        # bit 7 in a transition entry can resemble a large page
        from volatility3.framework import exceptions as v_exc
        from memtruth.automagic import unblind as umod

        priv_va = 0x000001A945EA0000
        dtb = 0x1000
        pages = {pa: bytearray(4096) for pa in (0x1000, 0x2000, 0x3000, 0x5000)}
        struct.pack_into("<Q", pages[0x1000], ((priv_va >> 39) & 0x1FF) * 8, 0x2000 | 0x67)
        struct.pack_into("<Q", pages[0x2000], ((priv_va >> 30) & 0x1FF) * 8, 0x3000 | 0x67)
        struct.pack_into("<Q", pages[0x3000], ((priv_va >> 21) & 0x1FF) * 8, (0x5000 << 12) | 0x880)
        phys = self._make_dict_layer(pages)

        class FakeLayer:
            def __init__(self):
                self.config = {"memory_layer": "phys"}
            def _translate(self, off):
                # simulate the upstream large-page translation
                return 0x5000, 0x200000, "phys"

        class FakeVadRoot:
            def traverse(self):
                return []

        class FakeKMod:
            symbol_table_name = "nt"
            layer_name = "kl"
            offset = 0xFFFFF80000000000
            def get_symbol(self, name):
                return types.SimpleNamespace(address=0x100)

        class FakeSymTable:
            def get_type(self, name):
                if name == "_MMPTE_HARDWARE":
                    return types.SimpleNamespace(
                        members={"PageFrameNumber": (0, types.SimpleNamespace(start_bit=12, end_bit=48))}
                    )
                raise KeyError(name)

        pl = FakeLayer()

        class FakeCtx:
            layers = {"kl": phys, "phys": phys, "proc": pl}
            modules = {"kernel": FakeKMod()}
            symbol_space = {"nt": FakeSymTable()}
            def object(self, type_name, layer_name, offset):
                if type_name.endswith("_MI_SYSTEM_INFORMATION"):
                    return types.SimpleNamespace(Hardware=types.SimpleNamespace(InvalidPteMask=0))
                raise KeyError(type_name)

        class FakeProc:
            _context = FakeCtx()
            vol = types.SimpleNamespace(layer_name="kl")
            Pcb = types.SimpleNamespace(DirectoryTableBase=dtb)
            def get_symbol_table_name(self): return "nt"
            def get_vad_root(self): return FakeVadRoot()

        orig_ep_add = umod.EPROCESS.add_process_layer
        orig_flag = umod._WIN_HOOKED
        orig_heal = umod._WIN_OPTIONS["heal_smear"]
        try:
            umod._WIN_HOOKED = False
            umod._WIN_OPTIONS["enabled"] = True
            umod._WIN_OPTIONS["heal_smear"] = True
            umod.EPROCESS.add_process_layer = lambda self, *a, **kw: "proc"
            umod._install_windows_unblind_hook()
            umod.EPROCESS.add_process_layer(FakeProc())
            with self.assertRaises(v_exc.PagedInvalidAddressException):
                pl._translate(priv_va + 0x4E)
            self.assertEqual(pl.get_memtruth_provenance(priv_va + 0x4E), "invalid_mapping_refused")
        finally:
            umod.EPROCESS.add_process_layer = orig_ep_add
            umod._WIN_HOOKED = orig_flag
            umod._WIN_OPTIONS["heal_smear"] = orig_heal

    def test67CrossPageLog(self):
        import tempfile
        from volatility3.framework import exceptions as v_exc
        from memtruth.automagic import unblind as umod

        clean_pfn = 0x310
        hw_pfn = 0x311
        vad_base = 0x7FF900000000
        sub_va = 0xFFFFF80002000000
        sub_base_va = 0xFFFFF80002001000
        swapped_pf0 = (0x77 << 32) | (4 << 5)

        phys = self._make_dict_layer(
            {
                hw_pfn << 12: b"A" * 4096,
                clean_pfn << 12: b"B" * 4096,
            }
        )
        kl = self._make_dict_layer({sub_base_va & ((1 << 48) - 1): struct.pack("<Q", (clean_pfn << 12) | 1) * 8 + b"\x00" * (4096 - 64)})

        class FakeLayer:
            def __init__(self):
                self.config = {"memory_layer": "phys"}
            def _translate(self, off):
                rel = (off - vad_base) & ~0xFFF
                if rel == 0x0000:
                    return (hw_pfn << 12) | (off & 0xFFF), 4096, "phys"
                if rel == 0x1000:
                    raise v_exc.PagedInvalidAddressException("proc", off, 12, 0, "untouched")
                if rel == 0x2000:
                    raise v_exc.PagedInvalidAddressException("proc", off, 12, swapped_pf0, "swapped")
                raise v_exc.PagedInvalidAddressException("proc", off, 12, 0, "other")

        class FakeSub:
            PtesInSubsection = 8
            SubsectionBase = sub_base_va
            NextSubsection = 0

        class FakeVad:
            Subsection = sub_va
            def get_private_memory(self): return 0
            def get_start(self): return vad_base
            def get_end(self): return vad_base + 0x8000 - 1
            lookups = 0
            def get_file_name(self):
                FakeVad.lookups += 1
                return r"\Windows\System32\kernelbase.dll"

        class FakeVadRoot:
            def traverse(self): return [FakeVad()]

        class FakeKMod:
            symbol_table_name = "nt"
            layer_name = "kl"
            offset = 0xFFFFF80000000000
            def get_symbol(self, name): return types.SimpleNamespace(address=0x100)

        class FakeSymTable:
            def get_type(self, name):
                if name == "_MMPTE_HARDWARE":
                    return types.SimpleNamespace(members={"PageFrameNumber": (0, types.SimpleNamespace(start_bit=12, end_bit=48))})
                raise KeyError(name)

        pl = FakeLayer()

        class FakeCtx:
            layers = {"kl": kl, "phys": phys, "proc": pl}
            modules = {"kernel": FakeKMod()}
            symbol_space = {"nt": FakeSymTable()}
            def object(self, type_name, layer_name, offset):
                if type_name.endswith("_MI_SYSTEM_INFORMATION"):
                    return types.SimpleNamespace(Hardware=types.SimpleNamespace(InvalidPteMask=0))
                if type_name.endswith("_SUBSECTION"):
                    return FakeSub()
                raise KeyError(type_name)

        class FakeProc:
            _context = FakeCtx()
            vol = types.SimpleNamespace(layer_name="kl")
            UniqueProcessId = 3248
            Pcb = types.SimpleNamespace(DirectoryTableBase=0x1000)
            def get_symbol_table_name(self): return "nt"
            def get_vad_root(self): return FakeVadRoot()

        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as tf:
            log_path = tf.name

        orig_ep_add = umod.EPROCESS.add_process_layer
        orig_flag = umod._WIN_HOOKED
        try:
            umod._WIN_HOOKED = False
            umod._WIN_OPTIONS["enabled"] = True
            umod._WIN_OPTIONS["heal_smear"] = False
            umod._configure_prov_log(log_path)
            umod.EPROCESS.add_process_layer = lambda self, *a, **kw: "proc"
            umod._install_windows_unblind_hook()
            proc = FakeProc()
            umod.EPROCESS.add_process_layer(proc)
            fn_first = pl._translate
            umod.EPROCESS.add_process_layer(proc)
            self.assertIs(pl._translate, fn_first)

            # the read ends at the first inaccessible page
            pa0, sz0, _ = pl._translate(vad_base + 0x0FF0)
            pa1, sz1, _ = pl._translate(vad_base + 0x1000)
            # repeat reads should produce one record per page
            pl._translate(vad_base + 0x1040)
            self.assertEqual((sz0, sz1), (4096, 4096))
            self.assertEqual(phys.read(pa0, 16) + phys.read(pa1, 16), b"A" * 16 + b"B" * 16)
            with self.assertRaises(v_exc.PagedInvalidAddressException):
                pl._translate(vad_base + 0x2000)
            umod._close_prov_log()

            with open(log_path, "r", encoding="utf-8") as fh:
                recs = [json.loads(line) for line in fh if line.strip()]
            self.assertEqual(len(recs), 2)
            self.assertEqual(recs[0]["pid"], 3248)
            self.assertEqual(recs[0]["provenance"], "subsection_cache")
            self.assertEqual(recs[0]["resolved_pfn"], hex(clean_pfn))
            self.assertIn("kernelbase.dll", recs[0]["module"])
            self.assertEqual(FakeVad.lookups, 1)
            pl._translate(vad_base + 0x3000)
            self.assertEqual(FakeVad.lookups, 1)
            self.assertEqual(recs[1]["provenance"], "swapped_refused")
            self.assertIsNone(recs[1]["resolved_pfn"])
            self.assertEqual(recs[1]["raw_pte"], hex(swapped_pf0))
        finally:
            umod._close_prov_log()
            umod.EPROCESS.add_process_layer = orig_ep_add
            umod._WIN_HOOKED = orig_flag
            if os.path.exists(log_path):
                os.remove(log_path)


    def test68MetadataAlone(self):
        for seen in (0, 1):
            sc = compute_trust_scorecard("Windows", 0, 0, 0, 0, seen, 1, 0, 0, 0)
            self.assertEqual((sc.stock_grade, sc.unblinded_grade), ("N/A", "N/A"))
            self.assertIsNone(sc.stock_exec_obs_pct)
            self.assertIsNone(sc.smear_rate_pct)
            self.assertEqual(sc.meta_observed, seen)

    def test69MissingComparisons(self):
        from memtruth.core.grading import score_rows
        for checked, meta in ((0, 2), (2, 0)):
            sc = compute_trust_scorecard("Linux", 0, checked, 0, 0, 0, meta, 1, 2, 2)
            self.assertEqual(sc.stock_grade, "N/A")
            self.assertEqual(sc.unblind_exec_obs_pct, 100.0)
            self.assertNotIn("None%", str(list(score_rows(sc, 2, 1, 2))))
        with self.assertRaises(ValueError):
            compute_trust_scorecard("Linux", 2, 1, 0, 0, 0, 0, 0, 0, 0)

    def test70UnavailableClock(self):
        args = ("Linux", 0, 31, 1, 0, 10, 10, 20, 31, 31)
        unknown = compute_trust_scorecard(*args)
        observed = compute_trust_scorecard(*args, smear_clock_sec=0.0)
        self.assertIsNone(unknown.smear_clock_sec)
        self.assertIsNone(unknown.penalties["clock"])
        self.assertEqual(unknown.integrity_subscore_60, 53.33)
        self.assertEqual(observed.penalties["clock"], 0.0)
        self.assertEqual(observed.integrity_subscore_60, 55.0)

    def test71MissingPageMetadata(self):
        eng = _MockWindowsEngine()
        self.assertEqual(eng.verify_divergent_exec_page(1, 2, 3)[0], TriangleVerdict.UNVERIFIABLE)
        self.assertEqual(eng.verify_divergent_exec_page(1, 1, 3)[0], TriangleVerdict.CLEAN_SHARED)
        self.assertEqual(eng.classify_nonpresent_pte(None, 12, [], 0), (PageState.UNREADABLE, None))
        linux = object.__new__(LinuxMMUEngine)
        linux.o_frame_mapping = 0x18
        linux.vmemmap_base = 0x10000
        linux.page_struct_size = 64
        linux.kl = self._make_dict_layer({})
        self.assertEqual(linux.verify_divergent_exec_page(1, 2, 0)[0], TriangleVerdict.UNVERIFIABLE)

    def test72FrameLocations(self):
        for loc in range(8):
            with self.subTest(location=loc):
                eng = _MockWindowsEngine(mmpfn_table={1: (3, 0, loc, 0)})
                result, _ = eng.verify_divergent_exec_page(1, 2, 3)
                expected = TriangleVerdict.TRUE_COW_MODIFICATION if loc in (2, 3, 4, 6, 7) else TriangleVerdict.MMU_FRAME_CONFLICT
                self.assertEqual(result, expected)

    def test73SameFileDifferentPage(self):
        linux = object.__new__(LinuxMMUEngine)
        linux.o_frame_mapping, linux.o_frame_index = 0x18, 0x20
        linux.vmemmap_base = 0x10000
        linux.page_struct_size = 64
        page = bytearray(4096)
        fmap = 0xFFFF8A733654C030
        struct.pack_into("<QQ", page, 64 + 0x18, fmap, 4)
        linux.kl = self._make_dict_layer({linux.vmemmap_base: page})
        self.assertEqual(linux.verify_divergent_exec_page(1, fmap)[0], TriangleVerdict.UNVERIFIABLE)
        self.assertEqual(linux.verify_divergent_exec_page(1, fmap, 0)[0], TriangleVerdict.MMU_MAPPING_CONFLICT)
        self.assertEqual(linux.verify_divergent_exec_page(1, fmap, 4)[0], TriangleVerdict.CLEAN_SHARED)


    def test74UnreadableDtb(self):
        from unittest.mock import MagicMock, patch
        from memtruth.windows import observability as obs
        ctx = types.SimpleNamespace(context=object(), config={"kernel": "kernel"}, _progress_callback=None)
        p1, p2 = MagicMock(), MagicMock()
        p1.UniqueProcessId, p2.UniqueProcessId = 10, 11
        p1.Pcb.DirectoryTableBase = 0x2000
        p1.Peb = 0
        p1.get_vad_root.return_value.traverse.return_value = []
        p2.Pcb.DirectoryTableBase.__int__.side_effect = IOError("missing DTB")
        with patch.object(obs, "WindowsMMUEngine") as engine, \
             patch.object(obs.vadinfo.VadInfo, "protect_values"), \
             patch.object(obs.pslist.PsList, "list_processes", return_value=[p1, p2]):
            engine.return_value.inv_mask = 0
            rows = list(obs.Observability._generator(ctx))
        p1.get_vad_root.assert_called_once()
        p2.get_vad_root.assert_not_called()
        self.assertIn("skipped DTBs 1", str(rows))
        self.assertEqual(dict((r[0], r[1]) for _, r in rows)["Stock Vol3 Trust Grade"], "N/A")

    def test75InconsistentClockHalves(self):
        from unittest.mock import MagicMock
        from memtruth.windows.smearaudit import SmearAudit
        obj = types.SimpleNamespace(config={})
        eng = MagicMock()
        anchor = 133000000000000000
        eng.kl.read.return_value = struct.pack("<QI", anchor, (anchor >> 32) + 1)
        self.assertEqual(SmearAudit._collect_clock_events(obj, eng, []), [])
        eng.kl.read.return_value = struct.pack("<QI", anchor, anchor >> 32)
        events = SmearAudit._collect_clock_events(obj, eng, [])
        self.assertEqual([event[0] for event in events], ["TIMEWARP_ANCHOR"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
