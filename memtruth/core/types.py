"""types shared by the page walkers, reports and scorecards."""
import enum
from dataclasses import dataclass, field
from typing import Dict, List, Optional


class PageState(str, enum.Enum):
    """source or disposition of one sampled page."""
    PRESENT_SHARED = "PRESENT_SHARED"
    PRESENT_UNCHECKED = "PRESENT_UNCHECKED"
    PRESENT_COW_PRIVATE = "PRESENT_COW_PRIVATE"
    TRANSITION_RESIDENT = "TRANSITION_RESIDENT"
    UNBLINDED_PROTOTYPE = "UNBLINDED_PROTOTYPE"
    UNBLINDED_CACHE = "UNBLINDED_CACHE"
    COMPRESSED_STORE = "COMPRESSED_STORE"
    SWAPPED_PAGEFILE = "SWAPPED_PAGEFILE"
    DEMAND_ZERO = "DEMAND_ZERO"
    SMEAR_FRAME_MISMATCH = "SMEAR_FRAME_MISMATCH"
    UNREADABLE = "UNREADABLE"


class TriangleVerdict(str, enum.Enum):
    """a conflict alone cannot establish the cause or time of a change."""
    CLEAN_SHARED = "CLEAN_SHARED"
    TRUE_COW_MODIFICATION = "TRUE_COW_MODIFICATION"
    MMU_FRAME_CONFLICT = "MMU_FRAME_CONFLICT"
    MMU_PFN_OUT_OF_RANGE = "MMU_PFN_OUT_OF_RANGE"
    MMU_BACKING_CONFLICT = "MMU_BACKING_CONFLICT"
    MMU_MAPPING_CONFLICT = "MMU_MAPPING_CONFLICT"
    UNVERIFIABLE = "UNVERIFIABLE"

    # keep imports from v1.2.0 working
    PROVEN_SMEAR_HW_PTE_HEALABLE = MMU_FRAME_CONFLICT
    PROVEN_SMEAR_CORRUPT_PFN = MMU_PFN_OUT_OF_RANGE
    PROVEN_SMEAR_BACKING_STALE = MMU_BACKING_CONFLICT
    PROVEN_ACQUISITION_SMEAR = MMU_MAPPING_CONFLICT


@dataclass
class CoWDiffFinding:
    """byte differences between a process page and its cache reference."""
    os_name: str
    pid: int
    process_name: str
    module_name: str
    module_base: int
    page_va: int
    hw_pfn: int
    shared_pfn: int
    bytes_changed: int
    first_diff_offset: int
    symbol: str
    orig_hex: str
    patched_hex: str
    orig_disasm: str
    patched_disasm: str
    owner_proof: str
    verdict: str = TriangleVerdict.TRUE_COW_MODIFICATION.value


@dataclass
class SmearFinding:
    """observed inconsistency with optional reference bytes."""
    os_name: str
    category: str
    pid: int
    process_name: str
    target_va: int
    module_or_object: str
    hw_pfn: int
    clean_pfn: Optional[int]
    proof: str
    healable: bool
    healed_symbol: str = ""
    raw_corrupt_preview: str = ""
    healed_preview: str = ""


@dataclass
class TrustScorecard:
    """visibility and consistency scores with the counts used to derive them."""
    os_name: str
    acquisition_class: str
    integrity_subscore_60: float
    stock_score_100: float
    stock_grade: str
    unblinded_score_100: float
    unblinded_grade: str
    memtruth_lift_pts: float
    smear_frames: int
    checked_frames: int
    smear_rate_pct: Optional[float]
    list_breaks: int
    fd_conflicts: int
    meta_observed: int
    meta_total: int
    meta_obs_pct: Optional[float]
    stock_exec_obs_pct: Optional[float]
    unblind_exec_obs_pct: Optional[float]
    smear_clock_sec: Optional[float]
    memcomp_mb: float = 0.0
    penalties: Dict[str, Optional[float]] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)
