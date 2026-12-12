"""Uncalibrated visibility and consistency scores for sampled mappings."""
import math
from typing import List, Optional
from .types import TrustScorecard


_MMU_CAP = 30.0
_MMU_RATE_WEIGHT = 800
_MMU_FIRST_CONFLICT = 4
# The first integer n for which one conflict costs less than the cap.
# This is a resolution limit of the formula. Mappings may share a frame.
MIN_MMU_COMPARISONS = math.floor(_MMU_RATE_WEIGHT / (_MMU_CAP - _MMU_FIRST_CONFLICT)) + 1


def grade_from_score(score: float) -> str:
    if score >= 95.0:
        return "A+"
    if score >= 88.0:
        return "A"
    if score >= 78.0:
        return "B"
    if score >= 65.0:
        return "C"
    if score >= 50.0:
        return "D"
    return "F"


def percentage(count: int, total: int, precision: int = 2) -> Optional[float]:
    """Avoid labelling partial observations as 0% or 100% through rounding."""
    if not total:
        return None
    value = count * 100 / total
    rounded = round(value, precision)
    if 0 < count < total and rounded in (0, 100):
        return value
    return rounded


def compute_trust_scorecard(
    os_name: str,
    smear_frames: int,
    checked_frames: int,
    list_breaks: int,
    fd_conflicts: int,
    meta_observed: int,
    meta_total: int,
    stock_exec_ok: int,
    unblind_exec_ok: int,
    total_exec_pages: int,
    smear_clock_sec: Optional[float] = None,
    memcomp_mb: float = 0.0,
    notes: Optional[List[str]] = None,
) -> TrustScorecard:
    """Score consistency (60), metadata (15) and estimated visibility (25).

    Grade N/A identifies missing denominators or too few assessed mappings.
    Numeric scores keep their legacy zero placeholders in either case.
    See docs/validation/Score-Checks.md.
    """
    for observed, total in (
        (smear_frames, checked_frames), (meta_observed, meta_total),
        (stock_exec_ok, total_exec_pages), (unblind_exec_ok, total_exec_pages),
    ):
        if not (math.isfinite(observed) and math.isfinite(total) and 0 <= observed <= total):
            raise ValueError("Observation count outside its denominator")
    if any(not math.isfinite(x) or x < 0 for x in (list_breaks, fd_conflicts)):
        raise ValueError("Conflict counts must be finite and non-negative")
    if smear_clock_sec is not None and (not math.isfinite(smear_clock_sec) or smear_clock_sec < 0):
        raise ValueError("Clock skew must be finite and non-negative")

    details = list(notes or [])
    details.append("Uncalibrated sample heuristic. Image-wide reliability is unknown.")
    rate = smear_frames / checked_frames if checked_frames else None
    p_mmu = None if rate is None else min(
        _MMU_CAP, rate * _MMU_RATE_WEIGHT + (_MMU_FIRST_CONFLICT if smear_frames else 0)
    )
    p_sym = min(15.0, list_breaks * 5 + fd_conflicts * 2)
    p_clk = None
    if smear_clock_sec is not None:
        p_clk = 0.0 if smear_clock_sec <= 0.5 else min(15.0, smear_clock_sec * 0.4)
    else:
        details.append("Clock unavailable. Integrity uses 45 available points scaled to 60.")

    if not total_exec_pages:
        acq_class = "INSUFFICIENT_SAMPLE_NO_USERSPACE_PAGES"
    elif not checked_frames:
        acq_class = "INSUFFICIENT_SAMPLE_NO_MMU_COMPARISONS"
    elif not meta_total:
        acq_class = "INSUFFICIENT_SAMPLE_NO_METADATA"
    elif checked_frames < MIN_MMU_COMPARISONS:
        acq_class = "INSUFFICIENT_SAMPLE_TOO_FEW_MMU_COMPARISONS"
        details.append(f"Assessed {checked_frames} mappings. Below {MIN_MMU_COMPARISONS}, "
                       "one conflict reaches the full MMU penalty.")
    elif smear_frames or list_breaks or fd_conflicts or p_clk:
        acq_class = "INCONSISTENCY_OBSERVED"
    else:
        acq_class = "NO_INCONSISTENCY_OBSERVED"

    stock_total = unblind_total = integrity = 0.0
    stock_grade = unblind_grade = "N/A"
    if total_exec_pages and checked_frames >= MIN_MMU_COMPARISONS and meta_total:
        available = 45 if p_clk is None else 60
        integrity = max(0.0, available - p_mmu - p_sym - (p_clk or 0)) * 60 / available
        base = integrity + 15 * meta_observed / meta_total
        stock_total = round(base + 25 * stock_exec_ok / total_exec_pages, 2)
        unblind_total = round(base + 25 * unblind_exec_ok / total_exec_pages, 2)
        stock_grade = grade_from_score(stock_total)
        unblind_grade = grade_from_score(unblind_total)
    else:
        details.append("Grade withheld. " + acq_class)

    return TrustScorecard(
        os_name=os_name,
        acquisition_class=acq_class,
        integrity_subscore_60=round(integrity, 2),
        stock_score_100=stock_total,
        stock_grade=stock_grade,
        unblinded_score_100=unblind_total,
        unblinded_grade=unblind_grade,
        memtruth_lift_pts=round(unblind_total - stock_total, 2),
        smear_frames=smear_frames,
        checked_frames=checked_frames,
        smear_rate_pct=percentage(smear_frames, checked_frames, 3),
        list_breaks=list_breaks,
        fd_conflicts=fd_conflicts,
        meta_observed=meta_observed,
        meta_total=meta_total,
        meta_obs_pct=percentage(meta_observed, meta_total),
        stock_exec_obs_pct=percentage(stock_exec_ok, total_exec_pages),
        unblind_exec_obs_pct=percentage(unblind_exec_ok, total_exec_pages),
        smear_clock_sec=round(smear_clock_sec, 2) if smear_clock_sec is not None else None,
        memcomp_mb=round(memcomp_mb, 2),
        penalties={
            "mmu_mismatch": round(p_mmu, 2) if p_mmu is not None else None,
            "symmetry": round(p_sym, 2),
            "clock": round(p_clk, 2) if p_clk is not None else None,
        },
        notes=details,
    )


def display_pct(value: Optional[float]) -> str:
    if value is None:
        return "N/A"
    if 0 < value < 0.001:
        return "<0.001%"
    if 99.999 < value < 100:
        return ">99.999%"
    return f"{round(value, 3)}%"


def coverage(assessed: int, total: int) -> str:
    """Keep a missing denominator distinct from zero coverage."""
    value = percentage(assessed, total)
    pct = f"{value:.2f}%" if value is not None else "N/A"
    if 0 < assessed < total:
        if pct == "100.00%":
            pct = ">99.99%"
        elif pct == "0.00%":
            pct = "<0.01%"
    return f"{assessed} / {total} ({pct})"


def score_rows(sc: TrustScorecard, sample_count: int, baseline: int, enhanced: int,
               *, candidates: Optional[int] = None):
    """Show raw counts even when the sample cannot support a grade."""
    graded = sc.stock_grade != "N/A"
    clock = "N/A (45 points scaled to 60)" if sc.smear_clock_sec is None else f"+{sc.smear_clock_sec:.2f}s"
    yield ("Acquisition Class", sc.acquisition_class, f"Sample only. Cause undetermined. Clock skew: {clock}")
    penalties = ", ".join(f"{k}={v if v is not None else 'N/A'}" for k, v in sc.penalties.items())
    yield ("Acquisition Integrity Subscore", f"{sc.integrity_subscore_60} / 60" if graded else "N/A",
           f"Heuristic penalties | {penalties}" if graded else sc.acquisition_class)
    yield ("Stock Vol3 Trust Grade", f"{sc.stock_score_100} / 100 (Grade {sc.stock_grade})" if graded else "N/A",
           f"Stock Exec Vis: {display_pct(sc.stock_exec_obs_pct)} | Uncalibrated sample heuristic")
    yield ("MemTruth Unblinded Grade", f"{sc.unblinded_score_100} / 100 (Grade {sc.unblinded_grade})" if graded else "N/A",
           f"Unblinded Exec Vis: {display_pct(sc.unblind_exec_obs_pct)} | Heuristic. Only visibility changes")
    yield ("Sampled virtual pages", str(sample_count),
           f"Baseline {baseline}, enhanced {enhanced}. First 16 pages then every fourth page per eligible mapping.")
    if candidates is not None:
        if not 0 <= sc.checked_frames <= candidates <= sample_count:
            raise ValueError("Expected assessed <= candidates <= sampled pages")
        yield ("MMU assessment coverage", coverage(sc.checked_frames, candidates),
               f"Assessed / candidates. Unresolved {candidates - sc.checked_frames}. "
               f"Assessed / sampled pages {coverage(sc.checked_frames, sample_count)}. "
               f"Grading requires {MIN_MMU_COMPARISONS} assessed mappings. Mappings can share a frame.")
