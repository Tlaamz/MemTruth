"""offline renderers for memory analysis reports."""
import datetime
import html
import json
import re
from volatility3.cli import text_renderer
from .. import __version__


def _cowdiff_interpretation(run, rows):
    """Keep page comparisons, hunk selection and CLI filtering in separate units."""
    counts = {key: run[key] for key in (
        "selected_tasks", "unreadable_roots", "mapping_read_errors",
        "missing_mapping_references", "unreadable_walks", "missing_reference_pages",
        "same_frame_pages", "shared_mapping_pages", "withheld_pages",
        "unreadable_pairs", "compared_pairs", "target_filtered_hunks", "emitted_rows",
    )}
    counts["cli_filtered_rows"] = counts["emitted_rows"] - rows
    options = {key: run[key] for key in ("pid_filter", "include_smear", "unbacked_only")}
    if rows:
        status = "rows_reported"
        message = "Each row describes a changed byte range. Check ownership evidence and target context before assigning a cause."
        if options["include_smear"]:
            message += " Rows with conflicting or unresolved ownership remain unconfirmed."
    elif counts["target_filtered_hunks"] or counts["cli_filtered_rows"]:
        status = "filtered"
        if not counts["cli_filtered_rows"]:
            message = "The target filter excluded all changed ranges. Review the results without --unbacked-only."
        elif not counts["target_filtered_hunks"]:
            message = "CLI filters excluded all reported rows. Review the filter settings."
        else:
            message = "The target filter and CLI filters excluded all changed ranges. Review both filter settings."
    elif counts["compared_pairs"]:
        status = "no_difference_observed"
        message = "No byte differences observed in the compared pairs. Other pages remain outside this conclusion."
    else:
        status = "insufficient_evidence"
        message = "No page pair reached byte comparison. "
        if counts["same_frame_pages"] or counts["shared_mapping_pages"]:
            message += "Shared frames and matching file mappings do not provide a separate byte comparison."
        else:
            message += "Check process selection and available references."
    return {"report": "cowdiff", "status": status, "message": message, "options": options, "counts": counts}


class _ReportContext:
    """Read optional per-grid counters after Volatility has populated the rows."""

    _grid = None

    def render(self, grid):
        self._grid = grid
        try:
            return super().render(grid)
        finally:
            self._grid = None

    def _interpret(self, rows):
        run = getattr(self._grid, "_memtruth_cowdiff", None)
        if run is not None:
            return _cowdiff_interpretation(run, len(rows))
        if not rows:
            if self._grid is not None and self._grid.row_count:
                return {"status": "filtered", "message": "CLI filters excluded all rows. Review the filter settings."}
            return {
                "status": "unknown_coverage",
                "message": "Zero findings reported for this query. Coverage is unknown. Check the image, symbols, processes and filters.",
            }
        grade_keys = ("Stock Vol3 Trust Grade", "MemTruth Unblinded Grade")
        metrics = {str(r["Metric"]): r.get("Value") for r in rows if "Metric" in r}
        if "Acquisition Class" in metrics or any(key in metrics for key in grade_keys):
            withheld = str(metrics.get("Acquisition Class")).startswith("INSUFFICIENT_SAMPLE_") or any(
                metrics.get(key) == "N/A" for key in grade_keys
            )
            reason = "Grade withheld because the sample lacks required evidence. " if withheld else ""
            return {
                "report": "observability", "status": "insufficient_evidence" if withheld else "sample_heuristic",
                "message": reason + "Grades A+ to F are heuristic estimates for the sample. N/A means unavailable. "
                                    "Check the assessed page count and any missing measurements.",
            }
        if any(key in rows[0] for key in ("TargetKind", "ProcessDisasm", "HookTarget")):
            return {
                "report": "cowdiff", "status": "rows_reported",
                "message": "Changed ranges require review. The supplied rows do not show how many pages were compared or excluded.",
            }
        return None


class MemTruthJsonRenderer(_ReportContext, text_renderer.JsonRenderer):
    """structured export with schema version and generation time."""

    name = "memtruth_json"

    def output_result(self, outfd, result):
        envelope = {
            "tool": "MemTruth: Auditable process memory views for Volatility 3",
            "schema_version": "1.2.2",
            "release_version": __version__,
            "generated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "record_count": len(result),
            "records": result,
        }
        interpretation = self._interpret(result)
        if interpretation:
            envelope["interpretation"] = interpretation
        outfd.write(json.dumps(envelope, indent=2, sort_keys=False))
        outfd.write("\n")


class MemTruthHtmlRenderer(_ReportContext, text_renderer.JsonRenderer):
    """self-contained report with a searchable table and filtered export."""

    name = "memtruth_html"

    @staticmethod
    def _scope_note(interpretation):
        if not interpretation:
            return ""
        message = html.escape(interpretation["message"])
        counts = interpretation.get("counts")
        if not counts:
            return f'<p class="scope">{message}</p>'
        options = interpretation["options"]
        flags = [label for key, label in (
            ("pid_filter", "--pid"), ("unbacked_only", "--unbacked-only"), ("include_smear", "--include-smear")
        ) if options[key]]
        scope = [
            ("selected_tasks", "Tasks selected"),
            ("compared_pairs", "Page pairs compared byte by byte"),
            ("target_filtered_hunks", "Ranges excluded by target filter"),
            ("cli_filtered_rows", "Rows excluded by CLI"),
            ("same_frame_pages", "Pages sharing a frame"),
            ("shared_mapping_pages", "Pages matching mapping and index"),
            ("withheld_pages", "Pages withheld before byte comparison"),
            ("missing_reference_pages", "Pages without a reference"),
            ("unreadable_pairs", "Unreadable pairs"),
            ("missing_mapping_references", "Mappings without a reference"),
            ("unreadable_roots", "Unreadable page table roots"),
            ("mapping_read_errors", "Mapping read errors"),
            ("unreadable_walks", "Unreadable page table walks"),
        ]
        items = "".join(
            f'<li>{label} <strong>{counts[key]:,}</strong></li>'
            for index, (key, label) in enumerate(scope) if index < 4 or counts[key]
        )
        if flags:
            items += f'<li>Options <strong>{" ".join(flags)}</strong></li>'
        return (
            f'<section class="scope" aria-label="Comparison scope" data-status="{html.escape(interpretation["status"])}">'
            f'<p>{message}</p><ul>{items}</ul></section>'
        )

    def _build_pte_chart_svg(self, result):
        palette = [
            ("PRESENT_SHARED", "#0f6f5c", "Shared reference match"),
            ("PRESENT_UNCHECKED", "#64748b", "Present, not compared"),
            ("PRESENT_COW_PRIVATE", "#b45309", "Private CoW candidate"),
            ("SMEAR_FRAME_MISMATCH", "#b93b50", "Mapping mismatch"),
            ("UNREADABLE", "#6b6475", "Unavailable"),
            ("TRANSITION_RESIDENT", "#0284c7", "Resident transition"),
            ("UNBLINDED_PROTOTYPE", "#4f46e5", "Prototype PTE (L1TF)"),
            ("UNBLINDED_CACHE", "#14b8a6", "Subsection cache"),
            ("COMPRESSED_STORE", "#c27803", "Possible compression"),
            ("SWAPPED_PAGEFILE", "#b42318", "Possible pagefile"),
            ("DEMAND_ZERO", "#94a3b8", "Demand-zero or unresolved"),
        ]
        counts = []
        for key, color, label in palette:
            for r in result:
                if r.get("Metric") == "PTE Anatomy: " + key:
                    try:
                        val = int(str(r.get("Value", "0")).replace(",", ""))
                        counts.append((key, color, label, val))
                    except ValueError:
                        pass
        total = sum(x[3] for x in counts)
        if total <= 0:
            # linux provides visibility estimates without per-state counts
            stock_pct = unblind_pct = None
            for r in result:
                m_str = str(r.get("Metric", ""))
                det = str(r.get("Evidence / Detail", ""))
                if "Stock Vol3 Trust Grade" in m_str:
                    mm = re.search(r"Stock Exec Vis:\s*(\d+(?:\.\d+)?)%", det)
                    if mm:
                        stock_pct = float(mm.group(1))
                elif "MemTruth Unblinded Grade" in m_str:
                    mm = re.search(r"Unblinded Exec Vis:\s*(\d+(?:\.\d+)?)%", det)
                    if mm:
                        unblind_pct = float(mm.group(1))
            if stock_pct is not None and unblind_pct is not None and max(stock_pct, unblind_pct) <= 100:
                bar_x = 112.0
                bar_w = 736.0
                sw = min(100.0, stock_pct) / 100.0 * bar_w
                uw = min(100.0, unblind_pct) / 100.0 * bar_w
                s_inside = sw >= 76.0
                u_inside = uw >= 168.0
                sx = (bar_x + sw - 8.0) if s_inside else (bar_x + sw + 8.0)
                sa = ' text-anchor="end"' if s_inside else ""
                sfill = "#ffffff" if s_inside else "#171c22"
                scls = ' class="svg-in"' if s_inside else ' class="svg-out"'
                ux = (bar_x + uw - 8.0) if u_inside else (bar_x + uw + 8.0)
                ua = ' text-anchor="end"' if u_inside else ""
                ufill = "#ffffff" if u_inside else "#171c22"
                ucls = ' class="svg-in"' if u_inside else ' class="svg-out"'
                ticks = []
                for pct in (0, 25, 50, 75, 100):
                    tx = bar_x + (pct / 100.0) * bar_w
                    anc = "start" if pct == 0 else ("end" if pct == 100 else "middle")
                    ticks.append(
                        f'<line x1="{tx:.1f}" y1="16" x2="{tx:.1f}" y2="86" class="svg-grid"/>'
                        f'<text x="{tx:.1f}" y="11" text-anchor="{anc}" class="svg-tick">{pct}%</text>'
                    )
                delta = unblind_pct - stock_pct
                return (
                    '<section class="viz-panel" aria-label="Executable code visibility lift">'
                    '<div class="viz-head">'
                    '<h2 class="viz-title">Executable Code Visibility Lift (estimate)</h2>'
                    f'<span class="viz-note">{stock_pct:.2f}% to {unblind_pct:.2f}% ({delta:+.2f} percentage points)</span>'
                    '</div>'
                    '<svg viewBox="0 0 860 94" class="lift-svg" role="img" aria-label="Visibility comparison chart">'
                    f'{"".join(ticks)}'
                    '<text x="0" y="38" class="svg-lbl">Stock Vol3</text>'
                    f'<rect x="{bar_x:.0f}" y="22" width="{bar_w:.0f}" height="22" rx="3" class="svg-track"/>'
                    f'<rect x="{bar_x:.0f}" y="22" width="{sw:.1f}" height="22" rx="3" fill="#905206"/>'
                    f'<text x="{sx:.1f}" y="37"{sa} fill="{sfill}"{scls} font-weight="700" font-size="11.5">{stock_pct:.2f}%</text>'
                    '<text x="0" y="72" class="svg-lbl strong">MemTruth</text>'
                    f'<rect x="{bar_x:.0f}" y="56" width="{bar_w:.0f}" height="22" rx="3" class="svg-track"/>'
                    f'<rect x="{bar_x:.0f}" y="56" width="{uw:.1f}" height="22" rx="3" fill="#0f6f5c"/>'
                    f'<text x="{ux:.1f}" y="71"{ua} fill="{ufill}"{ucls} font-weight="700" font-size="11.5">{unblind_pct:.2f}% ({delta:+.2f} pp)</text>'
                    '</svg></section>'
                )
            return ""
        rects = []
        legend = []
        x = 0.0
        width = 860.0
        for _, color, label, val in counts:
            if val <= 0:
                continue
            pct = (val / total) * 100.0
            share = "&lt;0.1%" if pct < 0.1 else f"{pct:.1f}%"
            w = val / total * width
            rects.append(
                f'<rect x="{x:.1f}" y="16" width="{w:.1f}" height="24" fill="{color}">'
                f'<title>{html.escape(label)}: {val:,} pages ({share})</title></rect>'
            )
            legend.append(
                '<div class="leg-item">'
                f'<span class="leg-swatch" style="background:{color}"></span>'
                f'<span class="leg-name">{html.escape(label)}</span>'
                f'<span class="leg-val">{val:,} <em>({share})</em></span>'
                '</div>'
            )
            x += w
        scale_ticks = []
        for pct in (0, 25, 50, 75, 100):
            tx = (pct / 100.0) * width
            anc = "start" if pct == 0 else ("end" if pct == 100 else "middle")
            scale_ticks.append(
                f'<line x1="{tx:.1f}" y1="12" x2="{tx:.1f}" y2="44" class="svg-grid"/>'
                f'<text x="{tx:.1f}" y="9" text-anchor="{anc}" class="svg-tick">{pct}%</text>'
            )
        return (
            '<section class="viz-panel" aria-label="Sampled page table entries">'
            '<div class="viz-head">'
            '<h2 class="viz-title">PTE observations by source</h2>'
            f'<span class="viz-note">{total:,} sampled virtual pages</span>'
            '</div>'
            f'<svg viewBox="0 0 {width:.0f} 46" class="bar-svg" role="img" aria-label="PTE state distribution">'
            f'{"".join(scale_ticks)}{"".join(rects)}'
            '</svg>'
            f'<div class="legend-grid">{"".join(legend)}</div>'
            '</section>'
        )

    def output_result(self, outfd, result):
        cols = [k for k in result[0].keys() if k != "__children"] if result else []
        now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        total_rows = len(result)
        interpretation = self._interpret(result)
        report_mode = interpretation.get("report", "generic") if interpretation else "generic"
        scope_note = self._scope_note(interpretation)
        cow_hits = sum(1 for r in result if r.get("Verdict") == "TRUE_COW_MODIFICATION")
        private_targets = sum(1 for r in result if r.get("TargetKind") in ("private", "anonymous"))
        file_targets = sum(1 for r in result if r.get("TargetKind") == "file_mapping")
        smear_hits = sum(
            1 for r in result if str(r.get("Category", "")).startswith("MMU_")
        )
        healable_hits = sum(1 for r in result if r.get("ReferencePreview") not in (None, "", "N/A"))
        timewarp_hits = sum(
            1
            for r in result
            if any(k in str(r.get("Category", "")) for k in ("TIMEWARP", "USN_", "FUTURE", "ACQUISITION"))
        )
        # CLI filters may remove page states and change the apparent denominator.
        filtered = self._grid is not None and self._grid.row_count > total_rows
        pte_chart = "" if filtered else self._build_pte_chart_svg(result)

        if "ProcessPFN" in cols or "Category" in cols:
            report_mode = "smear"

        thead = "".join(
            f'<th scope="col"><button type="button" onclick="sortCol({i})" aria-label="Sort by {html.escape(str(c))}">'
            f'<span>{html.escape(str(c))}</span><span class="sort-ind" aria-hidden="true"></span></button></th>'
            for i, c in enumerate(cols)
        )
        wide = len(cols) >= 7
        tbody_rows = []
        for row in result:
            category = str(row.get("Category", ""))
            value = str(row.get("Value", ""))
            metric = str(row.get("Metric", ""))
            is_backed_cow = row.get("TargetKind") == "file_mapping"
            sev = "info"
            row_cls = ""
            private = row.get("TargetKind") in ("private", "anonymous")
            confirmed = row.get("Verdict") == "TRUE_COW_MODIFICATION"
            if private:
                sev = "crit"
                row_cls = ' class="sev-crit sev-urgent"' if confirmed else ' class="sev-warn"'
            elif is_backed_cow:
                sev = "warn"
                row_cls = ' class="sev-backed"'
            elif (
                report_mode == "smear" and category.startswith("MMU_")
                or report_mode == "observability" and (
                    "Grade F" in value or value == "INCONSISTENCY_OBSERVED"
                    or metric.endswith("SMEAR_FRAME_MISMATCH") and value.isdigit() and int(value) > 0
                )
            ):
                sev = "warn"
                row_cls = ' class="sev-warn"'
            elif report_mode == "observability" and value == "NO_INCONSISTENCY_OBSERVED":
                sev = "ok"
                row_cls = ' class="sev-ok"'
            tds = []
            for c in cols:
                val = row.get(c, None)
                if report_mode == "observability" and c == "Value" and val in (None, "", "N/A"):
                    tds.append('<td>N/A</td>')
                    continue
                if val is None or str(val) in ("", "N/A"):
                    tds.append('<td class="cell-na">&mdash;</td>')
                    continue
                val_s = str(val)
                if isinstance(val, int) and c.lower().endswith(("va", "offset", "pfn", "base")):
                    val_s = hex(val)
                esc = html.escape(val_s)
                if c == "ReferenceDisasm":
                    tds.append(f'<td class="asm-orig"><code>{esc}</code></td>')
                elif c == "ProcessDisasm":
                    tds.append(f'<td class="asm-pat"><code>{esc}</code></td>')
                elif c in ("Verdict", "Category"):
                    bcls = "badge-info"
                    if "TRUE_COW" in val_s:
                        bcls = "badge-crit" if sev == "crit" else "badge-backed"
                    elif val_s.startswith("MMU_") or "SYMMETRY" in val_s or "FUTURE" in val_s:
                        bcls = "badge-warn"
                    elif "TIMEWARP" in val_s or "USN_" in val_s or "ACQUISITION" in val_s:
                        bcls = "badge-meta"
                    tds.append(f'<td class="cell-badge"><span class="badge {bcls}">{esc}</span></td>')
                elif c == "HookTarget" and private and confirmed:
                    esc_wbr = esc.replace("_", "_<wbr>").replace("+", "+<wbr>")
                    tds.append(f'<td class="cell-crit-txt cell-wrap">{esc_wbr}</td>')
                elif c in ("PID", "BytesChanged") or c.lower().endswith(("va", "offset", "pfn", "base")):
                    tds.append(f'<td class="cell-num">{esc}</td>')
                elif c == "Metric":
                    tds.append(f'<td class="cell-metric">{esc}</td>')
                elif c in ("Proof", "Evidence / Detail"):
                    tds.append(f'<td class="cell-proof">{esc}</td>')
                elif c in ("Process", "Module"):
                    tds.append(f'<td class="cell-nowrap">{esc}</td>')
                elif c in ("OwnershipEvidence", "MMUTriangleProof"):
                    esc_wbr = esc.replace(".", ".<wbr>").replace("=", "=<wbr>").replace("_", "_<wbr>")
                    tds.append(f'<td class="cell-mmu">{esc_wbr}</td>')
                elif c in ("Symbol", "ObjectOrSymbol", "HookTarget"):
                    esc_wbr = esc.replace("!", "!<wbr>").replace("+", "+<wbr>").replace("_", "_<wbr>")
                    tds.append(f'<td class="cell-wrap">{esc_wbr}</td>')
                else:
                    tds.append(f"<td>{esc}</td>")
            if wide:
                # repeat each field name in the print view
                tds = [
                    cell.replace("<td", f'<td data-field="{html.escape(str(key))}"', 1)
                    for key, cell in zip(cols, tds)
                ]
            tbody_rows.append(f'<tr data-sev="{sev}"{row_cls}>' + "".join(tds) + "</tr>")

        if report_mode == "observability":
            title = "Page visibility"
            metrics = {str(r["Metric"]): r.get("Value") for r in result if "Metric" in r}
            metrics = {key: "N/A" if value in (None, "") else value for key, value in metrics.items()}
            summary = [
                ("Baseline heuristic", metrics.get("Stock Vol3 Trust Grade", "N/A"), ""),
                ("Heuristic with fallback", metrics.get("MemTruth Unblinded Grade", "N/A"), ""),
                ("Consistency checks", metrics.get("Acquisition Class", "N/A"), "tel-mono"),
            ]
            filters = [("warn", "Review flags"), ("ok", "No inconsistency observed")]
        elif report_mode == "smear":
            title = "Mapping and time checks"
            summary = [
                ("Mapping observations", smear_hits if "Category" in cols else "N/A", "warn" if "Category" in cols else ""),
                ("Reference previews", healable_hits if "ReferencePreview" in cols else "N/A", ""),
                ("Time and acquisition records", timewarp_hits if "Category" in cols else "N/A", ""),
            ]
            filters = [("warn", "Mapping flags"), ("info", "Other observations")] if "Category" in cols else []
        elif report_mode == "cowdiff":
            title = "Copy-on-write differences"
            summary = [
                ("CoW candidate rows", cow_hits if "Verdict" in cols else "N/A", ""),
                ("Private or anonymous targets", private_targets if "TargetKind" in cols else "N/A", ""),
                ("File-backed targets", file_targets if "TargetKind" in cols else "N/A", ""),
            ]
            filters = [("crit", "Private or anonymous"), ("warn", "File-backed")] if "TargetKind" in cols else []
            if not result:
                counts = interpretation["counts"]
                summary = [
                    ("Page pairs compared", counts["compared_pairs"], ""),
                    ("Ranges filtered", counts["target_filtered_hunks"] + counts["cli_filtered_rows"], ""),
                    ("Run status", interpretation["status"].replace("_", " ").capitalize(), ""),
                ]
        else:
            title = "Analysis results"
            summary = []
            filters = []

        tel_extra = "".join(
            f'<div class="tel-cell"><span class="tel-k">{label}</span>'
            f'<span class="tel-v {style if value else "zero"}">{html.escape(str(value))}</span></div>'
            for label, value, style in summary
        )
        filter_chips = "".join(
            f'<button type="button" class="chip" aria-pressed="{str(key == "all").lower()}" '
            f'data-filter="{key}" onclick="setSev(this)">{label}</button>'
            for key, label in ([("all", "All"), *filters] if filters else [])
        )
        table_cls = ' class="table-dense"' if wide else ""

        empty_msg = (
            '<tr id="empty-row" style="display:none"><td colspan="99" class="empty-cell">'
            "Table filters hide all rows. Press Escape to show the full report."
            "</td></tr>"
        )
        if not tbody_rows:
            empty_msg = ""

        rows_html = "\n".join(tbody_rows)
        doc = f"""<!DOCTYPE html>
<html lang="en" data-theme="paper">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>MemTruth | {title}</title>
<style>
  :root, [data-theme="paper"] {{
    --bg:#f5f3ee; --surface:#fdfcfa; --surface-2:#f0ede6; --rail:#151b23; --rail-fg:#f3f1eb; --rail-muted:#9ca6b4;
    color-scheme:light;
    --fg:#171c22; --muted:#4b5563; --subtle:#515b68; --border:#dcd7cc; --border-soft:#eae6dc;
    --accent:#1d4ed8; --crit:#b42318; --crit-bg:rgba(180,35,24,0.075); --crit-bd:rgba(180,35,24,0.28);
    --warn:#804307; --warn-bg:rgba(161,92,7,0.08); --warn-bd:rgba(161,92,7,0.30);
    --ok:#0f6f5c; --ok-bg:rgba(15,111,92,0.08); --ok-bd:rgba(15,111,92,0.28);
    --orig-fg:#0f5132; --orig-bg:rgba(15,111,92,0.08); --pat-fg:#991b1b; --pat-bg:rgba(180,35,24,0.09);
    --track:#e6e2d8; --grid:#d6d1c6; --hover:#f3efe6; --sel-bg:#1d4ed8; --sel-fg:#ffffff;
  }}
  [data-theme="dark"] {{
    --bg:#11151b; --surface:#171d26; --surface-2:#1e2633; --rail:#0c1015; --rail-fg:#eceae4; --rail-muted:#8f9ba8;
    color-scheme:dark;
    --fg:#e7e5df; --muted:#b7c3cf; --subtle:#a8b6c8; --border:#2a3444; --border-soft:#222b38;
    --accent:#60a5fa; --crit:#ffaaa7; --crit-bg:rgba(248,113,113,0.11); --crit-bd:rgba(248,113,113,0.34);
    --warn:#fbbf24; --warn-bg:rgba(251,191,36,0.10); --warn-bd:rgba(251,191,36,0.32);
    --ok:#34d399; --ok-bg:rgba(52,211,153,0.10); --ok-bd:rgba(52,211,153,0.30);
    --orig-fg:#6ee7b7; --orig-bg:rgba(52,211,153,0.10); --pat-fg:#fca5a5; --pat-bg:rgba(248,113,113,0.13);
    --track:#242e3d; --grid:#2e394a; --hover:#1f2836; --sel-bg:#1d4ed8; --sel-fg:#ffffff;
  }}
  * {{ box-sizing:border-box; }}
  ::selection {{ background:var(--sel-bg); color:var(--sel-fg); }}
  ::-webkit-scrollbar {{ width:9px; height:9px; }}
  ::-webkit-scrollbar-track {{ background:var(--bg); }}
  ::-webkit-scrollbar-thumb {{ background:var(--border); border-radius:4px; }}
  ::-webkit-scrollbar-thumb:hover {{ background:var(--subtle); }}
  body {{
    margin:0; background:var(--bg); color:var(--fg);
    font-family:"Segoe UI",system-ui,sans-serif;
    font-size:14px; line-height:1.45; -webkit-font-smoothing:antialiased;
  }}
  .topbar {{
    background:var(--rail); color:var(--rail-fg); padding:14px 28px;
    display:flex; justify-content:space-between; align-items:center; gap:16px; flex-wrap:wrap;
    border-bottom:1px solid rgba(255,255,255,0.08);
  }}
  .brand {{ display:flex; align-items:baseline; gap:12px; flex-wrap:wrap; }}
  .brand h1 {{ margin:0; font-size:18px; font-weight:700; letter-spacing:-0.015em; color:var(--rail-fg); }}
  .brand .meta {{ font-size:12.5px; color:var(--rail-muted); font-variant-numeric:tabular-nums; }}
  .rail-actions {{ display:flex; align-items:center; flex-wrap:wrap; gap:8px; }}
  button, #search {{ min-height:44px; font-family:inherit; }}
  button:enabled:active {{ text-decoration:underline; }}
  button:disabled {{ opacity:0.65; cursor:default; }}
  .rail-btn {{
    display:inline-flex; align-items:center; gap:6px; background:rgba(255,255,255,0.07);
    color:var(--rail-fg); border:1px solid rgba(255,255,255,0.16); border-radius:6px;
    padding:6px 11px; font-size:12px; font-weight:500; cursor:pointer;
  }}
  .rail-btn:hover {{ background:rgba(255,255,255,0.14); border-color:rgba(255,255,255,0.3); }}
  :focus-visible {{
    outline:2px solid var(--accent); outline-offset:2px;
  }}
  .rail-btn:focus-visible {{ outline-color:var(--rail-fg); }}
  main {{ max-width:1560px; margin:0 auto; padding:18px 24px 28px; }}
  .telemetry {{
    display:grid; grid-template-columns:repeat(auto-fit, minmax(min(100%, 230px), 1fr));
    background:var(--surface); border:1px solid var(--border); border-radius:8px;
    margin-bottom:16px; overflow:hidden;
  }}
  .tel-cell {{
    padding:12px 18px; border-right:1px solid var(--border-soft); border-bottom:1px solid var(--border-soft);
    display:flex; flex-direction:column; gap:3px; overflow-wrap:anywhere;
  }}
  .tel-cell:last-child {{ border-right:none; }}
  .tel-k {{ font-size:12px; color:var(--muted); font-weight:500; }}
  .tel-v {{ font-size:20px; font-weight:700; letter-spacing:-0.02em; font-variant-numeric:tabular-nums; color:var(--fg); }}
  .tel-v.tel-mono {{ font-size:13px; font-family:"Cascadia Code",Consolas,ui-monospace,monospace; padding-top:4px; }}
  .tel-v.crit {{ color:var(--crit); }} .tel-v.warn {{ color:var(--warn); }} .tel-v.ok {{ color:var(--ok); }}
  .tel-v.meta {{ color:var(--accent); }} .tel-v.zero {{ color:var(--subtle); font-weight:600; }}
  .scope {{ margin:0 0 16px; line-height:1.5; overflow-wrap:anywhere; }}
  .scope p {{ margin:0; }}
  .scope ul {{ display:flex; flex-wrap:wrap; gap:4px 18px; margin:6px 0 0;
    padding:0; list-style:none; color:var(--muted); font-size:13px; }}
  .scope strong {{ color:var(--fg); font-variant-numeric:tabular-nums; }}
  #printCount {{ display:none; }}
  #filterNote {{ margin:0 0 12px; color:var(--muted); font-size:13px; }}
  .viz-panel {{
    background:var(--surface); border:1px solid var(--border); border-radius:8px;
    padding:16px 20px; margin-bottom:16px;
  }}
  .viz-head {{ display:flex; justify-content:space-between; align-items:baseline; gap:12px; flex-wrap:wrap; margin-bottom:12px; }}
  .viz-title {{ margin:0; font-size:14px; font-weight:650; color:var(--fg); letter-spacing:-0.01em; }}
  .viz-note {{ font-size:12px; color:var(--muted); font-variant-numeric:tabular-nums; }}
  .bar-svg, .lift-svg {{ width:100%; height:auto; display:block; }}
  .svg-track {{ fill:var(--track); }}
  .svg-grid {{ stroke:var(--grid); stroke-width:1; stroke-dasharray:2 2; }}
  .svg-tick {{ fill:var(--subtle); font-size:10px; font-family:ui-monospace,Consolas,monospace; }}
  .svg-lbl {{ fill:var(--muted); font-size:12px; font-weight:500; font-family:ui-monospace,Consolas,monospace; }}
  .svg-lbl.strong {{ fill:var(--fg); font-weight:700; }}
  [data-theme="dark"] .svg-out {{ fill:#e7e5df; }}
  .legend-grid {{
    display:grid; grid-template-columns:repeat(auto-fill, minmax(min(100%, 300px), 1fr));
    gap:8px 20px; margin-top:12px; padding-top:12px; border-top:1px solid var(--border-soft);
  }}
  .leg-item {{ display:flex; align-items:center; gap:8px; font-size:13px; flex-wrap:wrap; }}
  .leg-swatch {{ width:10px; height:10px; border-radius:2px; flex:none; }}
  .leg-name {{ color:var(--muted); flex:1 1 120px; overflow-wrap:anywhere; }}
  .leg-val {{ font-family:ui-monospace,Consolas,monospace; font-variant-numeric:tabular-nums; font-weight:600; color:var(--fg); white-space:nowrap; }}
  .leg-val em {{ font-style:normal; font-weight:400; color:var(--subtle); }}
  .toolbar {{
    display:flex; gap:8px; flex-wrap:wrap; align-items:center; margin-bottom:12px;
  }}
  .search-wrap {{ position:relative; flex:1; min-width:min(100%,225px); max-width:440px; }}
  .search-wrap svg {{ position:absolute; left:10px; top:50%; transform:translateY(-50%); color:var(--subtle); pointer-events:none; }}
  #search {{
    width:100%; padding:8px 12px 8px 32px; border-radius:6px;
    border:1px solid var(--border); background:var(--surface); color:var(--fg); font-size:13px;
  }}
  #search::placeholder {{ color:var(--subtle); }}
  .chip {{
    background:var(--surface); color:var(--muted); border:1px solid var(--border);
    border-radius:6px; padding:6px 11px; font-size:12px; font-weight:500; cursor:pointer;
  }}
  .chip:hover {{ color:var(--fg); border-color:var(--subtle); }}
  .chip[aria-pressed=true] {{ background:var(--rail); color:var(--rail-fg); border-color:var(--rail); }}
  [data-theme="dark"] .chip[aria-pressed=true] {{ background:var(--accent); color:#0b111b; border-color:var(--accent); }}
  .btn {{
    display:inline-flex; align-items:center; gap:6px; background:var(--surface); color:var(--fg);
    border:1px solid var(--border); border-radius:6px; padding:6px 12px; font-size:12px; font-weight:600;
    cursor:pointer; margin-left:auto;
  }}
  .btn:hover {{ background:var(--surface-2); border-color:var(--subtle); }}
  .count-note {{ font-size:12px; color:var(--subtle); font-variant-numeric:tabular-nums; margin-left:4px; }}
  .wrap {{
    overflow-x:auto; background:var(--surface); border:1px solid var(--border); border-radius:8px;
  }}
  table {{ width:100%; border-collapse:collapse; font-size:12.5px; table-layout:auto; }}
  th, td {{ text-align:left; padding:9px 12px; border-bottom:1px solid var(--border-soft); vertical-align:top; }}
  table.table-dense th, table.table-dense td {{ padding:8px 8px; }}
  th {{
    background:var(--surface-2); color:var(--muted); font-weight:600; font-size:11.5px;
    position:sticky; top:0; cursor:pointer; user-select:none; white-space:nowrap;
    border-bottom:1px solid var(--border);
  }}
  th, table.table-dense th {{ padding:0; }}
  th button {{ text-align:left; width:100%; background:transparent; border:0; padding:8px; font:inherit;
    color:inherit; cursor:pointer; }}
  th button:hover {{ color:var(--fg); text-decoration:underline; }}
  th button:focus-visible {{ outline-offset:-3px; }}
  .sort-ind {{ margin-left:4px; font-size:10px; }}
  td {{ font-family:"Cascadia Code",Consolas,ui-monospace,monospace; font-size:13px; line-height:1.45; }}
  table.table-dense td {{ font-size:12px; line-height:1.4; }}
  td.cell-metric {{ font-family:inherit; font-weight:600; color:var(--fg); font-size:12.5px; white-space:nowrap; }}
  td.cell-num {{ font-variant-numeric:tabular-nums; white-space:nowrap; }}
  td.cell-nowrap {{ white-space:nowrap; }}
  td.cell-badge {{ white-space:nowrap; }}
  td.cell-wrap {{ overflow-wrap:break-word; word-break:normal; max-width:195px; }}
  td.cell-mmu {{ overflow-wrap:break-word; word-break:normal; max-width:215px; }}
  td.cell-proof {{ overflow-wrap:anywhere; word-break:break-word; min-width:200px; }}
  td.asm-orig, td.asm-pat {{ min-width:135px; max-width:185px; }}
  td.cell-na {{ color:var(--subtle); text-align:center; white-space:nowrap; }}
  td.cell-crit-txt {{ color:var(--crit); font-weight:600; }}
  tbody tr:hover {{ background:var(--hover); }}
  tbody tr.sev-crit {{ background:var(--crit-bg); }}
  tbody tr.sev-urgent td:first-child {{ box-shadow:inset 3px 0 0 var(--crit); }}
  tbody tr.sev-backed {{ background:var(--surface); }}
  tbody tr.sev-warn {{ background:var(--warn-bg); }}
  tbody tr.sev-ok {{ background:var(--ok-bg); }}
  .badge {{
    display:inline-block; padding:2px 7px; border-radius:4px; font-size:10.5px; font-weight:600;
    border:1px solid transparent; white-space:nowrap;
  }}
  .badge-crit {{ color:var(--crit); background:var(--crit-bg); border-color:var(--crit-bd); }}
  .badge-backed {{ color:var(--muted); background:var(--surface-2); border-color:var(--border); }}
  .badge-warn {{ color:var(--warn); background:var(--warn-bg); border-color:var(--warn-bd); }}
  .badge-meta {{ color:#1e4b8f; background:#eef3fa; border-color:#c7d7ee; }}
  [data-theme="dark"] .badge-meta {{ color:#93c5fd; background:rgba(96,165,250,0.12); border-color:rgba(96,165,250,0.32); }}
  .badge-info {{ color:var(--muted); background:var(--surface-2); border-color:var(--border); }}
  td.asm-orig code {{
    display:block; color:var(--orig-fg); background:var(--orig-bg);
    padding:3px 6px; border-radius:4px; font-family:inherit; white-space:pre-wrap; overflow-wrap:anywhere;
  }}
  td.asm-pat code {{
    display:block; color:var(--pat-fg); background:var(--pat-bg);
    padding:3px 6px; border-radius:4px; font-family:inherit; font-weight:600; white-space:pre-wrap; overflow-wrap:anywhere;
  }}
  .empty-cell {{ text-align:center; padding:28px 16px; color:var(--muted); font-family:inherit; }}
  footer {{
    margin-top:16px; padding-top:12px; border-top:1px solid var(--border-soft);
    display:flex; justify-content:space-between; flex-wrap:wrap; gap:8px;
    color:var(--subtle); font-size:12px;
  }}
  @media (max-width:640px) {{
    main, .topbar, .viz-panel {{ padding:12px; }}
    .brand {{ gap:4px; }}
    .search-wrap {{ flex-basis:100%; max-width:none; }}
    .toolbar {{ gap:6px; }}
    .tel-cell {{ padding:10px 12px; }}
    .tel-v {{ font-size:17px; }}
    .wrap {{ overscroll-behavior-inline:contain; }}
    .bar-svg .svg-tick {{ display:none; }}
    .lift-svg {{ display:none; }}
  }}
  @media (prefers-reduced-motion:reduce) {{
    * {{ scroll-behavior:auto; }}
  }}
  @media print {{
    @page {{ size:A4 portrait; margin:20mm 16mm 20mm 30mm; }}
    body, body * {{
      font-family:"Times New Roman",serif !important;
      color:#000 !important; background:transparent !important;
      box-shadow:none !important; border-radius:0 !important;
    }}
    .topbar {{ padding:0 0 5pt; border-bottom:1pt solid black; }}
    .brand h1 {{ font-size:14pt; }}
    .rail-actions, .toolbar, .sort-ind, .bar-svg, .leg-dot, .lift-svg, #filterNote {{ display:none !important; }}
    main {{ padding:6pt 0; max-width:none; }}
    .telemetry {{ border:none; break-inside:avoid; margin:0 0 6pt; padding:0; }}
    .telemetry {{ display:grid; grid-template-columns:0.6fr 1.2fr 1.3fr 1.8fr; }}
    .tel-cell {{ min-width:0; padding:3pt; border:0; }}
    .tel-v, .tel-v.tel-mono {{ font-size:10pt; overflow-wrap:anywhere; }}
    .scope, .scope ul {{ font-size:10pt; line-height:1.2; break-inside:avoid; }}
    .scope {{ margin-bottom:6pt; }}
    #printCount:not(:empty) {{ display:block; font-size:10pt; margin:0 0 6pt; }}
    .viz-panel {{ display:none; }}
    .wrap {{ overflow:visible; border:none; }}
    table {{ table-layout:fixed; width:100%; }}
    th, td, th button, td code, .badge {{
      white-space:normal !important; overflow-wrap:anywhere !important;
      font-size:9.5pt !important; min-width:0 !important; max-width:none !important;
      line-height:1.14 !important; padding:1.5pt !important;
    }}
    th, td {{ border-bottom:.5pt solid #777; }}
    th {{ position:static; }}
    tr {{ break-inside:avoid; }}
    table:not(.table-dense) th:nth-child(1) {{ width:32%; }}
    table:not(.table-dense) th:nth-child(2) {{ width:30%; }}
    .table-dense, .table-dense tbody {{ display:block; }}
    .table-dense thead {{ display:none; }}
    .table-dense tr[data-sev] {{
      display:grid; grid-template-columns:0.76fr 1.24fr 1.27fr 0.73fr;
      gap:2.5pt 6pt; border-top:.65pt solid black; padding:5pt 0;
    }}
    .table-dense tr[data-sev] td, .table-dense .badge, .table-dense td code {{
      display:block; text-align:left; border:0; padding:0 !important; font-size:9.5pt !important;
    }}
    .table-dense td code, .table-dense .badge {{ font-weight:normal !important; }}
    .table-dense td::before {{
      content:attr(data-field); display:block; font-size:9pt; font-weight:bold;
    }}
    .table-dense :is([data-field="ReferenceDisasm"],[data-field="ProcessDisasm"],
      [data-field="ProcessBytes"],[data-field="ReferencePreview"]) {{ grid-column:span 2; }}
    .table-dense :is([data-field="HookTarget"],[data-field="OwnershipEvidence"],
      [data-field="Proof"]) {{ grid-column:1 / -1; }}
    footer {{ font-size:9pt; margin-top:5pt; }}
  }}
</style>
</head>
<body>
<header class="topbar">
  <div class="brand">
    <h1>MemTruth | {title}</h1>
    <span class="meta">Generated {html.escape(now_utc)}</span>
  </div>
  <div class="rail-actions">
    <button type="button" class="rail-btn" id="themeBtn" onclick="toggleTheme()" title="Switch report theme">
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41"/></svg>
      <span id="themeLbl">Dark Lab</span>
    </button>
    <button type="button" class="rail-btn" onclick="window.print()" title="Print or save PDF dossier">
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="6 9 6 2 18 2 18 9"/><path d="M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2"/><rect x="6" y="14" width="12" height="8"/></svg>
      Print / PDF
    </button>
  </div>
</header>
<main>
  <section class="telemetry" aria-label="Summary metrics">
    <div class="tel-cell"><span class="tel-k">Records</span><span class="tel-v">{total_rows}</span></div>
    {tel_extra}
  </section>
  {scope_note}
  {pte_chart}
  <div class="toolbar" role="region" aria-label="Table filters" {'style="display:none"' if not total_rows else ''}>
    <label for="search">Search</label>
    <div class="search-wrap">
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
      <input id="search" name="search" type="search" autocomplete="off" spellcheck="false"
             placeholder="Search rows (/)" aria-keyshortcuts="/" aria-controls="grid" oninput="applyFilters()"/>
    </div>
    {filter_chips}
    <span class="count-note" id="visCount" role="status">{total_rows} / {total_rows} shown</span>
    <button type="button" id="export" class="btn" title="Export visible rows" aria-describedby="filterNote" onclick="exportCSV()">
      <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
      Export CSV
    </button>
  </div>
  <p id="filterNote" hidden>Hidden rows remain in this HTML file. CSV includes visible rows only. Print retains the full report totals.</p>
  <div id="printCount"></div>
  <div class="wrap" role="region" tabindex="0" aria-label="Scrollable results" {'' if total_rows else 'hidden'}>
    <table id="grid" aria-label="{title}"{table_cls}>
      <thead><tr>{thead}</tr></thead>
      <tbody>{rows_html}{empty_msg}</tbody>
    </table>
  </div>
  <footer>
    <span>MemTruth v{html.escape(__version__)} by Vu Bao Tri Lam, InfosecPTIT</span>
    {'<span>Table filters apply to print and CSV. Totals include all report rows.</span>' if total_rows else ''}
  </footer>
</main>
<script>
let curSev = 'all';
function toggleTheme() {{
  const root = document.documentElement;
  const next = root.getAttribute('data-theme') === 'dark' ? 'paper' : 'dark';
  root.setAttribute('data-theme', next);
  document.getElementById('themeLbl').textContent = next === 'dark' ? 'Paper Mode' : 'Dark Lab';
}}
function setSev(el) {{
  curSev = el?.dataset.filter || 'all';
  document.querySelectorAll('.chip').forEach(c => c.setAttribute('aria-pressed', c === el));
  applyFilters();
}}
function applyFilters() {{
  const q = document.getElementById('search').value.trim().toLowerCase();
  const rows = document.querySelectorAll('#grid tr[data-sev]');
  let vis = 0;
  for (const tr of rows) {{
    const okSev = (curSev === 'all') || (tr.dataset.sev === curSev);
    const okTxt = !q || Array.from(tr.cells).some(cell => cell.textContent.toLowerCase().includes(q));
    const show = okSev && okTxt;
    tr.style.display = show ? '' : 'none';
    if (show) vis++;
  }}
  const er = document.getElementById('empty-row');
  if (er) er.style.display = vis === 0 ? '' : 'none';
  document.getElementById('visCount').textContent = vis + ' / ' + rows.length + ' shown';
  document.getElementById('filterNote').hidden = vis === rows.length;
  document.getElementById('printCount').textContent = vis < rows.length
    ? 'Table filters show ' + vis + ' of ' + rows.length + ' report rows.' : '';
  document.getElementById('export').disabled = !vis;
}}
let sortDir = 1, lastCol = -1;
function sortCol(idx) {{
  const tb = document.querySelector('#grid tbody');
  const er = document.getElementById('empty-row');
  const rows = Array.from(tb.querySelectorAll('tr')).filter(r => r.id !== 'empty-row');
  sortDir = (lastCol === idx) ? -sortDir : 1;
  lastCol = idx;
  const order = new Intl.Collator('en', {{numeric:true}});
  rows.sort((a,b) => {{
    const x = a.cells[idx].textContent, y = b.cells[idx].textContent;
    if (/^0x[0-9a-f]+$/i.test(x) && /^0x[0-9a-f]+$/i.test(y)) {{
      return Number(BigInt(x) - BigInt(y)) * sortDir;
    }}
    return order.compare(x, y) * sortDir;
  }});
  rows.forEach(r => tb.appendChild(r));
  if (er) tb.appendChild(er);
  document.querySelectorAll('#grid th').forEach((th, i) => {{
    if (i === idx) th.setAttribute('aria-sort', sortDir > 0 ? 'ascending' : 'descending');
    else th.removeAttribute('aria-sort');
    th.querySelector('.sort-ind').textContent = i === idx ? (sortDir > 0 ? '▲' : '▼') : '';
  }});
}}
function exportCSV() {{
  const header = Array.from(document.querySelectorAll('#grid th button span:first-child'), el => el.textContent);
  const data = Array.from(document.querySelectorAll('#grid tr[data-sev]'))
    .filter(row => row.style.display !== 'none')
    .map(row => Array.from(row.cells, cell => cell.classList.contains('cell-na') ? '' : cell.textContent));
  const csv = [header, ...data].map(row => row.map(value => '"' + value.replaceAll('"','""') + '"').join(',')).join('\\r\\n');
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([csv], {{type:'text/csv;charset=utf-8'}}));
  a.download = 'memtruth_report.csv';
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}}
document.addEventListener('keydown', e => {{
  const inp = document.getElementById('search');
  if (e.ctrlKey || e.altKey || e.metaKey || e.isComposing) return;
  if (e.key === '/' && document.activeElement !== inp) {{ e.preventDefault(); inp.focus(); }}
  if (e.key === 'Escape') {{
    inp.value = '';
    setSev(document.querySelector('.chip[data-filter="all"]'));
  }}
}});
</script>
</body>
</html>
"""
        outfd.write(doc)
