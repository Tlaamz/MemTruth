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
                # keep numeric labels outside the chart so they stay legible at any width
                bars = []
                for label, value, style in (("Volatility", stock_pct, "baseline"),
                                             ("With MemTruth", unblind_pct, "enhanced")):
                    bars.append(
                        f'<div class="comparison {style}"><span>{label}</span>'
                        '<svg width="100%" height="14" aria-hidden="true">'
                        '<rect width="100%" height="14" class="svg-track"/>'
                        f'<rect width="{value:.2f}%" height="14" class="measurement"/></svg>'
                        f'<strong>{value:.2f}%</strong></div>'
                    )
                return (
                    '<section class="viz-panel" aria-label="Estimated page coverage">'
                    '<div class="viz-head"><h2 class="viz-title">Estimated readable pages</h2>'
                    f'<span class="viz-note">{unblind_pct - stock_pct:+.2f} percentage points</span></div>'
                    f'{"".join(bars)}</section>'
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
        report_time = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)

        total_rows = len(result)
        interpretation = self._interpret(result)
        report_mode = interpretation.get("report", "generic") if interpretation else "generic"
        scope_note = self._scope_note(interpretation)
        if report_mode == "observability" and interpretation["status"] == "sample_heuristic":
            scope_note = (
                '<p class="scope">Only eligible mappings enter the consistency check. '
                'The grades in the table are heuristic estimates for this sample.</p>'
            )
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

        # an empty grid still identifies the report, but supplies no values for its summary
        fields = set(cols) if result else {column.name for column in getattr(self._grid, "columns", ())}
        if "ProcessPFN" in fields or "Category" in fields:
            report_mode = "smear"
        elif not result and {"Metric", "Value", "Evidence / Detail"} <= fields:
            report_mode = "observability"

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
            title = "Executable page coverage"
            metrics = {str(r["Metric"]): r.get("Value") for r in result if "Metric" in r}
            # group whole counts in the summary only, preserving table cells for export
            def CountLabel(metric):
                value = metrics.get(metric)
                if value in (None, ""):
                    return "N/A"
                return re.sub(r"(?<![\d.,])\d{4,18}(?![\d.,])", lambda m: f"{int(m[0]):,}", str(value))

            summary = [
                ("Pages sampled", CountLabel("Sampled virtual pages"), ""),
                ("Mappings checked", CountLabel("MMU assessment coverage"), ""),
                ("Conflicts among checked mappings", CountLabel("MMU conflicts / assessed"), ""),
            ]
            filters = [("warn", "Flagged rows"), ("ok", "Consistent rows")]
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

        if not result and report_mode in ("observability", "smear"):
            summary = []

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
            f'<tr id="empty-row" style="display:none"><td colspan="{max(1, len(cols))}" class="empty-cell">'
            "No rows match these filters. Select All and clear the search, or press Escape."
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
<title>{title} · MemTruth</title>
<style>
  :root, [data-theme="paper"] {{
    --bg:#fff; --surface:#fff; --surface-2:#eef2f1;
    color-scheme:light;
    --fg:#192829; --muted:#485b61; --subtle:#516268; --border:#c6d0d0; --border-soft:#dfe6e6;
    --accent:#1d4ed8; --crit:#b42318; --crit-bg:rgba(180,35,24,0.075); --crit-bd:rgba(180,35,24,0.28);
    --warn:#804307; --warn-bg:rgba(161,92,7,0.08); --warn-bd:rgba(161,92,7,0.30);
    --ok:#0f6f5c; --ok-bg:rgba(15,111,92,0.08); --ok-bd:rgba(15,111,92,0.28);
    --orig-fg:#0f5132; --orig-bg:rgba(15,111,92,0.08); --pat-fg:#991b1b; --pat-bg:rgba(180,35,24,0.09);
    --track:#e8eeee; --grid:#ccd6da; --hover:#f3f7f6; --sel-bg:#19505a; --sel-fg:#ffffff;
  }}
  [data-theme="dark"] {{
    --bg:#151e21; --surface:#151e21; --surface-2:#233034;
    color-scheme:dark;
    --fg:#e7e5df; --muted:#b7c3cf; --subtle:#a8b6c8; --border:#2a3444; --border-soft:#222b38;
    --accent:#60a5fa; --crit:#ffaaa7; --crit-bg:rgba(248,113,113,0.11); --crit-bd:rgba(248,113,113,0.34);
    --warn:#fbbf24; --warn-bg:rgba(251,191,36,0.10); --warn-bd:rgba(251,191,36,0.32);
    --ok:#34d399; --ok-bg:rgba(52,211,153,0.10); --ok-bd:rgba(52,211,153,0.30);
    --orig-fg:#6ee7b7; --orig-bg:rgba(52,211,153,0.10); --pat-fg:#fca5a5; --pat-bg:rgba(248,113,113,0.13);
    --track:#242e3d; --grid:#2e394a; --hover:#1f2836; --sel-bg:#1d4ed8; --sel-fg:#ffffff;
  }}
  * {{ box-sizing:border-box; }}
  [hidden] {{ display:none !important; }}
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
  .topbar, main {{
    width:min(92%, 1460px); margin-inline:auto;
  }}
  .topbar {{
    display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center;
    gap:8px 20px; padding:28px 0 14px; border-bottom:2px solid var(--fg);
  }}
  h1 {{ margin:0; font:600 clamp(26px,3vw,36px)/1.18 Georgia,"Times New Roman",serif; }}
  .rail-actions {{ display:flex; flex-wrap:wrap; gap:6px; }}
  button, #search {{ min-height:44px; font:inherit; }}
  button:enabled:active {{ text-decoration:underline; }}
  button:disabled {{ opacity:0.65; cursor:default; }}
  .rail-btn, .btn, .chip {{
    display:inline-flex; justify-content:center; align-items:center; gap:7px;
    padding:6px 12px; font-size:13px; font-weight:500; cursor:pointer;
    background:transparent; color:var(--fg); border:1px solid transparent; border-radius:3px;
  }}
  .rail-btn:hover, .btn:hover, .chip:hover {{ background:var(--surface-2); }}
  :focus-visible {{ outline:2px solid var(--accent); outline-offset:2px; }}
  main {{ padding-bottom:28px; }}
  .telemetry {{
    display:flex; flex-wrap:wrap; gap:14px 6%; margin:20px 0;
    font-variant-numeric:tabular-nums;
  }}
  .tel-cell {{ min-width:0; display:grid; gap:2px; overflow-wrap:anywhere; }}
  .tel-k {{ font-size:13px; color:var(--muted); }}
  .tel-v {{ font-size:21px; line-height:1.35; font-weight:600; }}
  .tel-v.warn {{ color:var(--warn); }}
  .scope {{ margin:0 0 20px; line-height:1.55; overflow-wrap:anywhere; color:var(--muted); }}
  .scope p {{ margin:0; }}
  .scope ul {{ display:flex; flex-wrap:wrap; gap:4px 18px; margin:8px 0 0;
    padding:0; list-style:none; font-size:13px; }}
  .scope strong {{ color:var(--fg); font-variant-numeric:tabular-nums; }}
  #printCount {{ display:none; }}
  #filterNote {{ margin:0 0 12px; color:var(--muted); font-size:13px; }}
  .viz-panel {{ padding:17px 0 21px; border-block:1px solid var(--border); margin-bottom:20px; }}
  .viz-head {{ display:flex; justify-content:space-between; align-items:baseline; gap:4px 16px; flex-wrap:wrap; margin-bottom:14px; }}
  .viz-title {{ margin:0; font-size:16px; font-weight:600; }}
  .viz-note {{ color:var(--muted); font-size:14px; font-variant-numeric:tabular-nums; }}
  .comparison {{ display:grid; align-items:center; grid-template-columns:126px minmax(0,1fr) 72px; gap:14px; }}
  .comparison + .comparison {{ margin-top:10px; }}
  .comparison strong {{ text-align:right; font-size:16px; font-variant-numeric:tabular-nums; }}
  .baseline {{ color:var(--muted); }}
  .enhanced {{ color:var(--ok); font-weight:600; }}
  .measurement {{ fill:currentColor; }}
  .bar-svg {{ width:100%; height:auto; display:block; }}
  .svg-track {{ fill:var(--track); }}
  .svg-grid {{ stroke:var(--grid); stroke-width:1; stroke-dasharray:2 2; }}
  .svg-tick {{ fill:var(--subtle); font-size:10px; font-family:Consolas,monospace; }}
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
  .search-wrap {{ position:relative; flex:1; min-width:min(100%,210px); max-width:335px; }}
  .search-wrap svg {{ position:absolute; left:10px; top:50%; transform:translateY(-50%); color:var(--subtle); pointer-events:none; }}
  #search {{
    width:100%; padding:8px 12px 8px 33px; border-radius:3px;
    border:1px solid var(--subtle); background:var(--surface); color:var(--fg); font-size:14px;
  }}
  #search::placeholder {{ color:var(--subtle); }}
  .chip[aria-pressed=true] {{ background:var(--surface-2); box-shadow:inset 0 -2px var(--ok); color:var(--ok); }}
  .btn {{ margin-left:auto; border-color:var(--border); }}
  .count-note {{ font-size:13px; color:var(--subtle); font-variant-numeric:tabular-nums; margin-left:4px; }}
  .wrap {{ overflow-x:auto; background:var(--surface); border-block:1px solid var(--border); }}
  table {{ width:100%; border-collapse:collapse; font-size:12.5px; table-layout:auto; }}
  th, td {{ text-align:left; padding:9px 12px; border-bottom:1px solid var(--border-soft); vertical-align:top; }}
  table.table-dense th, table.table-dense td {{ padding:8px 8px; }}
  th {{
    background:var(--surface-2); color:var(--fg); font-weight:600; font-size:13px;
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
  td.cell-metric {{ font-family:inherit; font-weight:600; font-size:14px; min-width:175px; }}
  table:not(.table-dense) td {{ font-family:inherit; font-size:14px; font-variant-numeric:tabular-nums; }}
  table:not(.table-dense) td:nth-child(2) {{ overflow-wrap:anywhere; min-width:252px; }}
  .search-label {{ position:absolute; width:1px; height:1px; overflow:hidden; clip-path:inset(50%); }}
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
  @media screen and (max-width:760px) {{
    .topbar {{ padding:18px 0 6px; }}
    .rail-actions {{ margin-left:-12px; }}
    .search-wrap {{ flex-basis:100%; max-width:none; }}
    .toolbar {{ gap:4px; }}
    .telemetry {{ display:grid; gap:9px; margin:14px 0; }}
    .tel-cell {{ display:flex; justify-content:space-between; align-items:baseline; gap:12px; }}
    .tel-v {{ font-size:15px; text-align:right; }}
    .comparison {{ grid-template-columns:minmax(0,1fr) auto; gap:5px; }}
    .comparison svg {{ grid-row:2; grid-column:1 / -1; }}
    .chip {{ padding:5px 8px; }}
    .wrap {{ overscroll-behavior-inline:contain; }}
    .bar-svg .svg-tick {{ display:none; }}
    .table-dense, .table-dense :is(thead,tbody) {{ display:block; width:100%; }}
    .table-dense thead tr {{ display:flex; overflow-x:auto; background:var(--surface-2); }}
    .table-dense thead tr::before {{ content:"Sort by"; flex:none; padding:13px 8px; color:var(--muted); }}
    .table-dense th {{ position:static; border:0; }}
    .table-dense tr[data-sev] {{ display:block; border-bottom:1px solid var(--border); padding:8px 0; }}
    table.table-dense tr[data-sev] td {{
      display:grid; grid-template-columns:minmax(0,2fr) minmax(0,3fr); gap:10px;
      min-width:0; max-width:none; padding:5px 8px; border:0; text-align:left;
      white-space:normal; overflow-wrap:anywhere;
    }}
    .table-dense .badge {{ white-space:normal; justify-self:start; min-width:0; }}
    .table-dense td[data-field]::before {{
      content:attr(data-field); color:var(--muted); font:600 12px/1.45 "Segoe UI",sans-serif;
    }}
    table:not(.table-dense) thead tr {{ display:flex; flex-wrap:wrap; background:var(--surface-2); }}
    table:not(.table-dense) th {{ position:static; border:0; }}
    table:not(.table-dense), table:not(.table-dense) :is(thead,tbody) {{ display:block; }}
    table:not(.table-dense) tr[data-sev] {{ display:flex; flex-wrap:wrap; gap:5px 14px;
      border-bottom:1px solid var(--border); padding:10px 6px; }}
    table:not(.table-dense) td, table:not(.table-dense) td:nth-child(2) {{ white-space:normal; min-width:0; border:0; padding:0;
      max-width:100%; overflow-wrap:anywhere; }}
    table:not(.table-dense) td.cell-proof {{ flex-basis:100%; color:var(--muted); }}
    table:not(.table-dense) .empty-cell {{ padding:16px; }}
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
    h1 {{ font-size:17pt; }}
    main, .topbar {{ width:100%; }}
    .rail-actions, .toolbar, .sort-ind, #filterNote {{ display:none !important; }}
    main {{ padding:6pt 0; max-width:none; }}
    .telemetry {{ border:none; break-inside:avoid; margin:0 0 6pt; padding:0; }}
    .telemetry {{ display:grid; grid-template-columns:repeat(3,1fr); gap:8pt; }}
    .tel-cell {{ min-width:0; padding:3pt; border:0; }}
    .tel-v, .tel-k {{ font-size:10pt; overflow-wrap:anywhere; }}
    .scope, .scope ul {{ font-size:10pt; line-height:1.2; break-inside:avoid; }}
    .scope {{ margin-bottom:6pt; }}
    #printCount:not(:empty) {{ display:block; font-size:10pt; margin:0 0 6pt; }}
    .viz-panel {{ display:none; }}
    .wrap {{ overflow:visible; border:none; break-after:avoid; }}
    th button {{ min-height:0; }}
    table {{ table-layout:fixed; width:100%; }}
    th, td, th button, td code, .badge {{
      white-space:normal !important; overflow-wrap:anywhere !important;
      font-size:9.5pt !important; min-width:0 !important; max-width:none !important;
      line-height:1.14 !important; padding:1pt 1.5pt !important;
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
    footer {{ font-size:9pt; margin-top:5pt; padding-top:3pt; break-before:avoid; break-inside:avoid; }}
  }}
</style>
</head>
<body>
<header class="topbar">
  <h1>{title}</h1>
  <div class="rail-actions">
    <button type="button" class="rail-btn" id="themeBtn" onclick="toggleTheme()" title="Switch report theme">
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41"/></svg>
      <span id="themeLbl">Dark mode</span>
    </button>
    <button type="button" class="rail-btn" onclick="window.print()" title="Print or save as PDF">
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="6 9 6 2 18 2 18 9"/><path d="M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2"/><rect x="6" y="14" width="12" height="8"/></svg>
      Print
    </button>
  </div>
</header>
<main>
  <section class="telemetry" aria-label="Summary" {'' if summary else 'hidden'}>{tel_extra}</section>
  {scope_note}
  {pte_chart}
  <div class="toolbar" role="region" aria-label="Table filters" {'style="display:none"' if not total_rows else ''}>
    <label for="search" class="search-label">Search report rows</label>
    <div class="search-wrap">
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
      <input id="search" name="search" type="search" autocomplete="off" spellcheck="false"
             placeholder="Search this table" aria-keyshortcuts="/" aria-controls="grid" oninput="applyFilters()"/>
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
    <span>Report time <time datetime="{report_time.isoformat()}">{report_time:%Y-%m-%d %H:%M:%S UTC}</time></span>
  </footer>
</main>
<script>
let curSev = 'all';
function toggleTheme() {{
  const root = document.documentElement;
  const next = root.getAttribute('data-theme') === 'dark' ? 'paper' : 'dark';
  root.setAttribute('data-theme', next);
  document.getElementById('themeLbl').textContent = next === 'dark' ? 'Light mode' : 'Dark mode';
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
