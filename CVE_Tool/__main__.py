"""Command-line interface entry point for CVE Sentinel.

Supports both:
- `cve-sentinel assess <cve_url> <repo_url> --format json|html|md|all --output-dir ./reports`
- `python -m CVE_Tool <cve_url> <repo_url> [--out ...] [--debug]`
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
import traceback

from CVE_Tool.models import (
    InvalidAdvisoryUrl,
    InvalidRepoUrl,
    RateLimited,
    RepoNotFound,
    ServiceUnavailable,
)
from CVE_Tool.pipeline import assess
from CVE_Tool.report_generator import default_report_stem
from CVE_Tool.reporting import (
    build_canonical_report,
    render_canonical_html,
    render_canonical_json,
    render_markdown,
)


def _run_legacy(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m CVE_Tool",
        description="Assess whether a public CVE or GitHub Advisory is relevant to a public GitHub repository.",
    )
    parser.add_argument("advisory_url", help="Public NVD CVE URL or GitHub Advisory URL")
    parser.add_argument("repo_url", help="Public GitHub repository URL")
    parser.add_argument(
        "--out",
        default="sample outputs",
        help="Output folder for JSON and HTML reports (default: sample outputs)",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Print traceback details on unexpected internal errors",
    )
    args = parser.parse_args(argv)

    try:
        out_dir = Path(args.out)
        result = assess(args.advisory_url, args.repo_url, out_dir=out_dir)
    except InvalidAdvisoryUrl as exc:
        print(f"Error (advisory URL): {exc}", file=sys.stderr)
        return 2
    except (InvalidRepoUrl, RepoNotFound) as exc:
        print(f"Error (repository): {exc}", file=sys.stderr)
        return 3
    except (RateLimited, ServiceUnavailable) as exc:
        print(f"Error (service unavailable): {exc}", file=sys.stderr)
        return 4
    except Exception as exc:
        print(f"Unexpected internal error: {exc}", file=sys.stderr)
        if args.debug:
            traceback.print_exc()
        return 1

    _print_console_summary(result, out_dir, default_report_stem(result))
    return 0


def _run_assess_subcommand(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="cve-sentinel assess",
        description="Assess whether a public CVE/advisory is relevant to a public GitHub repository.",
    )
    parser.add_argument("advisory_url", help="Public NVD CVE URL or GitHub Advisory URL")
    parser.add_argument("repo_url", help="Public GitHub repository URL")
    parser.add_argument(
        "--format",
        choices=["json", "html", "md", "all"],
        default="all",
        help="Output report format (default: all)",
    )
    parser.add_argument(
        "--output-dir",
        default="./reports",
        help="Output directory for generated reports (default: ./reports)",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Print traceback details on unexpected internal errors",
    )
    args = parser.parse_args(argv)

    try:
        result = assess(args.advisory_url, args.repo_url, out_dir=None)
    except (InvalidAdvisoryUrl, InvalidRepoUrl) as exc:
        print(f"Validation error: {exc}", file=sys.stderr)
        return 2
    except (RepoNotFound, RateLimited, ServiceUnavailable) as exc:
        print(f"Network/API error: {exc}", file=sys.stderr)
        return 3
    except Exception as exc:
        print(f"Unexpected internal error: {exc}", file=sys.stderr)
        if args.debug:
            traceback.print_exc()
        return 1

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = default_report_stem(result)
    canonical = build_canonical_report(result)

    written: list[Path] = []
    if args.format in {"json", "all"}:
        p = out_dir / f"{stem}.json"
        p.write_text(render_canonical_json(canonical), encoding="utf-8")
        written.append(p)
    if args.format in {"html", "all"}:
        p = out_dir / f"{stem}.html"
        p.write_text(render_canonical_html(canonical), encoding="utf-8")
        written.append(p)
    if args.format in {"md", "all"}:
        p = out_dir / f"{stem}.md"
        p.write_text(render_markdown(canonical), encoding="utf-8")
        written.append(p)

    _print_console_summary(result, out_dir, stem, written=written)
    return 0


def _print_console_summary(result, out_dir: Path, stem: str, written: list[Path] | None = None) -> None:
    adv_id = result.advisory.cve_id or result.advisory.ghsa_id or result.input.get("advisory_id", "")
    eco = result.advisory.ecosystem or "Unknown"
    pkg = result.advisory.package_name or "Unmapped"
    ranges = ", ".join(r.raw_range for r in result.advisory.affected_ranges if r.raw_range) or "unspecified"
    fixed = ", ".join(result.advisory.fixed_versions) if result.advisory.fixed_versions else "none"
    sha_short = (result.repository.get("commit_sha") or "")[:7]

    print(f"Advisory   : {adv_id} ({eco} / {pkg}, affected {ranges}, fixed {fixed})")
    print(
        f"Repository : {result.repository['owner']}/{result.repository['repo']} @ {sha_short} "
        f"- {result.repository['modules_scanned']} module(s) scanned"
    )
    print(f"Outcome    : {result.summary.outcome}   (Confidence: {result.summary.confidence})")
    print(f"Reason     : {result.summary.principal_reason}")
    if written:
        print(f"Reports    : {', '.join(str(p) for p in written)}")
    else:
        print(f"Reports    : {out_dir / (stem + '.json')}, .html")


def main(argv: list[str] | None = None) -> int:
    """Run CLI assessment and return the documented exit code."""
    args_list = list(sys.argv[1:] if argv is None else argv)
    if args_list and args_list[0] == "assess":
        return _run_assess_subcommand(args_list[1:])
    return _run_legacy(args_list)


if __name__ == "__main__":
    raise SystemExit(main())
