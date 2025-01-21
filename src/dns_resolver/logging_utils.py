"""Logging and tracing utilities for DNS resolver."""

import logging
import sys
from typing import TextIO

from .models import ResolutionResult, TraceHop, DNSSECStatus


def setup_logger(
    name: str = "dns_resolver",
    level: int = logging.INFO,
    stream: TextIO = sys.stderr
) -> logging.Logger:
    """Set up a logger with consistent formatting."""
    logger = logging.getLogger(name)
    logger.setLevel(level)

    if not logger.handlers:
        handler = logging.StreamHandler(stream)
        handler.setLevel(level)
        formatter = logging.Formatter(
            "%(asctime)s - %(name)s - %(levelname)s - %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S"
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)

    return logger


def format_trace(result: ResolutionResult) -> str:
    """Format resolution trace for display."""
    lines = [
        f"\n{'='*60}",
        f"Resolution Trace for: {result.query.domain} ({result.query.rdtype.name})",
        f"{'='*60}",
    ]

    for i, hop in enumerate(result.trace, 1):
        lines.append(f"\nHop {i}: {hop.zone}")
        lines.append(str(hop))

        if hop.answers:
            lines.append("  Answers:")
            for ans in hop.answers[:5]:
                lines.append(f"    {ans}")
            if len(hop.answers) > 5:
                lines.append(f"    ... and {len(hop.answers) - 5} more")

        if hop.authority:
            lines.append("  Authority:")
            for auth in hop.authority[:3]:
                lines.append(f"    {auth}")
            if len(hop.authority) > 3:
                lines.append(f"    ... and {len(hop.authority) - 3} more")

    lines.append(f"\n{'='*60}")
    lines.append(f"Total time: {result.total_time_ms:.1f}ms")
    lines.append(f"DNSSEC status: {result.dnssec_status.value}")
    lines.append(f"{'='*60}\n")

    return "\n".join(lines)


def format_answer(result: ResolutionResult, verbose: bool = False) -> str:
    """Format resolution answer for display."""
    if result.error:
        return f"Error: {result.error}"

    if not result.success:
        return f"No answer found for {result.query.domain}"

    lines = []

    if verbose:
        lines.append(f";; Query: {result.query.domain} {result.query.rdtype.name}")
        lines.append(f";; DNSSEC: {result.dnssec_status.value}")
        lines.append(f";; Time: {result.total_time_ms:.1f}ms")
        lines.append("")
        lines.append(";; ANSWER SECTION:")

    for answer in result.get_answer_strings():
        lines.append(answer)

    return "\n".join(lines)


def format_dnssec_status(status: DNSSECStatus) -> str:
    """Format DNSSEC status with description."""
    descriptions = {
        DNSSECStatus.SECURE: "Validated with DNSSEC",
        DNSSECStatus.INSECURE: "No DNSSEC signatures (unsigned zone)",
        DNSSECStatus.BOGUS: "DNSSEC validation failed",
        DNSSECStatus.INDETERMINATE: "DNSSEC status unknown",
    }
    return f"{status.value}: {descriptions[status]}"


class ResolutionTracer:
    """Helper class to build resolution trace."""

    def __init__(self):
        self.hops: list[TraceHop] = []
        self.logger = setup_logger()

    def add_hop(self, hop: TraceHop) -> None:
        """Add a hop to the trace."""
        self.hops.append(hop)
        self.logger.debug(
            "Hop %d: %s -> %s (%s)",
            len(self.hops),
            hop.server,
            hop.response_type.value,
            hop.zone
        )

    def get_trace(self) -> list[TraceHop]:
        """Get the complete trace."""
        return self.hops.copy()
