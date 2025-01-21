"""Command-line interface for DNS resolver."""

import asyncio
import sys

import click
import dns.rdatatype

from .resolver import Resolver
from .cache import DNSCache
from .dnssec import DNSSECValidator
from .logging_utils import format_answer, format_trace, format_dnssec_status


@click.group()
@click.version_option(version="0.1.0", prog_name="dns-resolve")
def cli():
    """DNS Resolver with DNSSEC validation.

    An iterative DNS resolver that queries from root servers through
    TLD to authoritative servers, with optional DNSSEC validation.
    """
    pass


@cli.command()
@click.argument("domain")
@click.option(
    "-t", "--type",
    "rdtype",
    default="A",
    help="Record type to query (A, AAAA, NS, MX, TXT, CNAME, SOA, etc.)"
)
@click.option(
    "--dnssec/--no-dnssec",
    default=False,
    help="Enable DNSSEC validation"
)
@click.option(
    "--trace/--no-trace",
    default=False,
    help="Show resolution trace (root -> TLD -> auth)"
)
@click.option(
    "-v", "--verbose",
    is_flag=True,
    help="Verbose output"
)
@click.option(
    "--timeout",
    default=5.0,
    type=float,
    help="Query timeout in seconds"
)
@click.option(
    "--json",
    "json_output",
    is_flag=True,
    help="Output results as JSON"
)
def resolve(domain: str, rdtype: str, dnssec: bool, trace: bool,
            verbose: bool, timeout: float, json_output: bool):
    """Resolve a domain name.

    Examples:

        dns-resolve resolve example.com

        dns-resolve resolve example.com -t MX

        dns-resolve resolve example.com --dnssec --trace

        dns-resolve resolve cloudflare.com -t AAAA --dnssec
    """
    asyncio.run(_resolve_async(
        domain, rdtype, dnssec, trace, verbose, timeout, json_output
    ))


async def _resolve_async(
    domain: str,
    rdtype: str,
    dnssec: bool,
    trace: bool,
    verbose: bool,
    timeout: float,
    json_output: bool
):
    """Async implementation of resolve command."""
    cache = DNSCache()
    validator = DNSSECValidator(cache) if dnssec else None
    resolver = Resolver(cache=cache, dnssec_validator=validator)

    try:
        dns_rdtype = dns.rdatatype.from_text(rdtype.upper())
    except dns.rdatatype.UnknownRdatatype:
        click.echo(f"Error: Unknown record type '{rdtype}'", err=True)
        sys.exit(1)

    result = await resolver.resolve(
        domain=domain,
        rdtype=dns_rdtype,
        dnssec=dnssec,
        trace=trace,
        timeout=timeout,
    )

    if json_output:
        _output_json(result)
    else:
        _output_text(result, verbose, trace)


def _output_text(result, verbose: bool, show_trace: bool):
    """Output results as formatted text."""
    if show_trace and result.trace:
        click.echo(format_trace(result))

    if result.error:
        click.echo(f"Error: {result.error}", err=True)
        sys.exit(1)

    click.echo(format_answer(result, verbose))

    if result.query.dnssec:
        click.echo(f"\n;; DNSSEC: {format_dnssec_status(result.dnssec_status)}")

    if verbose:
        click.echo(f"\n;; Query time: {result.total_time_ms:.1f} ms")


def _output_json(result):
    """Output results as JSON."""
    import json

    output = {
        "query": {
            "domain": result.query.domain,
            "type": result.query.rdtype.name,
            "dnssec": result.query.dnssec,
        },
        "answers": result.get_answer_strings(),
        "dnssec_status": result.dnssec_status.value,
        "time_ms": round(result.total_time_ms, 2),
        "success": result.success,
    }

    if result.error:
        output["error"] = result.error

    if result.trace:
        output["trace"] = [
            {
                "server": hop.server,
                "server_name": hop.server_name,
                "zone": hop.zone,
                "type": hop.response_type.value,
                "latency_ms": round(hop.latency_ms, 2),
            }
            for hop in result.trace
        ]

    click.echo(json.dumps(output, indent=2))


@cli.command()
@click.argument("domain")
@click.option(
    "--timeout",
    default=5.0,
    type=float,
    help="Query timeout in seconds"
)
def trace(domain: str, timeout: float):
    """Trace the resolution path for a domain.

    Shows each hop from root servers through TLD to authoritative servers.

    Example:

        dns-resolve trace google.com
    """
    asyncio.run(_trace_async(domain, timeout))


async def _trace_async(domain: str, timeout: float):
    """Async implementation of trace command."""
    cache = DNSCache()
    resolver = Resolver(cache=cache)

    result = await resolver.resolve(
        domain=domain,
        rdtype=dns.rdatatype.A,
        dnssec=False,
        trace=True,
        timeout=timeout,
    )

    click.echo(format_trace(result))

    if result.success:
        click.echo("Final answer:")
        for answer in result.get_answer_strings():
            click.echo(f"  {answer}")


@cli.command()
@click.argument("domain")
@click.option(
    "-t", "--type",
    "rdtype",
    default="A",
    help="Record type to query"
)
@click.option(
    "-v", "--verbose",
    is_flag=True,
    help="Show detailed validation info"
)
def validate(domain: str, rdtype: str, verbose: bool):
    """Validate DNSSEC for a domain.

    Checks the full chain of trust from root to the target domain.

    Example:

        dns-resolve validate cloudflare.com

        dns-resolve validate dnssec-failed.org
    """
    asyncio.run(_validate_async(domain, rdtype, verbose))


async def _validate_async(domain: str, rdtype: str, verbose: bool):
    """Async implementation of validate command."""
    cache = DNSCache()
    validator = DNSSECValidator(cache)
    resolver = Resolver(cache=cache, dnssec_validator=validator)

    try:
        dns_rdtype = dns.rdatatype.from_text(rdtype.upper())
    except dns.rdatatype.UnknownRdatatype:
        click.echo(f"Error: Unknown record type '{rdtype}'", err=True)
        sys.exit(1)

    result = await resolver.resolve(
        domain=domain,
        rdtype=dns_rdtype,
        dnssec=True,
        trace=verbose,
        timeout=10.0,
    )

    if verbose and result.trace:
        click.echo(format_trace(result))

    status_colors = {
        "secure": "green",
        "insecure": "yellow",
        "bogus": "red",
        "indeterminate": "white",
    }

    status = result.dnssec_status.value
    color = status_colors.get(status, "white")

    click.echo(f"\nDomain: {domain}")
    click.echo(f"Type: {rdtype.upper()}")
    click.secho(f"DNSSEC Status: {status.upper()}", fg=color, bold=True)
    click.echo(f"\n{format_dnssec_status(result.dnssec_status)}")

    if result.success:
        click.echo(f"\nAnswers:")
        for answer in result.get_answer_strings():
            click.echo(f"  {answer}")


@cli.command()
def cache_stats():
    """Show cache statistics (for debugging)."""
    click.echo("Cache statistics are only available during resolution sessions.")
    click.echo("Use --verbose with resolve to see timing information.")


def main():
    """Main entry point."""
    cli()


if __name__ == "__main__":
    main()
