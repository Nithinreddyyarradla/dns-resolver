"""Main resolver orchestrator for iterative DNS resolution."""

import time
from typing import List

import dns.name
import dns.rdatatype
import dns.rcode
import dns.message

from .cache import DNSCache
from .query import send_query_with_retry, make_query, QueryError
from .referral import (
    parse_response_type,
    extract_referral,
    extract_cname,
    extract_answers,
    get_min_ttl,
    ServerSelector,
)
from .models import (
    QueryConfig,
    ResolutionResult,
    TraceHop,
    ResponseType,
    DNSSECStatus,
    NSRecord,
)
from .logging_utils import setup_logger, ResolutionTracer

logger = setup_logger(__name__)

ROOT_SERVERS = [
    ("198.41.0.4", "a.root-servers.net"),
    ("199.9.14.201", "b.root-servers.net"),
    ("192.33.4.12", "c.root-servers.net"),
    ("199.7.91.13", "d.root-servers.net"),
    ("192.203.230.10", "e.root-servers.net"),
    ("192.5.5.241", "f.root-servers.net"),
    ("192.112.36.4", "g.root-servers.net"),
    ("198.97.190.53", "h.root-servers.net"),
    ("192.36.148.17", "i.root-servers.net"),
    ("192.58.128.30", "j.root-servers.net"),
    ("193.0.14.129", "k.root-servers.net"),
    ("199.7.83.42", "l.root-servers.net"),
    ("202.12.27.33", "m.root-servers.net"),
]

MAX_REFERRALS = 20
MAX_CNAME_CHAIN = 10


class ResolutionError(Exception):
    """Error during DNS resolution."""
    pass


class Resolver:
    """
    Iterative DNS resolver with DNSSEC support.

    Performs full iterative resolution starting from root servers,
    following referrals through TLD to authoritative servers.
    """

    def __init__(
        self,
        cache: DNSCache | None = None,
        dnssec_validator=None,
        server_selector: ServerSelector | None = None,
    ):
        """
        Initialize resolver.

        Args:
            cache: DNS cache instance (created if not provided)
            dnssec_validator: DNSSEC validator instance
            server_selector: Server selection strategy
        """
        self.cache = cache if cache is not None else DNSCache()
        self.dnssec_validator = dnssec_validator
        self.server_selector = server_selector if server_selector is not None else ServerSelector("random")

    async def resolve(
        self,
        domain: str,
        rdtype: dns.rdatatype.RdataType | str = dns.rdatatype.A,
        dnssec: bool = False,
        trace: bool = False,
        timeout: float = 5.0,
    ) -> ResolutionResult:
        """
        Resolve a domain name.

        Args:
            domain: Domain name to resolve
            rdtype: Record type (A, AAAA, NS, MX, TXT, etc.)
            dnssec: Enable DNSSEC validation
            trace: Enable resolution tracing
            timeout: Query timeout in seconds

        Returns:
            ResolutionResult with answers and optional trace
        """
        if isinstance(rdtype, str):
            rdtype = dns.rdatatype.from_text(rdtype)

        config = QueryConfig(
            domain=domain,
            rdtype=rdtype,
            dnssec=dnssec,
            trace=trace,
            timeout=timeout,
        )

        start_time = time.time()
        tracer = ResolutionTracer() if trace else None

        try:
            answers, dnssec_status = await self._resolve_iterative(
                dns.name.from_text(domain),
                rdtype,
                dnssec,
                timeout,
                tracer,
            )

            return ResolutionResult(
                query=config,
                answers=answers,
                trace=tracer.get_trace() if tracer else [],
                dnssec_status=dnssec_status,
                total_time_ms=(time.time() - start_time) * 1000,
            )

        except Exception as e:
            logger.error("Resolution failed for %s: %s", domain, e)
            return ResolutionResult(
                query=config,
                error=str(e),
                trace=tracer.get_trace() if tracer else [],
                total_time_ms=(time.time() - start_time) * 1000,
            )

    async def _resolve_iterative(
        self,
        qname: dns.name.Name,
        qtype: dns.rdatatype.RdataType,
        want_dnssec: bool,
        timeout: float,
        tracer: ResolutionTracer | None,
        depth: int = 0,
    ) -> tuple[List[dns.rrset.RRset], DNSSECStatus]:
        """
        Perform iterative resolution.

        Args:
            qname: Query name
            qtype: Query type
            want_dnssec: Request DNSSEC records
            timeout: Query timeout
            tracer: Resolution tracer
            depth: Recursion depth for CNAME chasing

        Returns:
            Tuple of (answer RRsets, DNSSEC status)
        """
        cache_entry = await self.cache.get(qname, qtype)
        if cache_entry:
            logger.debug("Cache hit for %s %s", qname, qtype.name)
            return [cache_entry.rrset], cache_entry.dnssec_status

        servers = self._get_root_servers()
        current_zone = dns.name.root
        referral_count = 0

        while referral_count < MAX_REFERRALS:
            server_addr, server_name = self.server_selector.select(
                [(s[0], s[1]) for s in servers]
            ) if isinstance(servers[0], tuple) else (
                self.server_selector.select(servers),
                None
            )

            if server_addr is None:
                raise ResolutionError(f"No servers available for {current_zone}")

            query = make_query(str(qname), qtype, want_dnssec)

            try:
                response, latency = await send_query_with_retry(
                    server_addr, query, timeout
                )
            except QueryError as e:
                logger.warning("Query to %s failed: %s", server_addr, e)
                servers = [s for s in servers if s[0] != server_addr] if isinstance(servers[0], tuple) else [s for s in servers if s != server_addr]
                if not servers:
                    raise ResolutionError(f"All servers failed for {current_zone}")
                continue

            response_type = parse_response_type(response)

            if tracer:
                hop = TraceHop(
                    server=server_addr,
                    server_name=server_name if isinstance(server_name, str) else None,
                    zone=str(current_zone),
                    response_type=response_type,
                    rcode=dns.rcode.to_text(response.rcode()),
                    latency_ms=latency,
                )
                if response.answer:
                    hop.answers = [str(rr) for rrset in response.answer for rr in rrset]
                if response.authority:
                    hop.authority = [str(rr) for rrset in response.authority for rr in rrset]
                tracer.add_hop(hop)

            match response_type:
                case ResponseType.ANSWER:
                    answers = extract_answers(response, qname, qtype)
                    dnssec_status = DNSSECStatus.INDETERMINATE

                    if want_dnssec and self.dnssec_validator:
                        dnssec_status = await self.dnssec_validator.validate(
                            qname, qtype, answers, response
                        )

                    for rrset in answers:
                        if rrset.rdtype == qtype:
                            await self.cache.put(qname, qtype, rrset, dnssec_status)

                    return answers, dnssec_status

                case ResponseType.CNAME:
                    if depth >= MAX_CNAME_CHAIN:
                        raise ResolutionError(f"CNAME chain too long for {qname}")

                    cname_target = extract_cname(response, qname)
                    if cname_target is None:
                        raise ResolutionError(f"Could not extract CNAME for {qname}")

                    cname_answers = extract_answers(response, qname, dns.rdatatype.CNAME)

                    logger.debug("Following CNAME: %s -> %s", qname, cname_target)
                    target_answers, status = await self._resolve_iterative(
                        cname_target, qtype, want_dnssec, timeout, tracer, depth + 1
                    )

                    return cname_answers + target_answers, status

                case ResponseType.REFERRAL:
                    referral = extract_referral(response)
                    if referral is None:
                        raise ResolutionError(f"Could not parse referral from {server_addr}")

                    current_zone = referral.zone
                    referral_count += 1

                    glue_servers = referral.get_server_addresses()
                    if glue_servers:
                        servers = [(addr, str(ns.name)) for ns in referral.nameservers for addr in ns.addresses]
                    else:
                        ns_without_glue = referral.get_ns_without_glue()
                        if ns_without_glue:
                            resolved_servers = await self._resolve_ns_addresses(
                                ns_without_glue, timeout, tracer
                            )
                            servers = resolved_servers
                        else:
                            raise ResolutionError(f"No nameserver addresses for {current_zone}")

                    ns_records = [
                        NSRecord(name=ns.name, addresses=ns.addresses)
                        for ns in referral.nameservers
                    ]
                    ttl = get_min_ttl(response)
                    await self.cache.put_ns(current_zone, ns_records, ttl)

                    logger.debug(
                        "Referral to %s: %d servers",
                        current_zone,
                        len(servers)
                    )

                case ResponseType.NXDOMAIN:
                    raise ResolutionError(f"NXDOMAIN: {qname} does not exist")

                case ResponseType.NODATA:
                    return [], DNSSECStatus.INDETERMINATE

                case ResponseType.ERROR:
                    raise ResolutionError(
                        f"Server error from {server_addr}: {dns.rcode.to_text(response.rcode())}"
                    )

        raise ResolutionError(f"Too many referrals ({MAX_REFERRALS}) for {qname}")

    async def _resolve_ns_addresses(
        self,
        ns_names: List[dns.name.Name],
        timeout: float,
        tracer: ResolutionTracer | None,
    ) -> List[tuple[str, str]]:
        """
        Resolve IP addresses for nameservers without glue.

        Args:
            ns_names: List of nameserver names to resolve
            timeout: Query timeout
            tracer: Resolution tracer

        Returns:
            List of (address, name) tuples
        """
        servers = []

        for ns_name in ns_names[:3]:
            try:
                cache_entry = await self.cache.get(ns_name, dns.rdatatype.A)
                if cache_entry:
                    for rdata in cache_entry.rrset:
                        servers.append((rdata.address, str(ns_name)))
                    continue

                answers, _ = await self._resolve_iterative(
                    ns_name,
                    dns.rdatatype.A,
                    want_dnssec=False,
                    timeout=timeout,
                    tracer=None,
                )
                for rrset in answers:
                    if rrset.rdtype == dns.rdatatype.A:
                        for rdata in rrset:
                            servers.append((rdata.address, str(ns_name)))

            except Exception as e:
                logger.warning("Failed to resolve NS %s: %s", ns_name, e)

        return servers

    def _get_root_servers(self) -> List[tuple[str, str]]:
        """Get list of root server addresses."""
        return ROOT_SERVERS.copy()

    async def clear_cache(self) -> None:
        """Clear the resolver cache."""
        await self.cache.clear()

    @property
    def cache_stats(self) -> dict:
        """Get cache statistics."""
        return self.cache.stats
