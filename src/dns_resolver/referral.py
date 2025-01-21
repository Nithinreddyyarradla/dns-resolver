"""Referral processor for DNS resolution."""

import random
from typing import List, Tuple

import dns.message
import dns.name
import dns.rdatatype
import dns.rrset
import dns.rdata

from .models import NSRecord, Referral, ResponseType
from .logging_utils import setup_logger

logger = setup_logger(__name__)


def parse_response_type(response: dns.message.Message) -> ResponseType:
    """
    Determine the type of DNS response.

    Args:
        response: DNS response message

    Returns:
        ResponseType indicating the kind of response
    """
    rcode = response.rcode()

    if rcode == dns.rcode.NXDOMAIN:
        return ResponseType.NXDOMAIN

    if rcode != dns.rcode.NOERROR:
        return ResponseType.ERROR

    if response.answer:
        for rrset in response.answer:
            if rrset.rdtype == dns.rdatatype.CNAME:
                return ResponseType.CNAME
        return ResponseType.ANSWER

    if response.authority:
        for rrset in response.authority:
            if rrset.rdtype == dns.rdatatype.NS:
                return ResponseType.REFERRAL
            if rrset.rdtype == dns.rdatatype.SOA:
                return ResponseType.NODATA

    return ResponseType.NODATA


def extract_referral(response: dns.message.Message) -> Referral | None:
    """
    Extract referral information from a DNS response.

    Parses NS records from authority section and extracts glue records
    from the additional section.

    Args:
        response: DNS response message

    Returns:
        Referral object or None if not a referral response
    """
    ns_rrsets: List[dns.rrset.RRset] = []
    zone_name: dns.name.Name | None = None

    for rrset in response.authority:
        if rrset.rdtype == dns.rdatatype.NS:
            ns_rrsets.append(rrset)
            zone_name = rrset.name

    if not ns_rrsets or zone_name is None:
        return None

    glue_records: dict[dns.name.Name, List[str]] = {}
    for rrset in response.additional:
        if rrset.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
            name = rrset.name
            if name not in glue_records:
                glue_records[name] = []
            for rdata in rrset:
                glue_records[name].append(rdata.address)

    nameservers: List[NSRecord] = []
    for ns_rrset in ns_rrsets:
        for rdata in ns_rrset:
            ns_name = rdata.target
            addresses = glue_records.get(ns_name, [])
            nameservers.append(NSRecord(name=ns_name, addresses=addresses))

    logger.debug(
        "Extracted referral to %s: %d nameservers (%d with glue)",
        zone_name,
        len(nameservers),
        sum(1 for ns in nameservers if ns.has_glue)
    )

    return Referral(zone=zone_name, nameservers=nameservers)


def extract_cname(response: dns.message.Message, qname: dns.name.Name) -> dns.name.Name | None:
    """
    Extract CNAME target from response.

    Args:
        response: DNS response message
        qname: Original query name

    Returns:
        CNAME target name or None
    """
    for rrset in response.answer:
        if rrset.rdtype == dns.rdatatype.CNAME and rrset.name == qname:
            for rdata in rrset:
                return rdata.target
    return None


def extract_answers(
    response: dns.message.Message,
    qname: dns.name.Name,
    qtype: dns.rdatatype.RdataType
) -> List[dns.rrset.RRset]:
    """
    Extract answer RRsets from response.

    Args:
        response: DNS response message
        qname: Query name
        qtype: Query type

    Returns:
        List of matching answer RRsets
    """
    answers = []
    for rrset in response.answer:
        if rrset.name == qname and rrset.rdtype == qtype:
            answers.append(rrset)
        elif rrset.rdtype == dns.rdatatype.CNAME:
            answers.append(rrset)
    return answers


def get_min_ttl(response: dns.message.Message) -> int:
    """
    Get the minimum TTL from a response.

    Args:
        response: DNS response message

    Returns:
        Minimum TTL in seconds
    """
    ttls = []

    for section in [response.answer, response.authority, response.additional]:
        for rrset in section:
            if rrset.ttl > 0:
                ttls.append(rrset.ttl)

    return min(ttls) if ttls else 300


class ServerSelector:
    """Selects nameservers for querying."""

    def __init__(self, strategy: str = "random"):
        """
        Initialize server selector.

        Args:
            strategy: Selection strategy ("random", "round_robin", "first")
        """
        self.strategy = strategy
        self._rr_index = 0

    def select(self, servers: List[str]) -> str | None:
        """
        Select a server from the list.

        Args:
            servers: List of server IP addresses

        Returns:
            Selected server address or None if list is empty
        """
        if not servers:
            return None

        match self.strategy:
            case "random":
                return random.choice(servers)
            case "round_robin":
                server = servers[self._rr_index % len(servers)]
                self._rr_index += 1
                return server
            case "first":
                return servers[0]
            case _:
                return random.choice(servers)

    def select_from_referral(self, referral: Referral) -> Tuple[str, str] | None:
        """
        Select a server from a referral.

        Args:
            referral: Referral containing nameservers

        Returns:
            Tuple of (server_address, server_name) or None
        """
        servers_with_glue = [
            (addr, str(ns.name))
            for ns in referral.nameservers
            for addr in ns.addresses
        ]

        if not servers_with_glue:
            return None

        match self.strategy:
            case "random":
                return random.choice(servers_with_glue)
            case "round_robin":
                result = servers_with_glue[self._rr_index % len(servers_with_glue)]
                self._rr_index += 1
                return result
            case "first":
                return servers_with_glue[0]
            case _:
                return random.choice(servers_with_glue)
