"""Data models for DNS resolver."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any
import time

import dns.rdatatype
import dns.rrset
import dns.name


class DNSSECStatus(Enum):
    """DNSSEC validation status."""
    SECURE = "secure"
    INSECURE = "insecure"
    BOGUS = "bogus"
    INDETERMINATE = "indeterminate"


class ResponseType(Enum):
    """Type of DNS response received."""
    ANSWER = "answer"
    REFERRAL = "referral"
    NXDOMAIN = "nxdomain"
    NODATA = "nodata"
    CNAME = "cname"
    ERROR = "error"


@dataclass
class QueryConfig:
    """Configuration for a DNS query."""
    domain: str
    rdtype: dns.rdatatype.RdataType = dns.rdatatype.A
    dnssec: bool = False
    trace: bool = False
    timeout: float = 5.0
    max_retries: int = 3

    @classmethod
    def from_string(cls, domain: str, rdtype_str: str = "A", **kwargs) -> "QueryConfig":
        """Create QueryConfig from string record type."""
        rdtype = dns.rdatatype.from_text(rdtype_str)
        return cls(domain=domain, rdtype=rdtype, **kwargs)


@dataclass
class TraceHop:
    """A single hop in the resolution trace."""
    server: str
    server_name: str | None
    zone: str
    response_type: ResponseType
    rcode: str
    answers: list[str] = field(default_factory=list)
    authority: list[str] = field(default_factory=list)
    dnssec_status: DNSSECStatus | None = None
    latency_ms: float = 0.0

    def __str__(self) -> str:
        status = f" [{self.dnssec_status.value}]" if self.dnssec_status else ""
        return (
            f"  {self.server} ({self.server_name or 'unknown'}) "
            f"-> {self.response_type.value}{status} ({self.latency_ms:.1f}ms)"
        )


@dataclass
class ResolutionResult:
    """Result of a DNS resolution."""
    query: QueryConfig
    answers: list[dns.rrset.RRset] = field(default_factory=list)
    trace: list[TraceHop] = field(default_factory=list)
    dnssec_status: DNSSECStatus = DNSSECStatus.INDETERMINATE
    error: str | None = None
    total_time_ms: float = 0.0

    @property
    def success(self) -> bool:
        """Check if resolution was successful."""
        return self.error is None and len(self.answers) > 0

    def get_answer_strings(self) -> list[str]:
        """Get answers as formatted strings."""
        result = []
        for rrset in self.answers:
            for rdata in rrset:
                result.append(f"{rrset.name} {rrset.ttl} {rrset.rdclass.name} {rrset.rdtype.name} {rdata}")
        return result


@dataclass
class CacheEntry:
    """An entry in the DNS cache."""
    rrset: dns.rrset.RRset
    expiry: float
    dnssec_status: DNSSECStatus = DNSSECStatus.INDETERMINATE

    @classmethod
    def from_rrset(cls, rrset: dns.rrset.RRset, dnssec_status: DNSSECStatus = DNSSECStatus.INDETERMINATE) -> "CacheEntry":
        """Create cache entry from RRset using its TTL."""
        expiry = time.time() + rrset.ttl
        return cls(rrset=rrset, expiry=expiry, dnssec_status=dnssec_status)

    @property
    def is_expired(self) -> bool:
        """Check if entry has expired."""
        return time.time() > self.expiry

    @property
    def remaining_ttl(self) -> int:
        """Get remaining TTL in seconds."""
        return max(0, int(self.expiry - time.time()))


@dataclass
class NSRecord:
    """Nameserver record with optional glue."""
    name: dns.name.Name
    addresses: list[str] = field(default_factory=list)

    @property
    def has_glue(self) -> bool:
        """Check if glue records are available."""
        return len(self.addresses) > 0


@dataclass
class Referral:
    """A referral response from a DNS server."""
    zone: dns.name.Name
    nameservers: list[NSRecord] = field(default_factory=list)

    def get_server_addresses(self) -> list[str]:
        """Get all available server addresses from glue records."""
        addresses = []
        for ns in self.nameservers:
            addresses.extend(ns.addresses)
        return addresses

    def get_ns_without_glue(self) -> list[dns.name.Name]:
        """Get nameservers that need address resolution."""
        return [ns.name for ns in self.nameservers if not ns.has_glue]
