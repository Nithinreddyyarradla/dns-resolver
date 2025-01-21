"""Pytest configuration and fixtures for DNS resolver tests."""

import pytest
import asyncio
import dns.message
import dns.name
import dns.rdatatype
import dns.rrset
import dns.rcode
import dns.flags

from dns_resolver.cache import DNSCache
from dns_resolver.resolver import Resolver
from dns_resolver.models import DNSSECStatus


@pytest.fixture
def event_loop():
    """Create an instance of the default event loop for the test session."""
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


@pytest.fixture
def cache():
    """Create a fresh DNS cache for each test."""
    return DNSCache()


@pytest.fixture
def resolver(cache):
    """Create a resolver with a fresh cache."""
    return Resolver(cache=cache)


@pytest.fixture
def sample_rrset():
    """Create a sample A record RRset."""
    return dns.rrset.from_text("example.com.", 300, "IN", "A", "93.184.216.34")


@pytest.fixture
def sample_ns_rrset():
    """Create a sample NS record RRset."""
    return dns.rrset.from_text(
        "example.com.", 86400, "IN", "NS",
        "ns1.example.com.", "ns2.example.com."
    )


@pytest.fixture
def mock_response_answer():
    """Create a mock DNS response with an answer."""
    response = dns.message.Message()
    response.flags = dns.flags.QR | dns.flags.AA
    response.set_rcode(dns.rcode.NOERROR)

    rrset = dns.rrset.from_text("example.com.", 300, "IN", "A", "93.184.216.34")
    response.answer.append(rrset)

    return response


@pytest.fixture
def mock_response_referral():
    """Create a mock DNS response with a referral."""
    response = dns.message.Message()
    response.flags = dns.flags.QR
    response.set_rcode(dns.rcode.NOERROR)

    ns_rrset = dns.rrset.from_text("com.", 172800, "IN", "NS", "a.gtld-servers.net.")
    response.authority.append(ns_rrset)

    glue_rrset = dns.rrset.from_text("a.gtld-servers.net.", 172800, "IN", "A", "192.5.6.30")
    response.additional.append(glue_rrset)

    return response


@pytest.fixture
def mock_response_nxdomain():
    """Create a mock NXDOMAIN response."""
    response = dns.message.Message()
    response.flags = dns.flags.QR | dns.flags.AA
    response.set_rcode(dns.rcode.NXDOMAIN)
    return response
