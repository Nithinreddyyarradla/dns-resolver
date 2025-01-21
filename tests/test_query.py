"""Tests for the DNS query engine."""

import pytest
import dns.message
import dns.rdatatype
import dns.flags

from dns_resolver.query import (
    make_query,
    QueryError,
    TimeoutError,
    NetworkError,
    MAX_UDP_SIZE,
)


class TestMakeQuery:
    """Tests for query message creation."""

    def test_basic_query(self):
        """Test creating a basic A record query."""
        query = make_query("example.com", dns.rdatatype.A)

        assert query.question[0].name.to_text() == "example.com."
        assert query.question[0].rdtype == dns.rdatatype.A
        assert query.flags & dns.flags.RD

    def test_query_with_dnssec(self):
        """Test creating a query with DNSSEC enabled."""
        query = make_query("example.com", dns.rdatatype.A, want_dnssec=True)

        assert query.edns >= 0
        assert query.ednsflags & dns.flags.DO
        assert query.payload == MAX_UDP_SIZE

    def test_query_different_types(self):
        """Test creating queries for different record types."""
        types = [
            dns.rdatatype.AAAA,
            dns.rdatatype.NS,
            dns.rdatatype.MX,
            dns.rdatatype.TXT,
            dns.rdatatype.CNAME,
        ]

        for rdtype in types:
            query = make_query("example.com", rdtype)
            assert query.question[0].rdtype == rdtype

    def test_query_wire_format(self):
        """Test that query can be serialized to wire format."""
        query = make_query("example.com", dns.rdatatype.A)
        wire = query.to_wire()

        assert isinstance(wire, bytes)
        assert len(wire) > 0

        parsed = dns.message.from_wire(wire)
        assert parsed.question[0].name == query.question[0].name


class TestQueryExceptions:
    """Tests for query exception classes."""

    def test_query_error_base(self):
        """Test QueryError base exception."""
        error = QueryError("Test error")
        assert str(error) == "Test error"

    def test_timeout_error(self):
        """Test TimeoutError exception."""
        error = TimeoutError("Query timed out")
        assert isinstance(error, QueryError)
        assert "timed out" in str(error)

    def test_network_error(self):
        """Test NetworkError exception."""
        error = NetworkError("Connection refused")
        assert isinstance(error, QueryError)
        assert "Connection refused" in str(error)


class TestQueryIntegration:
    """Integration tests for actual DNS queries."""

    @pytest.mark.asyncio
    @pytest.mark.integration
    async def test_real_udp_query(self):
        """Test real UDP query to Google DNS (integration test)."""
        from dns_resolver.query import udp_query

        query = make_query("example.com", dns.rdatatype.A)
        response, latency = await udp_query("8.8.8.8", query, timeout=5.0)

        assert response.id == query.id
        assert response.rcode() == dns.rcode.NOERROR
        assert len(response.answer) > 0
        assert latency > 0

    @pytest.mark.asyncio
    @pytest.mark.integration
    async def test_real_tcp_query(self):
        """Test real TCP query to Google DNS (integration test)."""
        from dns_resolver.query import tcp_query

        query = make_query("example.com", dns.rdatatype.A)
        response, latency = await tcp_query("8.8.8.8", query, timeout=5.0)

        assert response.id == query.id
        assert response.rcode() == dns.rcode.NOERROR
        assert latency > 0

    @pytest.mark.asyncio
    @pytest.mark.integration
    async def test_query_with_retry(self):
        """Test query with retry logic."""
        from dns_resolver.query import send_query_with_retry

        query = make_query("google.com", dns.rdatatype.A)
        response, latency = await send_query_with_retry(
            "8.8.8.8", query, timeout=5.0, max_retries=3
        )

        assert response.rcode() == dns.rcode.NOERROR
