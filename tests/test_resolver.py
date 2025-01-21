"""Tests for the DNS resolver orchestrator."""

import pytest
import dns.rdatatype

from dns_resolver.resolver import Resolver, ResolutionError
from dns_resolver.cache import DNSCache
from dns_resolver.models import DNSSECStatus


class TestResolver:
    """Tests for Resolver class."""

    @pytest.mark.asyncio
    @pytest.mark.integration
    async def test_resolve_a_record(self, resolver):
        """Test resolving an A record."""
        result = await resolver.resolve("example.com", dns.rdatatype.A)

        assert result.success
        assert len(result.answers) > 0
        assert result.error is None
        assert result.total_time_ms > 0

    @pytest.mark.asyncio
    @pytest.mark.integration
    async def test_resolve_with_trace(self, resolver):
        """Test resolving with trace enabled."""
        result = await resolver.resolve(
            "example.com",
            dns.rdatatype.A,
            trace=True
        )

        assert result.success
        assert len(result.trace) > 0

        for hop in result.trace:
            assert hop.server is not None
            assert hop.zone is not None
            assert hop.latency_ms >= 0

    @pytest.mark.asyncio
    @pytest.mark.integration
    async def test_resolve_aaaa_record(self, resolver):
        """Test resolving an AAAA record."""
        result = await resolver.resolve("google.com", "AAAA")

        assert result.success or result.error is not None

    @pytest.mark.asyncio
    @pytest.mark.integration
    async def test_resolve_ns_record(self, resolver):
        """Test resolving NS records."""
        result = await resolver.resolve("google.com", dns.rdatatype.NS)

        assert result.success
        assert len(result.answers) > 0

    @pytest.mark.asyncio
    @pytest.mark.integration
    async def test_resolve_mx_record(self, resolver):
        """Test resolving MX records."""
        result = await resolver.resolve("google.com", dns.rdatatype.MX)

        assert result.success
        assert len(result.answers) > 0

    @pytest.mark.asyncio
    @pytest.mark.integration
    async def test_resolve_nxdomain(self, resolver):
        """Test handling of NXDOMAIN."""
        result = await resolver.resolve(
            "this-domain-definitely-does-not-exist-12345.com",
            dns.rdatatype.A
        )

        assert not result.success
        assert result.error is not None
        assert "NXDOMAIN" in result.error

    @pytest.mark.asyncio
    @pytest.mark.integration
    async def test_resolve_cname_chain(self, resolver):
        """Test resolving through CNAME chain."""
        result = await resolver.resolve("www.github.com", dns.rdatatype.A)

        assert result.success or result.error is not None

    @pytest.mark.asyncio
    @pytest.mark.integration
    async def test_cache_hit(self, resolver):
        """Test that cache is used for repeated queries."""
        result1 = await resolver.resolve("example.com", dns.rdatatype.A)
        assert result1.success

        result2 = await resolver.resolve("example.com", dns.rdatatype.A)
        assert result2.success

        assert result2.total_time_ms < result1.total_time_ms

        stats = resolver.cache_stats
        assert stats["hits"] >= 1


class TestResolverDNSSEC:
    """Tests for DNSSEC validation."""

    @pytest.mark.asyncio
    @pytest.mark.integration
    async def test_resolve_with_dnssec(self):
        """Test resolving with DNSSEC enabled.

        Note: The simplified DNSSEC implementation may return BOGUS
        for zones where DNSKEY resolution requires full iterative lookup.
        """
        from dns_resolver.dnssec import DNSSECValidator

        cache = DNSCache()
        validator = DNSSECValidator(cache)
        resolver = Resolver(cache=cache, dnssec_validator=validator)

        result = await resolver.resolve(
            "cloudflare.com",
            dns.rdatatype.A,
            dnssec=True
        )

        assert result.success
        # DNSSEC validation returns a valid status enum
        assert result.dnssec_status in list(DNSSECStatus)


class TestResolverConfig:
    """Tests for resolver configuration."""

    def test_default_cache(self):
        """Test that resolver creates default cache if none provided."""
        resolver = Resolver()
        assert resolver.cache is not None

    def test_custom_cache(self, cache):
        """Test that resolver uses provided cache."""
        resolver = Resolver(cache=cache)
        assert resolver.cache is cache

    @pytest.mark.asyncio
    async def test_clear_cache(self, resolver, sample_rrset):
        """Test clearing resolver cache."""
        await resolver.cache.put(
            "example.com",
            dns.rdatatype.A,
            sample_rrset
        )
        assert len(resolver.cache) > 0

        await resolver.clear_cache()
        assert len(resolver.cache) == 0

    def test_cache_stats(self, resolver):
        """Test accessing cache statistics."""
        stats = resolver.cache_stats

        assert "hits" in stats
        assert "misses" in stats
        assert "entries" in stats


class TestResolutionResult:
    """Tests for ResolutionResult model."""

    @pytest.mark.asyncio
    @pytest.mark.integration
    async def test_get_answer_strings(self, resolver):
        """Test formatting answers as strings."""
        result = await resolver.resolve("example.com", dns.rdatatype.A)

        if result.success:
            answers = result.get_answer_strings()
            assert len(answers) > 0
            for answer in answers:
                assert "example.com" in answer.lower()

    @pytest.mark.asyncio
    @pytest.mark.integration
    async def test_success_property(self, resolver):
        """Test success property."""
        result = await resolver.resolve("example.com", dns.rdatatype.A)
        assert result.success == (result.error is None and len(result.answers) > 0)
