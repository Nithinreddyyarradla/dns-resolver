"""Tests for the DNS cache layer."""

import pytest
import asyncio
import time
import dns.name
import dns.rdatatype
import dns.rrset
import dns.rdata
import dns.rdataclass

from dns_resolver.cache import DNSCache
from dns_resolver.models import CacheEntry, DNSSECStatus, NSRecord


class TestDNSCache:
    """Tests for DNSCache class."""

    @pytest.mark.asyncio
    async def test_put_and_get(self, cache, sample_rrset):
        """Test basic put and get operations."""
        name = dns.name.from_text("example.com.")

        await cache.put(name, dns.rdatatype.A, sample_rrset)
        entry = await cache.get(name, dns.rdatatype.A)

        assert entry is not None
        assert entry.rrset == sample_rrset

    @pytest.mark.asyncio
    async def test_cache_miss(self, cache):
        """Test cache miss returns None."""
        name = dns.name.from_text("nonexistent.com.")
        entry = await cache.get(name, dns.rdatatype.A)

        assert entry is None

    @pytest.mark.asyncio
    async def test_cache_expiry(self, cache):
        """Test that expired entries are not returned."""
        name = dns.name.from_text("example.com.")

        rrset = dns.rrset.from_text("example.com.", 1, "IN", "A", "1.2.3.4")

        await cache.put(name, dns.rdatatype.A, rrset)

        entry = await cache.get(name, dns.rdatatype.A)
        assert entry is not None

        await asyncio.sleep(1.5)

        entry = await cache.get(name, dns.rdatatype.A)
        assert entry is None

    @pytest.mark.asyncio
    async def test_string_name_conversion(self, cache, sample_rrset):
        """Test that string names are converted to dns.name.Name."""
        await cache.put("example.com", dns.rdatatype.A, sample_rrset)
        entry = await cache.get("example.com", dns.rdatatype.A)

        assert entry is not None

    @pytest.mark.asyncio
    async def test_dnssec_status_stored(self, cache, sample_rrset):
        """Test that DNSSEC status is stored with entries."""
        name = dns.name.from_text("example.com.")

        await cache.put(name, dns.rdatatype.A, sample_rrset, DNSSECStatus.SECURE)
        entry = await cache.get(name, dns.rdatatype.A)

        assert entry is not None
        assert entry.dnssec_status == DNSSECStatus.SECURE

    @pytest.mark.asyncio
    async def test_zero_ttl_not_cached(self, cache):
        """Test that records with zero TTL are not cached."""
        name = dns.name.from_text("example.com.")

        rrset = dns.rrset.from_text("example.com.", 0, "IN", "A", "1.2.3.4")

        await cache.put(name, dns.rdatatype.A, rrset)
        entry = await cache.get(name, dns.rdatatype.A)

        assert entry is None

    @pytest.mark.asyncio
    async def test_cache_stats(self, cache, sample_rrset):
        """Test cache statistics tracking."""
        name = dns.name.from_text("example.com.")

        await cache.get(name, dns.rdatatype.A)

        await cache.put(name, dns.rdatatype.A, sample_rrset)
        await cache.get(name, dns.rdatatype.A)
        await cache.get(name, dns.rdatatype.A)

        stats = cache.stats
        assert stats["hits"] == 2
        assert stats["misses"] == 1
        assert stats["entries"] == 1

    @pytest.mark.asyncio
    async def test_clear_cache(self, cache, sample_rrset):
        """Test clearing the cache."""
        name = dns.name.from_text("example.com.")

        await cache.put(name, dns.rdatatype.A, sample_rrset)
        assert len(cache) == 1

        await cache.clear()
        assert len(cache) == 0

        entry = await cache.get(name, dns.rdatatype.A)
        assert entry is None


class TestNSCache:
    """Tests for NS record caching."""

    @pytest.mark.asyncio
    async def test_put_and_get_ns(self, cache):
        """Test NS record caching."""
        zone = dns.name.from_text("example.com.")
        ns_records = [
            NSRecord(dns.name.from_text("ns1.example.com."), ["1.2.3.4"]),
            NSRecord(dns.name.from_text("ns2.example.com."), ["5.6.7.8"]),
        ]

        await cache.put_ns(zone, ns_records, ttl=3600)
        result = await cache.get_ns(zone)

        assert result is not None
        assert len(result) == 2
        assert result[0].addresses == ["1.2.3.4"]

    @pytest.mark.asyncio
    async def test_ns_cache_expiry(self, cache):
        """Test that expired NS entries are not returned."""
        zone = dns.name.from_text("example.com.")
        ns_records = [
            NSRecord(dns.name.from_text("ns1.example.com."), ["1.2.3.4"]),
        ]

        await cache.put_ns(zone, ns_records, ttl=1)

        result = await cache.get_ns(zone)
        assert result is not None

        await asyncio.sleep(1.5)

        result = await cache.get_ns(zone)
        assert result is None


class TestCacheEntry:
    """Tests for CacheEntry class."""

    def test_from_rrset(self, sample_rrset):
        """Test creating CacheEntry from RRset."""
        entry = CacheEntry.from_rrset(sample_rrset)

        assert entry.rrset == sample_rrset
        assert not entry.is_expired
        assert entry.remaining_ttl > 0

    def test_expiry_detection(self, sample_rrset):
        """Test is_expired property."""
        entry = CacheEntry(
            rrset=sample_rrset,
            expiry=time.time() - 1
        )

        assert entry.is_expired

    def test_remaining_ttl(self, sample_rrset):
        """Test remaining_ttl calculation."""
        entry = CacheEntry(
            rrset=sample_rrset,
            expiry=time.time() + 100
        )

        assert 99 <= entry.remaining_ttl <= 100

    def test_remaining_ttl_expired(self, sample_rrset):
        """Test remaining_ttl for expired entries."""
        entry = CacheEntry(
            rrset=sample_rrset,
            expiry=time.time() - 100
        )

        assert entry.remaining_ttl == 0
