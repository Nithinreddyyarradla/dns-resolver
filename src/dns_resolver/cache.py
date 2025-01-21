"""TTL-aware DNS cache layer."""

import asyncio
import time
from typing import Dict, Tuple, List

import dns.name
import dns.rdatatype
import dns.rrset

from .models import CacheEntry, DNSSECStatus, NSRecord
from .logging_utils import setup_logger

logger = setup_logger(__name__)


class DNSCache:
    """
    Thread-safe, TTL-aware DNS cache.

    Stores:
    - Answer RRsets (keyed by name + type)
    - NS referrals (keyed by zone)
    - DNSKEY/DS records (for DNSSEC validation)
    """

    def __init__(self, max_entries: int = 10000):
        self._answers: Dict[Tuple[dns.name.Name, dns.rdatatype.RdataType], CacheEntry] = {}
        self._ns_records: Dict[dns.name.Name, Tuple[List[NSRecord], float]] = {}
        self._lock = asyncio.Lock()
        self._max_entries = max_entries
        self._stats = {"hits": 0, "misses": 0}

    async def get(
        self,
        name: dns.name.Name | str,
        rdtype: dns.rdatatype.RdataType
    ) -> CacheEntry | None:
        """
        Get a cached answer RRset.

        Args:
            name: Domain name
            rdtype: Record type

        Returns:
            CacheEntry if found and not expired, None otherwise
        """
        if isinstance(name, str):
            name = dns.name.from_text(name)

        key = (name, rdtype)

        async with self._lock:
            entry = self._answers.get(key)

            if entry is None:
                self._stats["misses"] += 1
                return None

            if entry.is_expired:
                del self._answers[key]
                self._stats["misses"] += 1
                logger.debug("Cache expired: %s %s", name, rdtype.name)
                return None

            self._stats["hits"] += 1
            logger.debug("Cache hit: %s %s (TTL: %d)", name, rdtype.name, entry.remaining_ttl)
            return entry

    async def put(
        self,
        name: dns.name.Name | str,
        rdtype: dns.rdatatype.RdataType,
        rrset: dns.rrset.RRset,
        dnssec_status: DNSSECStatus = DNSSECStatus.INDETERMINATE
    ) -> None:
        """
        Store an answer RRset in cache.

        Args:
            name: Domain name
            rdtype: Record type
            rrset: The RRset to cache
            dnssec_status: DNSSEC validation status
        """
        if isinstance(name, str):
            name = dns.name.from_text(name)

        if rrset.ttl <= 0:
            return

        key = (name, rdtype)
        entry = CacheEntry.from_rrset(rrset, dnssec_status)

        async with self._lock:
            if len(self._answers) >= self._max_entries:
                await self._evict_expired()

            self._answers[key] = entry
            logger.debug("Cached: %s %s (TTL: %d)", name, rdtype.name, rrset.ttl)

    async def get_ns(self, zone: dns.name.Name | str) -> List[NSRecord] | None:
        """
        Get cached nameservers for a zone.

        Args:
            zone: Zone name

        Returns:
            List of NSRecords if found and not expired, None otherwise
        """
        if isinstance(zone, str):
            zone = dns.name.from_text(zone)

        async with self._lock:
            entry = self._ns_records.get(zone)

            if entry is None:
                return None

            ns_records, expiry = entry
            if time.time() > expiry:
                del self._ns_records[zone]
                logger.debug("NS cache expired: %s", zone)
                return None

            logger.debug("NS cache hit: %s (%d servers)", zone, len(ns_records))
            return ns_records

    async def put_ns(
        self,
        zone: dns.name.Name | str,
        ns_records: List[NSRecord],
        ttl: int = 86400
    ) -> None:
        """
        Store nameservers for a zone.

        Args:
            zone: Zone name
            ns_records: List of NSRecords
            ttl: TTL in seconds
        """
        if isinstance(zone, str):
            zone = dns.name.from_text(zone)

        if not ns_records or ttl <= 0:
            return

        expiry = time.time() + ttl

        async with self._lock:
            self._ns_records[zone] = (ns_records, expiry)
            logger.debug("Cached NS: %s (%d servers, TTL: %d)", zone, len(ns_records), ttl)

    async def get_dnskey(self, zone: dns.name.Name | str) -> CacheEntry | None:
        """Get cached DNSKEY for a zone."""
        return await self.get(zone, dns.rdatatype.DNSKEY)

    async def put_dnskey(
        self,
        zone: dns.name.Name | str,
        rrset: dns.rrset.RRset,
        dnssec_status: DNSSECStatus = DNSSECStatus.INDETERMINATE
    ) -> None:
        """Store DNSKEY for a zone."""
        await self.put(zone, dns.rdatatype.DNSKEY, rrset, dnssec_status)

    async def get_ds(self, zone: dns.name.Name | str) -> CacheEntry | None:
        """Get cached DS record for a zone."""
        return await self.get(zone, dns.rdatatype.DS)

    async def put_ds(
        self,
        zone: dns.name.Name | str,
        rrset: dns.rrset.RRset,
        dnssec_status: DNSSECStatus = DNSSECStatus.INDETERMINATE
    ) -> None:
        """Store DS record for a zone."""
        await self.put(zone, dns.rdatatype.DS, rrset, dnssec_status)

    async def _evict_expired(self) -> int:
        """
        Remove expired entries from cache.

        Returns:
            Number of entries evicted
        """
        evicted = 0
        now = time.time()

        expired_keys = [
            key for key, entry in self._answers.items()
            if entry.is_expired
        ]
        for key in expired_keys:
            del self._answers[key]
            evicted += 1

        expired_ns = [
            zone for zone, (_, expiry) in self._ns_records.items()
            if now > expiry
        ]
        for zone in expired_ns:
            del self._ns_records[zone]
            evicted += 1

        if evicted > 0:
            logger.debug("Evicted %d expired cache entries", evicted)

        return evicted

    async def clear(self) -> None:
        """Clear all cache entries."""
        async with self._lock:
            self._answers.clear()
            self._ns_records.clear()
            self._stats = {"hits": 0, "misses": 0}
            logger.debug("Cache cleared")

    @property
    def stats(self) -> Dict[str, int]:
        """Get cache statistics."""
        total = self._stats["hits"] + self._stats["misses"]
        hit_rate = (self._stats["hits"] / total * 100) if total > 0 else 0
        return {
            "hits": self._stats["hits"],
            "misses": self._stats["misses"],
            "entries": len(self._answers),
            "ns_entries": len(self._ns_records),
            "hit_rate_percent": round(hit_rate, 2)
        }

    def __len__(self) -> int:
        """Get total number of cached entries."""
        return len(self._answers) + len(self._ns_records)
