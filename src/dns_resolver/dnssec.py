"""DNSSEC validation module."""

import hashlib
from typing import List, Tuple

import dns.name
import dns.rdatatype
import dns.rrset
import dns.dnssec
import dns.message
import dns.rdata

from .models import DNSSECStatus
from .cache import DNSCache
from .query import send_query_with_retry, make_query, QueryError
from .logging_utils import setup_logger

logger = setup_logger(__name__)

ROOT_DS = dns.rrset.from_text(
    dns.name.root,
    86400,
    "IN",
    "DS",
    "20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"
)

ROOT_SERVERS = [
    "198.41.0.4",
    "199.9.14.201",
    "192.33.4.12",
    "199.7.91.13",
]


class DNSSECValidator:
    """
    DNSSEC chain-of-trust validator.

    Validates DNSSEC signatures from the root trust anchor down to
    the target domain, verifying:
    - DS records match DNSKEY hashes
    - RRSIG signatures verify against ZSK
    - Chain is unbroken from root to target
    """

    def __init__(self, cache: DNSCache | None = None):
        """
        Initialize DNSSEC validator.

        Args:
            cache: DNS cache for storing validated DNSKEY/DS records
        """
        self.cache = cache or DNSCache()
        self._root_ds = ROOT_DS

    async def validate(
        self,
        name: dns.name.Name,
        rdtype: dns.rdatatype.RdataType,
        answers: List[dns.rrset.RRset],
        response: dns.message.Message,
    ) -> DNSSECStatus:
        """
        Validate DNSSEC for a resolution result.

        Args:
            name: Query name
            rdtype: Query type
            answers: Answer RRsets
            response: Full DNS response message

        Returns:
            DNSSEC validation status
        """
        try:
            rrsig = self._find_rrsig(response.answer, name, rdtype)
            if rrsig is None:
                logger.debug("No RRSIG found for %s %s - zone may be unsigned", name, rdtype.name)
                return DNSSECStatus.INSECURE

            signer_name = self._get_signer_name(rrsig)
            if signer_name is None:
                return DNSSECStatus.BOGUS

            is_valid = await self._validate_chain(name, rdtype, answers, rrsig, signer_name)

            if is_valid:
                logger.info("DNSSEC validation successful for %s %s", name, rdtype.name)
                return DNSSECStatus.SECURE
            else:
                logger.warning("DNSSEC validation failed for %s %s", name, rdtype.name)
                return DNSSECStatus.BOGUS

        except Exception as e:
            logger.error("DNSSEC validation error for %s: %s", name, e)
            return DNSSECStatus.INDETERMINATE

    async def _validate_chain(
        self,
        name: dns.name.Name,
        rdtype: dns.rdatatype.RdataType,
        answers: List[dns.rrset.RRset],
        rrsig: dns.rrset.RRset,
        signer_name: dns.name.Name,
    ) -> bool:
        """
        Validate the full chain of trust from root to target.

        Args:
            name: Target name
            rdtype: Record type
            answers: Answer RRsets to validate
            rrsig: RRSIG covering the answers
            signer_name: Name of the signing zone

        Returns:
            True if chain validates, False otherwise
        """
        dnskey_rrset = await self._fetch_dnskey(signer_name)
        if dnskey_rrset is None:
            logger.warning("Could not fetch DNSKEY for %s", signer_name)
            return False

        for answer in answers:
            if answer.rdtype == rdtype:
                if not self._verify_rrset(answer, rrsig, dnskey_rrset):
                    logger.warning("RRSIG verification failed for %s", name)
                    return False

        current_zone = signer_name
        while current_zone != dns.name.root:
            parent_zone = current_zone.parent()

            ds_rrset = await self._fetch_ds(current_zone, parent_zone)
            if ds_rrset is None:
                logger.debug("No DS record for %s - possible unsigned delegation", current_zone)
                return True

            if not self._verify_ds_matches_dnskey(ds_rrset, dnskey_rrset):
                logger.warning("DS does not match DNSKEY for %s", current_zone)
                return False

            dnskey_rrset = await self._fetch_dnskey(parent_zone)
            if dnskey_rrset is None:
                logger.warning("Could not fetch DNSKEY for parent %s", parent_zone)
                return False

            current_zone = parent_zone

        if not self._verify_root_trust_anchor(dnskey_rrset):
            logger.warning("Root DNSKEY does not match trust anchor")
            return False

        return True

    async def _fetch_dnskey(self, zone: dns.name.Name) -> dns.rrset.RRset | None:
        """
        Fetch DNSKEY records for a zone.

        Args:
            zone: Zone name

        Returns:
            DNSKEY RRset or None
        """
        cache_entry = await self.cache.get_dnskey(zone)
        if cache_entry:
            return cache_entry.rrset

        query = make_query(str(zone), dns.rdatatype.DNSKEY, want_dnssec=True)

        for server in ROOT_SERVERS if zone == dns.name.root else [ROOT_SERVERS[0]]:
            try:
                response, _ = await send_query_with_retry(server, query, timeout=5.0)

                for rrset in response.answer:
                    if rrset.rdtype == dns.rdatatype.DNSKEY and rrset.name == zone:
                        await self.cache.put_dnskey(zone, rrset)
                        return rrset

            except QueryError as e:
                logger.debug("Failed to fetch DNSKEY from %s: %s", server, e)
                continue

        return None

    async def _fetch_ds(
        self,
        child_zone: dns.name.Name,
        parent_zone: dns.name.Name
    ) -> dns.rrset.RRset | None:
        """
        Fetch DS record for a zone from its parent.

        Args:
            child_zone: Child zone name
            parent_zone: Parent zone name

        Returns:
            DS RRset or None
        """
        cache_entry = await self.cache.get_ds(child_zone)
        if cache_entry:
            return cache_entry.rrset

        query = make_query(str(child_zone), dns.rdatatype.DS, want_dnssec=True)

        try:
            response, _ = await send_query_with_retry(ROOT_SERVERS[0], query, timeout=5.0)

            for rrset in response.answer:
                if rrset.rdtype == dns.rdatatype.DS and rrset.name == child_zone:
                    await self.cache.put_ds(child_zone, rrset)
                    return rrset

        except QueryError as e:
            logger.debug("Failed to fetch DS for %s: %s", child_zone, e)

        return None

    def _find_rrsig(
        self,
        answer_section: List[dns.rrset.RRset],
        name: dns.name.Name,
        rdtype: dns.rdatatype.RdataType
    ) -> dns.rrset.RRset | None:
        """Find RRSIG covering the specified RRset."""
        for rrset in answer_section:
            if rrset.rdtype == dns.rdatatype.RRSIG and rrset.name == name:
                for rdata in rrset:
                    if rdata.type_covered == rdtype:
                        return rrset
        return None

    def _get_signer_name(self, rrsig: dns.rrset.RRset) -> dns.name.Name | None:
        """Extract signer name from RRSIG."""
        for rdata in rrsig:
            return rdata.signer
        return None

    def _verify_rrset(
        self,
        rrset: dns.rrset.RRset,
        rrsig: dns.rrset.RRset,
        dnskey: dns.rrset.RRset
    ) -> bool:
        """
        Verify an RRset against its RRSIG using DNSKEY.

        Args:
            rrset: RRset to verify
            rrsig: RRSIG covering the RRset
            dnskey: DNSKEY RRset containing the ZSK

        Returns:
            True if signature verifies, False otherwise
        """
        try:
            dns.dnssec.validate(rrset, rrsig, {dnskey.name: dnskey})
            return True
        except dns.dnssec.ValidationFailure as e:
            logger.debug("RRSIG validation failed: %s", e)
            return False
        except Exception as e:
            logger.debug("RRSIG validation error: %s", e)
            return False

    def _verify_ds_matches_dnskey(
        self,
        ds_rrset: dns.rrset.RRset,
        dnskey_rrset: dns.rrset.RRset
    ) -> bool:
        """
        Verify that DS record matches a DNSKEY (KSK).

        Args:
            ds_rrset: DS RRset from parent
            dnskey_rrset: DNSKEY RRset from child

        Returns:
            True if any DS matches a KSK, False otherwise
        """
        for ds_rdata in ds_rrset:
            for dnskey_rdata in dnskey_rrset:
                if dnskey_rdata.flags & 0x0001:
                    try:
                        computed_ds = dns.dnssec.make_ds(
                            dnskey_rrset.name,
                            dnskey_rdata,
                            ds_rdata.digest_type
                        )
                        if (computed_ds.key_tag == ds_rdata.key_tag and
                            computed_ds.digest == ds_rdata.digest):
                            return True
                    except Exception as e:
                        logger.debug("DS computation error: %s", e)
                        continue

        return False

    def _verify_root_trust_anchor(self, root_dnskey: dns.rrset.RRset) -> bool:
        """
        Verify root DNSKEY against hardcoded trust anchor.

        Args:
            root_dnskey: Root zone DNSKEY RRset

        Returns:
            True if matches trust anchor, False otherwise
        """
        for ds_rdata in self._root_ds:
            for dnskey_rdata in root_dnskey:
                if dnskey_rdata.flags & 0x0001:
                    try:
                        computed_ds = dns.dnssec.make_ds(
                            dns.name.root,
                            dnskey_rdata,
                            ds_rdata.digest_type
                        )
                        if (computed_ds.key_tag == ds_rdata.key_tag and
                            computed_ds.digest == ds_rdata.digest):
                            return True
                    except Exception:
                        continue

        return False


def get_key_tag(dnskey_rdata: dns.rdata.Rdata) -> int:
    """
    Calculate the key tag for a DNSKEY.

    Args:
        dnskey_rdata: DNSKEY rdata

    Returns:
        Key tag value
    """
    try:
        return dns.dnssec.key_id(dnskey_rdata)
    except Exception:
        return 0


def get_digest_type_name(digest_type: int) -> str:
    """Get human-readable name for DS digest type."""
    digest_types = {
        1: "SHA-1",
        2: "SHA-256",
        4: "SHA-384",
    }
    return digest_types.get(digest_type, f"Unknown ({digest_type})")


def get_algorithm_name(algorithm: int) -> str:
    """Get human-readable name for DNSSEC algorithm."""
    algorithms = {
        5: "RSASHA1",
        7: "RSASHA1-NSEC3-SHA1",
        8: "RSASHA256",
        10: "RSASHA512",
        13: "ECDSAP256SHA256",
        14: "ECDSAP384SHA384",
        15: "ED25519",
        16: "ED448",
    }
    return algorithms.get(algorithm, f"Unknown ({algorithm})")
