"""UDP and TCP query engines for DNS resolution."""

import asyncio
import struct
import time
from typing import Tuple

import dns.message
import dns.rdatatype
import dns.flags
import dns.rcode

from .logging_utils import setup_logger

logger = setup_logger(__name__)

DNS_PORT = 53
DEFAULT_TIMEOUT = 5.0
MAX_UDP_SIZE = 4096
MAX_RETRIES = 3


class QueryError(Exception):
    """Base exception for query errors."""
    pass


class TimeoutError(QueryError):
    """Query timed out."""
    pass


class NetworkError(QueryError):
    """Network-level error."""
    pass


async def udp_query(
    server: str,
    message: dns.message.Message,
    timeout: float = DEFAULT_TIMEOUT,
    port: int = DNS_PORT
) -> Tuple[dns.message.Message, float]:
    """
    Send a DNS query over UDP.

    Args:
        server: IP address of DNS server
        message: DNS query message
        timeout: Query timeout in seconds
        port: DNS port (default 53)

    Returns:
        Tuple of (response message, latency in ms)

    Raises:
        TimeoutError: If query times out
        NetworkError: If network error occurs
    """
    wire = message.to_wire()
    start_time = time.time()

    try:
        loop = asyncio.get_event_loop()
        transport, protocol = await asyncio.wait_for(
            loop.create_datagram_endpoint(
                lambda: DNSUDPProtocol(),
                remote_addr=(server, port)
            ),
            timeout=timeout
        )

        try:
            protocol.send_query(wire)
            response_wire = await asyncio.wait_for(
                protocol.get_response(),
                timeout=timeout
            )
        finally:
            transport.close()

        latency_ms = (time.time() - start_time) * 1000
        response = dns.message.from_wire(response_wire)

        if response.id != message.id:
            raise QueryError(f"Response ID mismatch: expected {message.id}, got {response.id}")

        return response, latency_ms

    except asyncio.TimeoutError:
        raise TimeoutError(f"UDP query to {server} timed out after {timeout}s")
    except OSError as e:
        raise NetworkError(f"UDP query to {server} failed: {e}")


async def tcp_query(
    server: str,
    message: dns.message.Message,
    timeout: float = DEFAULT_TIMEOUT,
    port: int = DNS_PORT
) -> Tuple[dns.message.Message, float]:
    """
    Send a DNS query over TCP.

    Args:
        server: IP address of DNS server
        message: DNS query message
        timeout: Query timeout in seconds
        port: DNS port (default 53)

    Returns:
        Tuple of (response message, latency in ms)

    Raises:
        TimeoutError: If query times out
        NetworkError: If network error occurs
    """
    wire = message.to_wire()
    start_time = time.time()

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(server, port),
            timeout=timeout
        )

        try:
            length_prefix = struct.pack("!H", len(wire))
            writer.write(length_prefix + wire)
            await writer.drain()

            length_data = await asyncio.wait_for(
                reader.readexactly(2),
                timeout=timeout
            )
            response_length = struct.unpack("!H", length_data)[0]

            response_wire = await asyncio.wait_for(
                reader.readexactly(response_length),
                timeout=timeout
            )
        finally:
            writer.close()
            await writer.wait_closed()

        latency_ms = (time.time() - start_time) * 1000
        response = dns.message.from_wire(response_wire)

        if response.id != message.id:
            raise QueryError(f"Response ID mismatch: expected {message.id}, got {response.id}")

        return response, latency_ms

    except asyncio.TimeoutError:
        raise TimeoutError(f"TCP query to {server} timed out after {timeout}s")
    except (OSError, asyncio.IncompleteReadError) as e:
        raise NetworkError(f"TCP query to {server} failed: {e}")


async def send_query(
    server: str,
    message: dns.message.Message,
    timeout: float = DEFAULT_TIMEOUT,
    port: int = DNS_PORT,
    use_tcp: bool = False
) -> Tuple[dns.message.Message, float]:
    """
    Send a DNS query with automatic TCP fallback.

    First attempts UDP, falls back to TCP if response is truncated (TC bit set).

    Args:
        server: IP address of DNS server
        message: DNS query message
        timeout: Query timeout in seconds
        port: DNS port (default 53)
        use_tcp: Force TCP mode

    Returns:
        Tuple of (response message, latency in ms)
    """
    if use_tcp:
        return await tcp_query(server, message, timeout, port)

    response, latency = await udp_query(server, message, timeout, port)

    if response.flags & dns.flags.TC:
        logger.debug("Response truncated (TC=1), retrying with TCP")
        return await tcp_query(server, message, timeout, port)

    return response, latency


async def send_query_with_retry(
    server: str,
    message: dns.message.Message,
    timeout: float = DEFAULT_TIMEOUT,
    max_retries: int = MAX_RETRIES,
    port: int = DNS_PORT
) -> Tuple[dns.message.Message, float]:
    """
    Send a DNS query with retries.

    Args:
        server: IP address of DNS server
        message: DNS query message
        timeout: Query timeout in seconds
        max_retries: Maximum number of retry attempts
        port: DNS port (default 53)

    Returns:
        Tuple of (response message, latency in ms)

    Raises:
        QueryError: If all retries fail
    """
    last_error = None

    for attempt in range(max_retries):
        try:
            return await send_query(server, message, timeout, port)
        except TimeoutError as e:
            last_error = e
            logger.debug("Query attempt %d/%d timed out", attempt + 1, max_retries)
            if attempt < max_retries - 1:
                await asyncio.sleep(0.1 * (attempt + 1))
        except NetworkError as e:
            last_error = e
            logger.debug("Query attempt %d/%d failed: %s", attempt + 1, max_retries, e)
            break

    raise last_error or QueryError("Query failed after retries")


def make_query(
    name: str,
    rdtype: dns.rdatatype.RdataType,
    want_dnssec: bool = False
) -> dns.message.Message:
    """
    Create a DNS query message.

    Args:
        name: Domain name to query
        rdtype: Record type to query
        want_dnssec: Set DNSSEC OK (DO) flag

    Returns:
        DNS query message
    """
    message = dns.message.make_query(name, rdtype)
    message.flags |= dns.flags.RD

    if want_dnssec:
        message.use_edns(edns=0, ednsflags=dns.flags.DO, payload=MAX_UDP_SIZE)

    return message


class DNSUDPProtocol(asyncio.DatagramProtocol):
    """Asyncio UDP protocol for DNS queries."""

    def __init__(self):
        self.transport = None
        self.response_future = None
        self._loop = asyncio.get_event_loop()

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if self.response_future and not self.response_future.done():
            self.response_future.set_result(data)

    def error_received(self, exc):
        if self.response_future and not self.response_future.done():
            self.response_future.set_exception(NetworkError(str(exc)))

    def connection_lost(self, exc):
        if exc and self.response_future and not self.response_future.done():
            self.response_future.set_exception(NetworkError(str(exc)))

    def send_query(self, data: bytes):
        self.response_future = self._loop.create_future()
        self.transport.sendto(data)

    async def get_response(self) -> bytes:
        return await self.response_future
