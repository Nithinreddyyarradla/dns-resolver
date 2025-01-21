# DNS Resolver with DNSSEC Validation

A fully iterative DNS resolver built from scratch in Python. Performs resolution starting from root servers, following referrals through TLD to authoritative nameservers, with optional DNSSEC chain-of-trust verification.

## Features

- **Iterative Resolution** - Full recursive resolution from root servers (not a stub resolver)
- **UDP + TCP Support** - UDP-first with automatic TCP fallback for truncated responses
- **DNSSEC Validation** - Chain-of-trust verification (DS → DNSKEY → RRSIG)
- **TTL-Aware Caching** - Caches answers, NS referrals, and DNSSEC records
- **Resolution Tracing** - Visualize the path from root → TLD → authoritative
- **Async Architecture** - Built on asyncio for efficient network I/O

## Architecture

```
┌─────────────┐
│   CLI       │  dns-resolve resolve example.com --trace
└──────┬──────┘
       │
       ▼
┌─────────────────────────────────────────────────────────┐
│              Resolver Orchestrator                       │
│  - Controls iterative resolution flow                    │
│  - Manages referrals, retries, CNAME chasing            │
└──────┬──────────────────┬───────────────────┬───────────┘
       │                  │                   │
       ▼                  ▼                   ▼
┌─────────────┐    ┌─────────────┐    ┌─────────────┐
│ Query Engine│    │    Cache    │    │   DNSSEC    │
│ UDP/TCP     │    │ TTL-aware   │    │  Validator  │
└─────────────┘    └─────────────┘    └─────────────┘
```

## Installation

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/dns-resolver.git
cd dns-resolver

# Install with pip (editable mode)
pip install -e ".[dev]"
```

## Usage

### Basic Resolution

```bash
# Resolve A record
dns-resolve resolve example.com

# Resolve different record types
dns-resolve resolve google.com -t MX
dns-resolve resolve google.com -t AAAA
dns-resolve resolve google.com -t NS
dns-resolve resolve google.com -t TXT
```

### With Tracing

```bash
# Show resolution path from root to authoritative
dns-resolve trace google.com
```

Output:
```
============================================================
Resolution Trace for: google.com (A)
============================================================

Hop 1: .
  198.41.0.4 (a.root-servers.net) -> referral (15.2ms)

Hop 2: com.
  192.5.6.30 (a.gtld-servers.net.) -> referral (25.1ms)

Hop 3: google.com.
  216.239.34.10 (ns2.google.com.) -> answer (18.3ms)

============================================================
Total time: 58.6ms
============================================================
```

### DNSSEC Validation

```bash
# Resolve with DNSSEC validation
dns-resolve resolve cloudflare.com --dnssec -v

# Validate DNSSEC for a domain
dns-resolve validate cloudflare.com
```

### JSON Output

```bash
dns-resolve resolve example.com --json
```

## Project Structure

```
dns_resolver/
├── pyproject.toml
├── README.md
├── src/
│   └── dns_resolver/
│       ├── __init__.py
│       ├── cli.py              # CLI interface (click)
│       ├── resolver.py         # Main orchestrator
│       ├── query.py            # UDP/TCP query engines
│       ├── referral.py         # NS referral processor
│       ├── cache.py            # TTL-aware cache layer
│       ├── dnssec.py           # DNSSEC validation
│       ├── models.py           # Data classes
│       └── logging_utils.py    # Tracing utilities
└── tests/
    ├── conftest.py
    ├── test_cache.py
    ├── test_query.py
    ├── test_resolver.py
    └── test_dnssec.py
```

## How It Works

### Iterative Resolution Flow

1. **Start at Root** - Query one of the 13 root servers
2. **Follow Referrals** - Root refers to TLD (.com, .org, etc.)
3. **TLD Referral** - TLD refers to authoritative nameserver
4. **Get Answer** - Authoritative server returns the final answer
5. **Cache Results** - Store with TTL for future queries

### DNSSEC Validation Flow

1. Fetch DS record from parent zone
2. Fetch DNSKEY from child zone (contains KSK + ZSK)
3. Verify DS matches hash of KSK
4. Verify RRSIG signature using ZSK
5. Recursively validate up to root trust anchor

## Running Tests

```bash
# Run all tests
pytest

# Run with verbose output
pytest -v

# Run only unit tests (skip integration)
pytest -m "not integration"

# Run only integration tests
pytest -m "integration"
```

## Dependencies

- **dnspython** - DNS message parsing and DNSSEC primitives
- **click** - CLI framework
- **pytest** / **pytest-asyncio** - Testing

## Technical Highlights

- Pure Python async implementation using `asyncio`
- Custom UDP/TCP protocol handlers for DNS wire format
- Lazy TTL eviction in cache layer
- CNAME chain following with loop detection
- Glue record handling for in-bailiwick nameservers
- Root server hints with round-robin/random selection

## License

MIT License
