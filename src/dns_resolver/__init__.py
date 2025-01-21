"""DNS Resolver with DNSSEC validation."""

__version__ = "0.1.0"

from .resolver import Resolver
from .models import QueryConfig, ResolutionResult, DNSSECStatus

__all__ = ["Resolver", "QueryConfig", "ResolutionResult", "DNSSECStatus"]
