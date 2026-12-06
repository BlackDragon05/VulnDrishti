"""External threat-intelligence integrations package."""

from app.integrations.base import IntegrationLookupResult, ProviderDescriptor
from app.integrations.cache import TTLCache
from app.integrations.crtsh import CrtShProvider
from app.integrations.manager import IntegrationManager
from app.integrations.nvd import NvdProvider
from app.integrations.virustotal import VirusTotalProvider

__all__ = [
    "CrtShProvider",
    "IntegrationLookupResult",
    "IntegrationManager",
    "NvdProvider",
    "ProviderDescriptor",
    "TTLCache",
    "VirusTotalProvider",
]
