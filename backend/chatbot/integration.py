# backend/chatbot/integration.py

import logging
from typing import Any, Dict, List, Optional
import asyncio
import aiohttp

from backend.auth import internal_headers

# IDS Imports (direct)
try:
    from backend.ids.mock_alert_generator import get_alert_generator
    IDS_IMPORT_AVAILABLE = True
except ImportError as e:
    IDS_IMPORT_AVAILABLE = False
    logging.debug(f"IDS direct import not available: {e}")

# Pentest Imports (direct)
try:
    from backend.pentest.api import get_matcher
    PENTEST_IMPORT_AVAILABLE = True
except ImportError as e:
    PENTEST_IMPORT_AVAILABLE = False
    logging.debug(f"Pentest direct import not available: {e}")

logger = logging.getLogger(__name__)


class IDSIntegrator:
    """
    Integrates with IDS alert system. Uses direct import if available, else falls back to HTTP API.
    """
    def __init__(self, api_url: str = "http://localhost:8000/api/ids"):
        self.api_url = api_url
        self.use_direct = IDS_IMPORT_AVAILABLE
        self.alert_gen = None
        
        if self.use_direct:
            try:
                self.alert_gen = get_alert_generator()
                logger.info("IDSIntegrator initialized with direct import")
            except Exception as e:
                logger.error(f"IDS direct import failed: {e}")
                self.use_direct = False

    def check_connection(self) -> bool:
        """Check if IDS system is available"""
        try:
            if self.use_direct:
                return self.alert_gen is not None
            else:
                import requests
                response = requests.get(f"{self.api_url}/health", headers=internal_headers(), timeout=2)
                return response.status_code == 200
        except Exception as e:
            logger.warning(f"IDS connection check failed: {e}")
            return False

    async def get_recent_alerts(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Get recent IDS alerts"""
        if self.use_direct and self.alert_gen:
            try:
                # Check if the method exists
                if hasattr(self.alert_gen, 'get_recent_alerts'):
                    return self.alert_gen.get_recent_alerts(limit)
                else:
                    # Try alternative method names
                    if hasattr(self.alert_gen, 'get_alerts'):
                        alerts = self.alert_gen.get_alerts()
                        return alerts[:limit] if alerts else []
            except Exception as e:
                logger.error(f"IDS direct call failed: {e}")
                self.use_direct = False
        
        # Fallback to HTTP
        try:
            async with aiohttp.ClientSession(headers=internal_headers()) as session:
                async with session.get(f"{self.api_url}/alerts?limit={limit}", timeout=5) as resp:
                    if resp.status == 200:
                        return await resp.json()
                    else:
                        logger.error(f"IDS API error: {resp.status}")
                        return []
        except asyncio.TimeoutError:
            logger.error(f"IDS API timeout")
            return []
        except Exception as e:
            logger.error(f"IDS API unreachable: {e}")
            return []

    async def get_alert_stats(self) -> Dict[str, Any]:
        """Get IDS alert statistics"""
        if self.use_direct and self.alert_gen:
            try:
                if hasattr(self.alert_gen, 'get_alert_stats'):
                    return self.alert_gen.get_alert_stats()
                else:
                    return {"total_alerts": 0, "by_severity": {}}
            except Exception as e:
                logger.error(f"IDS direct stats failed: {e}")
                self.use_direct = False
        
        # Fallback to HTTP
        try:
            async with aiohttp.ClientSession(headers=internal_headers()) as session:
                async with session.get(f"{self.api_url}/stats", timeout=5) as resp:
                    if resp.status == 200:
                        return await resp.json()
                    else:
                        logger.error(f"IDS API stats error: {resp.status}")
                        return {}
        except Exception as e:
            logger.error(f"IDS API stats unreachable: {e}")
            return {}

    async def clear_alerts(self) -> bool:
        """Clear all IDS alerts"""
        if self.use_direct and self.alert_gen:
            try:
                if hasattr(self.alert_gen, 'clear_alerts'):
                    self.alert_gen.clear_alerts()
                    return True
            except Exception as e:
                logger.error(f"IDS direct clear failed: {e}")
                self.use_direct = False
        
        # Fallback to HTTP
        try:
            async with aiohttp.ClientSession(headers=internal_headers()) as session:
                async with session.post(f"{self.api_url}/alerts/clear", timeout=5) as resp:
                    return resp.status == 200
        except Exception as e:
            logger.error(f"IDS API clear unreachable: {e}")
            return False


class PentestIntegrator:
    """
    Integrates with Pentest scanner and matcher. Uses direct import if available, else falls back to HTTP API.
    """
    def __init__(self, api_url: str = "http://localhost:8000/api/pentest"):
        self.api_url = api_url
        self.use_direct = PENTEST_IMPORT_AVAILABLE
        self.matcher = None
        self._last_scan = None
        self._scan_history = []
        
        if self.use_direct:
            try:
                self.matcher = get_matcher()
                logger.info("PentestIntegrator initialized with direct import")
            except Exception as e:
                logger.error(f"Pentest matcher import failed: {e}")
                self.use_direct = False

    def check_connection(self) -> bool:
        """Check if pentest system is available"""
        try:
            if self.use_direct:
                return self.matcher is not None
            else:
                import requests
                response = requests.get(f"{self.api_url}/health", headers=internal_headers(), timeout=2)
                return response.status_code == 200
        except Exception as e:
            logger.warning(f"Pentest connection check failed: {e}")
            return False

    async def get_recent_results(self, limit: int = 5) -> List[Dict[str, Any]]:
        """Get most recent pentest results (compatible with app.py)"""
        if self.use_direct and self._last_scan:
            # Return full scan object so advisor can extract target, vulnerabilities, etc.
            return [self._last_scan]
        
        # Try to get from history via API
        try:
            history = await self.get_scan_history()
            return history[:limit]
        except Exception as e:
            logger.error(f"Failed to get recent results: {e}")
            return []

    def get_recent_results_sync(self, limit: int = 5) -> List[Dict[str, Any]]:
        """Synchronous version for backward compatibility"""
        if self._last_scan:
            return [self._last_scan.get("result", {})]
        return []

    async def get_scan_history(self) -> List[Dict[str, Any]]:
        """Get history of all scans"""
        if self.use_direct:
            try:
                return self._scan_history.copy()
            except Exception as e:
                logger.error(f"Pentest direct get_scan_history failed: {e}")
                self.use_direct = False
        
        # Fallback to HTTP
        try:
            async with aiohttp.ClientSession(headers=internal_headers()) as session:
                async with session.get(f"{self.api_url}/history", timeout=10) as resp:
                    if resp.status == 200:
                        history = await resp.json()
                        # Update local cache
                        self._scan_history = history
                        return history
                    else:
                        logger.error(f"Pentest API get_scan_history error: {resp.status}")
                        return []
        except Exception as e:
            logger.error(f"Pentest API get_scan_history unreachable: {e}")
            return []
