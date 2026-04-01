# backend/chatbot/integration.py

import logging
import uuid
from typing import Any, Dict, List, Optional
import asyncio
import aiohttp

# IDS Imports (direct)
try:
    from backend.ids.mock_alert_generator import get_alert_generator
    IDS_IMPORT_AVAILABLE = True
except ImportError as e:
    IDS_IMPORT_AVAILABLE = False
    logging.debug(f"IDS direct import not available: {e}")

# Pentest Imports (direct)
try:
    from backend.pentest.api import get_matcher, DockerNmapScanner, parse_nmap_xml
    PENTEST_IMPORT_AVAILABLE = True
except ImportError as e:
    PENTEST_IMPORT_AVAILABLE = False
    logging.debug(f"Pentest direct import not available: {e}")

# Try to import RiskScorer
try:
    from backend.pentest.risk_scorer import RiskScorer
except ImportError as e:
    # Create a mock RiskScorer if not available
    class RiskScorer:
        @staticmethod
        def calculate(vuln):
            # Simple mock risk calculation
            if hasattr(vuln, 'cvss_score') and vuln.cvss_score:
                return float(vuln.cvss_score)
            return 5.0
    logging.debug(f"RiskScorer not available, using mock: {e}")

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
                response = requests.get(f"{self.api_url}/health", timeout=2)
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
            async with aiohttp.ClientSession() as session:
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
            async with aiohttp.ClientSession() as session:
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
            async with aiohttp.ClientSession() as session:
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
                response = requests.get(f"{self.api_url}/health", timeout=2)
                return response.status_code == 200
        except Exception as e:
            logger.warning(f"Pentest connection check failed: {e}")
            return False

    async def get_recent_results(self, limit: int = 5) -> List[Dict[str, Any]]:
        """Get most recent pentest results (compatible with app.py)"""
        if self.use_direct and self._last_scan:
            # Return results from last scan
            scan_result = self._last_scan.get("result", {})
            return [scan_result] if scan_result else []
        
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

    async def start_scan(self, target: str, scan_type: str = "quick") -> Optional[str]:
        """Start a new pentest scan"""
        scan_id = str(uuid.uuid4())
        
        if self.use_direct:
            try:
                # Check if DockerNmapScanner is available
                if 'DockerNmapScanner' in globals() and DockerNmapScanner:
                    # Direct: run scan synchronously (blocking)
                    raw_xml = DockerNmapScanner.run_scan(target, scan_type)
                    parsed = parse_nmap_xml(raw_xml) if 'parse_nmap_xml' in globals() else {"hosts": []}
                    
                    # Enrich with vulnerabilities if matcher available
                    if self.matcher:
                        for host in parsed.get("hosts", []):
                            for port in host.get("ports", []):
                                product = port.get("product")
                                service = port.get("service")
                                query = product if product else service
                                version = port.get("version")
                                
                                if query and self.matcher:
                                    try:
                                        vulns = self.matcher.match(query, version)
                                        enriched_vulns = []
                                        for v in vulns:
                                            # Add severity score
                                            if hasattr(v, 'dict'):
                                                v_dict = v.dict(exclude_none=True)
                                            else:
                                                v_dict = {"name": str(v), "severity": "medium"}
                                            
                                            v_dict["severity_score"] = RiskScorer.calculate(v)
                                            enriched_vulns.append(v_dict)
                                        
                                        port["vulnerabilities"] = enriched_vulns
                                        if enriched_vulns:
                                            max_score = max(v.get("severity_score", 0) for v in enriched_vulns)
                                            port["risk_score"] = max_score
                                            port["vuln_count"] = len(enriched_vulns)
                                    except Exception as e:
                                        logger.error(f"Vulnerability enrichment failed: {e}")
                    
                    # Store result
                    self._last_scan = {
                        "scan_id": scan_id, 
                        "target": target,
                        "scan_type": scan_type,
                        "status": "completed", 
                        "result": parsed,
                        "timestamp": asyncio.get_event_loop().time()
                    }
                    self._scan_history.append(self._last_scan)
                    return scan_id
                else:
                    logger.error("DockerNmapScanner not available")
                    self.use_direct = False
            except Exception as e:
                logger.error(f"Pentest direct scan failed: {e}")
                self.use_direct = False
        
        # Fallback to HTTP
        try:
            async with aiohttp.ClientSession() as session:
                payload = {"target": target, "scan_type": scan_type}
                async with session.post(f"{self.api_url}/scan", json=payload, timeout=30) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        returned_id = data.get("scan_id")
                        
                        # Store minimal info
                        self._last_scan = {
                            "scan_id": returned_id,
                            "target": target,
                            "scan_type": scan_type,
                            "status": "started",
                            "timestamp": asyncio.get_event_loop().time()
                        }
                        self._scan_history.append(self._last_scan)
                        return returned_id
                    else:
                        logger.error(f"Pentest API scan error: {resp.status}")
                        return None
        except asyncio.TimeoutError:
            logger.error("Pentest API scan timeout")
            return None
        except Exception as e:
            logger.error(f"Pentest API scan unreachable: {e}")
            return None

    async def get_scan_results(self, scan_id: str) -> Dict[str, Any]:
        """Get results for a specific scan"""
        if self.use_direct:
            try:
                # Return last scan if scan_id matches
                if self._last_scan and self._last_scan.get("scan_id") == scan_id:
                    return self._last_scan
                else:
                    # Check history
                    for scan in self._scan_history:
                        if scan.get("scan_id") == scan_id:
                            return scan
                    
                    logger.error(f"No direct scan with id {scan_id}")
                    return {"error": "Scan not found", "scan_id": scan_id}
            except Exception as e:
                logger.error(f"Pentest direct get_scan_results failed: {e}")
                self.use_direct = False
        
        # Fallback to HTTP
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(f"{self.api_url}/results/{scan_id}", timeout=10) as resp:
                    if resp.status == 200:
                        return await resp.json()
                    else:
                        logger.error(f"Pentest API get_scan_results error: {resp.status}")
                        return {"error": f"API error {resp.status}", "scan_id": scan_id}
        except Exception as e:
            logger.error(f"Pentest API get_scan_results unreachable: {e}")
            return {"error": str(e), "scan_id": scan_id}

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
            async with aiohttp.ClientSession() as session:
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

    async def get_scan_status(self, scan_id: str) -> Dict[str, Any]:
        """Get status of a specific scan"""
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(f"{self.api_url}/status/{scan_id}", timeout=5) as resp:
                    if resp.status == 200:
                        return await resp.json()
                    else:
                        return {"scan_id": scan_id, "status": "unknown"}
        except Exception as e:
            logger.error(f"Failed to get scan status: {e}")
            return {"scan_id": scan_id, "status": "error", "error": str(e)}