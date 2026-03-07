"""
Mock Mode Controller for Aegis IDS
Orchestrates mock traffic generation and alert processing.
Manages start/stop of mock streams and agent simulation.
"""

import logging
import threading
import time
from secrets import SystemRandom
from typing import Optional, Callable, Dict, Any
from datetime import datetime

logger = logging.getLogger(__name__)
secure_random = SystemRandom()


class AgentSimulator:
    """Simulates agent metrics for mock mode"""
    
    def __init__(self):
        self.is_running = False
        self.metrics = {
            'heartbeat_seconds': 0,
            'cpu_usage': 30,
            'memory_gb': 1.0,
            'throughput_mbps': 5.0
        }
        self.update_thread: Optional[threading.Thread] = None
    
    def start(self) -> None:
        """Start agent simulation"""
        if self.is_running:
            return
        
        self.is_running = True
        self.update_thread = threading.Thread(target=self._update_loop, daemon=True)
        self.update_thread.start()
        logger.info("Agent simulator started")
    
    def stop(self) -> None:
        """Stop agent simulation"""
        self.is_running = False
        if self.update_thread:
            self.update_thread.join(timeout=5)
        logger.info("Agent simulator stopped")
    
    def _update_loop(self) -> None:
        """Update metrics periodically"""
        while self.is_running:
            try:
                # Heartbeat: increment every second, reset at 60
                self.metrics['heartbeat_seconds'] = (self.metrics['heartbeat_seconds'] + 1) % 60
                
                # CPU: fluctuate between 20-60%
                self.metrics['cpu_usage'] = secure_random.uniform(20, 60)
                
                # Memory: fluctuate between 800MB-1.5GB
                self.metrics['memory_gb'] = secure_random.uniform(0.8, 1.5)
                
                # Throughput: fluctuate between 2-10 Mbps
                self.metrics['throughput_mbps'] = secure_random.uniform(2, 10)
                
                time.sleep(1)
            except Exception as e:
                logger.error(f"Error updating agent metrics: {e}")
                time.sleep(1)
    
    def get_metrics(self) -> Dict[str, Any]:
        """Get current agent metrics"""
        return self.metrics.copy()


class MockModeController:
    """Controls mock mode operation"""
    
    def __init__(self, model_registry=None):
        self.model_registry = model_registry
        self.is_mock_mode = False
        self.agent_simulator = AgentSimulator()
        self.traffic_provider = None
        self.alert_generator = None
        self.alert_callback: Optional[Callable] = None
    
    def enable_mock_mode(self, alert_callback: Optional[Callable] = None) -> None:
        """Enable mock mode"""
        if self.is_mock_mode:
            logger.warning("Mock mode already enabled")
            return
        
        try:
            from backend.ids.mock_traffic_generator import get_mock_provider
            from backend.ids.mock_alert_generator import get_alert_generator
            
            self.traffic_provider = get_mock_provider()
            self.alert_generator = get_alert_generator(self.model_registry)
            self.alert_callback = alert_callback
            
            # Start agent simulation
            self.agent_simulator.start()
            
            # Start traffic generation
            self.traffic_provider.start_stream(self._on_packet)
            
            self.is_mock_mode = True
            logger.info("Mock mode enabled")
        except Exception as e:
            logger.error(f"Error enabling mock mode: {e}")
            self.is_mock_mode = False
    
    def disable_mock_mode(self) -> None:
        """Disable mock mode"""
        if not self.is_mock_mode:
            logger.warning("Mock mode not enabled")
            return
        
        try:
            # Stop traffic generation
            if self.traffic_provider:
                self.traffic_provider.stop_stream()
            
            # Stop agent simulation
            self.agent_simulator.stop()
            
            self.is_mock_mode = False
            logger.info("Mock mode disabled")
        except Exception as e:
            logger.error(f"Error disabling mock mode: {e}")
    
    def _on_packet(self, packet) -> None:
        """Callback when a synthetic packet is generated"""
        try:
            # Convert packet to dict
            packet_dict = packet.to_dict() if hasattr(packet, 'to_dict') else packet
            
            # Process through alert generator
            if self.alert_generator:
                alert = self.alert_generator.process_packet(packet_dict)
                
                # If alert generated, call callback
                if alert and self.alert_callback:
                    self.alert_callback(alert)
        except Exception as e:
            logger.error(f"Error processing packet: {e}")
    
    def get_status(self) -> Dict[str, Any]:
        """Get mock mode status"""
        return {
            'is_mock_mode': self.is_mock_mode,
            'agent_metrics': self.agent_simulator.get_metrics() if self.is_mock_mode else None,
            'alert_stats': self.alert_generator.get_alert_stats() if self.alert_generator else None
        }
    
    def get_recent_alerts(self, limit: int = 50) -> list:
        """Get recent mock alerts"""
        if self.alert_generator:
            return self.alert_generator.get_recent_alerts(limit)
        return []
    
    def clear_alerts(self) -> None:
        """Clear mock alerts"""
        if self.alert_generator:
            self.alert_generator.clear_alerts()


# Global instance
_mock_controller: Optional[MockModeController] = None


def get_mock_controller(model_registry=None) -> MockModeController:
    """Get or create the global mock mode controller"""
    global _mock_controller
    if _mock_controller is None:
        _mock_controller = MockModeController(model_registry)
    return _mock_controller
