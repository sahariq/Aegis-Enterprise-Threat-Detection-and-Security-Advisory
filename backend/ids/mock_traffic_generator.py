"""
Mock Traffic Generator for Aegis IDS
Generates synthetic network traffic that flows through the real detection pipeline.
When Mock Mode is ON, this replaces the live traffic source.
"""

from secrets import SystemRandom
import time
import threading
from datetime import datetime, timedelta
from typing import Callable, Optional, Dict, Any
import logging

logger = logging.getLogger(__name__)
secure_random = SystemRandom()


class MockPacket:
    """Represents a synthetic network packet"""
    
    def __init__(self, src_ip: str, dst_ip: str, protocol: str, src_port: int, 
                 dst_port: int, packet_size: int, flags: str, flow_duration: float,
                 bytes_per_second: float, attack_type: Optional[str] = None):
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.protocol = protocol
        self.src_port = src_port
        self.dst_port = dst_port
        self.packet_size = packet_size
        self.flags = flags
        self.timestamp = datetime.utcnow().isoformat()
        self.flow_duration = flow_duration
        self.bytes_per_second = bytes_per_second
        self.attack_type = attack_type
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'src_ip': self.src_ip,
            'dst_ip': self.dst_ip,
            'protocol': self.protocol,
            'src_port': self.src_port,
            'dst_port': self.dst_port,
            'packet_size': self.packet_size,
            'flags': self.flags,
            'timestamp': self.timestamp,
            'flow_duration': self.flow_duration,
            'bytes_per_second': self.bytes_per_second,
            'attack_type': self.attack_type
        }


class MockTrafficProvider:
    """Generates synthetic network traffic for mock mode"""
    
    def __init__(self):
        self.is_running = False
        self.stream_thread: Optional[threading.Thread] = None
        self.callback: Optional[Callable] = None
        
        # IP pools for realistic traffic
        self.internal_ips = [f"192.168.1.{i}" for i in range(10, 100)]
        self.external_ips = [f"10.0.{i}.{j}" for i in range(1, 5) for j in range(1, 50)]
        self.suspicious_ips = ["203.0.113.45", "198.51.100.89", "192.0.2.123"]
        
        # Common ports
        self.common_ports = [80, 443, 22, 21, 25, 53, 3306, 5432, 8080, 8443]
        self.high_ports = list(range(49152, 65535))
    
    def start_stream(self, callback: Callable[[MockPacket], None]) -> None:
        """Start generating synthetic traffic"""
        if self.is_running:
            logger.warning("Mock traffic stream already running")
            return
        
        self.callback = callback
        self.is_running = True
        self.stream_thread = threading.Thread(target=self._stream_loop, daemon=True)
        self.stream_thread.start()
        logger.info("Mock traffic stream started")
    
    def stop_stream(self) -> None:
        """Stop generating synthetic traffic"""
        self.is_running = False
        if self.stream_thread:
            self.stream_thread.join(timeout=5)
        logger.info("Mock traffic stream stopped")
    
    def _stream_loop(self) -> None:
        """Main loop for generating packets"""
        while self.is_running:
            try:
                packet = self._generate_packet()
                if self.callback:
                    self.callback(packet)
                
                # Realistic interval: 200ms to 1500ms
                interval = secure_random.uniform(0.2, 1.5)
                time.sleep(interval)
            except Exception as e:
                logger.error(f"Error generating packet: {e}")
                time.sleep(1)
    
    def _generate_packet(self) -> MockPacket:
        """Generate a packet with weighted traffic distribution"""
        r = secure_random.random()
        
        # 75% benign, 25% attack
        if r < 0.75:
            return self._generate_benign()
        elif r < 0.85:  # 10% SYN Flood
            return self._generate_syn_flood()
        elif r < 0.90:  # 5% MITM ARP
            return self._generate_mitm_arp()
        elif r < 0.95:  # 5% DNS Exfiltration
            return self._generate_dns_exfil()
        else:  # 5% Brute Force
            return self._generate_brute_force()
    
    def _generate_benign(self) -> MockPacket:
        """Generate benign traffic"""
        src_ip = secure_random.choice(self.internal_ips)
        dst_ip = secure_random.choice(self.external_ips)
        protocol = secure_random.choice(['TCP', 'UDP'])
        src_port = secure_random.randint(49152, 65535)
        dst_port = secure_random.choice(self.common_ports)
        packet_size = secure_random.randint(64, 1500)
        flags = 'SYN' if protocol == 'TCP' else 'DATA'
        flow_duration = secure_random.uniform(0.5, 30)
        bytes_per_second = secure_random.uniform(100, 5000)
        
        return MockPacket(
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=protocol,
            src_port=src_port,
            dst_port=dst_port,
            packet_size=packet_size,
            flags=flags,
            flow_duration=flow_duration,
            bytes_per_second=bytes_per_second,
            attack_type='BENIGN'
        )
    
    def _generate_syn_flood(self) -> MockPacket:
        """Generate SYN Flood attack traffic"""
        src_ip = secure_random.choice(self.suspicious_ips)
        dst_ip = secure_random.choice(self.internal_ips)
        src_port = secure_random.randint(1024, 65535)
        dst_port = secure_random.choice([80, 443, 22])
        packet_size = secure_random.randint(40, 60)  # SYN packets are small
        flow_duration = secure_random.uniform(0.1, 2)
        bytes_per_second = secure_random.uniform(10000, 100000)  # High throughput
        
        return MockPacket(
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol='TCP',
            src_port=src_port,
            dst_port=dst_port,
            packet_size=packet_size,
            flags='SYN',
            flow_duration=flow_duration,
            bytes_per_second=bytes_per_second,
            attack_type='SYN_FLOOD'
        )
    
    def _generate_mitm_arp(self) -> MockPacket:
        """Generate MITM ARP attack traffic"""
        src_ip = secure_random.choice(self.suspicious_ips)
        dst_ip = secure_random.choice(self.internal_ips)
        src_port = secure_random.randint(1024, 65535)
        dst_port = secure_random.randint(1024, 65535)
        packet_size = secure_random.randint(64, 512)
        flow_duration = secure_random.uniform(1, 60)
        bytes_per_second = secure_random.uniform(1000, 50000)
        
        return MockPacket(
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=secure_random.choice(['TCP', 'UDP']),
            src_port=src_port,
            dst_port=dst_port,
            packet_size=packet_size,
            flags='ARP',
            flow_duration=flow_duration,
            bytes_per_second=bytes_per_second,
            attack_type='MITM_ARP'
        )
    
    def _generate_dns_exfil(self) -> MockPacket:
        """Generate DNS Exfiltration attack traffic"""
        src_ip = secure_random.choice(self.internal_ips)
        dst_ip = secure_random.choice(self.suspicious_ips)
        src_port = secure_random.randint(49152, 65535)
        dst_port = 53  # DNS port
        packet_size = secure_random.randint(100, 512)  # DNS queries with data
        flow_duration = secure_random.uniform(0.5, 10)
        bytes_per_second = secure_random.uniform(500, 10000)
        
        return MockPacket(
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol='UDP',
            src_port=src_port,
            dst_port=dst_port,
            packet_size=packet_size,
            flags='DNS',
            flow_duration=flow_duration,
            bytes_per_second=bytes_per_second,
            attack_type='DNS_EXFIL'
        )
    
    def _generate_brute_force(self) -> MockPacket:
        """Generate Brute Force attack traffic"""
        src_ip = secure_random.choice(self.suspicious_ips)
        dst_ip = secure_random.choice(self.internal_ips)
        src_port = secure_random.randint(1024, 65535)
        dst_port = secure_random.choice([22, 3306, 5432])  # SSH, MySQL, PostgreSQL
        packet_size = secure_random.randint(64, 256)
        flow_duration = secure_random.uniform(0.1, 5)
        bytes_per_second = secure_random.uniform(100, 5000)
        
        return MockPacket(
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol='TCP',
            src_port=src_port,
            dst_port=dst_port,
            packet_size=packet_size,
            flags='PSH',
            flow_duration=flow_duration,
            bytes_per_second=bytes_per_second,
            attack_type='BRUTE_FORCE'
        )


# Global instance
_mock_provider: Optional[MockTrafficProvider] = None


def get_mock_provider() -> MockTrafficProvider:
    """Get or create the global mock traffic provider"""
    global _mock_provider
    if _mock_provider is None:
        _mock_provider = MockTrafficProvider()
    return _mock_provider
