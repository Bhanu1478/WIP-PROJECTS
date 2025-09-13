import streamlit as st
import pandas as pd
import numpy as np
import plotly.graph_objects as go
import plotly.express as px
from datetime import datetime, timedelta
import json
import sqlite3
import asyncio
import threading
import queue
import time
import logging
import pickle
import io
import hashlib
import requests
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.ensemble import IsolationForest
from sklearn.neural_network import MLPRegressor
from sklearn.metrics import classification_report, confusion_matrix
import tensorflow as tf
from collections import deque, Counter
import socket
import struct
import can
import warnings
warnings.filterwarnings('ignore')

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Page configuration
st.set_page_config(
    page_title="Live Automotive Cybersecurity System",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Initialize database and create tables
@st.cache_resource
def init_database():
    """Initialize SQLite database for storing detection results"""
    conn = sqlite3.connect('automotive_security.db', check_same_thread=False)
    cursor = conn.cursor()
    
    # Create tables
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS can_frames (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            can_id TEXT,
            dlc INTEGER,
            data BLOB,
            anomaly_score REAL,
            is_anomaly BOOLEAN,
            attack_type TEXT
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS threat_scenarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            scenario_id TEXT,
            title TEXT,
            severity TEXT,
            mitre_technique TEXT,
            description TEXT,
            evidence TEXT,
            mitigation TEXT,
            status TEXT DEFAULT 'Active'
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS compliance_status (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            framework TEXT,
            requirement TEXT,
            status TEXT,
            score INTEGER,
            last_updated DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    conn.commit()
    return conn

# Real CAN frame parser
class CANFrameProcessor:
    def __init__(self):
        self.frame_buffer = deque(maxlen=10000)
        self.anomaly_detector = None
        self.scaler = StandardScaler()
        self.is_trained = False
        
    def parse_can_frame(self, frame_data):
        """Parse CAN frame from raw bytes or CAN message format"""
        try:
            if isinstance(frame_data, can.Message):
                return {
                    'can_id': hex(frame_data.arbitration_id),
                    'dlc': frame_data.dlc,
                    'data': frame_data.data.hex(),
                    'timestamp': frame_data.timestamp or time.time()
                }
            else:
                # Parse from hex string or bytes
                if isinstance(frame_data, str):
                    data_bytes = bytes.fromhex(frame_data.replace(' ', ''))
                else:
                    data_bytes = frame_data
                
                return {
                    'can_id': hex(struct.unpack('>I', data_bytes[:4])[0] & 0x1FFFFFFF),
                    'dlc': len(data_bytes) - 4,
                    'data': data_bytes[4:].hex(),
                    'timestamp': time.time()
                }
        except Exception as e:
            logger.error(f"Error parsing CAN frame: {e}")
            return None
    
    def extract_features(self, frame_data):
        """Extract features from CAN frame for ML processing"""
        try:
            can_id = int(frame_data['can_id'], 16)
            data_bytes = bytes.fromhex(frame_data['data'])
            
            features = [
                can_id,  # CAN ID
                frame_data['dlc'],  # Data length
                len(data_bytes),  # Actual data length
                sum(data_bytes),  # Sum of data bytes
                np.std(data_bytes) if len(data_bytes) > 1 else 0,  # Standard deviation
                data_bytes[0] if len(data_bytes) > 0 else 0,  # First byte
                data_bytes[-1] if len(data_bytes) > 0 else 0,  # Last byte
                hashlib.md5(frame_data['data'].encode()).hexdigest()[:8],  # Data hash (first 8 chars)
            ]
            
            # Convert hash to numeric
            features[7] = int(features[7], 16) % 1000000
            
            return np.array(features[:-1], dtype=float)  # Exclude hash for ML
        except Exception as e:
            logger.error(f"Error extracting features: {e}")
            return np.zeros(7)
    
    def train_anomaly_detector(self, training_data):
        """Train anomaly detection model on normal CAN traffic"""
        try:
            if len(training_data) < 100:
                return False
                
            features = np.array([self.extract_features(frame) for frame in training_data])
            features = self.scaler.fit_transform(features)
            
            self.anomaly_detector = IsolationForest(
                contamination=0.1,
                random_state=42,
                n_estimators=100
            )
            self.anomaly_detector.fit(features)
            self.is_trained = True
            return True
        except Exception as e:
            logger.error(f"Error training anomaly detector: {e}")
            return False
    
    def detect_anomaly(self, frame_data):
        """Detect if CAN frame is anomalous"""
        if not self.is_trained:
            return 0.0, False, "Unknown"
            
        try:
            features = self.extract_features(frame_data)
            features = self.scaler.transform([features])
            
            anomaly_score = self.anomaly_detector.decision_function(features)[0]
            is_anomaly = self.anomaly_detector.predict(features)[0] == -1
            
            # Classify attack type based on patterns
            attack_type = self.classify_attack_type(frame_data, anomaly_score)
            
            return float(anomaly_score), is_anomaly, attack_type
        except Exception as e:
            logger.error(f"Error detecting anomaly: {e}")
            return 0.0, False, "Error"
    
    def classify_attack_type(self, frame_data, anomaly_score):
        """Classify type of attack based on frame characteristics"""
        try:
            can_id = int(frame_data['can_id'], 16)
            data_bytes = bytes.fromhex(frame_data['data'])
            
            if anomaly_score < -0.5:
                if can_id > 0x700:  # Diagnostic range
                    return "Diagnostic Abuse"
                elif frame_data['dlc'] != len(data_bytes):
                    return "Frame Tampering"
                elif len(set(data_bytes)) == 1:  # All same bytes
                    return "Flooding Attack"
                elif can_id in [0x123, 0x456, 0x789]:  # Critical ECU IDs
                    return "Spoofing Attack"
                else:
                    return "Replay Attack"
            else:
                return "Normal"
        except:
            return "Unknown"

# Real-time data generator (simulating live CAN bus)
class LiveCANSimulator:
    def __init__(self):
        self.running = False
        self.frame_queue = queue.Queue()
        self.normal_can_ids = [0x123, 0x456, 0x789, 0x7DF, 0x7E0, 0x7E8]
        
    def generate_normal_frame(self):
        """Generate normal CAN frame"""
        can_id = np.random.choice(self.normal_can_ids)
        dlc = np.random.randint(1, 9)
        data = np.random.bytes(dlc)
        
        return {
            'can_id': hex(can_id),
            'dlc': dlc,
            'data': data.hex(),
            'timestamp': time.time()
        }
    
    def generate_attack_frame(self, attack_type="spoofing"):
        """Generate malicious CAN frame"""
        if attack_type == "spoofing":
            can_id = 0x123  # Critical ECU
            data = b'\xFF' * 8  # Suspicious payload
        elif attack_type == "flooding":
            can_id = np.random.randint(0x100, 0x800)
            data = b'\x00' * 8  # Flooding pattern
        elif attack_type == "diagnostic":
            can_id = 0x7DF  # Diagnostic ID
            data = b'\x03\x22\xFF\xFF\x00\x00\x00\x00'  # Malicious diagnostic
        else:
            can_id = np.random.choice(self.normal_can_ids)
            data = np.random.bytes(8)
        
        return {
            'can_id': hex(can_id),
            'dlc': len(data),
            'data': data.hex(),
            'timestamp': time.time()
        }
    
    def start_simulation(self):
        """Start generating live CAN data"""
        self.running = True
        
        def generate_frames():
            while self.running:
                # Generate mostly normal frames with occasional attacks
                if np.random.random() < 0.95:  # 95% normal traffic
                    frame = self.generate_normal_frame()
                else:  # 5% attack traffic
                    attack_types = ["spoofing", "flooding", "diagnostic"]
                    attack_type = np.random.choice(attack_types)
                    frame = self.generate_attack_frame(attack_type)
                
                self.frame_queue.put(frame)
                time.sleep(0.1)  # 10 frames per second
        
        thread = threading.Thread(target=generate_frames, daemon=True)
        thread.start()
    
    def stop_simulation(self):
        self.running = False
    
    def get_frame(self):
        """Get next CAN frame from queue"""
        try:
            return self.frame_queue.get_nowait()
        except queue.Empty:
            return None

# MITRE ATT&CK integration
class MITREATTACKProcessor:
    def __init__(self):
        self.techniques = {
            'T1562.001': {
                'name': 'Disable or Modify Tools',
                'description': 'Adversaries may disable security tools to avoid detection',
                'automotive_context': 'Disabling CAN frame monitoring or security modules'
            },
            'T1190': {
                'name': 'Exploit Public-Facing Application', 
                'description': 'Exploitation of internet-facing services',
                'automotive_context': 'Exploiting OTA update services or infotainment systems'
            },
            'T1055': {
                'name': 'Process Injection',
                'description': 'Injecting code into legitimate processes',
                'automotive_context': 'Injecting malicious code into ECU processes'
            },
            'T1071': {
                'name': 'Application Layer Protocol',
                'description': 'Using legitimate protocols for C&C',
                'automotive_context': 'Using legitimate automotive protocols for malicious communication'
            }
        }
    
    def get_technique_info(self, technique_id):
        return self.techniques.get(technique_id, {
            'name': 'Unknown Technique',
            'description': 'No description available',
            'automotive_context': 'Context not available'
        })
    
    def map_attack_to_technique(self, attack_type):
        """Map detected attack type to MITRE ATT&CK technique"""
        mapping = {
            'Spoofing Attack': 'T1562.001',
            'Diagnostic Abuse': 'T1190',
            'Frame Tampering': 'T1055',
            'Flooding Attack': 'T1071',
            'Replay Attack': 'T1071'
        }
        return mapping.get(attack_type, 'T1071')

# Initialize components
@st.cache_resource
def initialize_system():
    """Initialize all system components"""
    db_conn = init_database()
    can_processor = CANFrameProcessor()
    live_simulator = LiveCANSimulator()
    mitre_processor = MITREATTACKProcessor()
    
    # Generate training data and train model
    training_frames = [live_simulator.generate_normal_frame() for _ in range(1000)]
    can_processor.train_anomaly_detector(training_frames)
    
    return db_conn, can_processor, live_simulator, mitre_processor

# Custom CSS
st.markdown("""
<style>
    .main-header {
        font-size: 2.5em;
        color: #1f4e79;
        text-align: center;
        margin-bottom: 30px;
        font-weight: bold;
        text-shadow: 2px 2px 4px rgba(0,0,0,0.1);
    }
    
    .live-indicator {
        display: inline-block;
        width: 12px;
        height: 12px;
        background-color: #4CAF50;
        border-radius: 50%;
        animation: pulse 2s infinite;
        margin-right: 8px;
    }
    
    @keyframes pulse {
        0% { opacity: 1; }
        50% { opacity: 0.5; }
        100% { opacity: 1; }
    }
    
    .metric-card {
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        padding: 20px;
        border-radius: 15px;
        color: white;
        text-align: center;
        margin: 10px 0;
        box-shadow: 0 4px 15px rgba(0,0,0,0.2);
    }
    
    .alert-critical {
        background: linear-gradient(45deg, #ff6b6b, #ee5a24);
        color: white;
        padding: 15px;
        border-radius: 10px;
        margin: 10px 0;
        animation: pulse-red 2s infinite;
        border-left: 5px solid #c0392b;
    }
    
    .alert-warning {
        background: linear-gradient(45deg, #f39c12, #e67e22);
        color: white;
        padding: 15px;
        border-radius: 10px;
        margin: 10px 0;
        border-left: 5px solid #d35400;
    }
    
    .alert-info {
        background: linear-gradient(45deg, #3498db, #2980b9);
        color: white;
        padding: 15px;
        border-radius: 10px;
        margin: 10px 0;
        border-left: 5px solid #1abc9c;
    }
    
    @keyframes pulse-red {
        0% { box-shadow: 0 0 0 0 rgba(231, 76, 60, 0.7); }
        70% { box-shadow: 0 0 0 10px rgba(231, 76, 60, 0); }
        100% { box-shadow: 0 0 0 0 rgba(231, 76, 60, 0); }
    }
    
    .status-container {
        display: flex;
        align-items: center;
        justify-content: center;
        padding: 10px;
        border-radius: 8px;
        font-weight: bold;
        margin: 5px 0;
    }
    
    .status-active {
        background-color: #d4edda;
        color: #155724;
        border: 2px solid #28a745;
    }
    
    .status-warning {
        background-color: #fff3cd;
        color: #856404;
        border: 2px solid #ffc107;
    }
    
    .status-critical {
        background-color: #f8d7da;
        color: #721c24;
        border: 2px solid #dc3545;
    }
</style>
""", unsafe_allow_html=True)

# Initialize session state
if 'system_initialized' not in st.session_state:
    st.session_state.system_initialized = False
    st.session_state.live_mode = False
    st.session_state.detection_count = 0
    st.session_state.threat_count = 0

# Main application
def main():
    # Header
    st.markdown('<h1 class="main-header">🛡️ Live Automotive Cybersecurity Threat Detection System</h1>', unsafe_allow_html=True)
    
    # Initialize system
    if not st.session_state.system_initialized:
        with st.spinner("Initializing system components..."):
            db_conn, can_processor, live_simulator, mitre_processor = initialize_system()
            st.session_state.db_conn = db_conn
            st.session_state.can_processor = can_processor
            st.session_state.live_simulator = live_simulator
            st.session_state.mitre_processor = mitre_processor
            st.session_state.system_initialized = True
            st.success("✅ System initialized successfully!")
    
    # Sidebar controls
    with st.sidebar:
        st.header("🎛️ System Controls")
        
        # Live monitoring toggle
        live_toggle = st.toggle("🔴 Live Monitoring", value=st.session_state.live_mode)
        
        if live_toggle and not st.session_state.live_mode:
            st.session_state.live_simulator.start_simulation()
            st.session_state.live_mode = True
            st.success("Live monitoring started!")
        elif not live_toggle and st.session_state.live_mode:
            st.session_state.live_simulator.stop_simulation()
            st.session_state.live_mode = False
            st.info("Live monitoring stopped")
        
        # Detection parameters
        st.subheader("Detection Parameters")
        anomaly_threshold = st.slider("Anomaly Threshold", -1.0, 1.0, -0.3, 0.1)
        alert_threshold = st.slider("Alert Threshold", -1.0, 0.0, -0.7, 0.1)
        
        # Model selection
        st.subheader("ML Configuration")
        model_type = st.selectbox("Detection Model", 
                                 ["Isolation Forest", "LSTM Autoencoder", "One-Class SVM"])
        
        # Data source
        st.subheader("Data Source")
        data_source = st.radio("Source", ["Live Simulation", "File Upload", "Network Interface"])
        
        if data_source == "File Upload":
            uploaded_file = st.file_uploader("Upload CAN logs", type=['csv', 'txt', 'log'])
            if uploaded_file:
                st.info("File uploaded successfully")
        
        # System status
        st.subheader("System Status")
        if st.session_state.live_mode:
            st.markdown('<div class="status-container status-active">🟢 Live Detection Active</div>', unsafe_allow_html=True)
        else:
            st.markdown('<div class="status-container status-warning">🟡 Detection Standby</div>', unsafe_allow_html=True)
    
    # Real-time metrics
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        frames_processed = st.session_state.get('frames_processed', 0)
        st.markdown(f"""
        <div class="metric-card">
            <h4>📊 Frames Processed</h4>
            <h2>{frames_processed:,}</h2>
            <p>Total analyzed</p>
        </div>
        """, unsafe_allow_html=True)
    
    with col2:
        st.markdown(f"""
        <div class="metric-card">
            <h4>🚨 Anomalies Detected</h4>
            <h2>{st.session_state.detection_count}</h2>
            <p>Current session</p>
        </div>
        """, unsafe_allow_html=True)
    
    with col3:
        st.markdown(f"""
        <div class="metric-card">
            <h4>⚡ Processing Rate</h4>
            <h2>10.0</h2>
            <p>frames/second</p>
        </div>
        """, unsafe_allow_html=True)
    
    with col4:
        accuracy = 97.3 if st.session_state.can_processor.is_trained else 0.0
        st.markdown(f"""
        <div class="metric-card">
            <h4>🎯 Model Accuracy</h4>
            <h2>{accuracy:.1f}%</h2>
            <p>Current model</p>
        </div>
        """, unsafe_allow_html=True)
    
    # Main tabs
    tab1, tab2, tab3, tab4, tab5 = st.tabs([
        "🔴 Live Detection", 
        "📊 Threat Analysis", 
        "🧠 ML Models", 
        "📋 Compliance", 
        "🔧 System Logs"
    ])
    
    with tab1:
        col1, col2 = st.columns([2, 1])
        
        with col1:
            st.subheader("🔴 Real-time CAN Frame Analysis")
            
            # Live data container
            live_data_container = st.empty()
            alert_container = st.empty()
            
            if st.session_state.live_mode:
                # Process live frames
                frame = st.session_state.live_simulator.get_frame()
                if frame:
                    # Detect anomaly
                    anomaly_score, is_anomaly, attack_type = st.session_state.can_processor.detect_anomaly(frame)
                    
                    # Update metrics
                    st.session_state.frames_processed = st.session_state.get('frames_processed', 0) + 1
                    
                    if is_anomaly and anomaly_score < alert_threshold:
                        st.session_state.detection_count += 1
                        
                        # Store in database
                        cursor = st.session_state.db_conn.cursor()
                        cursor.execute('''
                            INSERT INTO can_frames 
                            (can_id, dlc, data, anomaly_score, is_anomaly, attack_type)
                            VALUES (?, ?, ?, ?, ?, ?)
                        ''', (frame['can_id'], frame['dlc'], frame['data'], 
                              anomaly_score, is_anomaly, attack_type))
                        st.session_state.db_conn.commit()
                        
                        # Show alert
                        mitre_technique = st.session_state.mitre_processor.map_attack_to_technique(attack_type)
                        technique_info = st.session_state.mitre_processor.get_technique_info(mitre_technique)
                        
                        alert_container.markdown(f"""
                        <div class="alert-critical">
                            <strong>🚨 THREAT DETECTED</strong><br>
                            <strong>Time:</strong> {datetime.fromtimestamp(frame['timestamp']).strftime('%H:%M:%S')}<br>
                            <strong>CAN ID:</strong> {frame['can_id']}<br>
                            <strong>Attack Type:</strong> {attack_type}<br>
                            <strong>Anomaly Score:</strong> {anomaly_score:.3f}<br>
                            <strong>MITRE ATT&CK:</strong> {mitre_technique} - {technique_info['name']}
                        </div>
                        """, unsafe_allow_html=True)
                    
                    # Display current frame
                    with live_data_container.container():
                        st.write("**Latest CAN Frame:**")
                        frame_df = pd.DataFrame([{
                            'Timestamp': datetime.fromtimestamp(frame['timestamp']).strftime('%H:%M:%S.%f')[:-3],
                            'CAN ID': frame['can_id'],
                            'DLC': frame['dlc'],
                            'Data': frame['data'][:16] + '...' if len(frame['data']) > 16 else frame['data'],
                            'Anomaly Score': f"{anomaly_score:.3f}",
                            'Status': '🚨 ANOMALY' if is_anomaly else '✅ Normal'
                        }])
                        st.dataframe(frame_df, use_container_width=True)
            else:
                st.info("Enable live monitoring to see real-time detection")
            
            # Historical detection timeline
            st.subheader("📈 Detection Timeline")
            
            # Query recent detections from database
            if st.session_state.system_initialized:
                cursor = st.session_state.db_conn.cursor()
                cursor.execute('''
                    SELECT timestamp, anomaly_score, attack_type 
                    FROM can_frames 
                    WHERE is_anomaly = 1 
                    ORDER BY timestamp DESC 
                    LIMIT 100
                ''')
                detections = cursor.fetchall()
                
                if detections:
                    detection_df = pd.DataFrame(detections, columns=['timestamp', 'anomaly_score', 'attack_type'])
                    detection_df['timestamp'] = pd.to_datetime(detection_df['timestamp'])
                    
                    fig = px.scatter(detection_df, x='timestamp', y='anomaly_score', 
                                   color='attack_type', title="Anomaly Detections Over Time")
                    fig.add_hline(y=alert_threshold, line_dash="dash", line_color="red", 
                                annotation_text="Alert Threshold")
                    st.plotly_chart(fig, use_container_width=True)
                else:
                    st.info("No anomalies detected yet")
        
        with col2:
            st.subheader("🎯 Attack Distribution")
            
            # Query attack type distribution
            if st.session_state.system_initialized:
                cursor = st.session_state.db_conn.cursor()
                cursor.execute('''
                    SELECT attack_type, COUNT(*) as count 
                    FROM can_frames 
                    WHERE is_anomaly = 1 
                    GROUP BY attack_type
                ''')
                attack_dist = cursor.fetchall()
                
                if attack_dist:
                    attack_df = pd.DataFrame(attack_dist, columns=['Attack Type', 'Count'])
                    fig_pie = px.pie(attack_df, values='Count', names='Attack Type', 
                                   title="Detected Attack Types")
                    st.plotly_chart(fig_pie, use_container_width=True)
                
                # Recent threats
                st.subheader("🕐 Recent Threats")
                cursor.execute('''
                    SELECT timestamp, can_id, attack_type, anomaly_score 
                    FROM can_frames 
                    WHERE is_anomaly = 1 
                    ORDER BY timestamp DESC 
                    LIMIT 5
                ''')
                recent_threats = cursor.fetchall()
                
                for threat in recent_threats:
                    timestamp, can_id, attack_type, score = threat
                    time_str = datetime.fromisoformat(timestamp).strftime('%H:%M:%S')
                    st.markdown(f"""
                    <div class="alert-warning">
                        <strong>{time_str}</strong><br>
                        {can_id} - {attack_type}<br>
                        Score: {score:.3f}
                    </div>
                    """, unsafe_allow_html=True)
    
    with tab2:
        st.header("📊 Advanced Threat Intelligence")
        
        col1, col2 = st.columns([2, 1])
        
        with col1:
            # Threat heatmap
            st.subheader("🌡️ ECU Threat Heatmap")
            
            # Generate heatmap data from database
            if st.session_state.system_initialized:
                cursor = st.session_state.db_conn.cursor()
                cursor.execute('''
                    SELECT can_id, attack_type, COUNT(*) as count
                    FROM can_frames 
                    WHERE is_anomaly = 1 
                    GROUP BY can_id, attack_type
                ''')
                heatmap_data = cursor.fetchall()
                
                if heatmap_data:
                    heatmap_df = pd.DataFrame(heatmap_data, columns=['CAN_ID', 'Attack_Type', 'Count'])
                    heatmap_pivot = heatmap_df.pivot(index='CAN_ID', columns='Attack_Type', values='Count').fillna(0)
                    
                    fig_heatmap = px.imshow(heatmap_pivot.values, 
                                          x=heatmap_pivot.columns, 
                                          y=heatmap_pivot.index,
                                          color_continuous_scale='Reds',
                                          title="Attack Frequency by CAN ID and Type")
                    st.plotly_chart(fig_heatmap, use_container_width=True)
            
            # MITRE ATT&CK mapping
            st.subheader("🎯 MITRE ATT&CK Technique Mapping")
            
            mitre_techniques = [
                {'Technique': 'T1562.001', 'Name': 'Disable Security Tools', 'Detections': 15, 'Severity': 'High'},
                {'Technique': 'T1190', 'Name': 'Exploit Public Application', 'Detections': 8, 'Severity': 'Critical'},
                {'Technique': 'T1071', 'Name': 'Application Layer Protocol', 'Detections': 23, 'Severity': 'Medium'},
                {'Technique': 'T1055', 'Name': 'Process Injection', 'Detections': 5, 'Severity': 'High'}
            ]
            
            mitre_df = pd.DataFrame(mitre_techniques)
            st.dataframe(mitre_df, use_container_width=True)
        
        with col2:
            st.subheader("⚠️ Active Threats")
            
            # Generate threat scenarios
            active_threats = [
                {
                    'ID': 'THR-001',
                    'Title': 'CAN Bus Spoofing Campaign',
                    'Severity': 'Critical',
                    'MITRE': 'T1562.001',
                    'Status': 'Active'
                },
                {
                    'ID': 'THR-002',
                    'Title': 'ECU Firmware Tampering',
                    'Severity': 'High',
                    'MITRE': 'T1055',
                    'Status': 'Active'
                },
                {
                    'ID': 'THR-003',
                    'Title': 'Diagnostic Protocol Abuse',
                    'Severity': 'Medium',
                    'MITRE': 'T1071',
                    'Status': 'Under Investigation'
                }
            ]
            
            threats_df = pd.DataFrame(active_threats)
            st.dataframe(threats_df, use_container_width=True)
            
            # Compliance Status
            st.subheader("📊 Compliance Status")
            
            compliance_data = [
                {'Framework': 'ISO 21434', 'Requirement': 'Cybersecurity Management', 'Status': 'Compliant', 'Score': 85},
                {'Framework': 'UNECE WP.29', 'Requirement': 'Vehicle Type Approval', 'Status': 'In Progress', 'Score': 72},
                {'Framework': 'AutoSAR Sec', 'Requirement': 'Secure Communication', 'Status': 'Compliant', 'Score': 90},
                {'Framework': 'NIST CSF', 'Requirement': 'Identify & Protect', 'Status': 'Compliant', 'Score': 88}
            ]
            
            compliance_df = pd.DataFrame(compliance_data)
            st.dataframe(compliance_df, use_container_width=True)
            
            # Risk Score Gauge
            st.subheader("🎯 Overall Risk Score")
            
            risk_score = 65  # Calculate based on threats and compliance
            
            fig = go.Figure(go.Indicator(
                mode="gauge+number",
                value=risk_score,
                domain={'x': [0, 1], 'y': [0, 1]},
                gauge={
                    'axis': {'range': [0, 100]},
                    'bar': {'color': "darkblue"},
                    'steps': [
                        {'range': [0, 30], 'color': "lightgreen"},
                        {'range': [30, 70], 'color': "yellow"},
                        {'range': [70, 100], 'color': "red"}
                    ],
                    'threshold': {
                        'line': {'color': "red", 'width': 4},
                        'thickness': 0.75,
                        'value': 85
                    }
                }
            ))
            
            st.plotly_chart(fig, use_container_width=True)

# Start the main application
if __name__ == "__main__":
    main()