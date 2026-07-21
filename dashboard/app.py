"""
AgentGate — Production Dashboard (Render-ready)
"""

import os
import sys
import json
import threading
import time
from datetime import datetime

from flask import Flask, render_template, request, jsonify
from flask_socketio import SocketIO, emit
from flask_cors import CORS

# Add parent directory to path so we can import AgentGate modules
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import event_severity
import correlation_engine
import threat_intel
import risk_bands
import llm_reasoner
import honeypot_router
import enforcement_engine

# Import AgentGate modules
from config import config
from event_severity import parse_auth_log
from correlation_engine import CorrelationEngine
from threat_intel import ThreatIntel
from risk_bands import get_band
from llm_reasoner import LLMReasoner
from honeypot_router import HoneypotRouter
from enforcement_engine import EnforcementEngine
from mobile_alerts import MobileAlertService
from feedback_loop import FeedbackLoop, Incident

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'agentgate-secret-key')
CORS(app)

# SocketIO with production-friendly settings
socketio = SocketIO(
    app,
    cors_allowed_origins="*",
    async_mode='eventlet',
    ping_timeout=60,
    ping_interval=25
)

# ── Initialize AgentGate Components ──────────────────────────────────────
correlation_engine = CorrelationEngine()
threat_intel = ThreatIntel()
llm_reasoner = LLMReasoner()
honeypot_router = HoneypotRouter()
enforcement_engine = EnforcementEngine(environment=os.environ.get('ENV', 'lab'))
mobile_alerts = MobileAlertService(
    bot_token=os.environ.get('TELEGRAM_BOT_TOKEN'),
    chat_id=os.environ.get('TELEGRAM_CHAT_ID')
)
feedback_loop = FeedbackLoop()

# ── Incident Storage ─────────────────────────────────────────────────────
incident_history = []
_incident_counter = 0


@app.route('/')
def index():
    """Render the main dashboard."""
    return render_template('index.html')


@app.route('/api/stats')
def get_stats():
    """Get system statistics as JSON."""
    stats = feedback_loop.get_stats()
    stats['total_incidents'] = _incident_counter
    stats['pending_approvals'] = enforcement_engine.get_pending_approvals()
    stats['alert_count'] = len(mobile_alerts.get_alert_log())
    stats['incident_history'] = incident_history[-50:]
    return jsonify(stats)


@app.route('/api/incidents')
def get_incidents():
    """Get all incidents as JSON."""
    return jsonify(incident_history)


@app.route('/api/pending_approvals')
def get_pending_approvals():
    """Get pending approvals as JSON."""
    return jsonify(enforcement_engine.get_pending_approvals())


@app.route('/api/approve/<approval_id>', methods=['POST'])
def approve_action(approval_id):
    """Approve a pending action."""
    success = enforcement_engine.approve_action(approval_id)
    return jsonify({'success': success})


@app.route('/api/process_log', methods=['POST'])
def process_log():
    """Process a single log line via API."""
    global _incident_counter
    
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': 'No JSON data provided'}), 400
            
        log_line = data.get('log_line', '')
        source = data.get('source', 'auth.log')
        
        if not log_line:
            return jsonify({'error': 'No log line provided'}), 400
        
        # 1. Parse the log
        from event_severity import parse_auth_log
        event = parse_auth_log(log_line)
        if not event:
            return jsonify({'status': 'skipped', 'reason': 'Unrecognized log format'})
        
        # 2. Correlate
        from correlation_engine import CorrelationEngine
        correlation_engine = CorrelationEngine()
        correlation_engine.add_event(event)
        window_result = correlation_engine.evaluate_window(event.source_ip)
        correlation_score = window_result['risk_score']
        
        # 3. Threat Intel
        from threat_intel import ThreatIntel
        threat_intel = ThreatIntel()
        intel_result = threat_intel.lookup(event.source_ip)
        known_malicious = intel_result.known_malicious
        
        # 4. Risk Band
        from risk_bands import get_band
        band_result = get_band(correlation_score, known_malicious)
        
        # 5. LLM Reasoner (advisory)
        llm_response = None
        if correlation_score >= 30:
            try:
                from llm_reasoner import LLMReasoner
                llm_reasoner = LLMReasoner()
                event_data = {
                    "source_ip": event.source_ip,
                    "event_type": event.event_type,
                    "risk_score": correlation_score,
                    "events": correlation_engine._windows.get(event.source_ip, [])
                }
                llm_response = llm_reasoner.reason(event_data)
            except Exception as e:
                # LLM fails gracefully
                pass
        
        # 6. Honeypot routing
        honeypot_decision = None
        if band_result.band == "CRITICAL":
            from honeypot_router import HoneypotRouter
            honeypot_router = HoneypotRouter()
            honeypot_decision = honeypot_router.decide(correlation_score, known_malicious)
        
        # 7. Enforcement
        action = band_result.action
        needs_approval = band_result.needs_human_approval
        
        if honeypot_decision and honeypot_decision.should_route:
            action = "HONEYPOT"
            needs_approval = False
        
        from enforcement_engine import EnforcementEngine
        enforcement_engine = EnforcementEngine(environment=os.environ.get('ENV', 'lab'))
        enforcement_result = enforcement_engine.enforce(
            action, event.source_ip, correlation_score,
            llm_response.reasoning if llm_response else "No reasoning available",
            needs_approval=needs_approval
        )
        
        # 8. Build result
        _incident_counter += 1
        result = {
            "status": "processed",
            "incident_id": f"inc-{_incident_counter:05d}",
            "event": {
                "source_ip": event.source_ip,
                "event_type": event.event_type,
                "severity": event.severity_base
            },
            "correlation_score": correlation_score,
            "band": band_result.band,
            "action": action,
            "enforcement": {
                "success": enforcement_result.success,
                "message": enforcement_result.message
            },
            "honeypot": honeypot_decision.__dict__ if honeypot_decision else None,
            "llm": {
                "classification": llm_response.classification if llm_response else None,
                "risk_score": llm_response.risk_score if llm_response else None,
                "reasoning": llm_response.reasoning if llm_response else None,
            } if llm_response else None,
            "timestamp": datetime.now().isoformat()
        }
        
        # Store and emit
        incident_history.append(result)
        socketio.emit('new_incident', result)
        
        return jsonify(result)
        
    except Exception as e:
        import traceback
        error_msg = str(e)
        traceback_str = traceback.format_exc()
        print(f"ERROR: {error_msg}")
        print(traceback_str)
        return jsonify({'error': error_msg, 'trace': traceback_str}), 500
    
    # 6. Honeypot routing
    honeypot_decision = None
    if band_result.band == "CRITICAL":
        honeypot_decision = honeypot_router.decide(correlation_score, known_malicious)
    
    # 7. Enforcement
    action = band_result.action
    needs_approval = band_result.needs_human_approval
    
    if honeypot_decision and honeypot_decision.should_route:
        action = "HONEYPOT"
        needs_approval = False
    
    enforcement_result = enforcement_engine.enforce(
        action, event.source_ip, correlation_score,
        llm_response.reasoning if llm_response else "No reasoning available",
        needs_approval=needs_approval
    )
    
    # 8. Mobile Alert
    alert = None
    if correlation_score >= 80:
        alert = mobile_alerts.send_alert(
            classification=llm_response.classification if llm_response else "MALICIOUS",
            risk_score=int(correlation_score),
            source_ip=event.source_ip,
            mitre_tactic=llm_response.mitre_tactic if llm_response else "Unknown",
            mitre_technique=llm_response.mitre_technique if llm_response else "Unknown",
            action_taken=action,
            reasoning=llm_response.reasoning if llm_response else "No reasoning available"
        )
    
    # 9. Feedback Loop
    _incident_counter += 1
    incident = Incident(
        incident_id=f"inc-{_incident_counter:05d}",
        source_ip=event.source_ip,
        event_type=event.event_type,
        risk_score=correlation_score,
        action_taken=action,
        timestamp=datetime.now()
    )
    if llm_response and hasattr(llm_response, 'risk_score'):
        incident.llm_risk_score = llm_response.risk_score
    feedback_loop.add_incident(incident)
    
    # ── Build Response ──────────────────────────────────────────────────
    result = {
        "status": "processed",
        "incident_id": incident.incident_id,
        "event": {
            "source_ip": event.source_ip,
            "event_type": event.event_type,
            "severity": event.severity_base
        },
        "correlation_score": correlation_score,
        "band": band_result.band,
        "action": action,
        "enforcement": {
            "success": enforcement_result.success,
            "message": enforcement_result.message
        },
        "honeypot": honeypot_decision.__dict__ if honeypot_decision else None,
        "llm": {
            "classification": llm_response.classification if llm_response else None,
            "risk_score": llm_response.risk_score if llm_response else None,
            "reasoning": llm_response.reasoning if llm_response else None,
        } if llm_response else None,
        "timestamp": datetime.now().isoformat()
    }
    
    incident_history.append(result)
    
    # Emit real-time update via Socket.IO
    socketio.emit('new_incident', result)
    
    return jsonify(result)


@app.route('/api/clear_incidents', methods=['POST'])
def clear_incidents():
    """Clear the incident history."""
    global incident_history
    incident_history.clear()
    return jsonify({'success': True})


@socketio.on('connect')
def handle_connect():
    """Handle client connection."""
    emit('connected', {'message': 'Connected to AgentGate dashboard'})
    # Send initial stats
    stats = feedback_loop.get_stats()
    stats['total_incidents'] = _incident_counter
    stats['pending_approvals'] = enforcement_engine.get_pending_approvals()
    stats['alert_count'] = len(mobile_alerts.get_alert_log())
    stats['incident_history'] = incident_history[-50:]
    emit('stats_update', stats)


@socketio.on('request_stats')
def handle_stats_request():
    """Send current stats to client."""
    stats = feedback_loop.get_stats()
    stats['total_incidents'] = _incident_counter
    stats['pending_approvals'] = enforcement_engine.get_pending_approvals()
    stats['alert_count'] = len(mobile_alerts.get_alert_log())
    stats['incident_history'] = incident_history[-50:]
    emit('stats_update', stats)


if __name__ == '__main__':
    # For production on Render, use the environment port
    port = int(os.environ.get('PORT', 5000))
    socketio.run(
        app,
        host='0.0.0.0',
        port=port,
        debug=os.environ.get('DEBUG', 'False').lower() == 'true'
    )