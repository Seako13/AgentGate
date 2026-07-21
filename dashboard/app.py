"""
AgentGate — Production Dashboard (Simplified)
"""

import os
import sys
import json
from datetime import datetime

from flask import Flask, render_template, request, jsonify
from flask_cors import CORS

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# ── Import AgentGate Modules ──────────────────────────────────────────────
from event_severity import parse_auth_log
from correlation_engine import CorrelationEngine
from threat_intel import ThreatIntel
from risk_bands import get_band
from enforcement_engine import EnforcementEngine

# ── Initialize Flask ──────────────────────────────────────────────────────
app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'agentgate-secret-key')
CORS(app)

# ── Initialize AgentGate Components ──────────────────────────────────────
correlation_engine = CorrelationEngine()
threat_intel = ThreatIntel()
enforcement_engine = EnforcementEngine(environment=os.environ.get('ENV', 'lab'))

incident_history = []
_incident_counter = 0


@app.route('/')
def index():
    """Render the dashboard."""
    return render_template('index.html')


@app.route('/api/stats')
def get_stats():
    """Get system statistics."""
    return jsonify({
        'total_incidents': _incident_counter,
        'incident_history': incident_history[-50:]
    })


@app.route('/api/process_log', methods=['POST'])
def process_log():
    """Process a single log line."""
    global _incident_counter
    
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': 'No JSON data provided'}), 400
            
        log_line = data.get('log_line', '')
        if not log_line:
            return jsonify({'error': 'No log line provided'}), 400
        
        # 1. Parse the log
        event = parse_auth_log(log_line)
        if not event:
            return jsonify({
                'status': 'skipped',
                'reason': 'Unrecognized log format'
            })
        
        # 2. Correlate
        correlation_engine.add_event(event)
        window_result = correlation_engine.evaluate_window(event.source_ip)
        correlation_score = window_result['risk_score']
        
        # 3. Threat Intel
        intel_result = threat_intel.lookup(event.source_ip)
        known_malicious = intel_result.known_malicious
        
        # 4. Risk Band
        band_result = get_band(correlation_score, known_malicious)
        
        # 5. Enforcement
        action = band_result.action
        enforcement_result = enforcement_engine.enforce(
            action, event.source_ip, correlation_score,
            "Automated enforcement based on risk score",
            needs_approval=band_result.needs_human_approval
        )
        
        # 6. Build result
        _incident_counter += 1
        result = {
            'status': 'processed',
            'incident_id': f'inc-{_incident_counter:05d}',
            'event': {
                'source_ip': event.source_ip,
                'event_type': event.event_type,
                'severity': event.severity_base
            },
            'correlation_score': correlation_score,
            'band': band_result.band,
            'action': action,
            'enforcement': {
                'success': enforcement_result.success,
                'message': enforcement_result.message
            },
            'known_malicious': known_malicious,
            'timestamp': datetime.now().isoformat()
        }
        
        incident_history.append(result)
        return jsonify(result)
        
    except Exception as e:
        import traceback
        return jsonify({
            'error': str(e),
            'trace': traceback.format_exc()
        }), 500


@app.route('/api/clear', methods=['POST'])
def clear_incidents():
    """Clear all incidents."""
    global incident_history, _incident_counter
    incident_history.clear()
    _incident_counter = 0
    return jsonify({'success': True})


if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=False)