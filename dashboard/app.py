"""
AgentGate — Dashboard (Simplified)
"""

import os
import sys
from datetime import datetime

from flask import Flask, render_template, request, jsonify
from flask_cors import CORS

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Import modules directly
from event_severity import parse_auth_log
from correlation_engine import CorrelationEngine
from threat_intel import ThreatIntel
from risk_bands import get_band
from enforcement_engine import EnforcementEngine

app = Flask(__name__)
app.config['SECRET_KEY'] = 'agentgate-key'
CORS(app)

# Initialize components
correlation_engine = CorrelationEngine()
threat_intel = ThreatIntel()
enforcement_engine = EnforcementEngine(environment="cloud")

incident_history = []
counter = 0


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/api/stats')
def stats():
    return jsonify({
        'total_incidents': len(incident_history),
        'incident_history': incident_history[-50:]
    })


@app.route('/api/process_log', methods=['POST'])
def process_log():
    global counter
    
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': 'No JSON data'}), 400
            
        log_line = data.get('log_line', '')
        if not log_line:
            return jsonify({'error': 'No log line'}), 400
        
        # 1. Parse the log
        event = parse_auth_log(log_line)
        if not event:
            return jsonify({'status': 'skipped', 'reason': 'Unrecognized log format'})
        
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
            f"Risk score {correlation_score} triggered {action}",
            needs_approval=band_result.needs_human_approval
        )
        
        # 6. Build result
        counter += 1
        result = {
            'status': 'processed',
            'incident_id': f'inc-{counter:05d}',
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
def clear():
    global incident_history, counter
    incident_history.clear()
    counter = 0
    return jsonify({'success': True})


if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=False)