"""
AgentGate — Dashboard (Cloud-Ready)
"""

import os
import sys
from datetime import datetime

from flask import Flask, render_template, request, jsonify
from flask_cors import CORS

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from main import AgentGate

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'agentgate-key')
CORS(app)

agent = AgentGate()


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/api/stats')
def stats():
    return jsonify(agent.get_stats())


@app.route('/api/process_log', methods=['POST'])
def process_log():
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': 'No JSON'}), 400
        log_line = data.get('log_line', '')
        if not log_line:
            return jsonify({'error': 'No log line'}), 400
        result = agent.process_log(log_line)
        return jsonify(result)
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/clear', methods=['POST'])
def clear():
    agent.clear_incidents()
    return jsonify({'success': True})


if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=False)