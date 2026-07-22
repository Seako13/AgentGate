// AgentGate — Dashboard JS (Complete with LLM Reasoning)

let incidents = [];
let riskChart = null;
const API_URL = window.location.origin;

async function loadData() {
    try {
        const response = await fetch(`${API_URL}/api/stats`);
        const data = await response.json();
        incidents = data.incident_history || [];
        updateStats();
        renderIncidents();
        updateMitre();
        updateChart();
        updateThreatIntel();
    } catch (e) {
        console.log('Loading data...');
    }
}

function updateStats() {
    document.getElementById('totalIncidents').textContent = incidents.length;
    document.getElementById('criticalAlerts').textContent = incidents.filter(i => (i.correlation_score || 0) >= 80).length;
    document.getElementById('containAlerts').textContent = incidents.filter(i => (i.band || '') === 'CONTAIN').length;
    document.getElementById('honeypotCount').textContent = incidents.filter(i => (i.action || '') === 'HONEYPOT').length;
}

function renderIncidents() {
    const container = document.getElementById('incidentList');
    if (!incidents.length) {
        container.innerHTML = '<div class="empty-state">Waiting for incidents...</div>';
        return;
    }
    let html = '';
    incidents.slice().reverse().slice(0, 30).forEach((inc, idx) => {
        const realIdx = incidents.length - 1 - idx;
        const score = inc.correlation_score || 0;
        const scoreClass = score < 30 ? 'low' : (score < 60 ? 'medium' : 'high');
        const time = new Date(inc.timestamp).toLocaleTimeString();
        const mitre = inc.mitre_technique || inc.event?.event_type || '';
        
        html += `
            <div class="incident-item" onclick="showDetail(${realIdx})">
                <div>
                    <span class="ip">${inc.event?.source_ip || 'Unknown'}</span>
                    <span style="color:#556677;font-size:12px;margin-left:8px;">${inc.event?.event_type || 'Unknown'}</span>
                    ${mitre ? `<span class="mitre-badge">${mitre}</span>` : ''}
                </div>
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                    <span class="score ${scoreClass}">${score}</span>
                    <span class="action">${inc.action || 'Unknown'}</span>
                    <span class="time">${time}</span>
                </div>
            </div>
        `;
    });
    container.innerHTML = html;
}

function showDetail(idx) {
    const inc = incidents[idx];
    if (!inc) return;
    
    const panel = document.getElementById('detailPanel');
    const content = document.getElementById('detailContent');
    
    panel.style.display = 'block';
    
    // Determine LLM status
    const llmReasoning = inc.llm_reasoning || 'No reasoning available';
    const isLLMReal = inc.llm_reasoning && !inc.llm_reasoning.includes('No LLM reasoning');
    const llmBadge = isLLMReal ? '✅ Real LLM' : '⚠️ Simulated';
    const llmColor = isLLMReal ? '#00ff88' : '#ffaa00';
    
    // Determine honeypot status
    const honeypotReason = inc.honeypot_reason || 'Not applicable';
    const showHoneypot = honeypotReason && honeypotReason !== 'Not applicable';
    
    content.innerHTML = `
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:15px;">
            <div><span style="color:#8899aa;font-size:11px;text-transform:uppercase;">Incident ID</span><div style="color:#e0e0e0;font-weight:bold;">${inc.incident_id || 'N/A'}</div></div>
            <div><span style="color:#8899aa;font-size:11px;text-transform:uppercase;">Source IP</span><div style="color:#00d4ff;font-weight:bold;">${inc.event?.source_ip || 'Unknown'}</div></div>
            <div><span style="color:#8899aa;font-size:11px;text-transform:uppercase;">Event Type</span><div style="color:#e0e0e0;font-weight:bold;">${inc.event?.event_type || 'Unknown'}</div></div>
            <div><span style="color:#8899aa;font-size:11px;text-transform:uppercase;">Risk Score</span><div style="color:${inc.correlation_score >= 80 ? '#ff4444' : '#ffaa00'};font-weight:bold;">${inc.correlation_score || 0}</div></div>
            <div><span style="color:#8899aa;font-size:11px;text-transform:uppercase;">Band</span><div style="color:#e0e0e0;font-weight:bold;">${inc.band || 'N/A'}</div></div>
            <div><span style="color:#8899aa;font-size:11px;text-transform:uppercase;">Action</span><div style="color:${inc.action === 'HONEYPOT' ? '#aa66ff' : '#00ff88'};font-weight:bold;">${inc.action || 'N/A'}</div></div>
            <div><span style="color:#8899aa;font-size:11px;text-transform:uppercase;">MITRE Technique</span><div style="color:#ffaa00;font-weight:bold;">${inc.mitre_technique || 'N/A'}</div></div>
            <div><span style="color:#8899aa;font-size:11px;text-transform:uppercase;">MITRE Tactic</span><div style="color:#ffaa00;font-weight:bold;">${inc.mitre_tactic || 'N/A'}</div></div>
            <div><span style="color:#8899aa;font-size:11px;text-transform:uppercase;">Known Malicious</span><div style="color:${inc.known_malicious ? '#ff4444' : '#00ff88'};font-weight:bold;">${inc.known_malicious ? 'Yes' : 'No'}</div></div>
            <div><span style="color:#8899aa;font-size:11px;text-transform:uppercase;">LLM Status</span><div style="color:${llmColor};font-weight:bold;">${llmBadge}</div></div>
            <div><span style="color:#8899aa;font-size:11px;text-transform:uppercase;">Timestamp</span><div style="color:#556677;font-weight:bold;">${new Date(inc.timestamp).toLocaleString()}</div></div>
        </div>
        
        <!-- LLM Reasoning Section -->
        <div style="padding:15px;background:#0a0e17;border-left:4px solid #00d4ff;border-radius:4px;font-size:13px;color:#e0e0e0;margin-bottom:10px;">
            <strong style="color:#00d4ff;font-size:14px;">🧠 LLM Reasoning</strong>
            <p style="margin-top:8px;color:#8899aa;line-height:1.6;">${llmReasoning}</p>
            ${inc.llm_classification ? `<div style="margin-top:6px;"><span style="color:#8899aa;">Classification:</span> <span style="color:${inc.llm_classification === 'MALICIOUS' ? '#ff4444' : '#ffaa00'}">${inc.llm_classification}</span></div>` : ''}
            ${inc.llm_risk_score ? `<div style="margin-top:4px;"><span style="color:#8899aa;">LLM Risk Score:</span> <span style="color:#ffaa00;">${inc.llm_risk_score}</span></div>` : ''}
        </div>
        
        <!-- Honeypot Section -->
        ${showHoneypot ? `
        <div style="padding:15px;background:#0a0e17;border-left:4px solid #aa66ff;border-radius:4px;font-size:13px;color:#aa66ff;margin-bottom:10px;">
            <strong>🍯 Honeypot Decision</strong>
            <p style="margin-top:8px;color:#8899aa;line-height:1.6;">${honeypotReason}</p>
        </div>` : ''}
        
        <!-- Divergence Section -->
        ${inc.llm_risk_score && inc.llm_risk_score !== inc.correlation_score ? `
        <div style="padding:15px;background:#0a0e17;border-left:4px solid #ffaa00;border-radius:4px;font-size:13px;color:#ffaa00;margin-bottom:10px;">
            <strong>⚠️ LLM vs Correlation Divergence</strong>
            <p style="margin-top:8px;color:#8899aa;line-height:1.6;">LLM scored ${inc.llm_risk_score} vs Correlation ${inc.correlation_score}</p>
        </div>` : ''}
        
        <!-- Enforcement Section -->
        ${inc.enforcement?.message ? `
        <div style="padding:15px;background:#0a0e17;border-left:4px solid #00ff88;border-radius:4px;font-size:13px;color:#00ff88;margin-bottom:10px;">
            <strong>🛡️ Enforcement</strong>
            <p style="margin-top:8px;color:#8899aa;line-height:1.6;">${inc.enforcement.message}</p>
        </div>` : ''}
        
        <!-- Feedback Section -->
        ${inc.outcome ? `
        <div style="padding:15px;background:#0a0e17;border-left:4px solid ${inc.outcome === 'TRUE_POSITIVE' ? '#00ff88' : '#ff4444'};border-radius:4px;font-size:13px;color:${inc.outcome === 'TRUE_POSITIVE' ? '#00ff88' : '#ff4444'};margin-bottom:10px;">
            <strong>📊 Feedback</strong>
            <p style="margin-top:8px;color:#8899aa;line-height:1.6;">Outcome: ${inc.outcome}</p>
        </div>` : ''}
    `;
}

function updateMitre() {
    const container = document.getElementById('mitreList');
    const techs = {};
    incidents.forEach(i => { 
        const t = i.mitre_technique || i.event?.event_type || 'Unknown'; 
        techs[t] = (techs[t] || 0) + 1; 
    });
    if (!Object.keys(techs).length) {
        container.innerHTML = '<div class="empty-state">No threats mapped yet</div>';
        return;
    }
    let html = '<div class="mitre-grid">';
    for (const [t, c] of Object.entries(techs)) {
        html += `<div class="mitre-item"><span class="tactic">${t}</span> <span style="color:#556677;">×${c}</span></div>`;
    }
    html += '</div>';
    container.innerHTML = html;
}

function updateThreatIntel() {
    const container = document.getElementById('threatIntelList');
    const malicious = incidents.filter(i => i.known_malicious === true);
    if (!malicious.length) {
        container.innerHTML = '<div class="empty-state">No known-malicious IPs tracked</div>';
        return;
    }
    let html = '';
    malicious.forEach(inc => {
        html += `<div class="feedback-item"><span>${inc.event?.source_ip}</span><span style="color:#ff4444;">Known Malicious</span></div>`;
    });
    container.innerHTML = html;
}

function updateChart() {
    const ctx = document.getElementById('riskChart').getContext('2d');
    if (riskChart) riskChart.destroy();
    if (!incidents.length) {
        riskChart = new Chart(ctx, {
            type: 'line',
            data: { labels: ['No Data'], datasets: [{ label: 'Risk Score', data: [0], borderColor: '#556677' }] },
            options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { labels: { color: '#8899aa' } } } }
        });
        return;
    }
    const labels = incidents.map((_, i) => `#${i+1}`).slice(-20);
    const data = incidents.map(i => i.correlation_score || 0).slice(-20);
    riskChart = new Chart(ctx, {
        type: 'line',
        data: { labels, datasets: [{ label: 'Risk Score', data, borderColor: '#00d4ff', backgroundColor: 'rgba(0,212,255,0.1)', fill: true, tension: 0.3, pointRadius: 3 }] },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { labels: { color: '#8899aa' } } },
            scales: {
                y: { min: 0, max: Math.max(120, Math.max(...data) + 20), ticks: { color: '#8899aa' } },
                x: { ticks: { color: '#556677', maxTicksLimit: 10 } }
            }
        }
    });
}

async function sendLog() {
    const input = document.getElementById('logInput');
    const log = input.value.trim();
    if (!log) return;
    const response = await fetch(`${API_URL}/api/process_log`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ log_line: log })
    });
    const data = await response.json();
    if (data.error) {
        alert('Error: ' + data.error);
        return;
    }
    input.value = '';
    loadData();
}

async function sendBulkAttack() {
    const logs = [
        "Jun 15 14:32:01 server sshd[1234]: Failed password for root from 10.10.10.101 port 22 ssh2",
        "Jun 15 14:32:06 server sshd[1234]: Failed password for admin from 10.10.10.101 port 22 ssh2",
        "Jun 15 14:32:11 server sshd[1234]: Failed password for root from 10.10.10.101 port 22 ssh2",
        "Jun 15 14:32:16 server sshd[1234]: Failed password for ubuntu from 10.10.10.101 port 22 ssh2",
        "Jun 15 14:32:21 server sshd[1234]: Failed password for root from 10.10.10.101 port 22 ssh2",
        "Jun 15 14:32:26 server sshd[1234]: Failed password for admin from 10.10.10.101 port 22 ssh2",
        "Jun 15 14:32:31 server sshd[1234]: Failed password for root from 10.10.10.101 port 22 ssh2",
        "Jun 15 14:32:36 server sshd[1234]: Failed password for test from 10.10.10.101 port 22 ssh2",
        "Jun 15 14:32:41 server sshd[1234]: Failed password for root from 10.10.10.101 port 22 ssh2",
        "Jun 15 14:32:46 server sshd[1234]: Failed password for deploy from 10.10.10.101 port 22 ssh2",
    ];
    for (let i = 0; i < logs.length; i++) {
        await fetch(`${API_URL}/api/process_log`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ log_line: logs[i] })
        });
        await new Promise(r => setTimeout(r, 400));
    }
    loadData();
}

async function clearAll() {
    if (!confirm('Clear all incidents?')) return;
    await fetch(`${API_URL}/api/clear`, { method: 'POST' });
    document.getElementById('detailPanel').style.display = 'none';
    loadData();
}

document.addEventListener('DOMContentLoaded', () => {
    loadData();
    setInterval(loadData, 5000);
});

// Expose functions globally for HTML onclick handlers
window.sendLog = sendLog;
window.sendBulkAttack = sendBulkAttack;
window.clearAll = clearAll;
window.showDetail = showDetail;