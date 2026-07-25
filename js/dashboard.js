// AgentGate — Dashboard JS (Complete with credentials: 'include')

let incidents = [];
let riskChart = null;
const API_URL = window.location.origin;

async function loadData() {
    try {
        const response = await fetch(`${API_URL}/api/stats`, {
            credentials: 'include'
        });
        const data = await response.json();
        incidents = data.incident_history || [];
        updateStats();
        renderIncidents();
        updateMitre();
        updateChart();
        updateThreatIntel();
        updateAccuracy();
    } catch (e) {
        console.log('Loading data...');
    }
}

// ── Real-time accuracy update ──────────────────────────────────────────
async function updateAccuracy() {
    try {
        const response = await fetch(`${API_URL}/api/stats`, {
            credentials: 'include'
        });
        const data = await response.json();
        const accuracy = data.feedback?.accuracy || 0.90;
        document.getElementById('modelAccuracy').textContent = (accuracy * 100).toFixed(0) + '%';
    } catch (e) {
        // Silent fail — keep current value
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
    // Show most recent first, but number them by incident order
    const reversed = [...incidents].reverse();
    reversed.forEach((inc, idx) => {
        const realIdx = incidents.length - 1 - idx;
        const incidentNumber = realIdx + 1; // 1-based numbering
        const score = inc.correlation_score || 0;
        const scoreClass = score < 30 ? 'low' : (score < 60 ? 'medium' : 'high');
        
        // Format timestamp correctly
        let timeDisplay = 'Unknown time';
        if (inc.timestamp) {
            try {
                const date = new Date(inc.timestamp);
                if (!isNaN(date.getTime())) {
                    timeDisplay = date.toLocaleString('en-US', {
                        month: 'short',
                        day: 'numeric',
                        year: 'numeric',
                        hour: '2-digit',
                        minute: '2-digit',
                        second: '2-digit',
                        hour12: true
                    });
                }
            } catch (e) {
                timeDisplay = inc.timestamp || 'Unknown time';
            }
        }
        
        const mitre = inc.mitre_technique || inc.event?.event_type || '';
        
        html += `
            <div class="incident-item" onclick="showDetail(${realIdx})">
                <div>
                    <span style="color:#556677;font-size:11px;font-weight:bold;margin-right:8px;">#${incidentNumber}</span>
                    <span class="ip">${inc.event?.source_ip || 'Unknown'}</span>
                    <span style="color:#556677;font-size:12px;margin-left:8px;">${inc.event?.event_type || 'Unknown'}</span>
                    ${mitre ? `<span class="mitre-badge">${mitre}</span>` : ''}
                </div>
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                    <span class="score ${scoreClass}">${score}</span>
                    <span class="action">${inc.action || 'Unknown'}</span>
                    <span class="time" style="font-size:11px;color:#556677;">${timeDisplay}</span>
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
    
    const llmReasoning = inc.llm_reasoning || 'No reasoning available';
    const isLLMReal = inc.llm_reasoning && !inc.llm_reasoning.includes('No LLM reasoning');
    const llmBadge = isLLMReal ? '✅ Real LLM' : '⚠️ Simulated';
    const llmColor = isLLMReal ? '#00ff88' : '#ffaa00';
    
    // Format timestamp for detail view
    let timeDisplay = 'Unknown time';
    if (inc.timestamp) {
        try {
            const date = new Date(inc.timestamp);
            if (!isNaN(date.getTime())) {
                timeDisplay = date.toLocaleString('en-US', {
                    month: 'short',
                    day: 'numeric',
                    year: 'numeric',
                    hour: '2-digit',
                    minute: '2-digit',
                    second: '2-digit',
                    hour12: true
                });
            }
        } catch (e) {
            timeDisplay = inc.timestamp || 'Unknown time';
        }
    }
    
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
            <div><span style="color:#8899aa;font-size:11px;text-transform:uppercase;">Timestamp</span><div style="color:#556677;font-weight:bold;">${timeDisplay}</div></div>
        </div>
        <div style="padding:12px;background:#0a0e17;border-left:3px solid #00d4ff;border-radius:4px;font-size:13px;color:#8899aa;margin-bottom:10px;">
            <strong style="color:#00d4ff;">🧠 LLM Reasoning:</strong> ${llmReasoning}
        </div>
        ${inc.honeypot_reason && inc.honeypot_reason !== 'Not applicable' ? `
        <div style="padding:12px;background:#0a0e17;border-left:3px solid #aa66ff;border-radius:4px;font-size:13px;color:#aa66ff;">
            <strong>🍯 Honeypot Decision:</strong> ${inc.honeypot_reason}
        </div>` : ''}
        ${inc.llm_risk_score && inc.llm_risk_score !== inc.correlation_score ? `
        <div style="margin-top:10px;padding:12px;background:#0a0e17;border-left:3px solid #ffaa00;border-radius:4px;font-size:13px;color:#ffaa00;">
            <strong>⚠️ Divergence:</strong> LLM scored ${inc.llm_risk_score} vs Correlation ${inc.correlation_score}
        </div>` : ''}
        ${inc.enforcement?.message ? `
        <div style="margin-top:10px;padding:12px;background:#0a0e17;border-left:3px solid #00ff88;border-radius:4px;font-size:13px;color:#00ff88;">
            <strong>🛡️ Enforcement:</strong> ${inc.enforcement.message}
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
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        labels: { color: '#8899aa' }
                    }
                },
                scales: {
                    x: {
                        ticks: { color: '#556677' },
                        title: {
                            display: true,
                            text: 'Incident Number',
                            color: '#8899aa',
                            font: { weight: 'bold' }
                        }
                    },
                    y: {
                        ticks: { color: '#8899aa' },
                        title: {
                            display: true,
                            text: 'Risk Score',
                            color: '#8899aa',
                            font: { weight: 'bold' }
                        },
                        min: 0,
                        max: 120
                    }
                }
            }
        });
        return;
    }
    
    const labels = incidents.map((_, i) => `#${i+1}`).slice(-20);
    const data = incidents.map(i => i.correlation_score || 0).slice(-20);
    
    riskChart = new Chart(ctx, {
        type: 'line',
        data: {
            labels: labels,
            datasets: [{
                label: 'Risk Score',
                data: data,
                borderColor: '#00d4ff',
                backgroundColor: 'rgba(0, 212, 255, 0.1)',
                fill: true,
                tension: 0.3,
                pointRadius: 3,
                pointBackgroundColor: '#00d4ff'
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    labels: { color: '#8899aa' }
                }
            },
            scales: {
                x: {
                    ticks: { 
                        color: '#556677',
                        maxTicksLimit: 10
                    },
                    title: {
                        display: true,
                        text: 'Incident Number',
                        color: '#8899aa',
                        font: { weight: 'bold', size: 12 }
                    }
                },
                y: {
                    ticks: { color: '#8899aa' },
                    title: {
                        display: true,
                        text: 'Risk Score',
                        color: '#8899aa',
                        font: { weight: 'bold', size: 12 }
                    },
                    min: 0,
                    max: Math.max(120, Math.max(...data) + 20)
                }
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
        credentials: 'include',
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
            credentials: 'include',
            body: JSON.stringify({ log_line: logs[i] })
        });
        await new Promise(r => setTimeout(r, 400));
    }
    loadData();
}

async function clearAll() {
    if (!confirm('Clear all incidents?')) return;
    await fetch(`${API_URL}/api/clear`, {
        method: 'POST',
        credentials: 'include'
    });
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