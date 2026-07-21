// AgentGate — Dashboard JS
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
    } catch (e) { console.log('Loading...'); }
}

function updateStats() {
    document.getElementById('totalIncidents').textContent = incidents.length;
    document.getElementById('criticalAlerts').textContent = incidents.filter(i => (i.correlation_score || 0) >= 80).length;
    document.getElementById('containAlerts').textContent = incidents.filter(i => (i.band || '') === 'CONTAIN').length;
    document.getElementById('honeypotCount').textContent = incidents.filter(i => (i.action || '') === 'HONEYPOT').length;
}

function renderIncidents() {
    const container = document.getElementById('incidentList');
    if (!incidents.length) { container.innerHTML = '<div class="empty">Waiting for incidents...</div>'; return; }
    let html = '';
    [...incidents].reverse().slice(0, 30).forEach(inc => {
        const score = inc.correlation_score || 0;
        const scoreClass = score < 30 ? 'low' : (score < 60 ? 'medium' : 'high');
        html += `<div class="incident-item"><span class="ip">${inc.event?.source_ip || 'Unknown'}</span><span>${inc.event?.event_type || 'Unknown'}</span><span class="score ${scoreClass}">${score}</span><span class="action">${inc.action || 'Unknown'}</span></div>`;
    });
    container.innerHTML = html;
}

function updateMitre() {
    const container = document.getElementById('mitreList');
    const techs = {};
    incidents.forEach(i => { const t = i.mitre_technique || i.event?.event_type || 'Unknown'; techs[t] = (techs[t] || 0) + 1; });
    if (!Object.keys(techs).length) { container.innerHTML = '<div class="empty">No threats mapped yet</div>'; return; }
    let html = '<div class="mitre-grid">';
    for (const [t, c] of Object.entries(techs)) html += `<div class="mitre-item"><span class="tactic">${t}</span> <span style="color:#556677;">×${c}</span></div>`;
    html += '</div>';
    container.innerHTML = html;
}

function updateChart() {
    const ctx = document.getElementById('riskChart').getContext('2d');
    if (riskChart) riskChart.destroy();
    if (!incidents.length) {
        riskChart = new Chart(ctx, { type: 'line', data: { labels: ['No Data'], datasets: [{ label: 'Risk Score', data: [0], borderColor: '#556677' }] }, options: { responsive: true, maintainAspectRatio: false } });
        return;
    }
    const labels = incidents.map((_, i) => `#${i+1}`).slice(-20);
    const data = incidents.map(i => i.correlation_score || 0).slice(-20);
    riskChart = new Chart(ctx, {
        type: 'line',
        data: { labels, datasets: [{ label: 'Risk Score', data, borderColor: '#00d4ff', backgroundColor: 'rgba(0,212,255,0.1)', fill: true, tension: 0.3, pointRadius: 3 }] },
        options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { labels: { color: '#8899aa' } } }, scales: { y: { min: 0, max: 120, ticks: { color: '#8899aa' } }, x: { ticks: { color: '#556677', maxTicksLimit: 10 } } } }
    });
}

async function sendLog() {
    const input = document.getElementById('logInput');
    const log = input.value.trim();
    if (!log) return;
    const response = await fetch(`${API_URL}/api/process_log`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ log_line: log }) });
    const data = await response.json();
    if (data.error) { alert('Error: ' + data.error); return; }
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
        "Jun 15 14:32:46 server sshd[1234]: Failed password for deploy from 10.10.10.101 port 22 ssh2"
    ];
    for (let i = 0; i < logs.length; i++) {
        await fetch(`${API_URL}/api/process_log`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ log_line: logs[i] }) });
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

document.getElementById('logInput')?.addEventListener('keydown', (e) => { if (e.key === 'Enter') sendLog(); });
loadData();
setInterval(loadData, 5000);