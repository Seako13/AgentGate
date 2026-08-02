// AgentGate — Threat Intelligence Page

const API_URL = window.location.origin;

async function loadThreatIntel() {
    try {
        const response = await fetch(`${API_URL}/api/stats`);
        const data = await response.json();
        const incidents = data.incident_history || [];
        
        const container = document.getElementById('threatIntelTable');
        const malicious = incidents.filter(i => i.known_malicious === true);
        
        if (malicious.length === 0) {
            container.innerHTML = '<div class="empty">No known-malicious IPs tracked yet</div>';
            return;
        }
        
        let html = '';
        malicious.forEach(inc => {
            const score = inc.correlation_score || 0;
            const action = inc.action || 'N/A';
            const band = inc.band || 'N/A';
            const time = inc.timestamp ? new Date(inc.timestamp).toLocaleString() : 'N/A';
            
            html += `
                <div class="threat-item">
                    <div>
                        <span style="color:#ff4444;font-weight:bold;">🔴 ${inc.event?.source_ip || 'Unknown'}</span>
                        <span style="color:#556677;font-size:12px;margin-left:10px;">${inc.event?.event_type || 'Unknown'}</span>
                    </div>
                    <div>
                        <span class="score ${score < 30 ? 'low' : (score < 60 ? 'medium' : 'high')}">${score}</span>
                        <span style="color:#8899aa;font-size:12px;margin-left:10px;">${band}</span>
                        <span style="color:#00ff88;font-size:12px;margin-left:10px;">${action}</span>
                        <span style="color:#556677;font-size:11px;margin-left:10px;">${time}</span>
                    </div>
                </div>
            `;
        });
        container.innerHTML = html;
    } catch (error) {
        console.error('Error loading threat intel:', error);
        document.getElementById('threatIntelTable').innerHTML = '<div class="empty">Error loading threat intelligence</div>';
    }
}

document.addEventListener('DOMContentLoaded', loadThreatIntel);
setInterval(loadThreatIntel, 10000);