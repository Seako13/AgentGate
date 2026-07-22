// AgentGate — Incidents Page

const API_URL = window.location.origin;

async function loadIncidents() {
    try {
        const response = await fetch(`${API_URL}/api/stats`);
        const data = await response.json();
        const incidents = data.incident_history || [];
        
        const tableBody = document.getElementById('incidentTable');
        
        if (incidents.length === 0) {
            tableBody.innerHTML = '<tr><td colspan="10" class="empty">No incidents recorded yet</td></tr>';
            return;
        }
        
        let html = '';
        // Display most recent first
        incidents.slice().reverse().forEach(inc => {
            const score = inc.correlation_score || 0;
            const band = inc.band || 'N/A';
            const action = inc.action || 'N/A';
            const knownMalicious = inc.known_malicious ? '✅ Yes' : '❌ No';
            const mitre = inc.mitre_technique || 'N/A';
            const timestamp = inc.timestamp ? new Date(inc.timestamp).toLocaleString() : 'N/A';
            const llmStatus = inc.llm_reasoning && !inc.llm_reasoning.includes('No LLM') ? '✅' : '⚠️';
            
            html += `
                <tr>
                    <td><strong>${inc.incident_id || 'N/A'}</strong></td>
                    <td><span style="color:#00d4ff;font-weight:bold;">${inc.event?.source_ip || 'Unknown'}</span></td>
                    <td>${inc.event?.event_type || 'Unknown'}</td>
                    <td><span class="score ${score < 30 ? 'low' : (score < 60 ? 'medium' : 'high')}">${score}</span></td>
                    <td>${band}</td>
                    <td>${action}</td>
                    <td>${mitre}</td>
                    <td>${knownMalicious}</td>
                    <td>${llmStatus}</td>
                    <td style="font-size:11px;color:#556677;">${timestamp}</td>
                </tr>
            `;
        });
        
        tableBody.innerHTML = html;
    } catch (error) {
        console.error('Error loading incidents:', error);
        document.getElementById('incidentTable').innerHTML = '<tr><td colspan="10" class="empty">Error loading incidents</td></tr>';
    }
}

document.addEventListener('DOMContentLoaded', loadIncidents);
setInterval(loadIncidents, 10000);