// AgentGate — MITRE Map Page

const API_URL = window.location.origin;

async function loadMitre() {
    try {
        const response = await fetch(`${API_URL}/api/stats`);
        const data = await response.json();
        const incidents = data.incident_history || [];
        
        const container = document.getElementById('mitreMatrix');
        
        if (incidents.length === 0) {
            container.innerHTML = '<div class="empty">No threats mapped yet</div>';
            return;
        }
        
        // Group by MITRE technique
        const techMap = {};
        incidents.forEach(inc => {
            const tech = inc.mitre_technique || inc.event?.event_type || 'Unknown';
            const tactic = inc.mitre_tactic || 'Unknown';
            if (!techMap[tech]) {
                techMap[tech] = { tactic, count: 0, ips: [] };
            }
            techMap[tech].count += 1;
            if (inc.event?.source_ip && !techMap[tech].ips.includes(inc.event.source_ip)) {
                techMap[tech].ips.push(inc.event.source_ip);
            }
        });
        
        let html = '';
        for (const [tech, data] of Object.entries(techMap)) {
            html += `
                <div class="mitre-cell">
                    <div class="tactic">${tech}</div>
                    <div class="technique">${data.tactic}</div>
                    <div class="count">${data.count} incidents from ${data.ips.length} IPs</div>
                </div>
            `;
        }
        container.innerHTML = html || '<div class="empty">No threats mapped yet</div>';
    } catch (error) {
        console.error('Error loading MITRE data:', error);
        document.getElementById('mitreMatrix').innerHTML = '<div class="empty">Error loading MITRE data</div>';
    }
}

document.addEventListener('DOMContentLoaded', loadMitre);
setInterval(loadMitre, 10000);