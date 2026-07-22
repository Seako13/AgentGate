// AgentGate — Feedback Loop Page

const API_URL = window.location.origin;

async function loadFeedback() {
    try {
        const response = await fetch(`${API_URL}/api/stats`);
        const data = await response.json();
        const incidents = data.incident_history || [];
        
        // Count outcomes
        const tp = incidents.filter(i => i.outcome === 'TRUE_POSITIVE').length;
        const fp = incidents.filter(i => i.outcome === 'FALSE_POSITIVE').length;
        const fn = incidents.filter(i => i.outcome === 'FALSE_NEGATIVE').length;
        const total = tp + fp + fn;
        const threshold = 50;
        
        document.getElementById('tpCount').textContent = tp;
        document.getElementById('fpCount').textContent = fp;
        document.getElementById('fnCount').textContent = fn;
        document.getElementById('retrainStatus').textContent = `${total}/${threshold}`;
        
        // Show incidents with outcomes
        const container = document.getElementById('feedbackIncidents');
        const validated = incidents.filter(i => i.outcome);
        
        if (validated.length === 0) {
            container.innerHTML = '<div class="empty">No incidents validated yet. Click a row in the Incidents page to validate.</div>';
            return;
        }
        
        let html = '';
        validated.slice().reverse().forEach(inc => {
            const outcomeClass = inc.outcome === 'TRUE_POSITIVE' ? 'tp' : (inc.outcome === 'FALSE_POSITIVE' ? 'fp' : 'fn');
            const outcomeLabel = inc.outcome === 'TRUE_POSITIVE' ? 'True Positive' : (inc.outcome === 'FALSE_POSITIVE' ? 'False Positive' : 'False Negative');
            html += `
                <div class="feedback-item">
                    <span>${inc.incident_id} — ${inc.event?.source_ip}</span>
                    <span class="${outcomeClass}">${outcomeLabel}</span>
                </div>
            `;
        });
        container.innerHTML = html;
    } catch (error) {
        console.error('Error loading feedback:', error);
        document.getElementById('feedbackIncidents').innerHTML = '<div class="empty">Error loading feedback data</div>';
    }
}

document.addEventListener('DOMContentLoaded', loadFeedback);
setInterval(loadFeedback, 10000);