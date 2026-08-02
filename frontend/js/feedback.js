// AgentGate — Feedback Loop Page

const API_URL = window.location.origin;

async function loadFeedback() {
    try {
        const response = await fetch(`${API_URL}/api/stats`);
        const data = await response.json();
        const incidents = data.incident_history || [];
        const feedback = data.feedback || {};
        
        // Use real feedback stats from backend
        document.getElementById('tpCount').textContent = feedback.true_positives || 0;
        document.getElementById('fpCount').textContent = feedback.false_positives || 0;
        document.getElementById('fnCount').textContent = feedback.false_negatives || 0;
        
        const total = (feedback.true_positives || 0) + (feedback.false_positives || 0) + (feedback.false_negatives || 0);
        const threshold = 50;
        document.getElementById('retrainStatus').textContent = `${total}/${threshold}`;
        
        // Show incidents with outcomes
        const container = document.getElementById('feedbackIncidents');
        const validated = incidents.filter(i => i.outcome);
        
        if (validated.length === 0) {
            container.innerHTML = '<div class="empty">No incidents validated yet. Click the buttons in the Incidents page to validate.</div>';
            return;
        }
        
        let html = '';
        validated.slice().reverse().forEach(inc => {
            const outcomeClass = inc.outcome === 'TRUE_POSITIVE' ? 'tp' : (inc.outcome === 'FALSE_POSITIVE' ? 'fp' : 'fn');
            const outcomeLabel = inc.outcome === 'TRUE_POSITIVE' ? '✅ Correct Catch' : (inc.outcome === 'FALSE_POSITIVE' ? '❌ False Alarm' : '⚠️ Missed Attack');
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

// ── Force Retrain ──────────────────────────────────────────────────────
async function forceRetrain() {
    if (!confirm('Force retraining? This will run the retraining process immediately.')) return;
    
    try {
        const response = await fetch(`${API_URL}/api/retrain`, {
            method: 'POST'
        });
        const data = await response.json();
        if (data.success) {
            alert(`✅ Retraining completed! New accuracy: ${(data.feedback?.accuracy || 0) * 100}%`);
            loadFeedback();
            // Also update the dashboard accuracy if it's open
            fetch(`${API_URL}/api/stats`)
                .then(res => res.json())
                .then(stats => {
                    const accuracy = stats.feedback?.accuracy || 0.90;
                    // This will update the dashboard on its next refresh cycle
                });
        } else {
            alert('Retraining failed: ' + (data.message || 'Unknown error'));
        }
    } catch (error) {
        console.error('Error forcing retrain:', error);
        alert('Network error: ' + error.message);
    }
}

document.addEventListener('DOMContentLoaded', loadFeedback);
setInterval(loadFeedback, 10000);

// Expose forceRetrain globally for onclick
window.forceRetrain = forceRetrain;