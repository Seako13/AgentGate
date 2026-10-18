// AgentGate — Reporter Hub

const API_URL = window.location.origin;

// ── Submit Report ──
async function submitReport() {
    const type = document.getElementById('reportType').value;
    const content = document.getElementById('reportContent').value.trim();
    const statusEl = document.getElementById('reportStatus');
    
    if (!content) {
        statusEl.textContent = '❌ Please enter a description';
        statusEl.style.color = '#ff4444';
        return;
    }
    
    try {
        const response = await fetch(`${API_URL}/api/reporter/submit`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            credentials: 'include',
            body: JSON.stringify({ report_type: type, content: content })
        });
        const data = await response.json();
        
        if (data.success) {
            statusEl.textContent = `✅ ${data.message}`;
            statusEl.style.color = '#00ff88';
            document.getElementById('reportContent').value = '';
            loadMyReports();
        } else {
            statusEl.textContent = `❌ ${data.error}`;
            statusEl.style.color = '#ff4444';
        }
    } catch (error) {
        statusEl.textContent = `❌ Network error: ${error.message}`;
        statusEl.style.color = '#ff4444';
    }
}

// ── Load Announcements ──
async function loadAnnouncements() {
    try {
        const response = await fetch(`${API_URL}/api/announcements`, {
            credentials: 'include'
        });
        const data = await response.json();
        const container = document.getElementById('announcementList');
        
        if (!data.announcements || data.announcements.length === 0) {
            container.innerHTML = '<div class="empty">No announcements yet</div>';
            return;
        }
        
        let html = '';
        for (const ann of data.announcements) {
            const priorityClass = `priority-${ann.priority || 'INFO'}`;
            const date = new Date(ann.created_at).toLocaleString();
            html += `
                <div class="announcement-item">
                    <div class="title">${ann.title}</div>
                    <div class="meta">
                        <span class="${priorityClass}">${ann.priority || 'INFO'}</span>
                        • ${date}
                    </div>
                    <div style="color:#8899aa;font-size:13px;margin-top:6px;">${ann.content}</div>
                </div>
            `;
        }
        container.innerHTML = html;
    } catch (error) {
        document.getElementById('announcementList').innerHTML = 
            '<div class="empty">Error loading announcements</div>';
    }
}

// ── Load My Reports ──
async function loadMyReports() {
    try {
        const response = await fetch(`${API_URL}/api/reporter/reports`, {
            credentials: 'include'
        });
        const data = await response.json();
        const container = document.getElementById('myReports');
        
        if (!data.reports || data.reports.length === 0) {
            container.innerHTML = '<div class="empty">No reports submitted yet</div>';
            return;
        }
        
        let html = '';
        for (const report of data.reports) {
            const statusClass = `status-${report.status || 'PENDING'}`;
            const date = new Date(report.created_at).toLocaleString();
            html += `
                <div class="report-item">
                    <div>
                        <strong>#${report.id}</strong>
                        <span style="color:#8899aa;margin-left:10px;">${report.report_type}</span>
                    </div>
                    <div>
                        <span class="${statusClass}">${report.status}</span>
                        <span style="color:#556677;font-size:11px;margin-left:10px;">${date}</span>
                    </div>
                </div>
            `;
        }
        container.innerHTML = html;
    } catch (error) {
        document.getElementById('myReports').innerHTML = 
            '<div class="empty">Error loading reports</div>';
    }
}

// ── Init ──
document.addEventListener('DOMContentLoaded', function() {
    loadAnnouncements();
    loadMyReports();
    setInterval(loadAnnouncements, 30000);
});

// Expose globally
window.submitReport = submitReport;
window.loadAnnouncements = loadAnnouncements;
window.loadMyReports = loadMyReports;