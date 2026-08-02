// AgentGate — Audit Log Page

let currentPage = 0;
const pageSize = 50;
let totalLogs = 0;
let currentFilters = { action: '', user: '' };

async function loadAuditLogs(page = 0, filters = { action: '', user: '' }) {
    const offset = page * pageSize;
    let url = `/api/audit?limit=${pageSize}&offset=${offset}`;
    
    if (filters.action) {
        // Use the action-specific endpoint
        url = `/api/audit/${filters.action}`;
    }
    
    try {
        const response = await fetch(url, {
            credentials: 'include'
        });
        const data = await response.json();
        
        if (data.error) {
            console.error('Error loading audit logs:', data.error);
            document.getElementById('auditTableBody').innerHTML = `
                <tr><td colspan="9" class="empty-state">❌ Error loading logs: ${data.error}</td></tr>
            `;
            return;
        }
        
        const logs = data.logs || [];
        totalLogs = data.count || logs.length;
        
        renderAuditTable(logs);
        updatePagination(page);
        document.getElementById('logCount').textContent = `${totalLogs} logs`;
        
    } catch (error) {
        console.error('Error loading audit logs:', error);
        document.getElementById('auditTableBody').innerHTML = `
            <tr><td colspan="9" class="empty-state">❌ Error loading logs. Please try again.</td></tr>
        `;
    }
}

function renderAuditTable(logs) {
    const tbody = document.getElementById('auditTableBody');
    
    if (!logs || logs.length === 0) {
        tbody.innerHTML = `<tr><td colspan="9" class="empty-state">No audit logs found</td></tr>`;
        return;
    }
    
    let html = '';
    logs.forEach((log, index) => {
        const statusClass = log.status === 'success' ? 'status-success' : 'status-failed';
        const roleClass = `role-${log.role}`;
        const timestamp = log.created_at ? new Date(log.created_at).toLocaleString() : 'N/A';
        const details = log.details ? JSON.stringify(log.details) : '-';
        
        html += `
            <tr>
                <td>${index + 1}</td>
                <td><strong>${log.username || 'Unknown'}</strong></td>
                <td><span class="role-badge ${roleClass}">${log.role || 'Unknown'}</span></td>
                <td><span class="action-tag">${log.action || 'Unknown'}</span></td>
                <td>${log.target || '-'}</td>
                <td>${log.ip_address || '-'}</td>
                <td><span class="${statusClass}">${log.status || 'unknown'}</span></td>
                <td style="font-size:11px;color:#556677;">${timestamp}</td>
                <td style="font-size:11px;color:#556677;max-width:150px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${details}">${details}</td>
            </tr>
        `;
    });
    
    tbody.innerHTML = html;
}

function updatePagination(page) {
    currentPage = page;
    const totalPages = Math.ceil(totalLogs / pageSize);
    
    document.getElementById('pageInfo').textContent = `Page ${page + 1} of ${totalPages || 1}`;
    document.getElementById('prevPage').disabled = page === 0;
    document.getElementById('nextPage').disabled = page >= totalPages - 1 || totalPages === 0;
}

function nextPage() {
    const totalPages = Math.ceil(totalLogs / pageSize);
    if (currentPage < totalPages - 1) {
        loadAuditLogs(currentPage + 1, currentFilters);
    }
}

function previousPage() {
    if (currentPage > 0) {
        loadAuditLogs(currentPage - 1, currentFilters);
    }
}

function applyFilters() {
    const action = document.getElementById('actionFilter').value;
    const user = document.getElementById('userFilter').value.trim();
    currentFilters = { action, user };
    loadAuditLogs(0, currentFilters);
}

function resetFilters() {
    document.getElementById('actionFilter').value = '';
    document.getElementById('userFilter').value = '';
    currentFilters = { action: '', user: '' };
    loadAuditLogs(0, currentFilters);
}

// Load on page load
document.addEventListener('DOMContentLoaded', function() {
    loadAuditLogs(0, { action: '', user: '' });
});