// AgentGate — Incidents Page (Full Interactive with RBAC)

const API_URL = window.location.origin;
let incidents = [];
let pendingApprovals = [];
let currentUserRole = 'read_only';
let currentUserPermissions = {};

async function loadIncidents() {
    try {
        // Get user permissions first
        const userResponse = await fetch(`${API_URL}/api/me`);
        const userData = await userResponse.json();
        currentUserRole = userData.role || 'read_only';
        currentUserPermissions = userData.permissions || {};

        const response = await fetch(`${API_URL}/api/stats`);
        const data = await response.json();
        incidents = data.incident_history || [];
        
        const approvalResponse = await fetch(`${API_URL}/api/pending_approvals`);
        pendingApprovals = await approvalResponse.json();
        
        renderIncidents();
        renderPendingApprovals();
    } catch (error) {
        console.error('Error loading data:', error);
    }
}

function renderIncidentRow(inc) {
    const score = inc.correlation_score || 0;
    const band = inc.band || 'N/A';
    const action = inc.action || 'N/A';
    const mitre = inc.mitre_technique || 'N/A';
    const timestamp = inc.timestamp ? new Date(inc.timestamp).toLocaleString() : 'N/A';
    const status = inc.outcome || 'pending';
    const statusClass = status === 'TRUE_POSITIVE' ? 'status-validated' : (status === 'FALSE_POSITIVE' ? 'status-pending' : (status === 'resolved' ? 'status-resolved' : 'status-pending'));
    const statusLabel = status === 'TRUE_POSITIVE' ? '✅ Validated' : (status === 'FALSE_POSITIVE' ? '❌ False' : (status === 'resolved' ? '🔒 Resolved' : '⏳ Pending'));
    const notes = inc.notes || [];
    const noteText = notes.length > 0 ? notes[notes.length - 1].text : '';
    const isProcessed = inc.resolved || inc.approved || inc.denied;

    // ── Permission Checks ──
    const canValidate = currentUserPermissions.validate_incidents || currentUserRole === 'super_admin';
    const canResolve = currentUserPermissions.resolve_incidents || currentUserRole === 'super_admin';
    const canApprove = currentUserPermissions.approve_actions || currentUserRole === 'super_admin';
    const canAddNotes = currentUserPermissions.add_notes || currentUserRole === 'super_admin';

    let actionButtons = '';

    if (!inc.outcome && !isProcessed && canValidate) {
        actionButtons = `
            <button class="btn-tp" onclick="validateIncident('${inc.incident_id}', 'TRUE_POSITIVE')">✅ Correct Catch</button>
            <button class="btn-fp" onclick="validateIncident('${inc.incident_id}', 'FALSE_POSITIVE')">❌ False Alarm</button>
            <button class="btn-fn" onclick="validateIncident('${inc.incident_id}', 'FALSE_NEGATIVE')">⚠️ Missed Attack</button>
        `;
    } else if (!inc.outcome && !isProcessed && !canValidate) {
        actionButtons = `<span class="locked-action">🔒 Read-Only</span>`;
    }

    if (inc.outcome && !inc.resolved && !isProcessed && canResolve) {
        actionButtons += `<button class="btn-resolve" onclick="resolveIncident('${inc.incident_id}')">Resolve</button>`;
    }

    if (inc.action && ['ISOLATE_OR_HONEYPOT', 'ISOLATE', 'SHUTDOWN', 'HONEYPOT'].includes(inc.action) && !inc.approved && !inc.denied && !isProcessed && canApprove) {
        actionButtons += `<button class="btn-approve" onclick="approveAction('${inc.incident_id}')">Approve</button>`;
    }

    if (isProcessed) {
        actionButtons = `<span style="color:#00ff88;font-size:12px;">✅ Processed</span>`;
    }

    const notesHtml = canAddNotes ? `
        <div style="display:flex;gap:4px;">
            <input type="text" id="note-${inc.incident_id}" placeholder="Add note..." style="padding:4px 8px;border-radius:4px;border:1px solid #1a2a3a;background:#0a0e17;color:#e0e0e0;font-size:11px;width:120px;">
            <button onclick="addNote('${inc.incident_id}')" style="padding:2px 8px;border-radius:4px;border:none;background:#00d4ff;color:#0a0a0a;cursor:pointer;font-size:10px;">Add</button>
        </div>
    ` : `<span class="locked-action">🔒 Read-Only</span>`;

    return `
        <tr id="row-${inc.incident_id}" style="${isProcessed ? 'opacity:0.6;' : ''}">
            <td><strong>${inc.incident_id || 'N/A'}</strong></td>
            <td><span style="color:#00d4ff;font-weight:bold;">${inc.event?.source_ip || 'Unknown'}</span></td>
            <td>${inc.event?.event_type || 'Unknown'}</td>
            <td><span class="score ${score < 30 ? 'low' : (score < 60 ? 'medium' : 'high')}">${score}</span></td>
            <td>${band}</td>
            <td>${action}</td>
            <td>${mitre}</td>
            <td><span class="status-badge ${statusClass}">${statusLabel}</span></td>
            <td><div class="action-buttons">${actionButtons}</div></td>
            <td><div style="display:flex;flex-direction:column;gap:4px;"><div style="font-size:11px;color:#8899aa;">${noteText || 'No notes'}</div>${notesHtml}</div></td>
            <td style="font-size:11px;color:#556677;">${timestamp}</td>
        </tr>
    `;
}

function renderIncidents() {
    const tableBody = document.getElementById('incidentTable');
    
    if (incidents.length === 0) {
        tableBody.innerHTML = '<tr><td colspan="11" class="empty">No incidents recorded yet</td></tr>';
        return;
    }
    
    const pending = incidents.filter(i => !i.resolved && !i.approved && !i.denied);
    const processed = incidents.filter(i => i.resolved || i.approved || i.denied);
    
    let html = '';
    
    if (pending.length > 0) {
        html += `<tr><td colspan="11" style="background:#0a1a2a;color:#ffaa00;padding:8px 12px;font-weight:bold;">⏳ Pending Incidents (${pending.length})</td></tr>`;
        pending.slice().reverse().forEach(inc => {
            html += renderIncidentRow(inc);
        });
    }
    
    if (processed.length > 0) {
        html += `<tr><td colspan="11" style="background:#0a1a2a;color:#00ff88;padding:8px 12px;font-weight:bold;">✅ Processed Incidents (${processed.length})</td></tr>`;
        processed.slice().reverse().forEach(inc => {
            html += renderIncidentRow(inc);
        });
    }
    
    tableBody.innerHTML = html;
}

function renderPendingApprovals() {
    const container = document.getElementById('pendingApprovals');
    
    if (!pendingApprovals || pendingApprovals.length === 0) {
        container.innerHTML = '<div class="empty">No pending approvals</div>';
        return;
    }
    
    let html = '';
    pendingApprovals.forEach(approval => {
        html += `
            <div style="display:flex;justify-content:space-between;align-items:center;padding:8px 12px;border-bottom:1px solid #0d0d0d;">
                <div>
                    <span style="color:#aa66ff;font-weight:bold;">${approval.action}</span>
                    <span style="color:#8899aa;font-size:12px;margin-left:10px;">Target: ${approval.target}</span>
                    <span style="color:#8899aa;font-size:12px;margin-left:10px;">Risk: ${approval.risk_score}</span>
                </div>
                <div>
                    <button class="btn-approve" onclick="approvePending('${approval.id}')" style="padding:4px 16px;border-radius:4px;border:none;background:#aa66ff;color:#fff;cursor:pointer;">Approve</button>
                    <button onclick="denyPending('${approval.id}')" style="padding:4px 16px;border-radius:4px;border:none;background:#ff4444;color:#fff;cursor:pointer;">Deny</button>
                </div>
            </div>
        `;
    });
    
    container.innerHTML = html;
}

// ── Validate Incident ──────────────────────────────────────────────────
async function validateIncident(incidentId, outcome) {
    const labels = {
        'TRUE_POSITIVE': '✅ Correct Catch',
        'FALSE_POSITIVE': '❌ False Alarm',
        'FALSE_NEGATIVE': '⚠️ Missed Attack'
    };
    
    try {
        const response = await fetch(`${API_URL}/api/validate`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ incident_id: incidentId, outcome: outcome })
        });
        const data = await response.json();
        if (data.success) {
            alert(`Incident ${incidentId} marked as ${labels[outcome]}`);
            loadIncidents();
        } else {
            alert('Error: ' + (data.error || 'Unknown error'));
        }
    } catch (error) {
        alert('Network error: ' + error.message);
    }
}

// ── Resolve Incident ──────────────────────────────────────────────────
async function resolveIncident(incidentId) {
    if (!confirm(`Resolve incident ${incidentId}?`)) return;
    try {
        const response = await fetch(`${API_URL}/api/resolve`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ incident_id: incidentId })
        });
        const data = await response.json();
        if (data.success) {
            alert(`✅ Incident ${incidentId} resolved`);
            loadIncidents();
        } else {
            alert('Error: ' + (data.error || 'Unknown error'));
        }
    } catch (error) {
        alert('Network error: ' + error.message);
    }
}

// ── Approve Action ────────────────────────────────────────────────────
async function approveAction(incidentId) {
    if (!confirm(`Approve action for ${incidentId}?`)) return;
    try {
        const response = await fetch(`${API_URL}/api/approve`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ incident_id: incidentId })
        });
        const data = await response.json();
        if (data.success) {
            alert(`✅ Action for ${incidentId} approved`);
            loadIncidents();
        } else {
            alert('Error: ' + (data.error || 'Unknown error'));
        }
    } catch (error) {
        alert('Network error: ' + error.message);
    }
}

// ── Approve Pending ──────────────────────────────────────────────────
async function approvePending(approvalId) {
    if (!confirm(`Approve action ${approvalId}?`)) return;
    try {
        const response = await fetch(`${API_URL}/api/approve`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ incident_id: approvalId })
        });
        const data = await response.json();
        if (data.success) {
            alert(`✅ Approval ${approvalId} approved`);
            loadIncidents();
        } else {
            alert('Error: ' + (data.error || 'Unknown error'));
        }
    } catch (error) {
        alert('Network error: ' + error.message);
    }
}

// ── Deny Pending ─────────────────────────────────────────────────────
async function denyPending(approvalId) {
    if (!confirm(`Deny ${approvalId}?`)) return;
    try {
        const response = await fetch(`${API_URL}/api/deny/${approvalId}`, {
            method: 'POST'
        });
        const data = await response.json();
        if (data.success) {
            alert(`✅ Denied ${approvalId}`);
            loadIncidents();
        } else {
            alert('Error: ' + (data.error || 'Unknown error'));
        }
    } catch (error) {
        alert('Network error: ' + error.message);
    }
}

// ── Add Note ──────────────────────────────────────────────────────────
async function addNote(incidentId) {
    const input = document.getElementById(`note-${incidentId}`);
    const note = input.value.trim();
    if (!note) return;
    try {
        const response = await fetch(`${API_URL}/api/note`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ incident_id: incidentId, note: note })
        });
        const data = await response.json();
        if (data.success) {
            input.value = '';
            loadIncidents();
        } else {
            alert('Error: ' + (data.error || 'Unknown error'));
        }
    } catch (error) {
        alert('Network error: ' + error.message);
    }
}

document.addEventListener('DOMContentLoaded', loadIncidents);
setInterval(loadIncidents, 10000);