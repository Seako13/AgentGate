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

// ... rest of the file (validateIncident, resolveIncident, etc.)