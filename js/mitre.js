// AgentGate — MITRE Map Page

const API_URL = window.location.origin;

// MITRE ATT&CK descriptions
const MITRE_DESCRIPTIONS = {
    'T1110': {
        name: 'Brute Force',
        description: 'Adversaries may use brute force techniques to gain access to accounts when password policies are weak. This includes trying commonly used passwords, password spraying, or credential stuffing.',
        mitigation: 'Enforce strong password policies (minimum length, complexity), implement account lockout after failed attempts, and require multi-factor authentication (MFA).',
        examples: 'SSH brute-force attacks, RDP brute-force, web application login brute-force, password spraying against Active Directory.'
    },
    'T1110.001': {
        name: 'Password Guessing',
        description: 'Adversaries may guess passwords using common or weak passwords, including default credentials, seasonal passwords, or passwords based on company information.',
        mitigation: 'Enforce strong password policies, implement MFA, and monitor for unusual login patterns.',
        examples: 'Dictionary attacks, credential stuffing using breached passwords.'
    },
    'T1046': {
        name: 'Network Service Scanning',
        description: 'Adversaries may attempt to scan networks to identify active hosts, open ports, and running services. This information helps them plan further attacks.',
        mitigation: 'Implement network segmentation, use IDS/IPS to detect scanning, block unnecessary ports, and use network monitoring.',
        examples: 'Port scanning with Nmap, masscan, or custom scripts; SNMP scanning; service enumeration.'
    },
    'T1190': {
        name: 'Exploit Public-Facing Application',
        description: 'Adversaries may exploit vulnerabilities in internet-facing applications to gain initial access to systems. This includes SQL injection, cross-site scripting, and remote code execution.',
        mitigation: 'Keep all applications patched, use Web Application Firewalls (WAF), implement input validation, and conduct regular security testing.',
        examples: 'SQL injection, XSS, remote code execution in web applications, exploitation of known CVEs.'
    },
    'T1078': {
        name: 'Valid Accounts',
        description: 'Adversaries may obtain and abuse credentials of existing accounts to gain initial access or persistence. This reduces the need to exploit vulnerabilities.',
        mitigation: 'Implement MFA, monitor for unusual account usage, enforce least privilege, and rotate credentials regularly.',
        examples: 'Stolen credentials, default account abuse, service account compromise.'
    },
    'T1059': {
        name: 'Command and Scripting Interpreter',
        description: 'Adversaries may abuse command and script interpreters to execute commands, scripts, or binaries. This includes PowerShell, Bash, and other scripting environments.',
        mitigation: 'Restrict script execution, use application whitelisting, and monitor for suspicious command-line activity.',
        examples: 'PowerShell scripts, Bash commands, Python scripts, JavaScript execution.'
    },
    'T1021': {
        name: 'Remote Services',
        description: 'Adversaries may use remote services like SSH, RDP, SMB, or VNC to move laterally within a network.',
        mitigation: 'Restrict remote access, use VPNs, enforce MFA, and monitor for unusual remote connections.',
        examples: 'SSH into internal servers, RDP to workstations, SMB file sharing.'
    }
};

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
                techMap[tech] = { tactic, count: 0, ips: [], incidents: [] };
            }
            techMap[tech].count += 1;
            if (inc.event?.source_ip && !techMap[tech].ips.includes(inc.event.source_ip)) {
                techMap[tech].ips.push(inc.event.source_ip);
            }
            techMap[tech].incidents.push(inc);
        });
        
        let html = '';
        for (const [tech, data] of Object.entries(techMap)) {
            const desc = MITRE_DESCRIPTIONS[tech] || {
                name: tech,
                description: 'No description available for this technique.',
                mitigation: 'Refer to MITRE ATT&CK framework for remediation guidance.',
                examples: 'No examples available.'
            };
            html += `
                <div class="mitre-cell" onclick="showMitreDetail('${tech}')" style="cursor:pointer;">
                    <div class="tactic">${tech}</div>
                    <div class="technique">${data.tactic}</div>
                    <div class="count">${data.count} incidents from ${data.ips.length} IPs</div>
                    <div style="color:#556677;font-size:11px;margin-top:4px;">Click for details</div>
                </div>
            `;
        }
        container.innerHTML = html || '<div class="empty">No threats mapped yet</div>';
    } catch (error) {
        console.error('Error loading MITRE data:', error);
        document.getElementById('mitreMatrix').innerHTML = '<div class="empty">Error loading MITRE data</div>';
    }
}

function showMitreDetail(technique) {
    const desc = MITRE_DESCRIPTIONS[technique] || {
        name: technique,
        description: 'No description available for this technique.',
        mitigation: 'Refer to MITRE ATT&CK framework for remediation guidance.',
        examples: 'No examples available.'
    };
    
    const modal = document.getElementById('mitreModal');
    const title = document.getElementById('mitreModalTitle');
    const content = document.getElementById('mitreModalContent');
    
    title.textContent = `${technique} — ${desc.name}`;
    content.innerHTML = `
        <div style="margin-bottom:15px;">
            <h4 style="color:#ffaa00;">Description</h4>
            <p style="color:#8899aa;line-height:1.6;">${desc.description}</p>
        </div>
        <div style="margin-bottom:15px;">
            <h4 style="color:#00ff88;">Mitigation</h4>
            <p style="color:#8899aa;line-height:1.6;">${desc.mitigation}</p>
        </div>
        <div style="margin-bottom:15px;">
            <h4 style="color:#00d4ff;">Examples</h4>
            <p style="color:#8899aa;line-height:1.6;">${desc.examples}</p>
        </div>
        <div style="margin-top:15px;padding:12px;background:#0a0e17;border-radius:6px;">
            <p style="color:#556677;font-size:12px;">💡 <strong style="color:#8899aa;">Recommended Actions:</strong> 
            ${desc.mitigation || 'Review logs, apply patches, and update security controls.'}</p>
        </div>
        <div style="margin-top:10px;padding:12px;background:#0a0e17;border-left:3px solid #00d4ff;border-radius:4px;">
            <p style="color:#556677;font-size:12px;">📊 <strong style="color:#8899aa;">Related Incidents:</strong> 
            ${desc.examples || 'No specific examples available.'}</p>
        </div>
    `;
    modal.style.display = 'block';
}

function closeMitreModal() {
    document.getElementById('mitreModal').style.display = 'none';
}

document.addEventListener('DOMContentLoaded', loadMitre);
setInterval(loadMitre, 10000);

// Close modal when clicking outside
document.addEventListener('click', function(e) {
    const modal = document.getElementById('mitreModal');
    if (e.target === modal) {
        closeMitreModal();
    }
});