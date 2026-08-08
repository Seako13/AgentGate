// AgentGate — Testing Suite

let testResults = [];
let testStatus = {};

const TESTS = [
    { id: 'login', name: 'Login Flow', desc: 'Test authentication with correct/wrong credentials' },
    { id: 'process_log', name: 'Log Processing', desc: 'Test parsing and processing of logs' },
    { id: 'correlation', name: 'Correlation Engine', desc: 'Test multi-vector correlation' },
    { id: 'risk_bands', name: 'Risk Bands', desc: 'Test risk scoring and band assignment' },
    { id: 'audit', name: 'Audit Log', desc: 'Test audit log access and entries' },
    { id: 'dogfood', name: 'Dogfood Detection', desc: 'Test failed login → correlation engine' },
    { id: 'lockout', name: 'Lockout', desc: 'Test exponential backoff lockout' },
];

function initTestCards() {
    const grid = document.getElementById('testGrid');
    if (!grid) return;
    
    let html = '';
    TESTS.forEach(test => {
        html += `
            <div class="test-card" id="card-${test.id}">
                <h3>${test.name}</h3>
                <div class="desc">${test.desc}</div>
                <span class="status pending" id="status-${test.id}">⏳ Pending</span>
                <br>
                <button onclick="runTest('${test.id}')" id="btn-${test.id}">▶️ Run Test</button>
            </div>
        `;
    });
    grid.innerHTML = html;
}

async function runTest(testId) {
    console.log(`[TEST] Running test: ${testId}`);
    const btn = document.getElementById(`btn-${testId}`);
    const status = document.getElementById(`status-${testId}`);
    const output = document.getElementById('testOutput');
    
    if (!btn || !status || !output) {
        console.error(`[TEST] Elements not found for ${testId}`);
        return;
    }
    
    btn.disabled = true;
    status.className = 'status running';
    status.textContent = '🔄 Running...';
    output.style.display = 'block';
    appendLog(`Running test: ${testId}...`, 'info');
    
    try {
        console.log(`[TEST] Fetching /api/test/${testId}`);
        const response = await fetch(`/api/test/${testId}`, {
            method: 'POST',
            credentials: 'include'
        });
        console.log(`[TEST] Response status: ${response.status}`);
        
        if (!response.ok) {
            const errorText = await response.text();
            console.error(`[TEST] Error response: ${errorText}`);
            throw new Error(`HTTP ${response.status}: ${errorText}`);
        }
        
        const data = await response.json();
        console.log(`[TEST] Response data:`, data);
        
        if (data.success) {
            status.className = 'status passed';
            status.textContent = '✅ Passed';
            appendLog(`✅ ${testId}: PASSED - ${data.message || ''}`, 'success');
        } else {
            status.className = 'status failed';
            status.textContent = '❌ Failed';
            appendLog(`❌ ${testId}: FAILED - ${data.error || 'Unknown error'}`, 'error');
        }
        
        updateSummary();
    } catch (error) {
        console.error(`[TEST] Error:`, error);
        status.className = 'status failed';
        status.textContent = '❌ Failed';
        appendLog(`❌ ${testId}: ERROR - ${error.message}`, 'error');
        updateSummary();
    }
    
    btn.disabled = false;
}

async function runAllTests() {
    const output = document.getElementById('testOutput');
    if (!output) return;
    
    output.style.display = 'block';
    appendLog('🚀 Running all tests...', 'info');
    
    for (const test of TESTS) {
        await runTest(test.id);
        await new Promise(r => setTimeout(r, 500));
    }
    
    appendLog('✅ All tests complete!', 'success');
}

// ── Demo Attack ──
async function generateDemoAttack() {
    const output = document.getElementById('testOutput');
    output.style.display = 'block';
    appendLog('🔥 Generating demo attack...', 'info');
    
    try {
        const response = await fetch('/api/test/demo_attack', {
            method: 'POST',
            credentials: 'include'
        });
        const data = await response.json();
        
        if (data.success) {
            appendLog(`✅ Created ${data.incident_ids.length} real incidents!`, 'success');
            appendLog(`📊 Total incidents now: ${data.total_incidents}`, 'info');
            appendLog(`📋 Check the Dashboard: ${data.dashboard_url}`, 'info');
            
            // Open dashboard in new tab
            if (confirm(`${data.message}\n\nOpen Dashboard?`)) {
                window.open('/pages/dashboard.html', '_blank');
            }
        } else {
            appendLog(`❌ Demo failed: ${data.error}`, 'error');
        }
    } catch (error) {
        appendLog(`❌ Error: ${error.message}`, 'error');
    }
}

function appendLog(message, type = 'info') {
    const output = document.getElementById('testOutput');
    if (!output) return;
    
    const timestamp = new Date().toLocaleTimeString();
    const colorClass = {
        'success': 'log-success',
        'error': 'log-error',
        'warning': 'log-warning',
        'info': 'log-info'
    }[type] || 'log-info';
    output.innerHTML += `<div class="${colorClass}">[${timestamp}] ${message}</div>`;
    output.scrollTop = output.scrollHeight;
}

function clearLogs() {
    const output = document.getElementById('testOutput');
    if (!output) return;
    
    output.innerHTML = '';
    output.style.display = 'none';
    TESTS.forEach(test => {
        const status = document.getElementById(`status-${test.id}`);
        if (status) {
            status.className = 'status pending';
            status.textContent = '⏳ Pending';
        }
    });
    testResults = [];
    updateSummary();
}

function updateSummary() {
    const total = TESTS.length;
    const passed = document.querySelectorAll('.status.passed').length;
    const failed = document.querySelectorAll('.status.failed').length;
    
    const totalEl = document.getElementById('totalTests');
    const passedEl = document.getElementById('passedTests');
    const failedEl = document.getElementById('failedTests');
    
    if (totalEl) totalEl.textContent = total;
    if (passedEl) passedEl.textContent = passed;
    if (failedEl) failedEl.textContent = failed;
}

// ── Expose functions globally ──
window.runTest = runTest;
window.runAllTests = runAllTests;
window.clearLogs = clearLogs;

// ── Init on load ──
document.addEventListener('DOMContentLoaded', function() {
    console.log('[TEST] Testing suite initializing...');
    initTestCards();
    updateSummary();
});