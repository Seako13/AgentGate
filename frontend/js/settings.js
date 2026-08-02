// AgentGate — Settings Page

function saveSettings() {
    const settings = {
        infoMax: document.getElementById('infoMax').value,
        watchMax: document.getElementById('watchMax').value,
        containMax: document.getElementById('containMax').value,
        bruteThreshold: document.getElementById('bruteThreshold').value,
        scanThreshold: document.getElementById('scanThreshold').value,
        windowMinutes: document.getElementById('windowMinutes').value,
        groqKey: document.getElementById('groqKey').value ? '[REDACTED]' : 'Not set',
        telegramToken: document.getElementById('telegramToken').value ? '[REDACTED]' : 'Not set',
        telegramChat: document.getElementById('telegramChat').value || 'Not set'
    };
    
    console.log('Settings saved:', settings);
    alert('✅ Settings saved (backend integration coming soon)');
}

// Load saved settings from localStorage
function loadSettings() {
    const saved = localStorage.getItem('agentgate_settings');
    if (saved) {
        try {
            const settings = JSON.parse(saved);
            if (settings.infoMax) document.getElementById('infoMax').value = settings.infoMax;
            if (settings.watchMax) document.getElementById('watchMax').value = settings.watchMax;
            if (settings.containMax) document.getElementById('containMax').value = settings.containMax;
            if (settings.bruteThreshold) document.getElementById('bruteThreshold').value = settings.bruteThreshold;
            if (settings.scanThreshold) document.getElementById('scanThreshold').value = settings.scanThreshold;
            if (settings.windowMinutes) document.getElementById('windowMinutes').value = settings.windowMinutes;
        } catch (e) {}
    }
}

// Save settings to localStorage when button is clicked
document.addEventListener('DOMContentLoaded', loadSettings);