document.addEventListener('DOMContentLoaded', () => {
    // UI Elements
    const headerInput = document.getElementById('header-input');
    const btnAnalyze = document.getElementById('btn-analyze');
    const btnClear = document.getElementById('btn-clear');
    const btnSample = document.getElementById('btn-sample');
    const resultsSection = document.getElementById('results-section');
    const scanOverlay = document.getElementById('scan-overlay');

    // Output Elements - Score
    const scoreCircle = document.getElementById('score-circle');
    const scoreText = document.getElementById('score-text');
    const scoreBar = document.getElementById('score-bar');
    const verdictText = document.getElementById('verdict-text');

    // Output Elements - Data
    const extFrom = document.getElementById('ext-from');
    const extReturnPath = document.getElementById('ext-return-path');
    const extIp = document.getElementById('ext-ip');

    // Reputation Elements
    const repDomain = document.getElementById('rep-domain');
    const repTrust = document.getElementById('rep-trust');
    const repAge = document.getElementById('rep-age');
    const repBlacklist = document.getElementById('rep-blacklist');

    // Malware Elements
    const uploadZone = document.getElementById('upload-zone');
    const fileInput = document.getElementById('file-input');
    const fileInfo = document.getElementById('file-info');
    const btnScan = document.getElementById('btn-scan');
    const scanResult = document.getElementById('scan-result');
    const scanStatusBadge = document.getElementById('scan-status-badge');
    const scanDetails = document.getElementById('scan-details');

    const badgeSpf = document.getElementById('badge-spf');
    const badgeDkim = document.getElementById('badge-dkim');
    const badgeDmarc = document.getElementById('badge-dmarc');
    const flagsList = document.getElementById('red-flags-list');

    // Sample Header
    const sampleHeader = `Authentication-Results: mx.google.com;
       spf=fail (google.com: domain of support@random-attacker.com does not designate 185.203.119.10 as permitted sender) smtp.mailfrom=support@random-attacker.com;
       dkim=fail header.i=@random-attacker.com header.s=s1 header.b=X9L;
       dmarc=fail (p=NONE sp=NONE dis=NONE) header.from=amazon-security.com
Return-Path: <support@random-attacker.com>
From: "Amazon Support" <support@amazon-security.com>
Subject: Action Required: Your Account is Suspended`;

    // Event Listeners
    btnSample.addEventListener('click', () => {
        headerInput.value = sampleHeader;
    });

    btnClear.addEventListener('click', () => {
        headerInput.value = '';
        resultsSection.classList.add('hidden');
    });

    btnAnalyze.addEventListener('click', async () => {
        const headerText = headerInput.value.trim();
        if (!headerText) {
            alert('Please paste email headers first.');
            return;
        }

        scanOverlay.classList.add('active');
        
        try {
            const response = await fetch('/api/analyze', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ headers: headerText })
            });
            const data = await response.json();
            
            updateUI(data);
            
            resultsSection.classList.remove('hidden');
            resultsSection.scrollIntoView({ behavior: 'smooth' });
        } catch (error) {
            console.error('Error analyzing headers:', error);
            alert('Analysis failed. Is the server running?');
        } finally {
            scanOverlay.classList.remove('active');
        }
    });

    // File Upload Handling
    uploadZone.addEventListener('click', () => fileInput.click());
    
    fileInput.addEventListener('change', () => {
        if (fileInput.files.length > 0) {
            fileInfo.textContent = fileInput.files[0].name;
        }
    });

    btnScan.addEventListener('click', async (e) => {
        e.stopPropagation();
        if (fileInput.files.length === 0) {
            alert('Please select a file first.');
            return;
        }

        const formData = new FormData();
        formData.append('file', fileInput.files[0]);

        btnScan.innerText = "Scanning...";
        btnScan.disabled = true;

        try {
            const response = await fetch('/api/scan', {
                method: 'POST',
                body: formData
            });
            const result = await response.json();
            
            showScanResult(result);
        } catch (error) {
            console.error('Error scanning file:', error);
            alert('Scan failed.');
        } finally {
            btnScan.innerText = "Scan Attachment";
            btnScan.disabled = false;
        }
    });

    function updateUI(data) {
        const { analysis, reputation } = data;

        // 1. Basic Data
        extFrom.innerText = analysis.from;
        extReturnPath.innerText = analysis.return_path;
        extIp.innerText = analysis.received_ip;

        // 2. Auth Badges
        updateBadge(badgeSpf, analysis.spf);
        updateBadge(badgeDkim, analysis.dkim);
        updateBadge(badgeDmarc, analysis.dmarc);

        // 3. Domain Reputation
        if (reputation) {
            repDomain.innerText = reputation.domain;
            repTrust.innerText = reputation.verdict || "Neutral";
            repAge.innerText = reputation.age;
            repBlacklist.innerText = reputation.is_blacklisted ? "YES (REPORTED)" : "CLEAN";
            
            const repCard = repDomain.closest('.card');
            repCard.className = 'card reputation-card ' + (reputation.is_blacklisted ? 'theme-danger' : 'theme-safe');
        }

        // 4. Flags
        flagsList.innerHTML = '';
        if (analysis.flags.length === 0) {
            const li = document.createElement('li');
            li.className = 'no-flags';
            li.textContent = 'No suspicious indicators detected.';
            flagsList.appendChild(li);
        } else {
            analysis.flags.forEach((flag, index) => {
                const li = document.createElement('li');
                li.style.animationDelay = `${index * 0.1}s`;
                li.textContent = flag;
                flagsList.appendChild(li);
            });
        }

        // 5. Score
        updateScoreUI(analysis.risk_score);
    }

    function showScanResult(result) {
        scanResult.classList.remove('hidden');
        scanStatusBadge.innerText = result.status.toUpperCase();
        scanStatusBadge.className = 'scan-status-badge ' + result.status.toLowerCase();
        scanDetails.innerText = `Threat Level: ${result.threat_level}\n${result.details}`;
        
        if (result.status === 'Malicious') {
            scanResult.closest('.card').classList.add('theme-danger');
        } else {
            scanResult.closest('.card').classList.remove('theme-danger');
        }
    }

    function updateBadge(el, status) {
        if (status === 'pass') {
            el.innerText = 'PASS';
            el.className = 'badge safe';
        } else {
            el.innerText = 'FAIL';
            el.className = 'badge danger';
        }
    }

    function updateScoreUI(score) {
        let themeClass = 'theme-safe';
        let bgClass = 'bg-safe';
        let verdict = 'SAFE';

        if (score > 20 && score <= 50) {
            themeClass = 'theme-warning';
            bgClass = 'bg-warning';
            verdict = 'SUSPICIOUS';
        } else if (score > 50) {
            themeClass = 'theme-danger';
            bgClass = 'bg-danger';
            verdict = 'HIGH RISK';
        }

        scoreCircle.className.baseVal = 'circle ' + themeClass;
        verdictText.className = 'verdict ' + themeClass;
        scoreBar.className = 'progress-bar ' + bgClass;
        verdictText.innerText = verdict;

        setTimeout(() => {
            scoreCircle.setAttribute('stroke-dasharray', `${score}, 100`);
            scoreBar.style.width = `${score}%`;
        }, 100);

        scoreText.textContent = score;
    }
});
