document.addEventListener('DOMContentLoaded', () => {
    const form = document.getElementById('analyze-form');
    const urlInput = document.getElementById('url-input');
    const loadingEl = document.getElementById('loading');
    const errorEl = document.getElementById('error-message');
    const resultsSection = document.getElementById('results-section');
    
    // Result elements
    const predictionBadge = document.getElementById('prediction-badge');
    const confidenceValue = document.getElementById('confidence-value');
    const confidenceFill = document.getElementById('confidence-fill');
    const featuresGrid = document.getElementById('features-grid');
    const reasonsContainer = document.getElementById('reasons-container');
    const reasonsList = document.getElementById('reasons-list');

    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        
        const url = urlInput.value.trim();
        if (!url) return;

        // Reset UI
        errorEl.classList.add('hidden');
        resultsSection.classList.add('hidden');
        loadingEl.classList.remove('hidden');
        // Remove any lingering IP banner from previous analysis
        const oldBanner = document.getElementById('ip-alert-banner');
        if (oldBanner) oldBanner.remove();

        try {
            const response = await fetch('http://localhost:8000/predict', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({ url: url })
            });

            if (!response.ok) {
                const errorData = await response.json();
                throw new Error(errorData.detail || 'Failed to analyze URL due to server error.');
            }

            const data = await response.json();
            displayResults(data);
        } catch (error) {
            errorEl.textContent = `Error: ${error.message}`;
            errorEl.classList.remove('hidden');
        } finally {
            loadingEl.classList.add('hidden');
        }
    });

    function displayResults(data) {
        // Update Prediction Badge
        predictionBadge.textContent = data.classification;
        predictionBadge.className = 'badge'; // Reset classes
        
        if (data.classification === 'Safe') {
            predictionBadge.classList.add('safe');
            confidenceFill.className = 'fill safe-fill';
        } else {
            predictionBadge.classList.add('malicious');
            confidenceFill.className = 'fill malicious-fill';
        }

        // Update Confidence
        confidenceValue.textContent = `${data.confidence}%`;
        
        // Trigger reflow for animation
        confidenceFill.style.width = '0%';
        setTimeout(() => {
            confidenceFill.style.width = `${data.confidence}%`;
        }, 50);

        // --- IP ADDRESS DETECTION BANNER ---
        // Remove any old banner first
        const existingBanner = document.getElementById('ip-alert-banner');
        if (existingBanner) existingBanner.remove();

        if (data.features.ip_presence === 1) {
            const ipBanner = document.createElement('div');
            ipBanner.id = 'ip-alert-banner';
            ipBanner.style.cssText = [
                'background: linear-gradient(135deg, rgba(255,50,50,0.15), rgba(255,100,0,0.1))',
                'border: 1px solid rgba(255, 80, 80, 0.6)',
                'border-left: 4px solid #ff4444',
                'border-radius: 8px',
                'padding: 12px 16px',
                'margin-bottom: 14px',
                'display: flex',
                'align-items: center',
                'gap: 10px',
                'font-size: 0.9rem',
                'color: #ff8888',
                'box-shadow: 0 0 12px rgba(255,50,50,0.25)',
                'animation: fadeIn 0.4s ease'
            ].join(';');
            ipBanner.innerHTML = `
                <span style="font-size:1.4rem;">⚠️</span>
                <div>
                    <strong style="color:#ff4444;display:block;margin-bottom:3px;">IP ADDRESS DETECTED</strong>
                    <span style="opacity:0.85;">Raw IP used instead of a domain name — high-risk indicator of phishing or malware hosting.</span>
                </div>
            `;
            // Insert banner before the reasons box
            reasonsContainer.parentNode.insertBefore(ipBanner, reasonsContainer);
        }

        // Render Reasons
        reasonsList.innerHTML = '';
        if (data.reasons && data.reasons.length > 0) {
            data.reasons.forEach(reason => {
                const li = document.createElement('li');
                li.textContent = reason;
                reasonsList.appendChild(li);
            });
            reasonsContainer.classList.remove('hidden');
        } else {
            reasonsContainer.classList.add('hidden');
        }

        // Render Features
        featuresGrid.innerHTML = '';
        const featureNames = {
            length: 'URL Length',
            dots: 'Dot Count',
            slashes: 'Slash Count',
            hyphens: 'Hyphen Count',
            digits: 'Digit Count',
            domain_length: 'Domain Length',
            path_length: 'Path Length',
            domain_ratio: 'Domain Ratio',
            ip_presence: 'IP Address Used',
            suspicious_keywords: 'Suspicious Keywords',
            abnormal_patterns: 'Abnormal Patterns',
            special_chars: 'Special Chars (@%?=)',
            resolved_ip: 'Server IP Address'
        };

        for (const [key, val] of Object.entries(data.features)) {
            const item = document.createElement('div');
            item.className = 'feature-item';
            
            const nameEl = document.createElement('span');
            nameEl.className = 'f-name';
            nameEl.textContent = featureNames[key] || key;
            
            const valEl = document.createElement('span');
            valEl.className = 'f-value';
            
            // Format specific values
            if (key === 'ip_presence' || key === 'abnormal_patterns') {
                valEl.textContent = val === 1 ? 'YES' : 'NO';
                if (val === 1) valEl.classList.add('alert');
            } else if (key === 'domain_ratio') {
                valEl.textContent = val.toFixed(2);
            } else {
                valEl.textContent = val;
                if ((key === 'suspicious_keywords' || key === 'special_chars') && val > 0) {
                    valEl.classList.add('alert');
                }
            }

            item.appendChild(nameEl);
            item.appendChild(valEl);
            featuresGrid.appendChild(item);
        }

        // Show results
        resultsSection.classList.remove('hidden');
    }
});
