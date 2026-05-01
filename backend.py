import re
import socket
from urllib.parse import urlparse
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI(title="Malicious URL Detector API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class URLRequest(BaseModel):
    url: str

class URLResponse(BaseModel):
    classification: str
    confidence: float
    features: dict
    reasons: list[str]

# Generalized rule lists
SUSPICIOUS_TLDS = ['.ru', '.xyz', '.info', '.top', '.work', '.click', '.cc', '.tk', '.ml']
SENSITIVE_KEYWORDS = ['login', 'verify', 'secure', 'bank', 'update', 'account', 'auth']
TARGET_BRANDS = ['google', 'facebook', 'amazon', 'apple', 'microsoft', 'netflix', 'paypal', 'instagram', 'linkedin', 'twitter', 'github', 'yahoo', 'whatsapp', 'youtube']

def levenshtein_distance(s1: str, s2: str) -> int:
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]

def extract_features(url: str) -> tuple[dict, str]:
    # Protocol normalization for proper parsing
    normalized_url = url if url.startswith(('http://', 'https://')) else 'http://' + url
    parsed = urlparse(normalized_url)
    domain = parsed.netloc.lower()
    
    # 1. Structure Analysis
    length = len(url)
    dots = domain.count('.')
    slashes = url.count('/')
    hyphens = domain.count('-')
    
    url_without_protocol = re.sub(r'^https?://', '', normalized_url)
    has_double_slash = 1 if '//' in url_without_protocol else 0
    
    # 2. Domain Analysis
    domain_length = len(domain)
    path_length = len(parsed.path)
    domain_ratio = domain_length / length if length > 0 else 0
    
    # 3. IP Detection (IPv4)
    ip_pattern = re.compile(r'(([01]?\d\d?|2[0-4]\d|25[0-5])\.([01]?\d\d?|2[0-4]\d|25[0-5])\.([01]?\d\d?|2[0-4]\d|25[0-5])\.([01]?\d\d?|2[0-4]\d|25[0-5]))')
    has_ip = 1 if ip_pattern.search(domain) else 0
    
    # 4. Character Analysis
    digits = sum(c.isdigit() for c in url)
    special_chars = sum(1 for c in url if c in ['@', '%', '?', '='])
    
    # 5. Keywords
    keyword_count = sum(1 for word in SENSITIVE_KEYWORDS if word in normalized_url.lower())
    
    # 6. Resolve IP Address
    resolved_ip = "Unknown"
    try:
        hostname = domain.split(':')[0]
        if has_ip:
            resolved_ip = hostname
        elif hostname:
            resolved_ip = socket.gethostbyname(hostname)
    except Exception:
        resolved_ip = "Unresolved"
        
    # The frontend expects these exact keys to populate the grid
    features = {
        'length': length,
        'dots': dots,
        'slashes': slashes,
        'hyphens': hyphens,
        'digits': digits,
        'domain_length': domain_length,
        'path_length': path_length,
        'domain_ratio': domain_ratio,
        'ip_presence': has_ip,
        'suspicious_keywords': keyword_count,
        'abnormal_patterns': has_double_slash,
        'special_chars': special_chars,
        'resolved_ip': resolved_ip
    }
    
    return features, domain

def compute_url_score(features: dict, url: str, domain: str):
    score = 0
    reasons = []
    
    # Generalized Domain Analysis
    domain_parts = domain.split('.')
    excessive_subdomains = len(domain_parts) > 3 and not features['ip_presence']
    
    # Detect fake domains (e.g., something.com.evil.ru) — exclude legit ccTLD pairs like co.uk, co.in
    has_fake_domain = bool(re.search(r'\.(com|net|org|us|info|gov)\.(?!uk|in|au|nz|za|br|jp|cn|kr)\w', domain))
    has_suspicious_tld = any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS)

    # Spelling substitution impersonation: digits embedded WITHIN a word (e.g., paypa1, g00gle)
    # Require at least one letter before AND after the digit block to avoid matching mp3, web2
    base_label = domain.split('.')[0]
    spelling_impersonation = bool(re.search(r'[a-z]{2,}[0-9]+[a-z]{2,}', base_label))

    # Typosquatting detection: 1 character difference from a targeted brand
    is_typosquatting = False
    for brand in TARGET_BRANDS:
        if base_label != brand and abs(len(base_label) - len(brand)) <= 1:
            if levenshtein_distance(base_label, brand) == 1:
                is_typosquatting = True
                break

    abnormal_domain = has_fake_domain or has_suspicious_tld or spelling_impersonation or is_typosquatting
    
    # Bad structure flag to contextually penalize keywords
    bad_structure = abnormal_domain or excessive_subdomains or features['ip_presence'] or features['abnormal_patterns']
    
    # Apply Weighted Scoring Logic
    if features['ip_presence']:
        score += 4
        reasons.append("IP address detected instead of a regular domain name.")
        
    if '@' in url:
        score += 3
        reasons.append("'@' symbol detected, often used to obscure true destination.")
        
    if is_typosquatting:
        score += 4
        reasons.append("Typosquatting detected (domain very closely resembles a popular brand).")
        
    if has_fake_domain or has_suspicious_tld or spelling_impersonation:
        score += 3
        reasons.append("Suspicious domain structure or untrusted TLD detected.")
        
    if excessive_subdomains:
        score += 2
        reasons.append("Too many subdomains detected (potential phishing hierarchy).")
        
    if features['suspicious_keywords'] > 0 and bad_structure:
        score += 2
        reasons.append("Phishing keywords combined with suspicious domain structure.")
        
    if features['length'] > 75:
        score += 1
        reasons.append("Unusually long URL, which can hide malicious paths.")
        
    if features['abnormal_patterns'] and features['special_chars'] > 2:
        score += 1
        reasons.append("Abnormal characters or structural patterns found (double-slash with encoded chars).")
    elif '%' in url and features['special_chars'] > 3:
        score += 1
        reasons.append("Heavy URL encoding detected — possible obfuscation attempt.")
        
    # Classification and Dynamic Confidence
    if score <= 2:
        classification = "Safe"
        # Inverted: score=0 (perfectly clean) → 100%, score=2 (minor flags) → 80%
        confidence = max(0.0, 100.0 - (score * 10.0))
        if not reasons:
            reasons.append("Clean domain with known structure and no abnormal patterns.")
        else:
            reasons.insert(0, "URL is considered Safe, but has minor warnings:")
    else:
        classification = "Malicious"
        # Grows with each risk signal; +20 baseline so score=3 starts at 50%, not 30%
        confidence = min(100.0, float(score * 10.0 + 20.0))

    return classification, confidence, reasons

@app.post("/predict", response_model=URLResponse)
async def predict(req: URLRequest):
    url = req.url.strip()
    if not url:
        raise HTTPException(status_code=400, detail="URL cannot be empty")
        
    if len(url) > 2048:
        raise HTTPException(status_code=400, detail="URL exceeds maximum allowed length of 2048 characters")
        
    # 1. Feature Extraction
    features_dict, domain = extract_features(url)
    
    # 2. Rule-Based Scoring
    classification, confidence, reasons = compute_url_score(features_dict, url, domain)
    
    # Print debug statements to the background terminal
    print(f"\n--- DEBUG INFO FOR {url} ---")
    print(f"Features: {features_dict}")
    print(f"Classification: {classification}")
    print(f"Confidence: {confidence}%")
    print(f"Reasons: {reasons}")
    print("--------------------------------\n")
    
    # Ensure frontend compatibility by returning exactly what is expected
    return URLResponse(
        classification=classification,
        confidence=round(confidence, 2),
        features=features_dict,
        reasons=reasons
    )
