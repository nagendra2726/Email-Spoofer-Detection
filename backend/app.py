from flask import Flask, request, jsonify, send_from_directory
import os
from header_parser import parse_email_headers, extract_domain
from domain_reputation import get_domain_reputation
from malware_scanner import scan_file

app = Flask(__name__, static_folder='../frontend')

# Serve Frontend files
@app.route('/')
def index():
    return send_from_directory(app.static_folder, 'index.html')

@app.route('/<path:path>')
def static_files(path):
    return send_from_directory(app.static_folder, path)

@app.route('/api/analyze', methods=['POST'])
def analyze():
    data = request.json
    headers = data.get('headers', '')
    
    if not headers:
        return jsonify({"error": "No headers provided"}), 400
    
    # Analyze headers
    analysis = parse_email_headers(headers)
    
    # Get Domain Reputation
    domain = extract_domain(analysis["from"])
    reputation = get_domain_reputation(domain)
    
    return jsonify({
        "analysis": analysis,
        "reputation": reputation
    })

@app.route('/api/scan', methods=['POST'])
def scan():
    if 'file' not in request.files:
        return jsonify({"error": "No file uploaded"}), 400
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({"error": "No file selected"}), 400
    
    file_content = file.read()
    filename = file.filename
    
    # Scan file
    result = scan_file(file_content, filename)
    
    return jsonify(result)

if __name__ == '__main__':
    print("Email Spoofing Detection Backend running on http://localhost:5001")
    app.run(debug=True, port=5001)
