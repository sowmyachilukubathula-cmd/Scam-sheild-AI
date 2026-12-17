from flask import Flask, render_template, request, jsonify
from detector import analyze_content

app = Flask(__name__)


# Home page
@app.route("/")
def home():
    return render_template("index.html")


# Scan API
@app.route("/scan", methods=["POST"])

@app.route("/api/scan", methods=["POST"])
def scan():
    try:
        data = request.get_json()

        if not data:
            return jsonify({
                "error": "No data received"
            }), 400

        content = data.get("content", "").strip()
        scan_type = data.get("type", "message").lower()

        if not content:
            return jsonify({
                "error": "Please enter content to scan"
            }), 400

        if scan_type not in ["url", "message", "email"]:
            return jsonify({
                "error": "Invalid scan type"
            }), 400

        # Analyze the submitted content
        result = analyze_content(content, scan_type)

        return jsonify(result)

    except Exception as e:
        return jsonify({
            "error": str(e)
        }), 500


# Health check
@app.route("/health")
def health():
    return jsonify({
        "status": "success",
        "message": "Scam Shield AI backend is running!"
    })


# Run application
if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )