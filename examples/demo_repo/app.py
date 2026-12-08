"""Sample microservice application used by TrustGate AST Reachability demo."""

import urllib3
import requests
from flask import Flask, jsonify

app = Flask(__name__)
http = urllib3.PoolManager()


@app.route("/health")
def health():
    return jsonify({"status": "ok"})


@app.route("/fetch")
def fetch_upstream():
    resp = http.request("GET", "https://example.com/api/status")
    return jsonify({"upstream_status": resp.status})


@app.route("/metadata")
def fetch_metadata():
    r = requests.get("https://example.com/meta", timeout=5)
    return jsonify({"code": r.status_code})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
