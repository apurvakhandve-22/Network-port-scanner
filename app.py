import ipaddress
import os
from flask import Flask, render_template, request
from port_scanner import scan_ports

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "templates"),
    static_folder=os.path.join(BASE_DIR, "static"),
)


@app.route("/", methods=["GET"])
def home():
    return render_template("index.html", error=None)


@app.route("/scan", methods=["POST"])
def scan():
    ip_raw = request.form.get("ip", "").strip()
    start_raw = request.form.get("start_port", "").strip()
    end_raw = request.form.get("end_port", "").strip()

    try:
        ip_obj = ipaddress.ip_address(ip_raw)
        start_port = int(start_raw)
        end_port = int(end_raw)
    except (ValueError, TypeError):
        return (
            render_template(
                "index.html",
                error="Please enter a valid IPv4/IPv6 address and numeric port values.",
            ),
            400,
        )

    if ip_obj.version != 4:
        return (
            render_template("index.html", error="Currently only IPv4 addresses are supported."),
            400,
        )

    if not (1 <= start_port <= end_port <= 65535):
        return (
            render_template(
                "index.html",
                error="Invalid port range. Use ports between 1 and 65535 with Start ≤ End.",
            ),
            400,
        )

    if str(ip_obj) != "127.0.0.1":
        return (
            render_template(
                "index.html",
                error="For this capstone test environment, scanning is restricted to 127.0.0.1.",
            ),
            403,
        )

    if (end_port - start_port) > 5000:
        return (
            render_template(
                "index.html",
                error="Please scan up to 5,000 ports at a time to keep responses fast.",
            ),
            400,
        )

    results = scan_ports(str(ip_obj), start_port, end_port)
    return render_template(
        "result.html",
        ip=str(ip_obj),
        start_port=start_port,
        end_port=end_port,
        results=results,
    )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
