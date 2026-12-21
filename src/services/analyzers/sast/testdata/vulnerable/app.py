"""Demo application with deliberate vulnerabilities: test data for sast-analyzer, never deploy it."""

import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/users")
def find_user():
    name = request.args.get("name", "")
    cursor = sqlite3.connect("demo.db").cursor()
    # SQL injection (CWE-89): the request parameter is formatted into the query.
    cursor.execute("SELECT id, name FROM users WHERE name = '%s'" % name)
    return jsonify(cursor.fetchall())


if __name__ == "__main__":
    # Debug mode (CWE-489): the Werkzeug debugger allows arbitrary code execution.
    app.run(debug=True)
