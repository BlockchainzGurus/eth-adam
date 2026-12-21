"""Demo application without known vulnerabilities: test data for sast-analyzer."""

import sqlite3
from contextlib import closing

from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/users")
def find_user():
    name = request.args.get("name", "")
    with closing(sqlite3.connect("demo.db")) as connection:
        rows = connection.execute("SELECT id, name FROM users WHERE name = ?", (name,)).fetchall()
    return jsonify(rows)


if __name__ == "__main__":
    app.run()
