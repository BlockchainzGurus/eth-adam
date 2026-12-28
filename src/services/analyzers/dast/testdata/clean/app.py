"""Clean counterpart of the vulnerable demo: escaped output, bound parameters, security headers."""
import sqlite3

from flask import Flask, abort, request
from markupsafe import escape

app = Flask(__name__)


def db():
    con = sqlite3.connect(":memory:")
    con.execute("create table users(id int, name text)")
    con.executemany("insert into users values(?, ?)", [(1, "ada"), (2, "bob")])
    return con


@app.after_request
def headers(response):
    response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; form-action 'self'"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.get("/")
def index():
    return """<html><body>
    <a href="/hello?name=ada">hello</a> <a href="/users?name=ada">users</a> <a href="/item/1">item</a>
    <a href="/search?q=a&amp;page=1">search</a>
    </body></html>"""


@app.get("/hello")
def hello():
    return f"<html><body><p>Hello {escape(request.args.get('name', ''))}</p></body></html>"


@app.get("/users")
def users():
    return {"users": db().execute("select * from users where name=?", (request.args.get("name", ""),)).fetchall()}


@app.get("/item/<int:item_id>")
def item(item_id):
    if item_id > 9:
        abort(404)
    return {"id": item_id}


@app.get("/search")
def search():
    return f"<html><body>{escape(request.args.get('q', ''))} {request.args.get('page', 1, type=int)}</body></html>"
