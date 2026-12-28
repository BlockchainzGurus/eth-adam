"""Deliberately vulnerable application: every route has a real injection flaw. Never expose it."""
import sqlite3
import subprocess

from flask import Flask, redirect, render_template_string, request

app = Flask(__name__)


def db():
    con = sqlite3.connect(":memory:")
    con.execute("create table users(id int, name text)")
    con.executemany("insert into users values(?, ?)", [(1, "ada"), (2, "bob")])
    return con


@app.get("/")
def index():
    return """<html><body>
    <a href="/hello?name=ada">hello</a> <a href="/users?name=ada">users</a> <a href="/ping?host=localhost">ping</a>
    <a href="/go?next=/">go</a> <a href="/tpl?t=x">template</a>
    </body></html>"""


@app.get("/hello")
def hello():
    return "<html><body><p>Hello " + request.args.get("name", "") + "</p></body></html>"


@app.get("/users")
def users():
    rows = db().execute("select * from users where name='%s'" % request.args.get("name", "")).fetchall()
    return "<html><body>" + str(rows) + "</body></html>"


@app.get("/ping")
def ping():
    return subprocess.run("echo " + request.args.get("host", ""), shell=True, capture_output=True, text=True).stdout


@app.get("/go")
def go():
    return redirect(request.args.get("next", "/"))


@app.get("/tpl")
def template():
    return render_template_string("<p>" + request.args.get("t", "") + "</p>")
