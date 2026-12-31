#!/usr/bin/python3

from base64 import b64encode
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from Crypto.Random import get_random_bytes

import tempfile
import sqlite3
import random
import flask
import os

app = flask.Flask(__name__)

class TemporaryDB:
    def __init__(self):
        self.db_file = tempfile.NamedTemporaryFile("x", suffix=".db")

    def execute(self, sql, parameters=()):
        connection = sqlite3.connect(self.db_file.name)
        connection.row_factory = sqlite3.Row
        cursor = connection.cursor()
        result = cursor.execute(sql, parameters)
        connection.commit()
        return result

flag = "flag{SUp3R10ng^$9fl49!))REadW!thCaut!0n}"

key = b"S4perS3cr3tKey!!"
# key = get_random_bytes(16)
cipher = AES.new(key=key, mode=AES.MODE_ECB)

db = TemporaryDB()
# https://www.sqlite.org/lang_createtable.html
db.execute("""CREATE TABLE secrets AS SELECT ? AS flag""", [flag])
db.execute("""CREATE TABLE posts AS SELECT ? AS content""", [flag])

@app.route("/random", methods=["GET"])
def random_challenge_get():
    query = flask.request.args.get("query") or "'A'"

    try:
        sql = f'SELECT {query} FROM secrets'
        print(f"DEBUG: {sql=}")
        pt = db.execute(sql).fetchone()[0]
    except sqlite3.Error as e:
        flask.abort(500, f"Query: {query}\nError: {e}")
    except TypeError:
        # no records found
        pt = "A"

    print(pt)
    ct = cipher.encrypt(pad(pt.encode(), cipher.block_size))

    return f"""
        <html><body>
        <form>SELECT <input type=text name=query value='{query}'> FROM secrets<br><input type=submit value=Submit></form>
        <hr>
        <b>Query:</b> <pre>{sql}</pre><br>
        <b>Results:</b><pre>{ct.hex()}</pre>
        </body></html>
    """

@app.route("/prefix", methods=["POST"])
def prefix_challenge_post():
    content = flask.request.form.get("content").encode('latin1')
    db.execute("INSERT INTO posts VALUES (?)", [content])
    return flask.redirect(flask.request.path)

@app.route("/reset", methods=["POST"])
def prefix_challenge_reset():
    db.execute("DELETE FROM posts WHERE ROWID > 1")
    return flask.redirect("/prefix")

@app.route("/prefix", methods=["GET"])
def prefix_challenge_get():
    contents = []

    for post in db.execute(
        "SELECT content FROM posts ORDER BY ROWID DESC"
    ).fetchall():
        content = post["content"]

        if content is None:
            content = b""
        elif isinstance(content, str):
            content = content.encode("utf-8")

        contents.append(content)

    pt = b"|".join(contents)
    ct = cipher.encrypt(pad(pt, cipher.block_size))

    return f"""
        <html><body>
        <form method=post>Post a secret:<input type=text name=content><input type=submit value=Submit></form>
        <form method=post action=reset><input type=submit value="Reset Database"></form>
        <hr>
        <b>Encrypted backup:</b><pre>{b64encode(ct).decode()}</pre>
        </body></html>
    """

app.secret_key = os.urandom(8)
app.config['SERVER_NAME'] = f"challenge.localhost:1337"
app.run("challenge.localhost", 1337)

