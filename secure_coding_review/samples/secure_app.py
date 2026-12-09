# Remediated training example: safer Flask/SQLite patterns.
import os
import re
import sqlite3
from flask import Flask, request, jsonify

app = Flask(__name__)

# Keep the secret outside source control; configure it in the deployment environment.
app.config["SECRET_KEY"] = os.environ.get("APP_SECRET_KEY")
if not app.config["SECRET_KEY"]:
    raise RuntimeError("APP_SECRET_KEY must be configured before startup.")

USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")


def get_user(username):
    if not isinstance(username, str) or not USERNAME_PATTERN.fullmatch(username):
        raise ValueError("Invalid username format.")

    with sqlite3.connect("training.db") as connection:
        cursor = connection.cursor()
        # Parameterized query: user input is data, not SQL syntax.
        cursor.execute(
            "SELECT id, username FROM users WHERE username = ?",
            (username,)
        )
        return cursor.fetchone()


@app.get("/user")
def user_lookup():
    username = request.args.get("username", "")
    try:
        row = get_user(username)
    except ValueError:
        return jsonify({"error": "Invalid username"}), 400
    return jsonify({"user": row})


if __name__ == "__main__":
    # Use a production WSGI server for deployment; do not enable debug mode.
    app.run(host="127.0.0.1", port=5003, debug=False)
