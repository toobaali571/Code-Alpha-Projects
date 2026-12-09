# Intentionally vulnerable training sample.
# DO NOT deploy this example or use it with real user data.

from flask import Flask, request, jsonify
import sqlite3

app = Flask(__name__)

# SCR-001: Hardcoded secret (demonstration placeholder).
app.secret_key = "training-secret-change-me"


def get_user(username):
    # SCR-004: No allowlist/length validation on username.
    connection = sqlite3.connect("training.db")
    cursor = connection.cursor()

    # SCR-002: SQL injection - unsafe string concatenation.
    query = "SELECT id, username FROM users WHERE username = '" + username + "'"
    cursor.execute(query)

    row = cursor.fetchone()
    connection.close()
    return row


@app.get("/user")
def user_lookup():
    username = request.args.get("username", "")
    row = get_user(username)
    return jsonify({"user": row})


# SCR-003: Debug mode enabled.
if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5003, debug=True)
