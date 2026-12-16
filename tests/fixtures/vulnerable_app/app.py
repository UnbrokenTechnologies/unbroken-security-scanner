# Deliberately vulnerable test fixture ONLY for automated scanner verification.
import os
import subprocess
import yaml

DEBUG = True
SECRET_KEY = "super_insecure_hardcoded_fixture_key_123456"
AWS_KEY = "AKIA1234567890ABCDEF"


def run_cmd(user_arg):
    return subprocess.run(f"echo {user_arg}", shell=True)


def load_cfg(raw):
    return yaml.load(raw)


def find_user(cursor, username):
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    return cursor.execute(query)
