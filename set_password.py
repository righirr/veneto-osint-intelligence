"""Change the Veneto username/password (signs out every open session).

    docker compose exec -it veneto python3 set_password.py
"""
import getpass
import sys

import server

current = server.read_auth().get("USERNAME", "admin")
username = input(f"Username [{current}]: ").strip() or current
password = getpass.getpass("New password (min 10 characters): ")
if len(password) < 10:
    sys.exit("Too short - nothing changed.")
if getpass.getpass("Repeat password: ") != password:
    sys.exit("Passwords differ - nothing changed.")
server.set_credentials(username, password)
print(f"Saved. Sign in as {username!r}; existing sessions were signed out.")
