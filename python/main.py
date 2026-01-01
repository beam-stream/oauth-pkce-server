import os
import sys

from app import config, make_app
from server import make_server

# The client secret comes from the environment and is never logged.
settings = config(os.environ)
try:
    handle = make_app(settings["client_id"], settings["client_secret"], settings["redirect_uri"], settings["scopes"])
except ValueError as error:
    sys.exit(str(error))
server = make_server((settings["host"], settings["port"]), handle)
print(f"Listening on {settings['host']}:{server.server_address[1]}", flush=True)
server.serve_forever()
