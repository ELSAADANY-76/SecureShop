import os

from secureshop import create_app

app = create_app()

if __name__ == "__main__":
    # debug=False on purpose: the debugger lets anyone run code on the server.
    # HOST=0.0.0.0 only for the new-IP test from a phone; the default stays local.
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=5000, debug=False)
