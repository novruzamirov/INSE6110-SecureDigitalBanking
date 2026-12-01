"""Start the web interface:  python run.py   ->  http://127.0.0.1:3000"""

from securebank import create_app, settings

if __name__ == "__main__":
    # Bound to this computer only: the app holds the customers' private keys.
    create_app().run(host="127.0.0.1", port=settings.PORT, threaded=True)
