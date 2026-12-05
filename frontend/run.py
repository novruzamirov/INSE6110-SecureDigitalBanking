from securebank import create_app, settings

if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=settings.PORT, threaded=True)
