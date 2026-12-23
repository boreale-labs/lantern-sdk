from lantern.static import StaticLibrary

with StaticLibrary("https://lantern.boreale.dev/demo/") as library:
    print(library.handshake().name)
    for app in library.iter_apps("switch"):
        print(app.type, app.name)
