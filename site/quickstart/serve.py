from flask import Flask

from lantern.server import LanternApp, MemoryLibrary
from lantern.server.flask import init_app

library = MemoryLibrary(base="/api/lantern")
library.add_app_file(
    data=b"a made-up game",
    name="Frost Garden",
    platform="switch",
    title_id="0100ABCD00010000",
    app_id="0100ABCD00010000",
    type="base",
    version_code=0,
    format="nsp",
)

app = Flask(__name__)
server = LanternApp(
    library,
    uid="3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f",
    name="My shelf",
)
init_app(app, server)
app.run(port=8080)
