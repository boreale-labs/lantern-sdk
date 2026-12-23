import { LanternApp, listen, MemoryLibrary } from "lantern-protocol/server";

const library = new MemoryLibrary({ base: "/api/lantern" });
library.addAppFile({
  data: new TextEncoder().encode("a made-up game"),
  name: "Frost Garden",
  platform: "switch",
  title_id: "0100ABCD00010000",
  app_id: "0100ABCD00010000",
  type: "base",
  version_code: 0,
  format: "nsp",
});

const app = new LanternApp(library, {
  uid: "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f",
  name: "My shelf",
});
await listen(app, { port: 8080, host: "127.0.0.1" });
