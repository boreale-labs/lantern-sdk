import { StaticLibrary } from "lantern-protocol";

const library = await StaticLibrary.open("https://lantern.boreale.dev/demo/");
console.log(library.hello.name);
for await (const app of library.apps("switch")) {
  console.log(app.type, app.name);
}
