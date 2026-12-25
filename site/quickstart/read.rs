use lantern_protocol::http_transport::{HttpOptions, HttpTransport};
use lantern_protocol::static_library::{StaticLibrary, TransportSource};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let transport = HttpTransport::new(&HttpOptions::default())?;
    let source = TransportSource::new(transport, "https://lantern.boreale.dev/demo/")?;
    let library = StaticLibrary::open(source)?;
    println!("{}", library.handshake().name);
    for app in library.apps("switch")? {
        println!("{} {}", app.r#type, app.name.as_deref().unwrap_or("?"));
    }
    Ok(())
}
