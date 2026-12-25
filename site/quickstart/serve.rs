use std::sync::Arc;

use lantern_protocol::client::OsEntropy;
use lantern_protocol::generated::models::App;
use lantern_protocol::server::axum_adapter::router;
use lantern_protocol::server::{MemoryLibrary, Options, Server};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let library = MemoryLibrary::new("/api/lantern", Arc::new(OsEntropy));
    let mut app = App::default();
    app.name = Some("Frost Garden".into());
    app.platform = "switch".into();
    app.title_id = "0100ABCD00010000".into();
    app.app_id = "0100ABCD00010000".into();
    app.r#type = "base".into();
    app.format = "nsp".into();
    library.add_app_bytes(app, b"a made-up game".to_vec())?;

    let options = Options::new("3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f", "My shelf", &OsEntropy);
    let server = Server::new(Arc::new(library), options)?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
    axum::serve(listener, router(Arc::new(server), false)).await?;
    Ok(())
}
