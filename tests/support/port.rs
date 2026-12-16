use std::net::{TcpListener, TcpStream};

// Keep both sockets alive for as long as the returned guard lives: the client's ephemeral
// local port stays reserved with no listener on it, so the runtime probe gets connect-refused.
pub struct NoListenerPort {
    _listener: TcpListener,
    _client: TcpStream,
    pub port: u16,
}

pub fn no_listener_port() -> NoListenerPort {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("loopback listener");
    let client =
        TcpStream::connect(listener.local_addr().expect("listener addr")).expect("loopback client");
    let port = client.local_addr().expect("client addr").port();
    NoListenerPort {
        _listener: listener,
        _client: client,
        port,
    }
}
