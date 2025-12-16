mod tcp;
mod udp;

pub async fn forward() {
    tcp::listen().await;
}
