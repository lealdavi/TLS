import socket
import ssl
import sys
import threading

HOST = sys.argv[1] if len(sys.argv) > 1 else "192.168.137.216"
PORT = 8443
TOTAL_CLIENTES = 10
barreira = threading.Barrier(TOTAL_CLIENTES, timeout=5.0)


def cliente_worker(idx: int) -> None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile="certs/ca/trusted_bundle.crt")
    ctx.load_cert_chain(
        certfile="certs/client/client.crt",
        keyfile="certs/client/client.key",
    )

    with socket.create_connection((HOST, PORT), timeout=10.0) as raw_sock:
        with ctx.wrap_socket(raw_sock, server_hostname=HOST) as conn:
            barreira.wait()
            conn.sendall(f"Requisicao concorrente #{idx}".encode())
            resposta = conn.recv(4096).decode(errors="replace").strip()
            print(f"[Thread {idx:02d}] {resposta}")


if __name__ == "__main__":
    threads = [
        threading.Thread(target=cliente_worker, args=(i,))
        for i in range(1, TOTAL_CLIENTES + 1)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
