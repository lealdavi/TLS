import shutil
import socket
import subprocess
import tempfile
from pathlib import Path

SENHA_KEYSTORE = "intro-crypto2026"
CN_CA = "Davi e Gabriel"
CN_CLIENTE = "Davi"


def obter_ip_local() -> str:
    """Descobre o IP da interface de rede ativa sem enviar pacotes."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def rodar_openssl(args: list[str]) -> None:
    """Executa o openssl do sistema e interrompe em caso de falha."""
    subprocess.run(["openssl", *args], check=True)


def main() -> None:
    if not shutil.which("openssl"):
        raise RuntimeError("Binário 'openssl' não encontrado no PATH do sistema.")

    base = Path("certs")
    for sub in ("ca", "ca/extra", "server", "client"):
        (base / sub).mkdir(parents=True, exist_ok=True)

    ip_local = obter_ip_local()
    print(f"Gerando certificados. IP detectado para o SAN do servidor: {ip_local}")

    # 1. Criar a autoridade certificadora (CA)
    rodar_openssl(
        [
            "req",
            "-x509",
            "-newkey",
            "rsa:4096",
            "-days",
            "3650",
            "-nodes",
            "-keyout",
            str(base / "ca/ca.key"),
            "-out",
            str(base / "ca/ca.crt"),
            "-subj",
            f"/C=BR/O=Grupo TLS/CN={CN_CA}",
        ]
    )

    # 2. Gerar chave privada e CSR do SERVIDOR
    rodar_openssl(
        [
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(base / "server/server.key"),
            "-out",
            str(base / "server/server.csr"),
            "-subj",
            "/C=BR/O=Grupo TLS/CN=servidor-tls",
        ]
    )

    with tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8") as ext_file:
        ext_file.write(f"subjectAltName=IP:{ip_local},IP:127.0.0.1,DNS:localhost\n")
        ext_path = Path(ext_file.name)

    try:
        rodar_openssl(
            [
                "x509",
                "-req",
                "-in",
                str(base / "server/server.csr"),
                "-days",
                "825",
                "-CA",
                str(base / "ca/ca.crt"),
                "-CAkey",
                str(base / "ca/ca.key"),
                "-CAcreateserial",
                "-out",
                str(base / "server/server.crt"),
                "-extfile",
                str(ext_path),
            ]
        )
    finally:
        ext_path.unlink(missing_ok=True)

    # Exportar keystore .p12 do servidor
    rodar_openssl(
        [
            "pkcs12",
            "-export",
            "-inkey",
            str(base / "server/server.key"),
            "-in",
            str(base / "server/server.crt"),
            "-certfile",
            str(base / "ca/ca.crt"),
            "-out",
            str(base / "server/server.p12"),
            "-passout",
            f"pass:{SENHA_KEYSTORE}",
        ]
    )

    # 3. Gerar chave privada e CSR do cliente (CN = nome)
    rodar_openssl(
        [
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(base / "client/client.key"),
            "-out",
            str(base / "client/client.csr"),
            "-subj",
            f"/C=BR/O=Grupo TLS/CN={CN_CLIENTE}",
        ]
    )

    # Assinar certificado do cliente com a CA do grupo
    rodar_openssl(
        [
            "x509",
            "-req",
            "-in",
            str(base / "client/client.csr"),
            "-days",
            "825",
            "-CA",
            str(base / "ca/ca.crt"),
            "-CAkey",
            str(base / "ca/ca.key"),
            "-CAcreateserial",
            "-out",
            str(base / "client/client.crt"),
        ]
    )

    # Exportar keystore .p12 do cliente (exigido na entrega e para navegadores)
    rodar_openssl(
        [
            "pkcs12",
            "-export",
            "-inkey",
            str(base / "client/client.key"),
            "-in",
            str(base / "client/client.crt"),
            "-certfile",
            str(base / "ca/ca.crt"),
            "-out",
            str(base / "client/client.p12"),
            "-passout",
            f"pass:{SENHA_KEYSTORE}",
        ]
    )

    # 4. Criar o bundle de CAs confiáveis
    shutil.copyfile(base / "ca/ca.crt", base / "ca/trusted_bundle.crt")
    print("Certificados, keystores (.p12) e trusted_bundle.crt gerados com sucesso.")


if __name__ == "__main__":
    main()
