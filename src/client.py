"""
Cliente TLS 1.3 com autenticacao mutua (mTLS).
"""

import argparse
import glob
import os
import socket
import ssl
import subprocess
import sys
import tempfile

CERTS = "certs"
PORT = 8443


def argumentos() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Cliente TLS 1.3 (mTLS)")
    p.add_argument(
        "host",
        nargs="?",
        default="127.0.0.1",
        help="IP/DNS do servidor (deve constar no SAN do certificado)",
    )
    p.add_argument(
        "--cert",
        default=f"{CERTS}/client/client.crt",
        help="certificado do cliente (PEM)",
    )
    p.add_argument(
        "--key",
        default=f"{CERTS}/client/client.key",
        help="chave privada do cliente (PEM)",
    )
    p.add_argument(
        "--ca",
        action="append",
        default=[],
        help="CA confiavel adicional (pode repetir)",
    )
    p.add_argument(
        "--servername",
        default=None,
        help="Nome esperado no SAN/CN do servidor (default: host)",
    )
    p.add_argument("--pfx", default=None)
    p.add_argument("--senha", default="intro-crypto2026")

    return p.parse_args()


def build_context(args: argparse.Namespace) -> ssl.SSLContext:
    """Configura o cliente para TLS 1.3 validando o servidor e enviando seu proprio certificado."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3

    # CAs confiaveis para autenticar o servidor: bundle do grupo + extras
    ctx.load_verify_locations(cafile=f"{CERTS}/ca/trusted_bundle.crt")
    extras = list(args.ca)
    for padrao in ("*.crt", "*.pem", "*.cer"):
        extras += glob.glob(f"{CERTS}/ca/extra/{padrao}")
    for arquivo in extras:
        ctx.load_verify_locations(cafile=arquivo)

    # Certificado e chave privada do cliente (aceita .pfx/.p12 ou .crt + .key)
    if args.pfx:
        with (
            tempfile.NamedTemporaryFile(delete=False) as f_cert,
            tempfile.NamedTemporaryFile(delete=False) as f_key,
        ):
            cert_tmp, key_tmp = f_cert.name, f_key.name
        try:
            subprocess.run(
                [
                    "openssl",
                    "pkcs12",
                    "-in",
                    args.pfx,
                    "-clcerts",
                    "-nokeys",
                    "-out",
                    cert_tmp,
                    "-passin",
                    f"pass:{args.senha}",
                ],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    "openssl",
                    "pkcs12",
                    "-in",
                    args.pfx,
                    "-nocerts",
                    "-nodes",
                    "-out",
                    key_tmp,
                    "-passin",
                    f"pass:{args.senha}",
                ],
                check=True,
                capture_output=True,
            )
            ctx.load_cert_chain(certfile=cert_tmp, keyfile=key_tmp)
        finally:
            os.unlink(cert_tmp)
            os.unlink(key_tmp)
    else:
        ctx.load_cert_chain(certfile=args.cert, keyfile=args.key)

    # check_hostname=False por compatibilidade com os server1.pfx..server4.pfx do AVA
    # (certs sem SAN compativel com o hostname). Identidade validada manualmente em
    # validar_identidade_servidor() (SAN ou CN); cadeia ainda exigida via CERT_REQUIRED.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def validar_identidade_servidor(cert_srv: dict, esperado: str) -> None:
    """Compara SAN (DNS/IP) ou, na ausencia de SAN, o CN do subject com `esperado`."""
    san = cert_srv.get("subjectAltName", ())
    if san:
        for tipo, valor in san:
            if tipo == "DNS" and valor.lower() == esperado.lower():
                return
            if tipo == "IP Address" and valor == esperado:
                return
        raise ValueError(
            f"'{esperado}' nao consta no SAN do certificado do servidor: {san}"
        )
    cn = extrair_cn(cert_srv.get("subject", ()))
    if cn.lower() == esperado.lower():
        return
    raise ValueError(
        f"CN do certificado do servidor ('{cn}') nao corresponde a '{esperado}'"
    )


def main() -> int:
    args = argumentos()
    host = args.host

    try:
        ctx = build_context(args)
    except (
        FileNotFoundError,
        ssl.SSLError,
        OSError,
        subprocess.CalledProcessError,
    ) as e:
        print(f"[ERRO] Falha ao carregar certificados/chaves: {e}")
        return 1

    conn = None
    try:
        raw_sock = socket.create_connection((host, PORT), timeout=10.0)

        conn = ctx.wrap_socket(raw_sock, server_hostname=args.servername or host)

        cert_srv = conn.getpeercert()
        validar_identidade_servidor(cert_srv, args.servername or host)

        cn_srv = extrair_cn(cert_srv.get("subject", ()))
        cn_ca = extrair_cn(cert_srv.get("issuer", ()))
        print(
            f"Conectado a {host}:{PORT} | Protocolo: {conn.version()} | "
            f"Cifra: {conn.cipher()[0]} | Servidor CN: {cn_srv} | CA: {cn_ca}"
        )

        msg = input("Digite a mensagem para enviar: ") or "Ola, servidor TLS 1.3!"
        conn.sendall(msg.encode())

        # No TLS 1.3 o cliente pode terminar o handshake ANTES de o servidor validar o
        # certificado do cliente: a rejeicao so aparece aqui, no primeiro recv().
        resposta = conn.recv(4096).decode(errors="replace")
        print(f"Resposta do servidor: {resposta.strip()}")
        return 0

    except ssl.SSLCertVerificationError as e:
        print(
            f"[ERRO] Certificado do SERVIDOR invalido ou de CA nao confiavel: {e.verify_message}"
        )
    except ssl.SSLError as e:
        print(
            f"[ERRO] Falha TLS (o servidor pode ter rejeitado o certificado do cliente): {e}"
        )
    except socket.timeout:
        print("[ERRO] Tempo esgotado na comunicacao com o servidor.")
    except (ConnectionError, OSError) as e:
        print(f"[ERRO] Falha de conexao com {host}:{PORT}: {e}")
    except KeyboardInterrupt:
        print("\nEncerrado pelo usuario.")
    except ValueError as e:
        print(f"[ERRO] Identidade do servidor inválida: {e}")
    finally:
        # O cliente encerra a conexao, conforme especificado no enunciado
        if conn:
            conn.close()
    return 1


def extrair_cn(campo_cert: tuple) -> str:
    atributos = dict(par for rdn in campo_cert for par in rdn)
    return atributos.get("commonName", "?")


if __name__ == "__main__":
    sys.exit(main())
